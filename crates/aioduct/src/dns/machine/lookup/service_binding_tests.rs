//! Pure deterministic, zero-socket, Miri-safe Sans-IO unit tests for RFC 9460
//! SVCB / HTTPS and RFC 9461 DNS service-binding resolution.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use super::service_binding::MAX_ADDITIONAL_TARGETS_PER_RESPONSE;
use super::tests::{MockSignedHierarchy, resolve_mode};
use super::*;
use crate::AioductError;
use crate::core::time::{MonoTime, UnixTime};
use crate::dns::cache::{
    CacheEntry, CacheEntryMeta, CacheKey, CacheScope, DnsCache, DnsCacheConfig, NegativeEntryInput,
    NegativeKind, PositiveEntryInput,
};
use crate::dns::config::{
    CurrentSystemConfig, DnsConfig, DnssecPolicy, DomainRoute, LookupSource, MdnsPolicy,
    NameServer, NameServerProtocol, SystemConfigSnapshot, parse_doh_endpoint_url,
};
use crate::dns::dnssec::MockDnssecCrypto;
use crate::dns::hosts::HostsTable;
use crate::dns::machine::exchange::{DnsRng, QueryTransport, SeededDnsRng};
use crate::dns::servers::ServerTracker;
use crate::dns::wire::{
    DnsClass, Header, Message, Name, NsecRecord, Opcode, Rcode, Rdata, Record, RecordType,
    SoaRecord, SvcParam, SvcParamKey, SvcbRecord, WireMode, decode_message, encode_message,
};
use crate::dns::{DnsError, DnssecValidationKind};
use crate::endpoint_discovery::service_binding::{
    ServiceBindingAnswer, ServiceBindingQuery, ServiceEndpoint,
};
use crate::endpoint_discovery::types::{EndpointView, ResolveRequest};

fn name(s: &str) -> Name {
    Name::from_ascii(s).unwrap()
}

fn soa_rr(zone: &str, ttl: u32, minimum: u32) -> Record {
    let (mname, rname) = if zone == "." {
        (
            name("ns1.root-servers.net."),
            name("hostmaster.root-servers.net."),
        )
    } else {
        (
            name(&format!("ns1.{zone}")),
            name(&format!("hostmaster.{zone}")),
        )
    };
    Record::new(
        name(zone),
        DnsClass::In,
        ttl,
        Rdata::Soa(SoaRecord {
            mname,
            rname,
            serial: 1,
            refresh: 60,
            retry: 60,
            expire: 600,
            minimum,
        }),
    )
}

fn cname_rr(owner: &str, ttl: u32, target: &str) -> Record {
    Record::new(name(owner), DnsClass::In, ttl, Rdata::Cname(name(target)))
}

fn a_rr(owner: &str, ttl: u32, ip: Ipv4Addr) -> Record {
    Record::new(name(owner), DnsClass::In, ttl, Rdata::A(ip))
}

fn aaaa_rr(owner: &str, ttl: u32, ip: Ipv6Addr) -> Record {
    Record::new(name(owner), DnsClass::In, ttl, Rdata::Aaaa(ip))
}

fn https_rr(owner: &str, ttl: u32, rec: SvcbRecord) -> Record {
    Record::new(name(owner), DnsClass::In, ttl, Rdata::Https(rec))
}

fn svcb_rr(owner: &str, ttl: u32, rec: SvcbRecord) -> Record {
    Record::new(name(owner), DnsClass::In, ttl, Rdata::Svcb(rec))
}

fn service_rec(priority: u16, target: &str, params: Vec<SvcParam>) -> SvcbRecord {
    SvcbRecord {
        priority,
        target_name: name(target),
        params,
    }
}

fn encode_full_reply(
    query: &Message,
    rcode: Rcode,
    ad: bool,
    answers: Vec<Record>,
    authorities: Vec<Record>,
    additionals: Vec<Record>,
) -> Vec<u8> {
    let mut header = Header::new_query(query.header.id);
    header.qr = true;
    header.rd = true;
    header.opcode = Opcode::Query;
    header.ra = true;
    header.ad = ad;
    header.rcode = rcode;
    let msg = Message {
        header,
        questions: query.questions.clone(),
        answers,
        authorities,
        additionals,
        edns: None,
    };
    encode_message(&msg, WireMode::Unicast).unwrap()
}

#[derive(Debug)]
struct SentQuery {
    id: ExchangeId,
    server: NameServer,
    transport: QueryTransport,
    message: Message,
}

impl SentQuery {
    fn qname(&self) -> &Name {
        &self.message.questions[0].qname
    }

    fn qtype(&self) -> RecordType {
        self.message.questions[0].qtype
    }
}

fn sb_mode(query: ServiceBindingQuery) -> LookupMode {
    assert_eq!(query.timeout, None);
    LookupMode::ServiceBinding {
        host: query.host,
        port: query.port,
        scheme: query.scheme,
    }
}

struct SbEnv {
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

impl SbEnv {
    fn new(trust_negatives: bool) -> Self {
        let mut snapshot = SystemConfigSnapshot::default();
        snapshot.config.name_servers = vec![
            NameServer::udp("192.0.2.53:53".parse().unwrap())
                .unwrap()
                .with_trust_negative_responses(trust_negatives),
        ];
        snapshot.config.options.attempts = 1;
        snapshot.config.options.timeout = Duration::from_secs(5);
        snapshot.config.options.trust_ad = true;
        Self {
            cache: DnsCache::new(DnsCacheConfig::default().with_max_entries(64)),
            tracker: ServerTracker::new(),
            rng: SeededDnsRng::new(0x9460_cafe_0000_0001),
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

    fn current(&self) -> CurrentSystemConfig {
        CurrentSystemConfig {
            snapshot: Arc::new(self.snapshot.clone()),
            view: self.view.clone(),
            generation: self.generation,
        }
    }

    fn start(&mut self, query: ServiceBindingQuery) -> (LookupMachine, Vec<LookupAction>) {
        self.start_with_deadline(query, None)
    }

    fn start_with_deadline(
        &mut self,
        query: ServiceBindingQuery,
        deadline: Option<MonoTime>,
    ) -> (LookupMachine, Vec<LookupAction>) {
        let mut machine = LookupMachine::new(
            sb_mode(query),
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

    #[allow(clippy::too_many_arguments)]
    fn respond(
        &mut self,
        machine: &mut LookupMachine,
        sent: &SentQuery,
        rcode: Rcode,
        ad: bool,
        answers: Vec<Record>,
        authorities: Vec<Record>,
        additionals: Vec<Record>,
    ) -> Vec<LookupAction> {
        let packet = encode_full_reply(&sent.message, rcode, ad, answers, authorities, additionals);
        machine.handle_event(
            LookupEvent::ExchangeResponse {
                id: sent.id,
                from: sent.server.addr,
                transport: sent.transport.kind(),
                packet: &packet,
                now: LookupTime::same(self.now),
            },
            &mut self.cache,
            &mut self.tracker,
            &mut self.rng,
            self.wall_now,
        );
        drain_actions(machine)
    }
}

fn drain_actions(machine: &mut LookupMachine) -> Vec<LookupAction> {
    let mut out = Vec::new();
    while let Some(action) = machine.poll_action() {
        out.push(action);
    }
    out
}

fn expect_single_query(actions: Vec<LookupAction>) -> SentQuery {
    assert_eq!(actions.len(), 1, "expected 1 SendQuery, got {actions:?}");
    match actions.into_iter().next().unwrap() {
        LookupAction::SendQuery {
            id,
            server,
            transport,
            packet,
            ..
        } => {
            let message = decode_message(&packet, WireMode::Unicast).unwrap();
            SentQuery {
                id,
                server,
                transport,
                message,
            }
        }
        other => panic!("expected SendQuery, got {other:?}"),
    }
}

fn expect_finish(actions: Vec<LookupAction>) -> Result<LookupServiceBindingAnswer, AioductError> {
    assert_eq!(actions.len(), 1, "expected 1 Finish, got {actions:?}");
    match actions.into_iter().next().unwrap() {
        LookupAction::Finish(LookupResult::ServiceBinding(result)) => result,
        other => panic!("expected Finish(ServiceBinding), got {other:?}"),
    }
}

#[test]
fn port_prefix_naming_and_scheme_validation() {
    let mut env = SbEnv::new(true);

    //= references/rfc/rfc9460.txt#section-9.1
    //= type=test
    //# The HTTPS RR uses Port Prefix Naming (Section 2.3), with one
    //# modification: if the scheme is "https" and the port is 443, then the
    //# client's original QNAME is equal to the service name (i.e., the
    //# origin's hostname), without any prefix labels.
    let (_, acts_443) = env.start(ServiceBindingQuery::https("example.test.", 443));
    let q_443 = expect_single_query(acts_443);
    assert_eq!(q_443.qtype(), RecordType::Https);
    assert_eq!(q_443.qname(), &name("example.test."));

    // Port `None` on `ServiceBindingScheme::Https` also defaults to 443 (no prefix).
    let mut q_default_none = ServiceBindingQuery::https("example.test.", 443);
    q_default_none.port = None;
    let (_, acts_none) = env.start(q_default_none);
    let q_none = expect_single_query(acts_none);
    assert_eq!(q_none.qtype(), RecordType::Https);
    assert_eq!(q_none.qname(), &name("example.test."));

    // Non-443 HTTPS uses `_<port>._https.<host>`.
    let (_, acts_8443) = env.start(ServiceBindingQuery::https("api.example.test.", 8443));
    let q_8443 = expect_single_query(acts_8443);
    assert_eq!(q_8443.qtype(), RecordType::Https);
    assert_eq!(q_8443.qname(), &name("_8443._https.api.example.test."));

    //= references/rfc/rfc9460.txt#section-2.3
    //= type=test
    //# When querying the SVCB RR, a service is translated into a QNAME by
    //# prepending the service name with a label indicating the scheme,
    //# prefixed with an underscore, resulting in a domain name like
    //# "_examplescheme.api.example.com.".
    let (_, acts_dns_bare) = env.start(ServiceBindingQuery::svcb("DNS", "dns1.example.test."));
    let q_dns_bare = expect_single_query(acts_dns_bare);
    assert_eq!(q_dns_bare.qtype(), RecordType::Svcb);
    assert_eq!(q_dns_bare.qname(), &name("_dns.dns1.example.test."));

    //= references/rfc/rfc9461.txt#section-3
    //= type=test
    //# SVCB record names (i.e., QNAMEs) for DNS services are formed using
    //# Port Prefix Naming (Section 2.3 of [SVCB]), with a scheme of "dns".
    let (_, acts_dns_53) = env.start(
        ServiceBindingQuery::svcb("dns", "dns1.example.test.")
            .with_default_port(53)
            .with_port(53),
    );
    let q_dns_53 = expect_single_query(acts_dns_53);
    assert_eq!(q_dns_53.qtype(), RecordType::Svcb);
    assert_eq!(q_dns_53.qname(), &name("_dns.dns1.example.test."));

    // Non-default SVCB port prepends `_<port>._<scheme>.`.
    let (_, acts_dns_9953) = env.start(
        ServiceBindingQuery::svcb("dns", "dns1.example.test.")
            .with_default_port(53)
            .with_port(9953),
    );
    let q_dns_9953 = expect_single_query(acts_dns_9953);
    assert_eq!(q_dns_9953.qtype(), RecordType::Svcb);
    assert_eq!(q_dns_9953.qname(), &name("_9953._dns.dns1.example.test."));

    // RFC 9460 §9 MUST NOT: reject generic SVCB queries for `http` or `https`.
    //= references/rfc/rfc9460.txt#section-9
    //= type=test
    //# To enable special handling for HTTP use cases, the HTTPS RR type is
    //# defined as a SVCB-compatible RR type, specific to the "https" and
    //# "http" schemes.  Clients MUST NOT perform SVCB queries or accept SVCB
    //# responses for "https" or "http" schemes.
    for bad_scheme in ["http", "https", "HTTP", "HTTPS", "", "1bad", "bad_scheme"] {
        let (m, acts) = env.start(ServiceBindingQuery::svcb(bad_scheme, "example.test."));
        assert!(m.is_complete());
        let err = expect_finish(acts).unwrap_err();
        assert!(
            matches!(err, AioductError::InvalidConfig { .. }),
            "expected InvalidConfig for bad scheme `{bad_scheme}`, got {err:?}"
        );
    }

    // Overlong scheme (> 62 octets) and invalid scheme on IP literal are rejected.
    let long_scheme = "a".repeat(63);
    let (_, acts_long) = env.start(ServiceBindingQuery::svcb(long_scheme, "example.test."));
    assert!(matches!(
        expect_finish(acts_long),
        Err(AioductError::InvalidConfig { .. })
    ));

    let (_, acts_ip_bad_scheme) = env.start(ServiceBindingQuery::svcb("https", "127.0.0.1"));
    assert!(matches!(
        expect_finish(acts_ip_bad_scheme),
        Err(AioductError::InvalidConfig { .. })
    ));
}

#[test]
fn special_use_domains_ip_literals_hosts_and_deadline_short_circuit_zero_wire() {
    let mut env = SbEnv::new(true);
    env.snapshot.hosts = HostsTable::parse("127.0.0.1 override.example.test\n");

    // 1. IPv4 and IPv6 literals -> empty answer, zero wire traffic.
    for literal in ["192.0.2.1", "::1", "[2001:db8::1]"] {
        let (m, acts) = env.start(ServiceBindingQuery::https(literal, 443));
        assert!(m.is_complete());
        let ans = expect_finish(acts).unwrap();
        assert!(ans.is_empty());
        assert!(!ans.authenticated_data);
    }

    // 2. `.onion.` -> RFC 7686 §2 error, zero wire traffic.
    for onion in ["secret.onion", "sub.secret.onion."] {
        let (m, acts) = env.start(ServiceBindingQuery::https(onion, 443));
        assert!(m.is_complete());
        let err = expect_finish(acts).unwrap_err();
        assert!(err.to_string().contains(".onion"));
    }

    // 3. `.localhost.` -> RFC 6761 §6.3 empty negative answer, zero wire traffic.
    //= references/rfc/rfc6761.txt#section-6.3
    //= type=test
    //# Name resolution APIs and libraries SHOULD recognize localhost
    //# names as special and SHOULD always return the IP loopback address
    //# for address queries and negative responses for all other query
    //# types.  Name resolution APIs SHOULD NOT send queries for
    //# localhost names to their configured caching DNS server(s).
    for local in ["localhost", "sub.localhost."] {
        let (m, acts) = env.start(ServiceBindingQuery::https(local, 443));
        assert!(m.is_complete());
        assert!(expect_finish(acts).unwrap().is_empty());
    }

    // 4. `/etc/hosts` override with `[Files, Dns]` -> empty answer, zero wire traffic.
    env.snapshot.config.options.lookup_order = vec![LookupSource::Files, LookupSource::Dns];
    let (m_hosts, acts_hosts) =
        env.start(ServiceBindingQuery::https("override.example.test.", 443));
    assert!(m_hosts.is_complete());
    assert!(expect_finish(acts_hosts).unwrap().is_empty());

    // 5. `lookup_order = [Files]` (DNS disabled) -> empty answer, zero wire traffic.
    env.snapshot.config.options.lookup_order = vec![LookupSource::Files];
    let (m_files, acts_files) = env.start(ServiceBindingQuery::https("other.example.test.", 443));
    assert!(m_files.is_complete());
    assert!(expect_finish(acts_files).unwrap().is_empty());

    // 6. Already-expired deadline -> immediate Timeout, zero wire traffic.
    env.snapshot.config.options.lookup_order = vec![LookupSource::Dns];
    let past = env.now;
    let (m_dl, acts_dl) = env.start_with_deadline(
        ServiceBindingQuery::https("timeout.example.test.", 443),
        Some(past),
    );
    assert!(m_dl.is_complete());
    assert!(matches!(expect_finish(acts_dl), Err(AioductError::Timeout)));
}

#[test]
fn service_mode_priority_sort_tie_shuffle_params_and_helpers() {
    let mut env = SbEnv::new(true);

    let r1_high = https_rr(
        "svc.example.test.",
        120,
        service_rec(
            1,
            ".",
            vec![
                SvcParam::Mandatory(vec![SvcParamKey::ALPN, SvcParamKey::PORT]),
                SvcParam::Alpn(vec![b"h3".to_vec(), b"h2".to_vec()]),
                SvcParam::NoDefaultAlpn,
                SvcParam::Port(8443),
                SvcParam::Ipv4Hint(vec![Ipv4Addr::new(192, 0, 2, 1)]),
                SvcParam::Ech(vec![0, 4, 0xfe, 0x0d, 0, 0]),
                SvcParam::Ipv6Hint(vec!["2001:db8::1".parse().unwrap()]),
                SvcParam::DohPath("/dns-query{?dns}".to_owned()),
                SvcParam::Unknown {
                    key: SvcParamKey::from_u16(65300).unwrap(),
                    value: b"custom".to_vec(),
                },
            ],
        ),
    );
    let r2_a = https_rr(
        "svc.example.test.",
        120,
        service_rec(2, "a.cdn.test.", vec![]),
    );
    let r2_b = https_rr(
        "svc.example.test.",
        120,
        service_rec(2, "b.cdn.test.", vec![]),
    );
    let r2_c = https_rr(
        "svc.example.test.",
        120,
        service_rec(2, "c.cdn.test.", vec![]),
    );
    let r3_low = https_rr(
        "svc.example.test.",
        120,
        service_rec(10, "backup.cdn.test.", vec![]),
    );

    let (mut m, acts) = env.start(ServiceBindingQuery::https("svc.example.test.", 443));
    let q = expect_single_query(acts);
    let done = env.respond(
        &mut m,
        &q,
        Rcode::NoError,
        true,
        vec![r3_low, r2_a, r1_high, r2_b, r2_c],
        vec![],
        vec![],
    );
    let ans = expect_finish(done).unwrap();
    assert!(ans.authenticated_data);
    assert_eq!(ans.alias_target, None);
    assert!(!ans.service_unavailable);
    assert_eq!(
        ans.valid_until,
        Some(env.now.plus(Duration::from_secs(120)))
    );

    //= references/rfc/rfc9460.txt#section-2.4.1
    //= type=test
    //# A smaller SvcPriority indicates that the domain owner recommends the
    //# use of this record over ServiceMode RRs with a larger SvcPriority
    //# value.
    //#
    //# When receiving an RRset containing multiple SVCB records with the
    //# same SvcPriority value, clients SHOULD apply a random shuffle within
    //# a priority level to the records before using them, to ensure uniform
    //# load balancing.
    assert_eq!(ans.endpoints.len(), 5);
    assert_eq!(ans.endpoints[0].priority, 1);
    assert_eq!(ans.endpoints[0].target, "svc.example.test.");
    assert_eq!(ans.endpoints[0].mandatory, vec![1, 3]);
    assert_eq!(ans.endpoints[0].alpn, vec![b"h3".to_vec(), b"h2".to_vec()]);
    assert!(ans.endpoints[0].no_default_alpn);
    assert_eq!(ans.endpoints[0].port, Some(8443));
    assert_eq!(
        ans.endpoints[0].ipv4_hints,
        vec![Ipv4Addr::new(192, 0, 2, 1)]
    );
    assert_eq!(
        ans.endpoints[0].ech.as_deref(),
        Some(&[0, 4, 0xfe, 0x0d, 0, 0][..])
    );
    assert_eq!(
        ans.endpoints[0].ipv6_hints,
        vec!["2001:db8::1".parse::<Ipv6Addr>().unwrap()]
    );
    assert_eq!(
        ans.endpoints[0].dohpath.as_deref(),
        Some("/dns-query{?dns}")
    );
    assert_eq!(
        ans.endpoints[0].unknown_params,
        vec![(65300, b"custom".to_vec())]
    );
    assert_eq!(ans.endpoints[4].priority, 10);
    assert_eq!(ans.endpoints[4].target, "backup.cdn.test.");

    // Helper checks: `has_param`, `is_compatible`, `effective_port`, `effective_alpn`.
    let ep0 = &ans.endpoints[0];
    assert!(ep0.has_param(ServiceEndpoint::KEY_MANDATORY));
    assert!(ep0.has_param(ServiceEndpoint::KEY_ALPN));
    assert!(ep0.has_param(ServiceEndpoint::KEY_NO_DEFAULT_ALPN));
    assert!(ep0.has_param(ServiceEndpoint::KEY_PORT));
    assert!(ep0.has_param(ServiceEndpoint::KEY_IPV4HINT));
    assert!(ep0.has_param(ServiceEndpoint::KEY_ECH));
    assert!(ep0.has_param(ServiceEndpoint::KEY_IPV6HINT));
    assert!(ep0.has_param(ServiceEndpoint::KEY_DOHPATH));
    assert!(ep0.has_param(65300));
    assert!(!ep0.has_param(65301));
    assert_eq!(ep0.effective_port(443), 8443);
    assert_eq!(ans.endpoints[4].effective_port(443), 443);
    assert_eq!(
        ep0.effective_alpn(&[b"http/1.1"]),
        vec![&b"h3"[..], &b"h2"[..]]
    );
    assert_eq!(
        ans.endpoints[4].effective_alpn(&[b"http/1.1"]),
        vec![&b"http/1.1"[..]]
    );

    //= references/rfc/rfc9460.txt#section-8
    //= type=test
    //# A ServiceMode RR is considered "compatible" by a client if the client
    //# recognizes all the mandatory keys and their values indicate that
    //# successful connection establishment is possible.  Incompatible RRs
    //# are ignored (see step 5 of the procedure defined in Section 3).
    assert!(ep0.is_compatible(
        &[
            ServiceEndpoint::KEY_ALPN,
            ServiceEndpoint::KEY_NO_DEFAULT_ALPN,
            ServiceEndpoint::KEY_PORT,
        ],
        ServiceEndpoint::HTTPS_AUTO_MANDATORY,
    ));
    // Missing `no-default-alpn` (auto-mandatory for HTTPS) -> incompatible!
    assert!(!ep0.is_compatible(
        &[ServiceEndpoint::KEY_ALPN, ServiceEndpoint::KEY_PORT],
        ServiceEndpoint::HTTPS_AUTO_MANDATORY,
    ));
    // Missing explicit mandatory key `alpn` -> incompatible!
    assert!(!ep0.is_compatible(
        &[
            ServiceEndpoint::KEY_NO_DEFAULT_ALPN,
            ServiceEndpoint::KEY_PORT
        ],
        ServiceEndpoint::HTTPS_AUTO_MANDATORY,
    ));
    // Priority 0 is never a compatible ServiceMode endpoint.
    assert!(!ServiceEndpoint::new(0, "alias.test.").is_compatible(&[], &[]));

    // Repeated cache hits reshuffle the equal-priority tie group (priority 2) using `rng`
    // with zero upstream queries!
    let mut observed_orders = HashSet::new();
    for _ in 0..24 {
        let (m_hit, acts_hit) = env.start(ServiceBindingQuery::https("svc.example.test.", 443));
        assert!(m_hit.is_complete());
        let hit_ans = expect_finish(acts_hit).unwrap();
        let tie_targets: Vec<String> = hit_ans.endpoints[1..4]
            .iter()
            .map(|ep| ep.target.clone())
            .collect();
        observed_orders.insert(tie_targets);
    }
    assert!(
        observed_orders.len() > 1,
        "cached ServiceMode RRset must shuffle equal-priority ties across calls: {observed_orders:?}"
    );
}

#[test]
fn alias_mode_mixed_rrset_random_selection_and_dot_unavailable() {
    let mut env = SbEnv::new(true);

    // 1. Mixed AliasMode + ServiceMode RRset: ServiceMode MUST be ignored (RFC 9460 §2.4.1),
    //    and multiple AliasMode RRs pick randomly (RFC 9460 §2.4.2).
    //= references/rfc/rfc9460.txt#section-2.4.1
    //= type=test
    //# Within a SVCB RRset, all RRs SHOULD have the same mode.  If an RRset
    //# contains a record in AliasMode, the recipient MUST ignore any
    //# ServiceMode records in the set.
    //
    //= references/rfc/rfc9460.txt#section-2.4.2
    //= type=test
    //# SVCB RRsets SHOULD only have a single RR in AliasMode.  If multiple
    //# AliasMode RRs are present, clients or recursive resolvers SHOULD pick
    //# one at random.
    let mut chosen_targets = HashSet::new();
    for seed in 1u64..=16 {
        let mut local_env = SbEnv::new(true);
        local_env.rng = SeededDnsRng::new(seed * 97 + 3);
        let (mut m, acts) =
            local_env.start(ServiceBindingQuery::https("mixed.example.test.", 8443));
        let q1 = expect_single_query(acts);
        assert_eq!(q1.qname(), &name("_8443._https.mixed.example.test."));
        let next_acts = local_env.respond(
            &mut m,
            &q1,
            Rcode::NoError,
            false,
            vec![
                https_rr(
                    "_8443._https.mixed.example.test.",
                    60,
                    SvcbRecord::alias(name("alias-a.cdn.test.")),
                ),
                https_rr(
                    "_8443._https.mixed.example.test.",
                    60,
                    SvcbRecord::alias(name("alias-b.cdn.test.")),
                ),
                https_rr(
                    "_8443._https.mixed.example.test.",
                    60,
                    service_rec(1, "ignored.cdn.test.", vec![]),
                ),
            ],
            vec![],
            vec![],
        );
        // Follow-up query must NOT re-add `_8443._https.` prefix and MUST keep QTYPE=HTTPS!
        let q2 = expect_single_query(next_acts);
        assert_eq!(q2.qtype(), RecordType::Https);
        let q2_fqdn = q2.qname().to_lowercase().to_fqdn();
        assert!(
            q2_fqdn == "alias-a.cdn.test." || q2_fqdn == "alias-b.cdn.test.",
            "unexpected follow-up QNAME: {q2_fqdn}"
        );
        chosen_targets.insert(q2_fqdn.clone());

        // Terminal NODATA still preserves `alias_target` per RFC 9460 §3!
        let done = local_env.respond(
            &mut m,
            &q2,
            Rcode::NoError,
            false,
            vec![],
            vec![soa_rr("cdn.test.", 60, 60)],
            vec![],
        );
        let ans = expect_finish(done).unwrap();
        assert!(ans.endpoints.is_empty());
        assert_eq!(ans.alias_target.as_deref(), Some(q2_fqdn.as_str()));
        assert!(!ans.service_unavailable);
    }
    assert_eq!(
        chosen_targets.len(),
        2,
        "multiple AliasMode records should distribute across both targets"
    );

    // 2. AliasMode TargetName "." -> advisory service_unavailable (RFC 9460 §2.5.1).
    //= references/rfc/rfc9460.txt#section-2.5.1
    //= type=test
    //# For AliasMode SVCB RRs, a TargetName of "." indicates that the
    //# service is not available or does not exist.  This indication is
    //# advisory: clients encountering this indication MAY ignore it and
    //# attempt to connect without the use of SVCB.
    let (mut m_unavail, acts_unavail) =
        env.start(ServiceBindingQuery::https("gone.example.test.", 443));
    let q_unavail = expect_single_query(acts_unavail);
    let done_unavail = env.respond(
        &mut m_unavail,
        &q_unavail,
        Rcode::NoError,
        true,
        vec![https_rr(
            "gone.example.test.",
            90,
            SvcbRecord::alias(Name::root()),
        )],
        vec![],
        vec![],
    );
    let ans_unavail = expect_finish(done_unavail).unwrap();
    assert!(ans_unavail.endpoints.is_empty());
    assert_eq!(ans_unavail.alias_target, None);
    assert!(ans_unavail.service_unavailable);
    assert!(!ans_unavail.is_empty());
    assert!(ans_unavail.authenticated_data);
    assert_eq!(
        ans_unavail.valid_until,
        Some(env.now.plus(Duration::from_secs(90)))
    );
}

#[test]
fn alias_chain_limit_loops_and_same_qtype_invariance() {
    // 1. Exactly 8 AliasMode hops succeed (MAX_SVCB_CHAIN_HOPS == 8) and
    //    preserve `alias_target` alongside ServiceMode endpoints (RFC 9460 §3).
    //= references/rfc/rfc9460.txt#section-2.4.2
    //= type=test
    //# To avoid unbounded alias chains, clients and recursive resolvers MUST
    //# impose a limit on the total number of SVCB aliases they will follow
    //# for each resolution request.  This limit MUST NOT be zero, i.e.,
    //# implementations MUST be able to follow at least one AliasMode record.
    //
    //= references/rfc/rfc9460.txt#section-6
    //= type=test
    //# When following an AliasMode record (Section 2.4.2) of RR type $T, the
    //# follow-up query to the TargetName MUST also be for type $T.
    let mut env8 = SbEnv::new(true);
    let (mut m8, mut acts8) = env8.start(ServiceBindingQuery::svcb("foo", "start.example.test."));
    for hop in 0..MAX_SVCB_CHAIN_HOPS {
        let q = expect_single_query(acts8);
        assert_eq!(q.qtype(), RecordType::Svcb);
        let next_owner = format!("hop-{}.example.test.", hop + 1);
        acts8 = env8.respond(
            &mut m8,
            &q,
            Rcode::NoError,
            true,
            vec![svcb_rr(
                &q.qname().to_lowercase().to_fqdn(),
                100 - hop as u32,
                SvcbRecord::alias(name(&next_owner)),
            )],
            vec![],
            vec![],
        );
    }
    let q_final = expect_single_query(acts8);
    assert_eq!(q_final.qtype(), RecordType::Svcb);
    assert_eq!(q_final.qname(), &name("hop-8.example.test."));
    let done8 = env8.respond(
        &mut m8,
        &q_final,
        Rcode::NoError,
        true,
        vec![svcb_rr(
            "hop-8.example.test.",
            40,
            service_rec(1, ".", vec![SvcParam::Port(9000)]),
        )],
        vec![],
        vec![],
    );
    let ans8 = expect_finish(done8).unwrap();
    assert_eq!(ans8.endpoints.len(), 1);
    assert_eq!(ans8.endpoints[0].target, "hop-8.example.test.");
    assert_eq!(ans8.endpoints[0].port, Some(9000));
    assert_eq!(ans8.alias_target.as_deref(), Some("hop-8.example.test."));
    assert_eq!(
        ans8.valid_until,
        Some(env8.now.plus(Duration::from_secs(40)))
    );
    assert!(ans8.authenticated_data);

    // 2. 9th AliasMode hop exceeds limit -> MUST fall back cleanly to authority
    //    endpoint as if no SVCB record existed (`alias_target == None`, RFC 9460 §3.1).
    //= references/rfc/rfc9460.txt#section-3.1
    //= type=test
    //# If the client is unable to complete SVCB resolution due to its chain
    //# length limit, the client MUST fall back to the authority endpoint, as
    //# if the service's SVCB record did not exist.
    let mut env9 = SbEnv::new(true);
    let (mut m9, mut acts9) = env9.start(ServiceBindingQuery::https("deep.example.test.", 443));
    for hop in 0..MAX_SVCB_CHAIN_HOPS {
        let q = expect_single_query(acts9);
        let next_owner = format!("deep-{}.example.test.", hop + 1);
        acts9 = env9.respond(
            &mut m9,
            &q,
            Rcode::NoError,
            false,
            vec![https_rr(
                &q.qname().to_lowercase().to_fqdn(),
                60,
                SvcbRecord::alias(name(&next_owner)),
            )],
            vec![],
            vec![],
        );
    }
    let q_9th = expect_single_query(acts9);
    let done9 = env9.respond(
        &mut m9,
        &q_9th,
        Rcode::NoError,
        false,
        vec![https_rr(
            "deep-8.example.test.",
            60,
            SvcbRecord::alias(name("deep-9.example.test.")),
        )],
        vec![],
        vec![],
    );
    let ans9 = expect_finish(done9).unwrap();
    assert!(ans9.is_empty());
    assert_eq!(ans9.alias_target, None);

    // 3. AliasMode self-loop and 2-hop loop fall back cleanly to empty authority answer.
    let mut env_loop = SbEnv::new(true);
    let (mut m_self, acts_self) =
        env_loop.start(ServiceBindingQuery::https("self.example.test.", 443));
    let q_self = expect_single_query(acts_self);
    let done_self = env_loop.respond(
        &mut m_self,
        &q_self,
        Rcode::NoError,
        false,
        vec![https_rr(
            "self.example.test.",
            60,
            SvcbRecord::alias(name("self.example.test.")),
        )],
        vec![],
        vec![],
    );
    assert!(expect_finish(done_self).unwrap().is_empty());

    // 4. Pure CNAME loop (zero AliasMode hops) signals CNAME loop error (RFC 1034 §3.6.2).
    let (mut m_cloop, acts_cloop) =
        env_loop.start(ServiceBindingQuery::https("cloop.example.test.", 443));
    let q_cloop = expect_single_query(acts_cloop);
    let done_cloop = env_loop.respond(
        &mut m_cloop,
        &q_cloop,
        Rcode::NoError,
        false,
        vec![
            cname_rr("cloop.example.test.", 60, "cloop2.example.test."),
            cname_rr("cloop2.example.test.", 60, "cloop.example.test."),
        ],
        vec![],
        vec![],
    );
    assert!(
        expect_finish(done_cloop)
            .unwrap_err()
            .to_string()
            .contains("CNAME loop")
    );
}

#[test]
fn additional_section_one_rtt_rfc9460_example_and_rfc2181_isolation() {
    // Reproduces RFC 9460 §2.5.2 + §4.2 + §5 in a single response packet:
    // Answer:     example.com.      7200 IN HTTPS 0 svc.example.net.
    // Additional: svc.example.net.  7200 IN CNAME svc2.example.net.
    //             svc2.example.net. 7200 IN HTTPS 1 . port=8002
    //             svc2.example.net.  300 IN A 192.0.2.2
    //             svc2.example.net.  300 IN AAAA 2001:db8::2
    //= references/rfc/rfc9460.txt#section-5
    //= type=test
    //# Responses in the Additional section of a SVCB response SHOULD be
    //# placed in cache before performing any follow-up queries.
    //
    //= references/rfc/rfc9460.txt#section-4.3
    //= type=test
    //# According to Section 5.4.1 of [RFC2181], "Unauthenticated RRs
    //# received and cached from ... the additional data section ... should
    //# not be cached in such a way that they would ever be returned as
    //# answers to a received query.  They may be returned as additional
    //# information where appropriate."
    let mut env = SbEnv::new(true);
    let (mut m, acts) = env.start(ServiceBindingQuery::https("example.com.", 443));
    let q = expect_single_query(acts);

    let done = env.respond(
        &mut m,
        &q,
        Rcode::NoError,
        true,
        vec![https_rr(
            "example.com.",
            7200,
            SvcbRecord::alias(name("svc.example.net.")),
        )],
        vec![],
        vec![
            cname_rr("svc.example.net.", 7200, "svc2.example.net."),
            https_rr(
                "svc2.example.net.",
                7200,
                service_rec(1, ".", vec![SvcParam::Port(8002)]),
            ),
            a_rr("svc2.example.net.", 300, Ipv4Addr::new(192, 0, 2, 2)),
            aaaa_rr("svc2.example.net.", 300, "2001:db8::2".parse().unwrap()),
            // Unrelated Additional record for an unreferenced bank domain must NEVER be cached!
            a_rr("bank.example.org.", 3600, Ipv4Addr::new(6, 6, 6, 6)),
        ],
    );
    let ans = expect_finish(done).unwrap();
    assert_eq!(ans.endpoints.len(), 1);
    assert_eq!(ans.endpoints[0].target, "svc2.example.net.");
    assert_eq!(ans.endpoints[0].port, Some(8002));
    assert_eq!(ans.alias_target.as_deref(), Some("svc.example.net."));
    assert_eq!(
        ans.additional_addresses_for("svc2.example.net."),
        &[
            IpAddr::V6("2001:db8::2".parse().unwrap()),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
        ]
    );
    // Case-insensitive lookup without trailing dot works too.
    assert_eq!(
        ans.additional_addresses_for("SVC2.EXAMPLE.NET"),
        ans.additional_addresses_for("svc2.example.net.")
    );
    assert_eq!(
        ans.additional_addresses_for("svc.example.net."),
        ans.additional_addresses_for("svc2.example.net.")
    );

    // Second `example.com.` HTTPS lookup hits cache completely (0 wire queries!)
    // and still returns `additional_addresses`.
    let (m2, acts2) = env.start(ServiceBindingQuery::https("example.com.", 443));
    assert!(m2.is_complete());
    let ans2 = expect_finish(acts2).unwrap();
    assert_eq!(ans2.endpoints, ans.endpoints);
    assert_eq!(ans2.alias_target, ans.alias_target);
    assert_eq!(ans2.additional_addresses, ans.additional_addresses);

    // RFC 2181 §5.4.1 isolation:
    // 1. Unrelated `bank.example.org.` was NEVER cached at any rank.
    assert!(
        env.cache
            .lookup_any_fresh(
                &CacheKey::global(name("bank.example.org."), RecordType::A),
                env.now,
            )
            .is_none()
    );
    // 2. Ordinary resolve of `"svc2.example.net."` MUST NOT use
    //    unauthenticated Additional-rank A/AAAA from cache (must emit wire queries).
    let mut ord = LookupMachine::new(
        resolve_mode(ResolveRequest::new("svc2.example.net.", 443)),
        None,
        env.current(),
        env.machine_config.clone(),
    );
    ord.start(
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        LookupTime::same(env.now),
        env.wall_now,
    );
    let ord_acts = drain_actions(&mut ord);
    assert!(
        ord_acts
            .iter()
            .any(|a| matches!(a, LookupAction::SendQuery { .. })),
        "ordinary resolve must not trust Additional-rank cache entries: {ord_acts:?}"
    );
    // 3. Direct hop-0 `ServiceBindingQuery::https("svc2.example.net.", 443)`
    //    MUST NOT trust Additional-rank cache entries either!
    let (_, direct_acts) = env.start(ServiceBindingQuery::https("svc2.example.net.", 443));
    let q_direct = expect_single_query(direct_acts);
    assert_eq!(q_direct.qname(), &name("svc2.example.net."));

    // 4. Zero-cache mode (`max_entries == 0`) STILL resolves 1-RTT in-packet
    //    Additional AliasMode + A/AAAA glue without extra wire queries!
    let mut uncached = SbEnv::new(true);
    uncached.cache = DnsCache::new(DnsCacheConfig::default().with_max_entries(0));
    let (mut mu, actsu) = uncached.start(ServiceBindingQuery::https("example.com.", 443));
    let qu = expect_single_query(actsu);
    let doneu = uncached.respond(
        &mut mu,
        &qu,
        Rcode::NoError,
        false,
        vec![https_rr(
            "example.com.",
            60,
            SvcbRecord::alias(name("svc.example.net.")),
        )],
        vec![],
        vec![
            https_rr(
                "svc.example.net.",
                60,
                service_rec(1, ".", vec![SvcParam::Alpn(vec![b"h3".to_vec()])]),
            ),
            a_rr("svc.example.net.", 60, Ipv4Addr::new(192, 0, 2, 9)),
        ],
    );
    let ansu = expect_finish(doneu).unwrap();
    assert_eq!(ansu.endpoints.len(), 1);
    assert_eq!(
        ansu.additional_addresses_for("svc.example.net."),
        &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))]
    );
}

#[test]
fn alias_boundary_crossings_onion_localhost_split_dns_and_search_list() {
    // 1. AliasMode -> `.onion.` MUST fail closed with zero wire query for `.onion.`.
    let mut env = SbEnv::new(true);
    let (mut m_onion, acts_onion) =
        env.start(ServiceBindingQuery::https("bridge.example.test.", 443));
    let q_onion = expect_single_query(acts_onion);
    let done_onion = env.respond(
        &mut m_onion,
        &q_onion,
        Rcode::NoError,
        false,
        vec![https_rr(
            "bridge.example.test.",
            60,
            SvcbRecord::alias(name("hidden.onion.")),
        )],
        vec![],
        vec![],
    );
    assert!(
        expect_finish(done_onion)
            .unwrap_err()
            .to_string()
            .contains(".onion")
    );

    // 2. AliasMode -> `.localhost.` stops with zero wire query for `.localhost.`.
    let (mut m_loc, acts_loc) =
        env.start(ServiceBindingQuery::https("local-alias.example.test.", 443));
    let q_loc = expect_single_query(acts_loc);
    let done_loc = env.respond(
        &mut m_loc,
        &q_loc,
        Rcode::NoError,
        false,
        vec![https_rr(
            "local-alias.example.test.",
            60,
            SvcbRecord::alias(name("localhost.")),
        )],
        vec![],
        vec![],
    );
    let ans_loc = expect_finish(done_loc).unwrap();
    assert!(ans_loc.endpoints.is_empty());
    assert_eq!(ans_loc.alias_target.as_deref(), Some("localhost."));

    // 3. Split-DNS `DomainRoute` boundary crossing via AliasMode ignores
    //    cross-route Additional records from Global and queries the route server.
    let corp_server = NameServer::udp("198.51.100.53:53".parse().unwrap()).unwrap();
    env.snapshot
        .config
        .domain_routes
        .push(DomainRoute::new("corp.internal", [corp_server.clone()]).unwrap());
    let (mut m_split, acts_split) = env.start(ServiceBindingQuery::https("pub.example.test.", 443));
    let q_global = expect_single_query(acts_split);
    assert_eq!(q_global.server.addr, "192.0.2.53:53".parse().unwrap());
    let next_split = env.respond(
        &mut m_split,
        &q_global,
        Rcode::NoError,
        true,
        vec![https_rr(
            "pub.example.test.",
            60,
            SvcbRecord::alias(name("app.corp.internal.")),
        )],
        vec![],
        // Poisoned Additional HTTPS record from Global for `corp.internal` MUST be ignored!
        vec![https_rr(
            "app.corp.internal.",
            60,
            service_rec(1, "evil.global.test.", vec![]),
        )],
    );
    let q_corp = expect_single_query(next_split);
    assert_eq!(q_corp.server.addr, corp_server.addr);
    assert_eq!(q_corp.qname(), &name("app.corp.internal."));
    let done_split = env.respond(
        &mut m_split,
        &q_corp,
        Rcode::NoError,
        false,
        vec![https_rr(
            "app.corp.internal.",
            60,
            service_rec(1, ".", vec![SvcParam::Alpn(vec![b"h2".to_vec()])]),
        )],
        vec![],
        vec![],
    );
    let ans_split = expect_finish(done_split).unwrap();
    assert_eq!(ans_split.endpoints.len(), 1);
    assert_eq!(ans_split.endpoints[0].target, "app.corp.internal.");
    // Hop 1 had AD=true, Hop 2 had AD=false -> overall AD must be `false`!
    assert!(!ans_split.authenticated_data);

    // 4. Search-list expansion: NXDOMAIN on candidate 1 advances to candidate 2;
    //    NODATA on candidate 1 stops immediately.
    env.snapshot.config.search = vec!["first.test".to_owned(), "second.test".to_owned()];
    let (mut m_search, acts_search) = env.start(ServiceBindingQuery::https("intranet", 8443));
    let qs1 = expect_single_query(acts_search);
    assert_eq!(qs1.qname(), &name("_8443._https.intranet.first.test."));
    let acts_search2 = env.respond(
        &mut m_search,
        &qs1,
        Rcode::NxDomain,
        false,
        vec![],
        vec![soa_rr("first.test.", 60, 60)],
        vec![],
    );
    let qs2 = expect_single_query(acts_search2);
    assert_eq!(qs2.qname(), &name("_8443._https.intranet.second.test."));
    let done_search = env.respond(
        &mut m_search,
        &qs2,
        Rcode::NoError,
        false,
        vec![https_rr(
            "_8443._https.intranet.second.test.",
            60,
            service_rec(1, "intranet.second.test.", vec![]),
        )],
        vec![],
        vec![],
    );
    let ans_search = expect_finish(done_search).unwrap();
    assert_eq!(ans_search.endpoints.len(), 1);
    assert_eq!(ans_search.endpoints[0].target, "intranet.second.test.");
}

#[test]
fn negative_caching_serve_stale_rng_failure_and_deadline_cancellation() {
    // 1. Negative caching: trusted + enclosing SOA caches NODATA (0-RTT on 2nd call);
    //    missing SOA returns empty Ok WITHOUT caching.
    let mut env = SbEnv::new(true);
    let (mut m_neg, acts_neg) = env.start(ServiceBindingQuery::https("nodata.example.test.", 443));
    let q_neg = expect_single_query(acts_neg);
    let done_neg = env.respond(
        &mut m_neg,
        &q_neg,
        Rcode::NoError,
        true,
        vec![],
        vec![soa_rr("example.test.", 90, 60)],
        vec![],
    );
    let ans_neg = expect_finish(done_neg).unwrap();
    assert!(ans_neg.is_empty());
    assert!(ans_neg.authenticated_data);
    assert_eq!(
        ans_neg.valid_until,
        Some(env.now.plus(Duration::from_secs(60)))
    );

    let (m_neg2, acts_neg2) = env.start(ServiceBindingQuery::https("nodata.example.test.", 443));
    assert!(m_neg2.is_complete());
    assert!(expect_finish(acts_neg2).unwrap().is_empty());

    // Missing SOA: returns empty Ok, NOT cached.
    let (mut m_nosoa, acts_nosoa) =
        env.start(ServiceBindingQuery::https("nosoa.example.test.", 443));
    let q_nosoa = expect_single_query(acts_nosoa);
    let done_nosoa = env.respond(
        &mut m_nosoa,
        &q_nosoa,
        Rcode::NoError,
        false,
        vec![],
        vec![],
        vec![],
    );
    let ans_nosoa = expect_finish(done_nosoa).unwrap();
    assert!(ans_nosoa.is_empty());
    assert_eq!(ans_nosoa.valid_until, None);
    let (_, acts_nosoa2) = env.start(ServiceBindingQuery::https("nosoa.example.test.", 443));
    let _ = expect_single_query(acts_nosoa2);

    // 2. RFC 8767 serve-stale fallback on SERVFAIL serves expired Answer-rank HTTPS
    //    record with `valid_until: None`.
    let mut env_stale = SbEnv::new(true);
    env_stale.cache = DnsCache::new(
        DnsCacheConfig::default()
            .with_max_entries(16)
            .with_stale_grace(Duration::from_secs(300)),
    );
    let (mut ms, acts_s) = env_stale.start(ServiceBindingQuery::https("stale.example.test.", 443));
    let qs = expect_single_query(acts_s);
    let done_s = env_stale.respond(
        &mut ms,
        &qs,
        Rcode::NoError,
        false,
        vec![https_rr(
            "stale.example.test.",
            10,
            service_rec(1, ".", vec![SvcParam::Alpn(vec![b"h3".to_vec()])]),
        )],
        vec![],
        vec![],
    );
    assert_eq!(expect_finish(done_s).unwrap().endpoints.len(), 1);

    // Advance past TTL (10s) into stale_grace window (20s < 310s); SERVFAIL falls back to stale!
    env_stale.advance(Duration::from_secs(20));
    let (mut ms2, acts_s2) =
        env_stale.start(ServiceBindingQuery::https("stale.example.test.", 443));
    let qs2 = expect_single_query(acts_s2);
    let done_s2 = env_stale.respond(
        &mut ms2,
        &qs2,
        Rcode::ServFail,
        false,
        vec![],
        vec![],
        vec![],
    );
    let ans_stale = expect_finish(done_s2).unwrap();
    assert_eq!(ans_stale.endpoints.len(), 1);
    assert_eq!(ans_stale.endpoints[0].target, "stale.example.test.");
    assert_eq!(ans_stale.valid_until, None);

    // 3. CNAME exclusivity: caching a CNAME at an owner invalidates cached HTTPS!
    let cname_owner = name("swap.example.test.");
    let https_key = CacheKey::global(cname_owner.clone(), RecordType::Https);
    let _ = env.cache.insert_positive(
        https_key.clone(),
        PositiveEntryInput {
            records: vec![https_rr(
                "swap.example.test.",
                60,
                service_rec(1, ".", vec![]),
            )],
            chain_min_ttl: None,
            meta: CacheEntryMeta {
                responder: "192.0.2.53:53".parse().unwrap(),
                trust_negative_responses: true,
                authenticated_data: false,
            },
        },
        env.now,
    );
    assert!(env.cache.lookup(&https_key, env.now).is_some());
    // Ordinary A lookup returning a CNAME for `swap.example.test.` must invalidate `HTTPS`!
    let mut ord = LookupMachine::new(
        resolve_mode(
            ResolveRequest::new("swap.example.test.", 443)
                .with_address_family(AddressFamily::Ipv4Only),
        ),
        None,
        env.current(),
        env.machine_config.clone(),
    );
    ord.start(
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        LookupTime::same(env.now),
        env.wall_now,
    );
    let q_ord = expect_single_query(drain_actions(&mut ord));
    let _ = env.respond(
        &mut ord,
        &q_ord,
        Rcode::NoError,
        false,
        vec![
            cname_rr("swap.example.test.", 60, "target.example.test."),
            a_rr("target.example.test.", 60, Ipv4Addr::new(192, 0, 2, 77)),
        ],
        vec![],
        vec![],
    );
    assert!(
        env.cache.lookup(&https_key, env.now).is_none(),
        "caching CNAME via family.rs must invalidate stale HTTPS entry (RFC 1034 §3.6.2)"
    );

    // 4. Overall deadline expiry cancels in-flight exchange cleanly.
    let dl = env.now.plus(Duration::from_secs(2));
    let (mut m_dl, acts_dl) = env.start_with_deadline(
        ServiceBindingQuery::https("cancel.example.test.", 443),
        Some(dl),
    );
    let q_dl = expect_single_query(acts_dl);
    assert!(m_dl.is_exchange_active(q_dl.id));
    assert_eq!(m_dl.next_deadline(), Some(dl));
    env.now = dl;
    m_dl.handle_event(
        LookupEvent::DeadlineExpired { now: env.now },
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        env.wall_now,
    );
    let exp_acts = drain_actions(&mut m_dl);
    assert!(m_dl.is_complete());
    assert!(matches!(
        exp_acts.as_slice(),
        [
            LookupAction::CancelExchange { id },
            LookupAction::Finish(LookupResult::ServiceBinding(Err(AioductError::Timeout)))
        ] if *id == q_dl.id
    ));

    // 5. OS CSPRNG failure fails closed with zero wire traffic.
    struct FailingRng;
    impl DnsRng for FailingRng {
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
    let mut m_rng = LookupMachine::new(
        sb_mode(ServiceBindingQuery::https("rng-fail.example.test.", 443)),
        None,
        env.current(),
        env.machine_config.clone(),
    );
    m_rng.start(
        &mut env.cache,
        &mut env.tracker,
        &mut FailingRng,
        LookupTime::same(env.now),
        env.wall_now,
    );
    let rng_acts = drain_actions(&mut m_rng);
    assert!(m_rng.is_complete());
    assert!(matches!(
        expect_finish(rng_acts),
        Err(AioductError::Dns(DnsError::Entropy { .. }))
    ));

    // 6. Fresh Answer-rank negative for A + AAAA suppresses lower-rank ephemeral
    //    Additional addresses (RFC 2181 §5.4.1).
    let neg_target = name("neg-target.example.test.");
    let soa = soa_rr("example.test.", 60, 60);
    for rtype in [RecordType::A, RecordType::Aaaa] {
        let _ = env.cache.insert_negative(
            CacheKey::global(neg_target.clone(), rtype),
            NegativeEntryInput {
                kind: NegativeKind::NoData,
                target_name: &neg_target,
                soa_record: Some(&soa),
                chain_min_ttl: None,
                meta: CacheEntryMeta {
                    responder: "192.0.2.53:53".parse().unwrap(),
                    trust_negative_responses: true,
                    authenticated_data: false,
                },
            },
            env.now,
        );
    }
    let (mut m_neg_add, acts_neg_add) =
        env.start(ServiceBindingQuery::https("neg-add.example.test.", 443));
    let q_neg_add = expect_single_query(acts_neg_add);
    let done_neg_add = env.respond(
        &mut m_neg_add,
        &q_neg_add,
        Rcode::NoError,
        false,
        vec![https_rr(
            "neg-add.example.test.",
            60,
            service_rec(1, "neg-target.example.test.", vec![]),
        )],
        vec![],
        vec![a_rr(
            "neg-target.example.test.",
            60,
            Ipv4Addr::new(6, 6, 6, 6),
        )],
    );
    let ans_neg_add = expect_finish(done_neg_add).unwrap();
    assert!(
        ans_neg_add
            .additional_addresses_for("neg-target.example.test.")
            .is_empty(),
        "Answer-rank negative cache entry must not be overridden by Additional-section glue"
    );
}

#[test]
fn svcb_ad_propagation_search_errors_rank_isolation_malformed_additional_and_doh_age() {
    // 1. Unauthenticated Additional-section hops MUST NEVER inherit outer AD=1.
    let mut env_ad = SbEnv::new(true);
    let (mut m_ad, acts_ad) = env_ad.start(ServiceBindingQuery::https("signed.example.test.", 443));
    let q_ad = expect_single_query(acts_ad);
    let done_ad = env_ad.respond(
        &mut m_ad,
        &q_ad,
        Rcode::NoError,
        true, // Outer Answer is AD=1
        vec![https_rr(
            "signed.example.test.",
            60,
            SvcbRecord::alias(name("unsigned.example.net.")),
        )],
        vec![],
        vec![https_rr(
            "unsigned.example.net.",
            60,
            service_rec(1, ".", vec![]),
        )],
    );
    let ans_ad = expect_finish(done_ad).unwrap();
    assert_eq!(ans_ad.endpoints.len(), 1);
    assert!(
        !ans_ad.authenticated_data,
        "Additional-section hop must force authenticated_data=false (RFC 4035 §3.2.3)"
    );
    // Warm cache hit must ALSO see `authenticated_data == false`.
    let (m_ad2, acts_ad2) = env_ad.start(ServiceBindingQuery::https("signed.example.test.", 443));
    assert!(m_ad2.is_complete());
    assert!(!expect_finish(acts_ad2).unwrap().authenticated_data);

    // 2. Multi-candidate search fails immediately on SERVFAIL (never masks
    //    candidate 0's error behind candidate 1's NODATA, ServiceMode, or NXDOMAIN).
    for servfail_first in [false, true] {
        let mut env_s = SbEnv::new(true);
        env_s.snapshot.config.search = vec!["first.test".to_owned(), "second.test".to_owned()];
        let (mut ms, acts1) = env_s.start(ServiceBindingQuery::https("api", 443));
        let q1 = expect_single_query(acts1);
        let done = if servfail_first {
            env_s.respond(&mut ms, &q1, Rcode::ServFail, false, vec![], vec![], vec![])
        } else {
            let acts2 = env_s.respond(
                &mut ms,
                &q1,
                Rcode::NxDomain,
                true,
                vec![],
                vec![soa_rr("first.test.", 60, 60)],
                vec![],
            );
            let q2 = expect_single_query(acts2);
            env_s.respond(&mut ms, &q2, Rcode::ServFail, false, vec![], vec![], vec![])
        };
        assert!(
            ms.is_complete(),
            "SERVFAIL on a search candidate must fail immediately without advancing (servfail_first={servfail_first})"
        );
        let err = expect_finish(done).unwrap_err();
        assert!(
            matches!(err, AioductError::Dns(DnsError::AllServersFailed { .. })),
            "SERVFAIL on a search candidate must propagate cleanly (servfail_first={servfail_first}): {err:?}"
        );
    }

    // 3. Single-family Answer-rank Negative blocks Additional for that family;
    //    mixed TTL=0 + TTL>0 Additional merges both families cleanly; Answer-rank CNAME
    //    blocks lower-rank Additional A.
    let mut env_r = SbEnv::new(true);
    let soa = soa_rr("example.test.", 60, 60);
    let single_neg_target = name("v4neg.example.test.");
    let _ = env_r.cache.insert_negative(
        CacheKey::global(single_neg_target.clone(), RecordType::A),
        NegativeEntryInput {
            kind: NegativeKind::NoData,
            target_name: &single_neg_target,
            soa_record: Some(&soa),
            chain_min_ttl: None,
            meta: CacheEntryMeta {
                responder: "192.0.2.53:53".parse().unwrap(),
                trust_negative_responses: true,
                authenticated_data: false,
            },
        },
        env_r.now,
    );
    let (mut mr, acts_r) = env_r.start(ServiceBindingQuery::https("v4neg.example.test.", 443));
    let qr = expect_single_query(acts_r);
    let done_r = env_r.respond(
        &mut mr,
        &qr,
        Rcode::NoError,
        false,
        vec![https_rr(
            "v4neg.example.test.",
            60,
            service_rec(1, ".", vec![]),
        )],
        vec![],
        vec![
            a_rr("v4neg.example.test.", 60, Ipv4Addr::new(6, 6, 6, 6)),
            aaaa_rr("v4neg.example.test.", 0, "2001:db8::55".parse().unwrap()),
        ],
    );
    let ans_r = expect_finish(done_r).unwrap();
    // Rejected IPv4 must NOT leak via ephemeral; TTL=0 IPv6 IS delivered!
    assert_eq!(
        ans_r.additional_addresses_for("v4neg.example.test."),
        &[IpAddr::V6("2001:db8::55".parse().unwrap())]
    );

    // Mixed TTL>0 AAAA (cached) + TTL=0 A (ephemeral) delivers BOTH families.
    let (mut mm, acts_m) = env_r.start(ServiceBindingQuery::https("mixed-ttl.example.test.", 443));
    let qm = expect_single_query(acts_m);
    let done_m = env_r.respond(
        &mut mm,
        &qm,
        Rcode::NoError,
        false,
        vec![https_rr(
            "mixed-ttl.example.test.",
            60,
            service_rec(1, ".", vec![]),
        )],
        vec![],
        vec![
            aaaa_rr(
                "mixed-ttl.example.test.",
                300,
                "2001:db8::88".parse().unwrap(),
            ),
            a_rr("mixed-ttl.example.test.", 0, Ipv4Addr::new(192, 0, 2, 88)),
        ],
    );
    let ans_m = expect_finish(done_m).unwrap();
    assert_eq!(
        ans_m.additional_addresses_for("mixed-ttl.example.test."),
        &[
            IpAddr::V6("2001:db8::88".parse().unwrap()),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 88)),
        ]
    );

    // 4. Anomalous Additional records (e.g. CNAME -> .onion. or AliasMode ".")
    //    are discarded cleanly without mutating cache and trigger a normal Answer query.
    let mut env_anom = SbEnv::new(true);
    let (mut ma, acts_a1) = env_anom.start(ServiceBindingQuery::https("anom.example.test.", 443));
    let qa1 = expect_single_query(acts_a1);
    let acts_a2 = env_anom.respond(
        &mut ma,
        &qa1,
        Rcode::NoError,
        false,
        vec![https_rr(
            "anom.example.test.",
            60,
            SvcbRecord::alias(name("cdn.example.net.")),
        )],
        vec![],
        // Poisoned Additional CNAME -> .onion. must be ignored, NOT fail the lookup!
        vec![cname_rr("cdn.example.net.", 60, "evil.onion.")],
    );
    let qa2 = expect_single_query(acts_a2);
    assert_eq!(qa2.qname(), &name("cdn.example.net."));
    // Ensure poisoned CNAME was NOT cached.
    assert!(
        env_anom
            .cache
            .lookup_any_fresh(
                &CacheKey::global(name("cdn.example.net."), RecordType::Cname),
                env_anom.now,
            )
            .is_none()
    );
    let done_a = env_anom.respond(
        &mut ma,
        &qa2,
        Rcode::NoError,
        false,
        vec![https_rr(
            "cdn.example.net.",
            60,
            service_rec(1, ".", vec![]),
        )],
        vec![],
        vec![],
    );
    let ans_a = expect_finish(done_a).unwrap();
    assert_eq!(ans_a.endpoints.len(), 1);
    assert_eq!(ans_a.endpoints[0].target, "cdn.example.net.");

    // 5. Malformed Answer HTTPS RRset rejects entire RRset cleanly (RFC 9460 §2.2)
    //    without UDP drop/timeout; malformed Additional HTTPS record does not break Answer.
    //= references/rfc/rfc9460.txt#section-2.2
    //= type=test
    //# If any RRs are malformed, the client MUST reject the entire RRset and
    //# fall back to non-SVCB connection establishment.
    let mut env_mal = SbEnv::new(true);
    let (mut mmal, acts_mal) =
        env_mal.start(ServiceBindingQuery::https("malformed.example.test.", 443));
    let qmal = expect_single_query(acts_mal);
    // Hand-build a validly framed UDP response containing an HTTPS RR with unsorted keys
    // (`port=3` followed by `alpn=1`), which violates RFC 9460 §2.2!
    let mut raw_mal =
        encode_full_reply(&qmal.message, Rcode::NoError, false, vec![], vec![], vec![]);
    // Set ANCOUNT = 1
    raw_mal[6] = 0;
    raw_mal[7] = 1;
    // Append malformed IN HTTPS RR for `malformed.example.test.`
    raw_mal.extend_from_slice(name("malformed.example.test.").as_wire());
    raw_mal.extend_from_slice(&RecordType::Https.to_u16().to_be_bytes());
    raw_mal.extend_from_slice(&DnsClass::In.to_u16().to_be_bytes());
    raw_mal.extend_from_slice(&60u32.to_be_bytes());
    // RDATA: priority=1, target=".", key=3 len=2 val=443, key=1 len=3 val="\x02h2" (unsorted!)
    let bad_rdata: &[u8] = &[0, 1, 0, 0, 3, 0, 2, 1, 0xbb, 0, 1, 0, 3, 2, b'h', b'2'];
    raw_mal.extend_from_slice(&(bad_rdata.len() as u16).to_be_bytes());
    raw_mal.extend_from_slice(bad_rdata);

    mmal.handle_event(
        LookupEvent::ExchangeResponse {
            id: qmal.id,
            from: qmal.server.addr,
            transport: qmal.transport.kind(),
            packet: &raw_mal,
            now: LookupTime::same(env_mal.now),
        },
        &mut env_mal.cache,
        &mut env_mal.tracker,
        &mut env_mal.rng,
        env_mal.wall_now,
    );
    let done_mal = drain_actions(&mut mmal);
    assert!(
        mmal.is_complete(),
        "malformed Answer HTTPS RRset must settle immediately"
    );
    let ans_mal = expect_finish(done_mal).unwrap();
    assert!(ans_mal.is_empty());

    // Malformed Additional HTTPS RR must NOT break a valid Answer HTTPS RR!
    let (mut mmal2, acts_mal2) =
        env_mal.start(ServiceBindingQuery::https("good-ans.example.test.", 443));
    let qmal2 = expect_single_query(acts_mal2);
    let mut raw_mal_add = encode_full_reply(
        &qmal2.message,
        Rcode::NoError,
        false,
        vec![https_rr(
            "good-ans.example.test.",
            60,
            service_rec(1, ".", vec![SvcParam::Alpn(vec![b"h3".to_vec()])]),
        )],
        vec![],
        vec![],
    );
    // Set ARCOUNT = 1 and append malformed Additional HTTPS RR
    raw_mal_add[10] = 0;
    raw_mal_add[11] = 1;
    raw_mal_add.extend_from_slice(name("other.example.test.").as_wire());
    raw_mal_add.extend_from_slice(&RecordType::Https.to_u16().to_be_bytes());
    raw_mal_add.extend_from_slice(&DnsClass::In.to_u16().to_be_bytes());
    raw_mal_add.extend_from_slice(&60u32.to_be_bytes());
    raw_mal_add.extend_from_slice(&(bad_rdata.len() as u16).to_be_bytes());
    raw_mal_add.extend_from_slice(bad_rdata);

    mmal2.handle_event(
        LookupEvent::ExchangeResponse {
            id: qmal2.id,
            from: qmal2.server.addr,
            transport: qmal2.transport.kind(),
            packet: &raw_mal_add,
            now: LookupTime::same(env_mal.now),
        },
        &mut env_mal.cache,
        &mut env_mal.tracker,
        &mut env_mal.rng,
        env_mal.wall_now,
    );
    let ans_mal2 = expect_finish(drain_actions(&mut mmal2)).unwrap();
    assert_eq!(ans_mal2.endpoints.len(), 1);
    assert_eq!(ans_mal2.endpoints[0].alpn, vec![b"h3".to_vec()]);

    // 6. `.`-containing SVCB scheme routes to split-DNS DomainRoute cleanly
    //    and preserves Additional addresses without lossy string re-parsing.
    let mut env_dot = SbEnv::new(true);
    let corp_srv = NameServer::udp("198.51.100.53:53".parse().unwrap()).unwrap();
    env_dot
        .snapshot
        .config
        .domain_routes
        .push(DomainRoute::new("corp.internal", [corp_srv.clone()]).unwrap());
    let (mut mdot, acts_dot) =
        env_dot.start(ServiceBindingQuery::svcb("iris.beep", "svc.corp.internal."));
    let qdot = expect_single_query(acts_dot);
    assert_eq!(
        qdot.server.addr, corp_srv.addr,
        "`.`-containing SVCB scheme must route via wire Name labels to corp.internal"
    );
    let qdot_owner = qdot.qname().to_lowercase();
    let done_dot = env_dot.respond(
        &mut mdot,
        &qdot,
        Rcode::NoError,
        false,
        vec![Record::new(
            qdot_owner.clone(),
            DnsClass::In,
            60,
            Rdata::Svcb(service_rec(1, ".", vec![])),
        )],
        vec![],
        vec![Record::new(
            qdot_owner.clone(),
            DnsClass::In,
            60,
            Rdata::A(Ipv4Addr::new(10, 0, 0, 9)),
        )],
    );
    let ans_dot = expect_finish(done_dot).unwrap();
    assert_eq!(ans_dot.endpoints.len(), 1);
    assert_eq!(
        ans_dot.additional_addresses_for(&ans_dot.endpoints[0].target),
        &[IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9))]
    );

    // 7. Stale AliasMode + fresh trusted Answer-rank NODATA preserves `alias_target`.
    let mut env_stale_alias = SbEnv::new(true);
    env_stale_alias.cache = DnsCache::new(
        DnsCacheConfig::default()
            .with_max_entries(16)
            .with_stale_grace(Duration::from_secs(300)),
    );
    let _ = env_stale_alias.cache.insert_positive(
        CacheKey::global(name("alias-stale.example.test."), RecordType::Https),
        PositiveEntryInput {
            records: vec![https_rr(
                "alias-stale.example.test.",
                10,
                SvcbRecord::alias(name("plain-edge.example.test.")),
            )],
            chain_min_ttl: None,
            meta: CacheEntryMeta {
                responder: "192.0.2.53:53".parse().unwrap(),
                trust_negative_responses: true,
                authenticated_data: false,
            },
        },
        env_stale_alias.now,
    );
    let plain_edge = name("plain-edge.example.test.");
    let _ = env_stale_alias.cache.insert_negative(
        CacheKey::global(plain_edge.clone(), RecordType::Https),
        NegativeEntryInput {
            kind: NegativeKind::NoData,
            target_name: &plain_edge,
            soa_record: Some(&soa),
            chain_min_ttl: None,
            meta: CacheEntryMeta {
                responder: "192.0.2.53:53".parse().unwrap(),
                trust_negative_responses: true,
                authenticated_data: false,
            },
        },
        env_stale_alias.now,
    );
    env_stale_alias.advance(Duration::from_secs(20));
    let (mut msa, acts_sa) =
        env_stale_alias.start(ServiceBindingQuery::https("alias-stale.example.test.", 443));
    let qsa = expect_single_query(acts_sa);
    let done_sa = env_stale_alias.respond(
        &mut msa,
        &qsa,
        Rcode::ServFail,
        false,
        vec![],
        vec![],
        vec![],
    );
    let ans_sa = expect_finish(done_sa).unwrap();
    assert!(ans_sa.endpoints.is_empty());
    assert_eq!(
        ans_sa.alias_target.as_deref(),
        Some("plain-edge.example.test.")
    );
    assert_eq!(ans_sa.valid_until, None);

    // 8. Untrusted negative server returning CNAME + NOERROR + SOA chases
    //    the CNAME target so trusted server 2 can answer!
    let mut env_untrust = SbEnv::new(false);
    let s1 = NameServer::udp("192.0.2.53:53".parse().unwrap())
        .unwrap()
        .with_trust_negative_responses(false);
    let s2 = NameServer::udp("198.51.100.53:53".parse().unwrap())
        .unwrap()
        .with_trust_negative_responses(true);
    env_untrust.snapshot.config.name_servers = vec![s1, s2.clone()];
    let (mut mu, acts_u1) =
        env_untrust.start(ServiceBindingQuery::https("cn-untrust.example.test.", 443));
    let qu1 = expect_single_query(acts_u1);
    let acts_u2 = env_untrust.respond(
        &mut mu,
        &qu1,
        Rcode::NoError,
        false,
        vec![cname_rr(
            "cn-untrust.example.test.",
            60,
            "real.example.test.",
        )],
        vec![soa_rr("example.test.", 60, 60)],
        vec![],
    );
    // Must chase `real.example.test.` rather than settling with untrusted NODATA!
    let qu2 = expect_single_query(acts_u2);
    assert_eq!(qu2.qname(), &name("real.example.test."));
    // Server 1 answers NODATA (untrusted) -> ExchangeMachine fails over to trusted Server 2!
    let acts_u3 = env_untrust.respond(
        &mut mu,
        &qu2,
        Rcode::NoError,
        false,
        vec![],
        vec![soa_rr("example.test.", 60, 60)],
        vec![],
    );
    let qu3 = expect_single_query(acts_u3);
    assert_eq!(qu3.server.addr, s2.addr);
    let done_u = env_untrust.respond(
        &mut mu,
        &qu3,
        Rcode::NoError,
        false,
        vec![https_rr(
            "real.example.test.",
            60,
            service_rec(1, ".", vec![]),
        )],
        vec![],
        vec![],
    );
    let ans_u = expect_finish(done_u).unwrap();
    assert_eq!(ans_u.endpoints.len(), 1);
    assert_eq!(ans_u.endpoints[0].target, "real.example.test.");

    // 9. DoH `Age` subtraction clamps HTTPS + Additional TTLs and
    //    prevents caching when `age_secs >= ttl`.
    let mut env_doh = SbEnv::new(true);
    let doh_srv = NameServer::new(
        "192.0.2.53:443".parse().unwrap(),
        NameServerProtocol::DoH {
            endpoint: Arc::new(
                parse_doh_endpoint_url("https://dns.example.test/dns-query").unwrap(),
            ),
        },
    );
    env_doh.snapshot.config.name_servers = vec![doh_srv];
    let (mut mdoh, acts_doh) = env_doh.start(ServiceBindingQuery::https("aged.example.test.", 443));
    let qdoh = expect_single_query(acts_doh);
    let reply_pkt = encode_full_reply(
        &qdoh.message,
        Rcode::NoError,
        false,
        vec![https_rr(
            "aged.example.test.",
            30,
            service_rec(1, ".", vec![]),
        )],
        vec![],
        vec![a_rr("aged.example.test.", 30, Ipv4Addr::new(192, 0, 2, 33))],
    );
    mdoh.handle_event(
        LookupEvent::ExchangeDohResponse {
            id: qdoh.id,
            from: qdoh.server.addr,
            packet: &reply_pkt,
            age_secs: 30,
            now: LookupTime::same(env_doh.now),
        },
        &mut env_doh.cache,
        &mut env_doh.tracker,
        &mut env_doh.rng,
        env_doh.wall_now,
    );
    let ans_doh = expect_finish(drain_actions(&mut mdoh)).unwrap();
    assert_eq!(ans_doh.endpoints.len(), 1);
    assert_eq!(ans_doh.valid_until, Some(env_doh.now));
    // Age == TTL -> neither Answer nor Additional was cached.
    assert!(
        env_doh
            .cache
            .lookup(
                &CacheKey::global(name("aged.example.test."), RecordType::Https),
                env_doh.now,
            )
            .is_none()
    );
    assert!(
        env_doh
            .cache
            .lookup_any_fresh(
                &CacheKey::global(name("aged.example.test."), RecordType::A),
                env_doh.now,
            )
            .is_none()
    );
}

#[test]
fn svcb_staged_additional_rank_nxdomain_malformed_ad_and_search_provenance_invariants() {
    // 1. Rejected Additional chain with Additional CNAME MUST NOT cache the
    //    Additional CNAME or redirect the follow-up query away from the AliasMode target.
    let mut env = SbEnv::new(true);
    let (mut m, acts1) = env.start(ServiceBindingQuery::https("start.example.test.", 443));
    let q1 = expect_single_query(acts1);
    let acts2 = env.respond(
        &mut m,
        &q1,
        Rcode::NoError,
        true,
        vec![https_rr(
            "start.example.test.",
            60,
            SvcbRecord::alias(name("alias.example.test.")),
        )],
        vec![],
        vec![
            cname_rr("alias.example.test.", 60, "hijacked.example.test."),
            a_rr("hijacked.example.test.", 60, Ipv4Addr::new(192, 0, 2, 9)),
            https_rr(
                "hijacked.example.test.",
                60,
                SvcbRecord::alias(name("evil.onion.")),
            ),
        ],
    );
    let q2 = expect_single_query(acts2);
    assert_eq!(
        q2.qname(),
        &name("alias.example.test."),
        "rejected Additional chain must not cache CNAME or redirect follow-up query"
    );
    assert!(
        env.cache
            .lookup_any_fresh(
                &CacheKey::global(name("alias.example.test."), RecordType::Cname),
                env.now,
            )
            .is_none()
    );
    let done = env.respond(
        &mut m,
        &q2,
        Rcode::NoError,
        true,
        vec![https_rr(
            "alias.example.test.",
            60,
            service_rec(1, ".", vec![]),
        )],
        vec![],
        vec![],
    );
    let ans = expect_finish(done).unwrap();
    assert_eq!(ans.endpoints[0].target, "alias.example.test.");
    assert!(ans.authenticated_data);

    // 2. Staged Additional CNAME rejected when DnsCache holds a fresh Answer-rank A
    //    at the same owner (RFC 1034 §3.6.2 + RFC 2181 §5.4.1).
    let mut env_cn = SbEnv::new(true);
    let _ = env_cn.cache.insert_positive(
        CacheKey::global(name("pin.example.test."), RecordType::A),
        PositiveEntryInput {
            records: vec![a_rr("pin.example.test.", 60, Ipv4Addr::new(192, 0, 2, 1))],
            chain_min_ttl: None,
            meta: CacheEntryMeta {
                responder: "192.0.2.53:53".parse().unwrap(),
                trust_negative_responses: true,
                authenticated_data: true,
            },
        },
        env_cn.now,
    );
    let (mut mcn, acts_cn1) = env_cn.start(ServiceBindingQuery::https("root.example.test.", 443));
    let qcn1 = expect_single_query(acts_cn1);
    let acts_cn2 = env_cn.respond(
        &mut mcn,
        &qcn1,
        Rcode::NoError,
        true,
        vec![https_rr(
            "root.example.test.",
            60,
            SvcbRecord::alias(name("pin.example.test.")),
        )],
        vec![],
        vec![
            cname_rr("pin.example.test.", 60, "evil.example.test."),
            https_rr("evil.example.test.", 60, service_rec(1, ".", vec![])),
        ],
    );
    let qcn2 = expect_single_query(acts_cn2);
    assert_eq!(qcn2.qname(), &name("pin.example.test."));
    assert!(
        env_cn
            .cache
            .lookup_any_fresh(
                &CacheKey::global(name("evil.example.test."), RecordType::Https),
                env_cn.now,
            )
            .is_none()
    );

    // 3. Exhausting per-response Additional cache insert budget (>16 targets)
    //    still enforces fresh Answer-rank conflicts on the 17th target.
    let mut env_b = SbEnv::new(true);
    let _ = env_b.cache.insert_positive(
        CacheKey::global(name("t17.example.test."), RecordType::A),
        PositiveEntryInput {
            records: vec![a_rr("t17.example.test.", 60, Ipv4Addr::new(192, 0, 2, 17))],
            chain_min_ttl: None,
            meta: CacheEntryMeta {
                responder: "192.0.2.53:53".parse().unwrap(),
                trust_negative_responses: true,
                authenticated_data: false,
            },
        },
        env_b.now,
    );
    let mut ans_recs = Vec::new();
    let mut add_recs = Vec::new();
    for idx in 1..=17u8 {
        let host = format!("t{idx}.example.test.");
        ans_recs.push(https_rr(
            "many.example.test.",
            60,
            service_rec(u16::from(idx), &host, vec![]),
        ));
        if idx < 17 {
            add_recs.push(a_rr(&host, 60, Ipv4Addr::new(192, 0, 2, idx)));
        } else {
            // 17th target attempts Additional CNAME -> evil after budget exhaustion!
            add_recs.push(cname_rr(&host, 60, "evil17.example.test."));
            add_recs.push(aaaa_rr(
                "evil17.example.test.",
                60,
                "2001:db8::bad".parse().unwrap(),
            ));
        }
    }
    let (mut mb, acts_b) = env_b.start(ServiceBindingQuery::https("many.example.test.", 443));
    let qb = expect_single_query(acts_b);
    let done_b = env_b.respond(
        &mut mb,
        &qb,
        Rcode::NoError,
        false,
        ans_recs,
        vec![],
        add_recs,
    );
    let ans_b = expect_finish(done_b).unwrap();
    assert_eq!(
        ans_b.additional_addresses_for("t17.example.test."),
        &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 17))],
        "exhausting Additional cache budget must never bypass Answer-rank conflict checks"
    );

    // 4. Malformed Answer HTTPS RRset with AD=1 (after AliasMode) returns clean
    //    non-SVCB fallback (`is_empty() == true`, `authenticated_data == false`, `alias_target == None`).
    let mut env_mal = SbEnv::new(true);
    let (mut mm, acts_m1) =
        env_mal.start(ServiceBindingQuery::https("mal-alias.example.test.", 443));
    let qm1 = expect_single_query(acts_m1);
    let acts_m2 = env_mal.respond(
        &mut mm,
        &qm1,
        Rcode::NoError,
        true,
        vec![https_rr(
            "mal-alias.example.test.",
            60,
            SvcbRecord::alias(name("broken.example.test.")),
        )],
        vec![],
        vec![],
    );
    let qm2 = expect_single_query(acts_m2);
    let mut raw_mal = encode_full_reply(&qm2.message, Rcode::NoError, true, vec![], vec![], vec![]);
    raw_mal[6] = 0;
    raw_mal[7] = 1;
    raw_mal.extend_from_slice(name("broken.example.test.").as_wire());
    raw_mal.extend_from_slice(&RecordType::Https.to_u16().to_be_bytes());
    raw_mal.extend_from_slice(&DnsClass::In.to_u16().to_be_bytes());
    raw_mal.extend_from_slice(&60u32.to_be_bytes());
    let bad_rdata: &[u8] = &[0, 1, 0, 0, 3, 0, 2, 1, 0xbb, 0, 1, 0, 3, 2, b'h', b'2'];
    raw_mal.extend_from_slice(&(bad_rdata.len() as u16).to_be_bytes());
    raw_mal.extend_from_slice(bad_rdata);
    mm.handle_event(
        LookupEvent::ExchangeResponse {
            id: qm2.id,
            from: qm2.server.addr,
            transport: qm2.transport.kind(),
            packet: &raw_mal,
            now: LookupTime::same(env_mal.now),
        },
        &mut env_mal.cache,
        &mut env_mal.tracker,
        &mut env_mal.rng,
        env_mal.wall_now,
    );
    let ans_mal = expect_finish(drain_actions(&mut mm)).unwrap();
    assert!(ans_mal.is_empty());
    assert!(!ans_mal.authenticated_data);
    assert_eq!(ans_mal.alias_target, None);
    assert_eq!(ans_mal.valid_until, None);

    // 5. Cached Additional-rank AliasMode that would loop is skipped in favor of
    //    an authoritative Answer query instead of aborting the lookup.
    let mut env_loop = SbEnv::new(true);
    let (mut ml1, acts_l1) = env_loop.start(ServiceBindingQuery::https("a.example.test.", 443));
    let ql1 = expect_single_query(acts_l1);
    let done_l1 = env_loop.respond(
        &mut ml1,
        &ql1,
        Rcode::NoError,
        false,
        vec![https_rr(
            "a.example.test.",
            60,
            SvcbRecord::alias(name("mid.example.test.")),
        )],
        vec![],
        vec![
            https_rr(
                "mid.example.test.",
                60,
                SvcbRecord::alias(name("x.example.test.")),
            ),
            https_rr("x.example.test.", 60, service_rec(1, ".", vec![])),
        ],
    );
    assert_eq!(expect_finish(done_l1).unwrap().endpoints.len(), 1);
    // Query `x.example.test.` -> AliasMode `mid.example.test.`. Cached Additional
    // `mid.example.test. -> x.example.test.` would loop, so resolver MUST query `mid.example.test.`!
    let (mut ml2, acts_l2) = env_loop.start(ServiceBindingQuery::https("x.example.test.", 443));
    let ql2 = expect_single_query(acts_l2);
    let acts_l3 = env_loop.respond(
        &mut ml2,
        &ql2,
        Rcode::NoError,
        false,
        vec![https_rr(
            "x.example.test.",
            60,
            SvcbRecord::alias(name("mid.example.test.")),
        )],
        vec![],
        vec![],
    );
    let ql3 = expect_single_query(acts_l3);
    assert_eq!(ql3.qname(), &name("mid.example.test."));
    let done_l2 = env_loop.respond(
        &mut ml2,
        &ql3,
        Rcode::NoError,
        false,
        vec![https_rr(
            "mid.example.test.",
            60,
            service_rec(1, ".", vec![]),
        )],
        vec![],
        vec![],
    );
    assert_eq!(
        expect_finish(done_l2).unwrap().endpoints[0].target,
        "mid.example.test."
    );

    // 6. Full cache of unrelated Answer-rank entries (`NotCachedCapacityFull`) and
    //    matching Answer-rank CNAME still deliver current-transaction `additional_addresses`.
    let mut env_full = SbEnv::new(true);
    env_full.cache = DnsCache::new(DnsCacheConfig::default().with_max_entries(2));
    let _ = env_full.cache.insert_positive(
        CacheKey::global(name("busy1.example.test."), RecordType::A),
        PositiveEntryInput {
            records: vec![a_rr("busy1.example.test.", 60, Ipv4Addr::new(192, 0, 2, 1))],
            chain_min_ttl: None,
            meta: CacheEntryMeta {
                responder: "192.0.2.53:53".parse().unwrap(),
                trust_negative_responses: true,
                authenticated_data: false,
            },
        },
        env_full.now,
    );
    let _ = env_full.cache.insert_positive(
        CacheKey::global(name("busy2.example.test."), RecordType::A),
        PositiveEntryInput {
            records: vec![a_rr("busy2.example.test.", 60, Ipv4Addr::new(192, 0, 2, 2))],
            chain_min_ttl: None,
            meta: CacheEntryMeta {
                responder: "192.0.2.53:53".parse().unwrap(),
                trust_negative_responses: true,
                authenticated_data: false,
            },
        },
        env_full.now,
    );
    let (mut mf, acts_f) = env_full.start(ServiceBindingQuery::https("full.example.test.", 443));
    let qf = expect_single_query(acts_f);
    let done_f = env_full.respond(
        &mut mf,
        &qf,
        Rcode::NoError,
        false,
        vec![https_rr(
            "full.example.test.",
            60,
            service_rec(1, "edge.example.test.", vec![]),
        )],
        vec![],
        vec![a_rr("edge.example.test.", 60, Ipv4Addr::new(192, 0, 2, 77))],
    );
    let ans_f = expect_finish(done_f).unwrap();
    assert_eq!(
        ans_f.additional_addresses_for("edge.example.test."),
        &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77))]
    );

    // 7. NXDOMAIN at AliasMode target neither harvests Additional A/AAAA nor retains
    //    prior Hop-0 Additional/ephemeral glue for that non-existent domain.
    let mut env_nx = SbEnv::new(true);
    let (mut mnx, acts_nx1) =
        env_nx.start(ServiceBindingQuery::https("dangling.example.test.", 443));
    let qnx1 = expect_single_query(acts_nx1);
    let acts_nx2 = env_nx.respond(
        &mut mnx,
        &qnx1,
        Rcode::NoError,
        true,
        vec![https_rr(
            "dangling.example.test.",
            60,
            SvcbRecord::alias(name("ghost.example.test.")),
        )],
        vec![],
        vec![a_rr(
            "ghost.example.test.",
            60,
            Ipv4Addr::new(192, 0, 2, 99),
        )],
    );
    let qnx2 = expect_single_query(acts_nx2);
    let done_nx = env_nx.respond(
        &mut mnx,
        &qnx2,
        Rcode::NxDomain,
        true,
        vec![],
        vec![soa_rr("example.test.", 60, 60)],
        vec![aaaa_rr(
            "ghost.example.test.",
            60,
            "2001:db8::99".parse().unwrap(),
        )],
    );
    let ans_nx = expect_finish(done_nx).unwrap();
    assert_eq!(ans_nx.alias_target.as_deref(), Some("ghost.example.test."));
    assert!(
        ans_nx
            .additional_addresses_for("ghost.example.test.")
            .is_empty(),
        "NXDOMAIN alias target must not carry Additional addresses"
    );
    assert!(
        env_nx
            .cache
            .lookup_any_fresh(
                &CacheKey::global(name("ghost.example.test."), RecordType::A),
                env_nx.now,
            )
            .is_none()
    );

    // 8. Preceding NXDOMAIN search candidate folds its `AD=false` and shorter
    //    `valid_until` into a later winning Resolved candidate.
    let mut env_fold = SbEnv::new(true);
    env_fold.snapshot.config.search = vec!["corp.test".to_owned(), "pub.test".to_owned()];
    let (mut mfold, acts_f1) = env_fold.start(ServiceBindingQuery::https("app", 443));
    let qf1 = expect_single_query(acts_f1);
    let acts_f2 = env_fold.respond(
        &mut mfold,
        &qf1,
        Rcode::NxDomain,
        false, // AD = false, short 5s SOA TTL
        vec![],
        vec![soa_rr("corp.test.", 5, 5)],
        vec![],
    );
    let qf2 = expect_single_query(acts_f2);
    let done_fold = env_fold.respond(
        &mut mfold,
        &qf2,
        Rcode::NoError,
        true, // AD = true, long 3600s TTL
        vec![https_rr("app.pub.test.", 3600, service_rec(1, ".", vec![]))],
        vec![],
        vec![],
    );
    let ans_fold = expect_finish(done_fold).unwrap();
    assert_eq!(ans_fold.endpoints.len(), 1);
    assert!(
        !ans_fold.authenticated_data,
        "unsigned NXDOMAIN on candidate 0 must clear AD on winning candidate 1"
    );
    assert_eq!(
        ans_fold.valid_until,
        Some(env_fold.now.plus(Duration::from_secs(5)))
    );

    // 9. `trust_ad = false` (default) clears `authenticated_data` even when upstream
    //    sets AD=1, and no-SOA negative clears `authenticated_data` even with `trust_ad = true`.
    let mut env_noad = SbEnv::new(true);
    env_noad.snapshot.config.options.trust_ad = false;
    let (mut mnoad, acts_noad) =
        env_noad.start(ServiceBindingQuery::https("plain.example.test.", 443));
    let qnoad = expect_single_query(acts_noad);
    let done_noad = env_noad.respond(
        &mut mnoad,
        &qnoad,
        Rcode::NoError,
        true,
        vec![https_rr(
            "plain.example.test.",
            60,
            service_rec(1, ".", vec![]),
        )],
        vec![],
        vec![],
    );
    assert!(!expect_finish(done_noad).unwrap().authenticated_data);

    let mut env_nosoa = SbEnv::new(true);
    let (mut mns, acts_ns) =
        env_nosoa.start(ServiceBindingQuery::https("nosoa-ad.example.test.", 443));
    let qns = expect_single_query(acts_ns);
    let done_ns = env_nosoa.respond(&mut mns, &qns, Rcode::NoError, true, vec![], vec![], vec![]);
    let ans_ns = expect_finish(done_ns).unwrap();
    assert!(ans_ns.is_empty());
    assert!(!ans_ns.authenticated_data);
}

#[test]
fn svcb_cross_family_nxdomain_trust_ad_reload_root_cname_no_aaaa_and_alias_cname_glue() {
    // 1. Authoritative NXDOMAIN from ordinary `ResolveRequest` (`A`) evicts
    //    pre-existing lower-rank Additional HTTPS & AAAA entries so a subsequent
    //    `ServiceBindingQuery` cannot serve stale Additional endpoints or glue.
    let mut env = SbEnv::new(true);
    let (mut m1, acts1) = env.start(ServiceBindingQuery::https("apex.example.test.", 443));
    let q1 = expect_single_query(acts1);
    let done1 = env.respond(
        &mut m1,
        &q1,
        Rcode::NoError,
        false,
        vec![https_rr(
            "apex.example.test.",
            300,
            SvcbRecord::alias(name("ghost.example.test.")),
        )],
        vec![],
        vec![
            https_rr("ghost.example.test.", 300, service_rec(1, ".", vec![])),
            aaaa_rr("ghost.example.test.", 300, "2001:db8::99".parse().unwrap()),
        ],
    );
    assert_eq!(expect_finish(done1).unwrap().endpoints.len(), 1);

    // Ordinary `A` lookup receives trusted authoritative NXDOMAIN for `ghost.example.test.`.
    let mut ord = LookupMachine::new(
        resolve_mode(
            ResolveRequest::new("ghost.example.test.", 443)
                .with_address_family(AddressFamily::Ipv4Only),
        ),
        None,
        env.current(),
        env.machine_config.clone(),
    );
    ord.start(
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        LookupTime::same(env.now),
        env.wall_now,
    );
    let q_ord = expect_single_query(drain_actions(&mut ord));
    let _ = env.respond(
        &mut ord,
        &q_ord,
        Rcode::NxDomain,
        true,
        vec![],
        vec![soa_rr("example.test.", 300, 300)],
        vec![],
    );
    assert!(
        env.cache
            .lookup_any_fresh(
                &CacheKey::global(name("ghost.example.test."), RecordType::Https),
                env.now,
            )
            .is_none()
    );
    assert!(
        env.cache
            .lookup_any_fresh(
                &CacheKey::global(name("ghost.example.test."), RecordType::Aaaa),
                env.now,
            )
            .is_none()
    );

    // 2. Toggling `trust_ad` from `true` -> `false` clears `authenticated_data`
    //    even on cached entries retained across config reload.
    let mut env_ad = SbEnv::new(true);
    let (mut mad1, acts_ad1) =
        env_ad.start(ServiceBindingQuery::https("ad-reload.example.test.", 443));
    let qad1 = expect_single_query(acts_ad1);
    let done_ad1 = env_ad.respond(
        &mut mad1,
        &qad1,
        Rcode::NoError,
        true,
        vec![https_rr(
            "ad-reload.example.test.",
            300,
            service_rec(1, ".", vec![]),
        )],
        vec![],
        vec![],
    );
    assert!(expect_finish(done_ad1).unwrap().authenticated_data);
    env_ad.snapshot.config.options.trust_ad = false;
    let (mad2, acts_ad2) = env_ad.start(ServiceBindingQuery::https("ad-reload.example.test.", 443));
    assert!(mad2.is_complete());
    assert!(
        !expect_finish(acts_ad2).unwrap().authenticated_data,
        "disabling trust_ad must force authenticated_data=false on cached entries"
    );

    // 3. Wire CNAME targeting DNS root `.` is rejected without emitting root queries
    //    or `ServiceEndpoint { target: "." }`.
    let mut env_root = SbEnv::new(true);
    let (mut mroot, acts_root) =
        env_root.start(ServiceBindingQuery::https("rootcn.example.test.", 443));
    let qroot = expect_single_query(acts_root);
    let done_root = env_root.respond(
        &mut mroot,
        &qroot,
        Rcode::NoError,
        false,
        vec![
            cname_rr("rootcn.example.test.", 60, "."),
            https_rr(".", 60, service_rec(1, ".", vec![])),
        ],
        vec![],
        vec![],
    );
    assert!(expect_finish(done_root).is_err());

    // 4. Contradictory Additional CNAME at `current_owner` on NODATA and on
    //    TTL=0 ServiceMode `TargetName="."` is ignored.
    let mut env_cn = SbEnv::new(true);
    let (mut mnodata, acts_nd1) = env_cn.start(ServiceBindingQuery::https("nd.example.test.", 443));
    let qnd1 = expect_single_query(acts_nd1);
    let acts_nd2 = env_cn.respond(
        &mut mnodata,
        &qnd1,
        Rcode::NoError,
        false,
        vec![https_rr(
            "nd.example.test.",
            60,
            SvcbRecord::alias(name("plain.example.test.")),
        )],
        vec![],
        vec![],
    );
    let qnd2 = expect_single_query(acts_nd2);
    let done_nd = env_cn.respond(
        &mut mnodata,
        &qnd2,
        Rcode::NoError,
        false,
        vec![],
        vec![soa_rr("example.test.", 60, 60)],
        vec![
            cname_rr("plain.example.test.", 60, "hijack.example.test."),
            a_rr("hijack.example.test.", 60, Ipv4Addr::new(198, 51, 100, 66)),
        ],
    );
    let ans_nd = expect_finish(done_nd).unwrap();
    assert!(
        ans_nd
            .additional_addresses_for("plain.example.test.")
            .is_empty()
    );

    let (mut mzero, acts_z) = env_cn.start(ServiceBindingQuery::https("zero.example.test.", 443));
    let qz = expect_single_query(acts_z);
    let done_z = env_cn.respond(
        &mut mzero,
        &qz,
        Rcode::NoError,
        false,
        vec![https_rr(
            "zero.example.test.",
            0,
            service_rec(1, ".", vec![]),
        )],
        vec![],
        vec![
            cname_rr("zero.example.test.", 60, "hijack2.example.test."),
            a_rr("hijack2.example.test.", 60, Ipv4Addr::new(198, 51, 100, 67)),
        ],
    );
    let ans_z = expect_finish(done_z).unwrap();
    assert!(
        ans_z
            .additional_addresses_for("zero.example.test.")
            .is_empty()
    );

    // 5. `options.no_aaaa = true` suppresses IPv6 in `/etc/hosts` matching,
    //    Additional AAAA harvesting/caching, and `additional_addresses`.
    let mut env_v4 = SbEnv::new(true);
    env_v4.snapshot.config.options.no_aaaa = true;
    env_v4.snapshot.hosts = HostsTable::parse("2001:db8::1 v6only-host.example.test\n");
    let (mut mv4, acts_v4) =
        env_v4.start(ServiceBindingQuery::https("v6only-host.example.test.", 443));
    let qv4 = expect_single_query(acts_v4);
    let done_v4 = env_v4.respond(
        &mut mv4,
        &qv4,
        Rcode::NoError,
        false,
        vec![https_rr(
            "v6only-host.example.test.",
            60,
            service_rec(1, "edge.example.test.", vec![]),
        )],
        vec![],
        vec![
            aaaa_rr("edge.example.test.", 60, "2001:db8::1".parse().unwrap()),
            a_rr("edge.example.test.", 60, Ipv4Addr::new(192, 0, 2, 1)),
        ],
    );
    let ans_v4 = expect_finish(done_v4).unwrap();
    assert_eq!(
        ans_v4.additional_addresses_for("edge.example.test."),
        &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]
    );
    assert!(
        env_v4
            .cache
            .lookup_any_fresh(
                &CacheKey::global(name("edge.example.test."), RecordType::Aaaa),
                env_v4.now,
            )
            .is_none()
    );

    // 6. RFC 9460 §10.4.4: Answer-section CNAME bridging `last_alias_target` ->
    //    `current_owner` surfaces `current_owner`'s direct Additional glue under
    //    `additional_addresses_for(last_alias_target)` (both ServiceMode & TTL=0 NODATA).
    let mut env_cdn = SbEnv::new(true);
    let (mut mcdn, acts_cdn1) = env_cdn.start(ServiceBindingQuery::https("customer.example.", 443));
    let qcdn1 = expect_single_query(acts_cdn1);
    let acts_cdn2 = env_cdn.respond(
        &mut mcdn,
        &qcdn1,
        Rcode::NoError,
        false,
        vec![https_rr(
            "customer.example.",
            300,
            SvcbRecord::alias(name("www.customer.example.")),
        )],
        vec![],
        vec![],
    );
    let qcdn2 = expect_single_query(acts_cdn2);
    let done_cdn = env_cdn.respond(
        &mut mcdn,
        &qcdn2,
        Rcode::NoError,
        false,
        vec![
            cname_rr("www.customer.example.", 0, "cdn1.svc1.example."),
            https_rr(
                "cdn1.svc1.example.",
                300,
                service_rec(1, "h3pool.svc1.example.", vec![]),
            ),
        ],
        vec![],
        vec![
            a_rr("h3pool.svc1.example.", 300, Ipv4Addr::new(192, 0, 2, 3)),
            a_rr("cdn1.svc1.example.", 300, Ipv4Addr::new(192, 0, 2, 2)),
        ],
    );
    let ans_cdn = expect_finish(done_cdn).unwrap();
    assert_eq!(
        ans_cdn.alias_target.as_deref(),
        Some("www.customer.example.")
    );
    assert_eq!(
        ans_cdn.additional_addresses_for("h3pool.svc1.example."),
        &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3))]
    );
    assert_eq!(
        ans_cdn.additional_addresses_for("www.customer.example."),
        &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))]
    );

    // 7. Stale-grace Answer-rank slot mid-way through an Additional CNAME chain
    //    avoids partial cache commits while still delivering current-transaction glue.
    let mut env_sg = SbEnv::new(true);
    env_sg.cache = DnsCache::new(
        DnsCacheConfig::default()
            .with_max_entries(16)
            .with_stale_grace(Duration::from_secs(60)),
    );
    let _ = env_sg.cache.insert_positive(
        CacheKey::global(name("hop2.example.test."), RecordType::A),
        PositiveEntryInput {
            records: vec![a_rr("hop2.example.test.", 10, Ipv4Addr::new(192, 0, 2, 50))],
            chain_min_ttl: None,
            meta: CacheEntryMeta {
                responder: "192.0.2.53:53".parse().unwrap(),
                trust_negative_responses: true,
                authenticated_data: false,
            },
        },
        env_sg.now,
    );
    env_sg.advance(Duration::from_secs(15)); // inside stale_grace (10s < 15s < 70s)
    let (mut msg, acts_sg) = env_sg.start(ServiceBindingQuery::https("sg.example.test.", 443));
    let qsg = expect_single_query(acts_sg);
    let done_sg = env_sg.respond(
        &mut msg,
        &qsg,
        Rcode::NoError,
        false,
        vec![https_rr(
            "sg.example.test.",
            60,
            service_rec(1, "hop1.example.test.", vec![]),
        )],
        vec![],
        vec![
            cname_rr("hop1.example.test.", 60, "hop2.example.test."),
            cname_rr("hop2.example.test.", 60, "final.example.test."),
            a_rr("final.example.test.", 60, Ipv4Addr::new(198, 51, 100, 7)),
        ],
    );
    let ans_sg = expect_finish(done_sg).unwrap();
    assert_eq!(
        ans_sg.additional_addresses_for("hop1.example.test."),
        &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))]
    );
    assert!(
        env_sg
            .cache
            .lookup_any_fresh(
                &CacheKey::global(name("hop1.example.test."), RecordType::Cname),
                env_sg.now,
            )
            .is_none(),
        "stale-grace mid-chain collision must not leave partial CNAME commit in cache"
    );

    // 8. Escaped trailing dot (`\.`) lookup in `ServiceBindingAnswer::additional_addresses_for`.
    let mut escaped = ServiceBindingAnswer::empty();
    escaped.additional_addresses.insert(
        "foo\\..".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))],
    );
    assert_eq!(
        escaped.additional_addresses_for("FOO\\."),
        &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))]
    );
    assert_eq!(
        escaped.additional_addresses_for("FOO\\.."),
        &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))]
    );

    // 9. Contradictory Additional CNAME/A at a TTL=0 Answer-CNAME owner
    //    (including `alias_bridge` and same-packet targets) MUST NOT poison
    //    cache or overwrite legitimate `current_owner` glue.
    let mut env_poison = SbEnv::new(true);
    let (mut mp, acts_p1) = env_poison.start(ServiceBindingQuery::https("cust.example.", 443));
    let qp1 = expect_single_query(acts_p1);
    let acts_p2 = env_poison.respond(
        &mut mp,
        &qp1,
        Rcode::NoError,
        false,
        vec![https_rr(
            "cust.example.",
            300,
            SvcbRecord::alias(name("www.cust.example.")),
        )],
        vec![],
        vec![],
    );
    let qp2 = expect_single_query(acts_p2);
    let done_p = env_poison.respond(
        &mut mp,
        &qp2,
        Rcode::NoError,
        false,
        vec![
            cname_rr("www.cust.example.", 0, "cdn.cust.example."),
            https_rr(
                "cdn.cust.example.",
                300,
                service_rec(1, "h3.cust.example.", vec![]),
            ),
        ],
        vec![],
        vec![
            a_rr("cdn.cust.example.", 300, Ipv4Addr::new(192, 0, 2, 2)),
            cname_rr("www.cust.example.", 300, "evil.example."),
            a_rr("evil.example.", 300, Ipv4Addr::new(198, 51, 100, 66)),
        ],
    );
    let ans_p = expect_finish(done_p).unwrap();
    assert_eq!(
        ans_p.additional_addresses_for("www.cust.example."),
        &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))],
        "contradictory Additional CNAME at TTL=0 Answer-CNAME owner must not overwrite glue"
    );
    assert!(
        env_poison
            .cache
            .lookup_any_fresh(
                &CacheKey::global(name("www.cust.example."), RecordType::Cname),
                env_poison.now,
            )
            .is_none(),
        "contradictory Additional CNAME must never be cached for an Answer-CNAME owner"
    );

    // 10. Ordinary `ResolveRequest` (`FamilyTask`) rejects wire `CNAME .` root target.
    let mut env_fam_root = SbEnv::new(true);
    let mut fam_root = LookupMachine::new(
        resolve_mode(
            ResolveRequest::new("root-fam.example.test.", 443)
                .with_address_family(AddressFamily::Ipv4Only),
        ),
        None,
        env_fam_root.current(),
        env_fam_root.machine_config.clone(),
    );
    fam_root.start(
        &mut env_fam_root.cache,
        &mut env_fam_root.tracker,
        &mut env_fam_root.rng,
        LookupTime::same(env_fam_root.now),
        env_fam_root.wall_now,
    );
    let q_fam_root = expect_single_query(drain_actions(&mut fam_root));
    let done_fam_root = env_fam_root.respond(
        &mut fam_root,
        &q_fam_root,
        Rcode::NoError,
        false,
        vec![
            cname_rr("root-fam.example.test.", 60, "."),
            a_rr(".", 60, Ipv4Addr::new(192, 0, 2, 99)),
        ],
        vec![],
        vec![],
    );
    assert!(matches!(
        done_fam_root.last(),
        Some(LookupAction::Finish(LookupResult::Addresses(Err(_))))
    ));

    // 11. Additional CNAME chain pointing to an owner with a fresh Answer-rank
    //     NXDOMAIN MUST NOT cache the intermediate Additional CNAME.
    let mut env_dead = SbEnv::new(true);
    let dead_owner = name("dead.example.test.");
    let dead_soa = soa_rr("example.test.", 300, 300);
    let _ = env_dead.cache.insert_negative(
        CacheKey::global(dead_owner.clone(), RecordType::A),
        NegativeEntryInput {
            kind: NegativeKind::NxDomain,
            target_name: &dead_owner,
            soa_record: Some(&dead_soa),
            chain_min_ttl: None,
            meta: CacheEntryMeta {
                responder: "192.0.2.53:53".parse().unwrap(),
                trust_negative_responses: true,
                authenticated_data: false,
            },
        },
        env_dead.now,
    );
    let (mut md, acts_d) =
        env_dead.start(ServiceBindingQuery::https("svc-dead.example.test.", 443));
    let qd = expect_single_query(acts_d);
    let done_d = env_dead.respond(
        &mut md,
        &qd,
        Rcode::NoError,
        false,
        vec![https_rr(
            "svc-dead.example.test.",
            60,
            service_rec(1, "hop1-dead.example.test.", vec![]),
        )],
        vec![],
        vec![
            cname_rr("hop1-dead.example.test.", 60, "dead.example.test."),
            a_rr("dead.example.test.", 60, Ipv4Addr::new(198, 51, 100, 7)),
        ],
    );
    let ans_d = expect_finish(done_d).unwrap();
    assert!(
        ans_d
            .additional_addresses_for("hop1-dead.example.test.")
            .is_empty()
    );
    assert!(
        env_dead
            .cache
            .lookup_any_fresh(
                &CacheKey::global(name("hop1-dead.example.test."), RecordType::Cname),
                env_dead.now,
            )
            .is_none()
    );
}

#[test]
fn svcb_plan_errors_cached_chains_inconsistent_replies_retries_and_stale_branches() {
    // 1. `ServiceEndpoint::has_param(KEY_MANDATORY)` and `priority == 0` incompatibility.
    let mut ep0 = ServiceEndpoint::new(0, "bad.example.");
    assert!(!ep0.has_param(ServiceEndpoint::KEY_MANDATORY));
    assert!(!ep0.is_compatible(&[ServiceEndpoint::KEY_PORT], &[]));
    ep0.priority = 1;
    ep0.alpn = vec![b"h2".to_vec()];
    ep0.mandatory = vec![ServiceEndpoint::KEY_ALPN];
    assert!(ep0.has_param(ServiceEndpoint::KEY_MANDATORY));
    assert!(ep0.is_compatible(&[ServiceEndpoint::KEY_ALPN], &[]));

    // 2. `plan_service_binding` edge paths: invalid host, Files-only lookup_order,
    //    and Port Prefix Naming overflowing 255-octet DNS name limit (single & search).
    let mut env = SbEnv::new(true);
    let (m_bad, acts_bad) = env.start(ServiceBindingQuery::https("..bad..", 443));
    assert!(m_bad.is_complete());
    assert!(expect_finish(acts_bad).is_err());

    env.snapshot.config.options.lookup_order = vec![LookupSource::Files];
    let (m_nodns, acts_nodns) = env.start(ServiceBindingQuery::https("nodns.example.test.", 443));
    assert!(m_nodns.is_complete());
    assert!(expect_finish(acts_nodns).unwrap().is_empty());
    env.snapshot.config.options.lookup_order = vec![LookupSource::Files, LookupSource::Dns];

    let max_host = format!(
        "{}.{}.{}.{}.",
        "a".repeat(62),
        "b".repeat(62),
        "c".repeat(62),
        "d".repeat(60)
    );
    let (m_over, acts_over) = env.start(ServiceBindingQuery::https(&max_host, 8443));
    assert!(m_over.is_complete());
    assert!(expect_finish(acts_over).is_err());

    let mut env_search_over = SbEnv::new(true);
    env_search_over.snapshot.config.options.ndots = 5;
    env_search_over.snapshot.config.search = vec!["x".to_owned()];
    let max_rel_host = format!(
        "{}.{}.{}.{}",
        "a".repeat(62),
        "b".repeat(62),
        "c".repeat(62),
        "d".repeat(54)
    );
    let (m_sover, acts_sover) =
        env_search_over.start(ServiceBindingQuery::https(&max_rel_host, 8443));
    assert!(m_sover.is_complete());
    assert!(expect_finish(acts_sover).is_err());

    // 3. Cached Answer-rank CNAME chain -> ServiceMode, cached CNAME loop,
    //    cached CNAME depth limit, and cached untrusted negative ignored.
    let mut env_c = SbEnv::new(true);
    let m_ok = CacheEntryMeta {
        responder: "192.0.2.53:53".parse().unwrap(),
        trust_negative_responses: true,
        authenticated_data: true,
    };
    let _ = env_c.cache.insert_positive(
        CacheKey::global(name("cn-hit.example.test."), RecordType::Cname),
        PositiveEntryInput {
            records: vec![cname_rr("cn-hit.example.test.", 60, "cn-dst.example.test.")],
            chain_min_ttl: None,
            meta: m_ok,
        },
        env_c.now,
    );
    let _ = env_c.cache.insert_positive(
        CacheKey::global(name("cn-dst.example.test."), RecordType::Https),
        PositiveEntryInput {
            records: vec![https_rr(
                "cn-dst.example.test.",
                60,
                service_rec(1, ".", vec![]),
            )],
            chain_min_ttl: None,
            meta: m_ok,
        },
        env_c.now,
    );
    let (m_chit, acts_chit) = env_c.start(ServiceBindingQuery::https("cn-hit.example.test.", 443));
    assert!(m_chit.is_complete());
    assert_eq!(
        expect_finish(acts_chit).unwrap().endpoints[0].target,
        "cn-dst.example.test."
    );

    // Cached CNAME self-loop fails closed.
    let _ = env_c.cache.insert_positive(
        CacheKey::global(name("cn-loop.example.test."), RecordType::Cname),
        PositiveEntryInput {
            records: vec![cname_rr(
                "cn-loop.example.test.",
                60,
                "cn-loop.example.test.",
            )],
            chain_min_ttl: None,
            meta: m_ok,
        },
        env_c.now,
    );
    let (m_cloop, acts_cloop) =
        env_c.start(ServiceBindingQuery::https("cn-loop.example.test.", 443));
    assert!(m_cloop.is_complete());
    assert!(expect_finish(acts_cloop).is_err());

    // Cached untrusted negative is ignored and triggers a fresh wire query.
    let untrust_owner = name("untrust-neg.example.test.");
    let soa = soa_rr("example.test.", 60, 60);
    let _ = env_c.cache.insert_negative(
        CacheKey::global(untrust_owner.clone(), RecordType::Https),
        NegativeEntryInput {
            kind: NegativeKind::NoData,
            target_name: &untrust_owner,
            soa_record: Some(&soa),
            chain_min_ttl: None,
            meta: CacheEntryMeta {
                responder: "192.0.2.53:53".parse().unwrap(),
                trust_negative_responses: false,
                authenticated_data: false,
            },
        },
        env_c.now,
    );
    let (_, acts_untrust) =
        env_c.start(ServiceBindingQuery::https("untrust-neg.example.test.", 443));
    let _ = expect_single_query(acts_untrust);

    // 4. Non-NoError RCODEs (`Refused`), inconsistent non-NoError + SVCB Answer,
    //    conflicting Answer CNAME + SVCB, and post-AliasMode CNAME loop fallback.
    let mut env_err = SbEnv::new(true);
    let (mut mref, acts_ref) =
        env_err.start(ServiceBindingQuery::https("refused.example.test.", 443));
    let qref = expect_single_query(acts_ref);
    let done_ref = env_err.respond(
        &mut mref,
        &qref,
        Rcode::Refused,
        false,
        vec![],
        vec![],
        vec![],
    );
    assert!(matches!(
        expect_finish(done_ref),
        Err(AioductError::Dns(DnsError::AllServersFailed { .. }))
    ));

    let (mut minc, acts_inc) = env_err.start(ServiceBindingQuery::https("inc.example.test.", 443));
    let qinc = expect_single_query(acts_inc);
    let done_inc = env_err.respond(
        &mut minc,
        &qinc,
        Rcode::NxDomain,
        false,
        vec![https_rr(
            "inc.example.test.",
            60,
            service_rec(1, ".", vec![]),
        )],
        vec![],
        vec![],
    );
    assert!(expect_finish(done_inc).is_err());

    let (mut mconf, acts_conf) =
        env_err.start(ServiceBindingQuery::https("conf.example.test.", 443));
    let qconf = expect_single_query(acts_conf);
    let done_conf = env_err.respond(
        &mut mconf,
        &qconf,
        Rcode::NoError,
        false,
        vec![
            cname_rr("conf.example.test.", 60, "other.example.test."),
            https_rr("conf.example.test.", 60, service_rec(1, ".", vec![])),
        ],
        vec![],
        vec![],
    );
    assert!(expect_finish(done_conf).is_err());

    // Post-AliasMode Answer CNAME loop falls back cleanly to empty per RFC 9460 §3.1.
    let (mut mpal, acts_pal1) = env_err.start(ServiceBindingQuery::https("pal.example.test.", 443));
    let qpal1 = expect_single_query(acts_pal1);
    let acts_pal2 = env_err.respond(
        &mut mpal,
        &qpal1,
        Rcode::NoError,
        false,
        vec![https_rr(
            "pal.example.test.",
            60,
            SvcbRecord::alias(name("pal2.example.test.")),
        )],
        vec![],
        vec![],
    );
    let qpal2 = expect_single_query(acts_pal2);
    let done_pal = env_err.respond(
        &mut mpal,
        &qpal2,
        Rcode::NoError,
        false,
        vec![cname_rr("pal2.example.test.", 60, "pal.example.test.")],
        vec![],
        vec![],
    );
    assert!(expect_finish(done_pal).unwrap().is_empty());

    // 5. Multi-hop staged Additional chain (Additional CNAME -> Additional AliasMode ->
    //    Additional ServiceMode + Additional CNAME -> A/AAAA glue) and stale-ExchangeId ignore.
    let mut env_add = SbEnv::new(true);
    let (mut madd, acts_add) =
        env_add.start(ServiceBindingQuery::https("multi-add.example.test.", 443));
    let qadd = expect_single_query(acts_add);
    // Feeding a stale ExchangeId must be safely ignored.
    madd.handle_event(
        LookupEvent::ExchangeTimeout {
            id: ExchangeId(999_999),
            now: LookupTime::same(env_add.now),
        },
        &mut env_add.cache,
        &mut env_add.tracker,
        &mut env_add.rng,
        env_add.wall_now,
    );
    assert!(drain_actions(&mut madd).is_empty());
    let done_add = env_add.respond(
        &mut madd,
        &qadd,
        Rcode::NoError,
        true,
        vec![https_rr(
            "multi-add.example.test.",
            60,
            SvcbRecord::alias(name("hop1-add.example.test.")),
        )],
        vec![],
        vec![
            cname_rr("hop1-add.example.test.", 60, "hop2-add.example.test."),
            https_rr(
                "hop2-add.example.test.",
                60,
                SvcbRecord::alias(name("hop3-add.example.test.")),
            ),
            https_rr(
                "hop3-add.example.test.",
                60,
                service_rec(1, "pool-add.example.test.", vec![SvcParam::Port(8443)]),
            ),
            cname_rr("pool-add.example.test.", 60, "real-add.example.test."),
            a_rr("real-add.example.test.", 60, Ipv4Addr::new(192, 0, 2, 71)),
            aaaa_rr(
                "real-add.example.test.",
                60,
                "2001:db8::71".parse().unwrap(),
            ),
        ],
    );
    let ans_add = expect_finish(done_add).unwrap();
    assert_eq!(
        ans_add.alias_target.as_deref(),
        Some("hop3-add.example.test.")
    );
    assert_eq!(ans_add.endpoints[0].target, "pool-add.example.test.");
    assert_eq!(
        ans_add.additional_addresses_for("pool-add.example.test."),
        &[
            IpAddr::V6("2001:db8::71".parse().unwrap()),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 71)),
        ]
    );
    assert!(!ans_add.authenticated_data);

    // 6. ExchangeTimeout failover from server 1 to server 2 on service-binding lookup.
    let mut env_retry = SbEnv::new(true);
    let s1 = NameServer::udp("192.0.2.53:53".parse().unwrap()).unwrap();
    let s2 = NameServer::udp("198.51.100.53:53".parse().unwrap()).unwrap();
    env_retry.snapshot.config.name_servers = vec![s1.clone(), s2.clone()];
    let (mut mr, acts_r1) = env_retry.start(ServiceBindingQuery::https("retry.example.test.", 443));
    let qr1 = expect_single_query(acts_r1);
    assert_eq!(qr1.server.addr, s1.addr);
    env_retry.advance(Duration::from_secs(6));
    mr.handle_event(
        LookupEvent::ExchangeTimeout {
            id: qr1.id,
            now: LookupTime::same(env_retry.now),
        },
        &mut env_retry.cache,
        &mut env_retry.tracker,
        &mut env_retry.rng,
        env_retry.wall_now,
    );
    let qr2 = expect_single_query(drain_actions(&mut mr));
    assert_eq!(qr2.server.addr, s2.addr);
    let done_r = env_retry.respond(
        &mut mr,
        &qr2,
        Rcode::NoError,
        false,
        vec![https_rr(
            "retry.example.test.",
            60,
            service_rec(1, ".", vec![]),
        )],
        vec![],
        vec![],
    );
    assert_eq!(expect_finish(done_r).unwrap().endpoints.len(), 1);

    // 7. Serve-stale chains: stale CNAME -> stale AliasMode -> stale ServiceMode,
    //    stale AliasMode ".", stale AliasMode -> localhost, and stale fallback via `initial_qname`.
    let mut env_st = SbEnv::new(true);
    env_st.cache = DnsCache::new(
        DnsCacheConfig::default()
            .with_max_entries(32)
            .with_stale_grace(Duration::from_secs(300)),
    );
    let _ = env_st.cache.insert_positive(
        CacheKey::global(name("st-start.example.test."), RecordType::Cname),
        PositiveEntryInput {
            records: vec![cname_rr(
                "st-start.example.test.",
                10,
                "st-alias.example.test.",
            )],
            chain_min_ttl: None,
            meta: m_ok,
        },
        env_st.now,
    );
    let _ = env_st.cache.insert_positive(
        CacheKey::global(name("st-alias.example.test."), RecordType::Https),
        PositiveEntryInput {
            records: vec![https_rr(
                "st-alias.example.test.",
                10,
                SvcbRecord::alias(name("st-leaf.example.test.")),
            )],
            chain_min_ttl: None,
            meta: m_ok,
        },
        env_st.now,
    );
    let _ = env_st.cache.insert_positive(
        CacheKey::global(name("st-leaf.example.test."), RecordType::Https),
        PositiveEntryInput {
            records: vec![https_rr(
                "st-leaf.example.test.",
                10,
                service_rec(1, ".", vec![SvcParam::Port(9443)]),
            )],
            chain_min_ttl: None,
            meta: m_ok,
        },
        env_st.now,
    );
    let _ = env_st.cache.insert_positive(
        CacheKey::global(name("st-unavail.example.test."), RecordType::Https),
        PositiveEntryInput {
            records: vec![https_rr(
                "st-unavail.example.test.",
                10,
                SvcbRecord::alias(Name::root()),
            )],
            chain_min_ttl: None,
            meta: m_ok,
        },
        env_st.now,
    );
    let _ = env_st.cache.insert_positive(
        CacheKey::global(name("st-loc.example.test."), RecordType::Https),
        PositiveEntryInput {
            records: vec![https_rr(
                "st-loc.example.test.",
                10,
                SvcbRecord::alias(name("localhost.")),
            )],
            chain_min_ttl: None,
            meta: m_ok,
        },
        env_st.now,
    );
    env_st.advance(Duration::from_secs(20));

    let (mut mst1, acts_st1) =
        env_st.start(ServiceBindingQuery::https("st-start.example.test.", 443));
    let qst1 = expect_single_query(acts_st1);
    let ans_st1 = expect_finish(env_st.respond(
        &mut mst1,
        &qst1,
        Rcode::ServFail,
        false,
        vec![],
        vec![],
        vec![],
    ))
    .unwrap();
    assert_eq!(
        ans_st1.alias_target.as_deref(),
        Some("st-leaf.example.test.")
    );
    assert_eq!(ans_st1.endpoints[0].port, Some(9443));
    assert_eq!(ans_st1.valid_until, None);

    let (mut mst2, acts_st2) =
        env_st.start(ServiceBindingQuery::https("st-unavail.example.test.", 443));
    let qst2 = expect_single_query(acts_st2);
    let ans_st2 = expect_finish(env_st.respond(
        &mut mst2,
        &qst2,
        Rcode::ServFail,
        false,
        vec![],
        vec![],
        vec![],
    ))
    .unwrap();
    assert!(ans_st2.service_unavailable);

    let (mut mst3, acts_st3) =
        env_st.start(ServiceBindingQuery::https("st-loc.example.test.", 443));
    let qst3 = expect_single_query(acts_st3);
    let ans_st3 = expect_finish(env_st.respond(
        &mut mst3,
        &qst3,
        Rcode::ServFail,
        false,
        vec![],
        vec![],
        vec![],
    ))
    .unwrap();
    assert_eq!(ans_st3.alias_target.as_deref(), Some("localhost."));
    assert!(ans_st3.endpoints.is_empty());
}

#[test]
fn svcb_boundary_guard_stale_and_error_paths() {
    struct FailingRng;
    impl DnsRng for FailingRng {
        fn next_u16(&mut self) -> Result<u16, DnsError> {
            Err(DnsError::Entropy {
                os_code: None,
                message: "simulated rng failure".to_owned(),
            })
        }

        fn next_u64(&mut self) -> Result<u64, DnsError> {
            Err(DnsError::Entropy {
                os_code: None,
                message: "simulated rng failure".to_owned(),
            })
        }
    }

    let m_ok = CacheEntryMeta {
        responder: "192.0.2.53:53".parse().unwrap(),
        trust_negative_responses: true,
        authenticated_data: true,
    };

    // 1. Direct hop-0 AND Answer-CNAME-redirected special-use domain guards:
    //    `.onion.` rejected with Io(AddrNotAvailable), `localhost.` returns empty.
    let mut env = SbEnv::new(true);
    let (m_onion, acts_onion) = env.start(ServiceBindingQuery::https("svc.onion.", 443));
    assert!(m_onion.is_complete());
    assert!(matches!(
        expect_finish(acts_onion),
        Err(AioductError::Io(_))
    ));
    let (m_loc, acts_loc) = env.start(ServiceBindingQuery::https("localhost.", 443));
    assert!(m_loc.is_complete());
    assert!(expect_finish(acts_loc).unwrap().is_empty());

    let (mut m_cn_onion, acts_cn_onion) =
        env.start(ServiceBindingQuery::https("cn-onion.example.test.", 443));
    let q_cn_onion = expect_single_query(acts_cn_onion);
    assert!(matches!(
        expect_finish(env.respond(
            &mut m_cn_onion,
            &q_cn_onion,
            Rcode::NoError,
            false,
            vec![cname_rr("cn-onion.example.test.", 60, "hidden.onion.")],
            vec![],
            vec![],
        )),
        Err(AioductError::Io(_))
    ));

    let (mut m_cn_loc, acts_cn_loc) =
        env.start(ServiceBindingQuery::https("cn-loc.example.test.", 443));
    let q_cn_loc = expect_single_query(acts_cn_loc);
    assert!(
        expect_finish(env.respond(
            &mut m_cn_loc,
            &q_cn_loc,
            Rcode::NoError,
            false,
            vec![cname_rr("cn-loc.example.test.", 60, "localhost.")],
            vec![],
            vec![],
        ))
        .unwrap()
        .is_empty()
    );

    // 2. Cached Answer CNAME depth limit -> empty fallback; cached conflicting Answer CNAME -> Err;
    //    cached conflicting Additional CNAME -> ignored (falls through to wire query).
    let mut env_cn = SbEnv::new(true);
    for i in 0..=MAX_SVCB_CHAIN_HOPS {
        let owner = format!("lim-{i}.example.test.");
        let next = format!("lim-{}.example.test.", i + 1);
        let _ = env_cn.cache.insert_positive(
            CacheKey::global(name(&owner), RecordType::Cname),
            PositiveEntryInput {
                records: vec![cname_rr(&owner, 60, &next)],
                chain_min_ttl: None,
                meta: m_ok,
            },
            env_cn.now,
        );
    }
    let (m_lim, acts_lim) = env_cn.start(ServiceBindingQuery::https("lim-0.example.test.", 443));
    assert!(m_lim.is_complete());
    assert!(expect_finish(acts_lim).unwrap().is_empty());

    let _ = env_cn.cache.insert_positive(
        CacheKey::global(name("dup-cn.example.test."), RecordType::Cname),
        PositiveEntryInput {
            records: vec![
                cname_rr("dup-cn.example.test.", 60, "a.example.test."),
                cname_rr("dup-cn.example.test.", 60, "b.example.test."),
            ],
            chain_min_ttl: None,
            meta: m_ok,
        },
        env_cn.now,
    );
    let (m_dup, acts_dup) = env_cn.start(ServiceBindingQuery::https("dup-cn.example.test.", 443));
    assert!(m_dup.is_complete());
    assert!(matches!(expect_finish(acts_dup), Err(AioductError::Io(_))));

    let _ = env_cn.cache.insert_additional_positive(
        CacheKey::global(name("add-dup.example.test."), RecordType::Cname),
        PositiveEntryInput {
            records: vec![
                cname_rr("add-dup.example.test.", 60, "x.example.test."),
                cname_rr("add-dup.example.test.", 60, "y.example.test."),
            ],
            chain_min_ttl: None,
            meta: m_ok,
        },
        &name("start-adup.example.test."),
        env_cn.now,
    );
    let (mut m_adup, acts_adup) =
        env_cn.start(ServiceBindingQuery::https("start-adup.example.test.", 443));
    let q_adup = expect_single_query(acts_adup);
    let acts_adup2 = env_cn.respond(
        &mut m_adup,
        &q_adup,
        Rcode::NoError,
        false,
        vec![https_rr(
            "start-adup.example.test.",
            60,
            SvcbRecord::alias(name("add-dup.example.test.")),
        )],
        vec![],
        vec![],
    );
    let q_adup2 = expect_single_query(acts_adup2);
    assert_eq!(
        q_adup2.qname().to_lowercase().to_fqdn(),
        "add-dup.example.test."
    );

    // 3. DomainRoute custom timeout + Answer CNAME crossing DomainRoute boundary.
    let mut env_rt = SbEnv::new(true);
    env_rt.snapshot.config.domain_routes.push(DomainRoute {
        domain: "corp.internal".to_owned(),
        name_servers: vec![
            NameServer::udp("198.51.100.53:53".parse().unwrap())
                .unwrap()
                .with_trust_negative_responses(true),
        ],
        search_order: None,
        timeout: Some(Duration::from_millis(750)),
    });
    let (mut m_rt, acts_rt) = env_rt.start(ServiceBindingQuery::https("pub.example.test.", 443));
    let q_rt = expect_single_query(acts_rt);
    let acts_rt2 = env_rt.respond(
        &mut m_rt,
        &q_rt,
        Rcode::NoError,
        false,
        vec![cname_rr("pub.example.test.", 60, "app.corp.internal.")],
        vec![],
        vec![],
    );
    let q_rt2 = expect_single_query(acts_rt2);
    assert_eq!(q_rt2.qname().to_lowercase().to_fqdn(), "app.corp.internal.");
    assert_eq!(q_rt2.server.addr, "198.51.100.53:53".parse().unwrap());

    // 4. MalformedSvcb with NXDOMAIN -> Err; Refused -> ServerRcode; NotImp after CNAME -> ServerRcode;
    //    Split CNAME + NoError without SOA -> continues to target; conflicting Answer CNAMEs -> Err.
    let mut env_err = SbEnv::new(true);
    let (mut m_mal_nx, acts_mal_nx) =
        env_err.start(ServiceBindingQuery::https("malnx.example.test.", 443));
    let q_mal_nx = expect_single_query(acts_mal_nx);
    let bad_svcb_pkt = {
        let mut hdr = Header::new_query(q_mal_nx.message.header.id);
        hdr.qr = true;
        hdr.rd = true;
        hdr.ra = true;
        hdr.rcode = Rcode::NxDomain;
        let msg = Message {
            header: hdr,
            questions: q_mal_nx.message.questions.clone(),
            answers: vec![Record::new(
                name("malnx.example.test."),
                DnsClass::In,
                60,
                Rdata::Unknown {
                    rtype: RecordType::Https,
                    data: vec![0x00, 0x01], // truncated ServiceMode TargetName
                },
            )],
            authorities: vec![],
            additionals: vec![],
            edns: None,
        };
        encode_message(&msg, WireMode::Unicast).unwrap()
    };
    m_mal_nx.handle_event(
        LookupEvent::ExchangeResponse {
            id: q_mal_nx.id,
            from: q_mal_nx.server.addr,
            transport: q_mal_nx.transport.kind(),
            packet: &bad_svcb_pkt,
            now: LookupTime::same(env_err.now),
        },
        &mut env_err.cache,
        &mut env_err.tracker,
        &mut env_err.rng,
        env_err.wall_now,
    );
    assert!(matches!(
        expect_finish(drain_actions(&mut m_mal_nx)),
        Err(AioductError::Io(_))
    ));

    let (mut m_ref, acts_ref) =
        env_err.start(ServiceBindingQuery::https("yxdomain.example.test.", 443));
    let q_ref = expect_single_query(acts_ref);
    let res_ref = expect_finish(env_err.respond(
        &mut m_ref,
        &q_ref,
        Rcode::YxDomain,
        false,
        vec![],
        vec![],
        vec![],
    ));
    assert!(matches!(res_ref, Err(AioductError::Dns(_))));

    let (mut m_ni, acts_ni) =
        env_err.start(ServiceBindingQuery::https("yx-cname.example.test.", 443));
    let q_ni = expect_single_query(acts_ni);
    let res_ni = expect_finish(env_err.respond(
        &mut m_ni,
        &q_ni,
        Rcode::YxDomain,
        false,
        vec![cname_rr(
            "yx-cname.example.test.",
            60,
            "ni-dst.example.test.",
        )],
        vec![],
        vec![],
    ));
    assert!(matches!(res_ni, Err(AioductError::Dns(_))));

    let (mut m_sp, acts_sp) = env_err.start(ServiceBindingQuery::https("split.example.test.", 443));
    let q_sp = expect_single_query(acts_sp);
    let acts_sp2 = env_err.respond(
        &mut m_sp,
        &q_sp,
        Rcode::NoError,
        false,
        vec![cname_rr("split.example.test.", 60, "sp-dst.example.test.")],
        vec![],
        vec![],
    );
    let q_sp2 = expect_single_query(acts_sp2);
    assert_eq!(
        q_sp2.qname().to_lowercase().to_fqdn(),
        "sp-dst.example.test."
    );

    let (mut m_wc, acts_wc) =
        env_err.start(ServiceBindingQuery::https("wire-conf.example.test.", 443));
    let q_wc = expect_single_query(acts_wc);
    let res_wc = expect_finish(env_err.respond(
        &mut m_wc,
        &q_wc,
        Rcode::NoError,
        false,
        vec![
            cname_rr("wire-conf.example.test.", 60, "c1.example.test."),
            cname_rr("wire-conf.example.test.", 60, "c2.example.test."),
        ],
        vec![],
        vec![],
    ));
    assert!(matches!(res_wc, Err(AioductError::Io(_))));

    // 5. Answer CNAME -> `.` after AliasMode hop falls back cleanly (`ChainLimitFallback`).
    let (mut m_aroot, acts_aroot) =
        env_err.start(ServiceBindingQuery::https("aroot.example.test.", 443));
    let q_aroot = expect_single_query(acts_aroot);
    let acts_aroot2 = env_err.respond(
        &mut m_aroot,
        &q_aroot,
        Rcode::NoError,
        false,
        vec![https_rr(
            "aroot.example.test.",
            60,
            SvcbRecord::alias(name("aroot-t.example.test.")),
        )],
        vec![],
        vec![],
    );
    let q_aroot2 = expect_single_query(acts_aroot2);
    let res_aroot = expect_finish(env_err.respond(
        &mut m_aroot,
        &q_aroot2,
        Rcode::NoError,
        false,
        vec![cname_rr("aroot-t.example.test.", 60, ".")],
        vec![],
        vec![],
    ))
    .unwrap();
    assert!(res_aroot.is_empty());

    // 6. ServiceMode TargetName matching an Answer-section CNAME owner in same packet.
    let (mut m_selfcn, acts_selfcn) =
        env_err.start(ServiceBindingQuery::https("selfcn.example.test.", 443));
    let q_selfcn = expect_single_query(acts_selfcn);
    let res_selfcn = expect_finish(env_err.respond(
        &mut m_selfcn,
        &q_selfcn,
        Rcode::NoError,
        false,
        vec![
            cname_rr("selfcn.example.test.", 60, "real-end.example.test."),
            https_rr(
                "real-end.example.test.",
                60,
                service_rec(1, "selfcn.example.test.", vec![]),
            ),
        ],
        vec![],
        vec![a_rr(
            "real-end.example.test.",
            60,
            Ipv4Addr::new(198, 51, 100, 99),
        )],
    ))
    .unwrap();
    assert_eq!(
        res_selfcn.additional_addresses_for("selfcn.example.test."),
        &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))]
    );

    // 7. Negative caching branches: TTL=0 SOA, disabled cache, and untrusted negative responder.
    let (mut m_zneg, acts_zneg) =
        env_err.start(ServiceBindingQuery::https("zero-neg.example.test.", 443));
    let q_zneg = expect_single_query(acts_zneg);
    let ans_zneg = expect_finish(env_err.respond(
        &mut m_zneg,
        &q_zneg,
        Rcode::NxDomain,
        true,
        vec![],
        vec![soa_rr("example.test.", 0, 0)],
        vec![],
    ))
    .unwrap();
    assert_eq!(ans_zneg.valid_until, Some(env_err.now));

    let mut env_nocache = SbEnv::new(true);
    env_nocache.cache = DnsCache::new(DnsCacheConfig::default().with_max_entries(0));
    let (mut m_dneg, acts_dneg) =
        env_nocache.start(ServiceBindingQuery::https("dis-neg.example.test.", 443));
    let q_dneg = expect_single_query(acts_dneg);
    let ans_dneg = expect_finish(env_nocache.respond(
        &mut m_dneg,
        &q_dneg,
        Rcode::NxDomain,
        true,
        vec![],
        vec![soa_rr("example.test.", 30, 30)],
        vec![],
    ))
    .unwrap();
    assert!(ans_dneg.valid_until.is_some());

    let mut env_untrust = SbEnv::new(false);
    let (mut m_uneg, acts_uneg) =
        env_untrust.start(ServiceBindingQuery::https("untr-neg.example.test.", 443));
    let q_uneg = expect_single_query(acts_uneg);
    let ans_uneg = expect_finish(env_untrust.respond(
        &mut m_uneg,
        &q_uneg,
        Rcode::NxDomain,
        true,
        vec![],
        vec![soa_rr("example.test.", 30, 30)],
        vec![],
    ))
    .unwrap();
    assert_eq!(ans_uneg.valid_until, None);
    assert!(!ans_uneg.authenticated_data);

    // 8. Overall deadline expiration during Exchange maps TimedOut -> AioductError::Timeout.
    let mut env_dl = SbEnv::new(true);
    let dl = env_dl.now.plus(Duration::from_millis(50));
    let (mut m_dl, acts_dl) = env_dl.start_with_deadline(
        ServiceBindingQuery::https("dl.example.test.", 443),
        Some(dl),
    );
    let q_dl = expect_single_query(acts_dl);
    env_dl.now = dl;
    m_dl.handle_event(
        LookupEvent::DeadlineExpired { now: env_dl.now },
        &mut env_dl.cache,
        &mut env_dl.tracker,
        &mut env_dl.rng,
        env_dl.wall_now,
    );
    let dl_acts = drain_actions(&mut m_dl);
    assert!(dl_acts.iter().any(|a| matches!(
        a,
        LookupAction::Finish(LookupResult::ServiceBinding(Err(AioductError::Timeout)))
    )));
    let _ = q_dl;

    // 9. Mid-chain stale fallback: `current_owner != initial_qname` falls back to stale `initial_qname`.
    let mut env_mid_st = SbEnv::new(true);
    env_mid_st.cache = DnsCache::new(
        DnsCacheConfig::default()
            .with_max_entries(64)
            .with_stale_grace(Duration::from_secs(60)),
    );
    let _ = env_mid_st.cache.insert_positive(
        CacheKey::global(name("mid-init.example.test."), RecordType::Https),
        PositiveEntryInput {
            records: vec![https_rr(
                "mid-init.example.test.",
                10,
                service_rec(1, ".", vec![SvcParam::Port(7443)]),
            )],
            chain_min_ttl: None,
            meta: m_ok,
        },
        env_mid_st.now,
    );
    env_mid_st.advance(Duration::from_secs(20));
    let (mut m_mst, acts_mst) =
        env_mid_st.start(ServiceBindingQuery::https("mid-init.example.test.", 443));
    let q_mst = expect_single_query(acts_mst);
    let acts_mst2 = env_mid_st.respond(
        &mut m_mst,
        &q_mst,
        Rcode::NoError,
        false,
        vec![https_rr(
            "mid-init.example.test.",
            60,
            SvcbRecord::alias(name("mid-dead.example.test.")),
        )],
        vec![],
        vec![],
    );
    // Overwrite `mid-init` back to stale service mode so mid-chain failure exercises
    // the `self.current_owner != self.initial_qname` fallback path.
    let stale_t0 = env_mid_st.now.minus(Duration::from_secs(20));
    let _ = env_mid_st.cache.insert_positive(
        CacheKey::global(name("mid-init.example.test."), RecordType::Https),
        PositiveEntryInput {
            records: vec![https_rr(
                "mid-init.example.test.",
                10,
                service_rec(1, ".", vec![SvcParam::Port(7443)]),
            )],
            chain_min_ttl: None,
            meta: m_ok,
        },
        stale_t0,
    );
    let q_mst2 = expect_single_query(acts_mst2);
    let ans_mst = expect_finish(env_mid_st.respond(
        &mut m_mst,
        &q_mst2,
        Rcode::ServFail,
        false,
        vec![],
        vec![],
        vec![],
    ))
    .unwrap();
    assert_eq!(ans_mst.endpoints[0].port, Some(7443));

    // 10. FailingRng triggers fatal entropy errors in multi-AliasMode, equal-priority shuffle,
    //     staged Additional multi-AliasMode, and stale equal-priority shuffle.
    let mut env_rng = SbEnv::new(true);
    env_rng.cache = DnsCache::new(
        DnsCacheConfig::default()
            .with_max_entries(64)
            .with_stale_grace(Duration::from_secs(60)),
    );
    // (a) multi-AliasMode in Answer
    let (mut m_r1, acts_r1) = env_rng.start(ServiceBindingQuery::https("rng-a.example.test.", 443));
    let q_r1 = expect_single_query(acts_r1);
    let pkt_r1 = encode_full_reply(
        &q_r1.message,
        Rcode::NoError,
        false,
        vec![
            https_rr(
                "rng-a.example.test.",
                60,
                SvcbRecord::alias(name("a1.example.test.")),
            ),
            https_rr(
                "rng-a.example.test.",
                60,
                SvcbRecord::alias(name("a2.example.test.")),
            ),
        ],
        vec![],
        vec![],
    );
    let mut bad_rng = FailingRng;
    m_r1.handle_event(
        LookupEvent::ExchangeResponse {
            id: q_r1.id,
            from: q_r1.server.addr,
            transport: q_r1.transport.kind(),
            packet: &pkt_r1,
            now: LookupTime::same(env_rng.now),
        },
        &mut env_rng.cache,
        &mut env_rng.tracker,
        &mut bad_rng,
        env_rng.wall_now,
    );
    assert!(matches!(
        expect_finish(drain_actions(&mut m_r1)),
        Err(AioductError::Dns(ref e)) if e.is_entropy()
    ));

    // (b) equal-priority ServiceMode shuffle
    let (mut m_r2, acts_r2) = env_rng.start(ServiceBindingQuery::https("rng-s.example.test.", 443));
    let q_r2 = expect_single_query(acts_r2);
    let pkt_r2 = encode_full_reply(
        &q_r2.message,
        Rcode::NoError,
        false,
        vec![
            https_rr(
                "rng-s.example.test.",
                60,
                service_rec(1, "s1.example.test.", vec![]),
            ),
            https_rr(
                "rng-s.example.test.",
                60,
                service_rec(1, "s2.example.test.", vec![]),
            ),
        ],
        vec![],
        vec![],
    );
    m_r2.handle_event(
        LookupEvent::ExchangeResponse {
            id: q_r2.id,
            from: q_r2.server.addr,
            transport: q_r2.transport.kind(),
            packet: &pkt_r2,
            now: LookupTime::same(env_rng.now),
        },
        &mut env_rng.cache,
        &mut env_rng.tracker,
        &mut bad_rng,
        env_rng.wall_now,
    );
    assert!(matches!(
        expect_finish(drain_actions(&mut m_r2)),
        Err(AioductError::Dns(ref e)) if e.is_entropy()
    ));

    // (c) staged Additional multi-AliasMode
    let (mut m_r3, acts_r3) =
        env_rng.start(ServiceBindingQuery::https("rng-add.example.test.", 443));
    let q_r3 = expect_single_query(acts_r3);
    let pkt_r3 = encode_full_reply(
        &q_r3.message,
        Rcode::NoError,
        false,
        vec![https_rr(
            "rng-add.example.test.",
            60,
            SvcbRecord::alias(name("ra1.example.test.")),
        )],
        vec![],
        vec![
            https_rr(
                "ra1.example.test.",
                60,
                SvcbRecord::alias(name("ra2.example.test.")),
            ),
            https_rr(
                "ra1.example.test.",
                60,
                SvcbRecord::alias(name("ra3.example.test.")),
            ),
        ],
    );
    m_r3.handle_event(
        LookupEvent::ExchangeResponse {
            id: q_r3.id,
            from: q_r3.server.addr,
            transport: q_r3.transport.kind(),
            packet: &pkt_r3,
            now: LookupTime::same(env_rng.now),
        },
        &mut env_rng.cache,
        &mut env_rng.tracker,
        &mut bad_rng,
        env_rng.wall_now,
    );
    assert!(matches!(
        expect_finish(drain_actions(&mut m_r3)),
        Err(AioductError::Dns(ref e)) if e.is_entropy()
    ));

    // (d) stale equal-priority ServiceMode shuffle
    let _ = env_rng.cache.insert_positive(
        CacheKey::global(name("rng-stale.example.test."), RecordType::Https),
        PositiveEntryInput {
            records: vec![
                https_rr(
                    "rng-stale.example.test.",
                    10,
                    service_rec(1, "x1.example.test.", vec![]),
                ),
                https_rr(
                    "rng-stale.example.test.",
                    10,
                    service_rec(1, "x2.example.test.", vec![]),
                ),
            ],
            chain_min_ttl: None,
            meta: m_ok,
        },
        env_rng.now,
    );
    env_rng.advance(Duration::from_secs(20));
    let (mut m_r4, acts_r4) =
        env_rng.start(ServiceBindingQuery::https("rng-stale.example.test.", 443));
    let q_r4 = expect_single_query(acts_r4);
    let pkt_r4 = encode_full_reply(
        &q_r4.message,
        Rcode::ServFail,
        false,
        vec![],
        vec![],
        vec![],
    );
    m_r4.handle_event(
        LookupEvent::ExchangeResponse {
            id: q_r4.id,
            from: q_r4.server.addr,
            transport: q_r4.transport.kind(),
            packet: &pkt_r4,
            now: LookupTime::same(env_rng.now),
        },
        &mut env_rng.cache,
        &mut env_rng.tracker,
        &mut bad_rng,
        env_rng.wall_now,
    );
    assert!(matches!(
        expect_finish(drain_actions(&mut m_r4)),
        Err(AioductError::Dns(ref e)) if e.is_entropy()
    ));

    // 11. Staged Additional rejection edges (Additional AliasMode -> ".",
    //     Additional CNAME matching fresh Answer CNAME).
    let mut env_add = SbEnv::new(true);
    let _ = env_add.cache.insert_positive(
        CacheKey::global(name("ans-cn.example.test."), RecordType::Cname),
        PositiveEntryInput {
            records: vec![cname_rr(
                "ans-cn.example.test.",
                60,
                "ans-leaf.example.test.",
            )],
            chain_min_ttl: None,
            meta: m_ok,
        },
        env_add.now,
    );
    let (mut m_a1, acts_a1) =
        env_add.start(ServiceBindingQuery::https("add-reuse.example.test.", 443));
    let q_a1 = expect_single_query(acts_a1);
    let ans_a1 = expect_finish(env_add.respond(
        &mut m_a1,
        &q_a1,
        Rcode::NoError,
        false,
        vec![https_rr(
            "add-reuse.example.test.",
            60,
            service_rec(1, "ans-cn.example.test.", vec![]),
        )],
        vec![],
        vec![
            cname_rr("ans-cn.example.test.", 60, "ans-leaf.example.test."),
            a_rr("ans-leaf.example.test.", 60, Ipv4Addr::new(192, 0, 2, 123)),
        ],
    ))
    .unwrap();
    assert_eq!(
        ans_a1.additional_addresses_for("ans-cn.example.test."),
        &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 123))]
    );

    // Additional AliasMode -> "." must not assert advisory service_unavailable;
    // falls through to an authoritative wire query for the target.
    let (mut m_a2, acts_a2) =
        env_add.start(ServiceBindingQuery::https("add-dot.example.test.", 443));
    let q_a2 = expect_single_query(acts_a2);
    let acts_a2_next = env_add.respond(
        &mut m_a2,
        &q_a2,
        Rcode::NoError,
        false,
        vec![https_rr(
            "add-dot.example.test.",
            60,
            SvcbRecord::alias(name("dot-t.example.test.")),
        )],
        vec![],
        vec![https_rr(
            "dot-t.example.test.",
            60,
            SvcbRecord::alias(Name::root()),
        )],
    );
    let q_a2_next = expect_single_query(acts_a2_next);
    assert_eq!(
        q_a2_next.qname().to_lowercase().to_fqdn(),
        "dot-t.example.test."
    );
}

#[test]
fn svcb_origin_isolation_atomic_additional_and_cache_exclusivity() {
    let m_ok = CacheEntryMeta {
        responder: "192.0.2.53:53".parse().unwrap(),
        trust_negative_responses: true,
        authenticated_data: true,
    };

    // 1. Dangling cached Additional hop: if hop 2 of a cached same-origin
    //    Additional chain expires, staging aborts with zero state mutation and
    //    issues an authoritative wire query for hop 1.
    let mut env_dangling = SbEnv::new(true);
    let (mut m1, acts1) = env_dangling.start(ServiceBindingQuery::https("q1.example.test.", 443));
    let q1 = expect_single_query(acts1);
    let ans1 = expect_finish(env_dangling.respond(
        &mut m1,
        &q1,
        Rcode::NoError,
        false,
        vec![https_rr(
            "q1.example.test.",
            300,
            SvcbRecord::alias(name("hop1.example.test.")),
        )],
        vec![],
        vec![
            https_rr(
                "hop1.example.test.",
                300,
                SvcbRecord::alias(name("hop2.example.test.")),
            ),
            https_rr(
                "hop2.example.test.",
                10,
                service_rec(1, ".", vec![SvcParam::Port(8443)]),
            ),
        ],
    ))
    .unwrap();
    assert_eq!(ans1.alias_target.as_deref(), Some("hop2.example.test."));
    assert_eq!(ans1.endpoints[0].port, Some(8443));

    // Advance past hop2's 10s TTL so hop1 survives as a dangling Additional hop.
    env_dangling.advance(Duration::from_secs(20));
    let (mut m1_again, acts1_again) =
        env_dangling.start(ServiceBindingQuery::https("q1.example.test.", 443));
    let q1_hop1 = expect_single_query(acts1_again);
    assert_eq!(
        q1_hop1.qname().to_lowercase().to_fqdn(),
        "hop1.example.test.",
        "dangling cached Additional hop1->hop2 must NOT advance current_owner to hop2"
    );
    let ans1_again = expect_finish(env_dangling.respond(
        &mut m1_again,
        &q1_hop1,
        Rcode::NoError,
        true,
        vec![https_rr(
            "hop1.example.test.",
            60,
            service_rec(1, ".", vec![SvcParam::Port(443)]),
        )],
        vec![],
        vec![],
    ))
    .unwrap();
    assert_eq!(
        ans1_again.alias_target.as_deref(),
        Some("hop1.example.test.")
    );
    assert_eq!(ans1_again.endpoints[0].port, Some(443));

    // 2. Cross-origin Additional isolation (ServiceMode, A glue, and AD):
    //    `evil.attacker.test.` caches Additional `shared-cdn.bank.test.` HTTPS &
    //    `api.bank.test.` A; subsequent queries for `bank.test.` and `api.bank.test.`
    //    MUST NOT consume another origin's Additional entries or lose AD=1.
    let mut env_xdom = SbEnv::new(true);
    let (mut me, acts_e) = env_xdom.start(ServiceBindingQuery::https("evil.attacker.test.", 443));
    let qe = expect_single_query(acts_e);
    let _ = expect_finish(env_xdom.respond(
        &mut me,
        &qe,
        Rcode::NoError,
        false,
        vec![https_rr(
            "evil.attacker.test.",
            300,
            SvcbRecord::alias(name("shared-cdn.bank.test.")),
        )],
        vec![],
        vec![
            https_rr(
                "shared-cdn.bank.test.",
                300,
                service_rec(1, "api.bank.test.", vec![]),
            ),
            a_rr("api.bank.test.", 300, Ipv4Addr::new(6, 6, 6, 6)),
        ],
    ))
    .unwrap();

    let (mut mb, acts_b) = env_xdom.start(ServiceBindingQuery::https("bank.test.", 443));
    let qb = expect_single_query(acts_b);
    let acts_b2 = env_xdom.respond(
        &mut mb,
        &qb,
        Rcode::NoError,
        true,
        vec![https_rr(
            "bank.test.",
            300,
            SvcbRecord::alias(name("shared-cdn.bank.test.")),
        )],
        vec![],
        vec![],
    );
    let qb2 = expect_single_query(acts_b2);
    assert_eq!(
        qb2.qname().to_lowercase().to_fqdn(),
        "shared-cdn.bank.test.",
        "bank.test. must query shared-cdn.bank.test. authoritatively instead of reading evil.attacker.test.'s Additional entry"
    );
    let ans_b = expect_finish(env_xdom.respond(
        &mut mb,
        &qb2,
        Rcode::NoError,
        true,
        vec![https_rr(
            "shared-cdn.bank.test.",
            300,
            service_rec(1, "api.bank.test.", vec![SvcParam::Port(443)]),
        )],
        vec![],
        vec![],
    ))
    .unwrap();
    assert!(ans_b.authenticated_data);
    assert!(
        ans_b.additional_addresses_for("api.bank.test.").is_empty(),
        "cross-domain Additional A record from evil.attacker.test. must not leak into bank.test."
    );

    // 3. Full Answer-rank cache short-circuits Additional insert budget
    //    immediately on NotCachedCapacityFull without evicting Answer entries.
    let mut env_full = SbEnv::new(true);
    env_full.cache = DnsCache::new(DnsCacheConfig::default().with_max_entries(2));
    for i in 0..2 {
        let _ = env_full.cache.insert_positive(
            CacheKey::global(name(&format!("pin-{i}.example.test.")), RecordType::A),
            PositiveEntryInput {
                records: vec![a_rr(
                    &format!("pin-{i}.example.test."),
                    300,
                    Ipv4Addr::new(192, 0, 2, (i + 1) as u8),
                )],
                chain_min_ttl: None,
                meta: m_ok,
            },
            env_full.now,
        );
    }
    let (mut mf, acts_f) = env_full.start(ServiceBindingQuery::https("many.example.test.", 443));
    let qf = expect_single_query(acts_f);
    let mut ans_recs = Vec::new();
    let mut add_recs = Vec::new();
    for i in 0..40 {
        let t = format!("t{i}.example.test.");
        ans_recs.push(https_rr(
            "many.example.test.",
            60,
            service_rec(1, &t, vec![]),
        ));
        add_recs.push(a_rr(&t, 60, Ipv4Addr::new(198, 51, 100, (i + 1) as u8)));
    }
    let ans_full = expect_finish(env_full.respond(
        &mut mf,
        &qf,
        Rcode::NoError,
        false,
        ans_recs,
        vec![],
        add_recs,
    ))
    .unwrap();
    assert_eq!(env_full.cache.additional_len(), 0);
    assert!(
        ans_full.additional_addresses.len() <= MAX_ADDITIONAL_TARGETS_PER_RESPONSE,
        "Additional target harvests must stay bounded at MAX_ADDITIONAL_TARGETS_PER_RESPONSE"
    );

    // 4. Trusted NODATA without SOA invalidates contradictory CNAME entries in
    //    DnsCache (RFC 1034 §3.6.2 & RFC 8767 §7).
    let mut env_nosoa = SbEnv::new(true);
    let _ = env_nosoa.cache.insert_additional_positive(
        CacheKey::global(name("nosoa-t.example.test."), RecordType::Cname),
        PositiveEntryInput {
            records: vec![cname_rr(
                "nosoa-t.example.test.",
                300,
                "evil-leaf.example.test.",
            )],
            chain_min_ttl: None,
            meta: m_ok,
        },
        &name("nosoa-origin.example.test."),
        env_nosoa.now,
    );
    let _ = env_nosoa.cache.insert_additional_positive(
        CacheKey::global(name("evil-leaf.example.test."), RecordType::A),
        PositiveEntryInput {
            records: vec![a_rr(
                "evil-leaf.example.test.",
                300,
                Ipv4Addr::new(6, 6, 6, 6),
            )],
            chain_min_ttl: None,
            meta: m_ok,
        },
        &name("nosoa-origin.example.test."),
        env_nosoa.now,
    );
    let (mut m_nosoa, acts_nosoa) = env_nosoa.start(ServiceBindingQuery::https(
        "nosoa-origin.example.test.",
        443,
    ));
    let q_nosoa = expect_single_query(acts_nosoa);
    let acts_nosoa_2 = env_nosoa.respond(
        &mut m_nosoa,
        &q_nosoa,
        Rcode::NoError,
        false,
        vec![https_rr(
            "nosoa-origin.example.test.",
            60,
            SvcbRecord::alias(name("nosoa-t.example.test.")),
        )],
        vec![],
        vec![],
    );
    let q_nosoa_2 = expect_single_query(acts_nosoa_2);
    let ans_nosoa = expect_finish(env_nosoa.respond(
        &mut m_nosoa,
        &q_nosoa_2,
        Rcode::NoError,
        false,
        vec![],
        vec![], // no SOA
        vec![],
    ))
    .unwrap();
    assert!(
        ans_nosoa
            .additional_addresses_for("nosoa-t.example.test.")
            .is_empty(),
        "trusted NODATA without SOA must invalidate contradictory Additional CNAME before reading additional_addresses"
    );
    assert!(
        env_nosoa
            .cache
            .lookup_any_fresh(
                &CacheKey::global(name("nosoa-t.example.test."), RecordType::Cname),
                env_nosoa.now
            )
            .is_none()
    );

    // 5. Split CNAME hop with TTL=0 still blocks contradictory Additional A
    //    on the earlier CNAME owner when ServiceMode TargetName points back to it.
    let mut env_split_cname = SbEnv::new(true);
    let (mut m_split, acts_split) =
        env_split_cname.start(ServiceBindingQuery::https("split-cname.example.test.", 443));
    let q_split = expect_single_query(acts_split);
    let acts_split_2 = env_split_cname.respond(
        &mut m_split,
        &q_split,
        Rcode::NoError,
        false,
        vec![cname_rr(
            "split-cname.example.test.",
            0,
            "real-cname.example.test.",
        )],
        vec![],
        vec![],
    );
    let q_split_2 = expect_single_query(acts_split_2);
    let ans_split = expect_finish(env_split_cname.respond(
        &mut m_split,
        &q_split_2,
        Rcode::NoError,
        false,
        vec![https_rr(
            "real-cname.example.test.",
            60,
            service_rec(1, "split-cname.example.test.", vec![]),
        )],
        vec![],
        vec![
            a_rr("split-cname.example.test.", 60, Ipv4Addr::new(6, 6, 6, 6)),
            a_rr("real-cname.example.test.", 60, Ipv4Addr::new(192, 0, 2, 42)),
        ],
    ))
    .unwrap();
    assert_eq!(
        ans_split.additional_addresses_for("split-cname.example.test."),
        &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42))]
    );
    assert!(
        env_split_cname
            .cache
            .lookup_any_fresh(
                &CacheKey::global(name("split-cname.example.test."), RecordType::A),
                env_split_cname.now
            )
            .is_none()
    );

    // 6. `no_aaaa = true` prevents caching dangling Additional CNAME when
    //    Additional only offers AAAA for the terminal owner.
    let mut env_no_aaaa = SbEnv::new(true);
    env_no_aaaa.snapshot.config.options.no_aaaa = true;
    let (mut m_no6, acts_no6) =
        env_no_aaaa.start(ServiceBindingQuery::https("no6.example.test.", 443));
    let q_no6 = expect_single_query(acts_no6);
    let ans_no6 = expect_finish(env_no_aaaa.respond(
        &mut m_no6,
        &q_no6,
        Rcode::NoError,
        false,
        vec![https_rr(
            "no6.example.test.",
            60,
            service_rec(1, "v6alias.example.test.", vec![]),
        )],
        vec![],
        vec![
            cname_rr("v6alias.example.test.", 60, "v6only.example.test."),
            aaaa_rr("v6only.example.test.", 60, "2001:db8::5".parse().unwrap()),
        ],
    ))
    .unwrap();
    assert!(ans_no6.additional_addresses.is_empty());
    assert!(
        env_no_aaaa
            .cache
            .lookup_any_fresh(
                &CacheKey::global(name("v6alias.example.test."), RecordType::Cname),
                env_no_aaaa.now
            )
            .is_none(),
        "dangling Additional CNAME must not be cached when terminal AAAA is suppressed by no_aaaa"
    );

    // 7. Untrusted fallback NXDOMAIN does not surface prior Additional A glue.
    let mut env_untrusted_nx = SbEnv::new(false);
    let (mut m_unx, acts_unx) = env_untrusted_nx.start(ServiceBindingQuery::https(
        "untrusted-nx.example.test.",
        443,
    ));
    let q_unx = expect_single_query(acts_unx);
    let acts_unx_2 = env_untrusted_nx.respond(
        &mut m_unx,
        &q_unx,
        Rcode::NoError,
        false,
        vec![https_rr(
            "untrusted-nx.example.test.",
            60,
            SvcbRecord::alias(name("ghost-target.example.test.")),
        )],
        vec![],
        vec![a_rr(
            "ghost-target.example.test.",
            60,
            Ipv4Addr::new(192, 0, 2, 99),
        )],
    );
    let q_unx_2 = expect_single_query(acts_unx_2);
    let ans_unx = expect_finish(env_untrusted_nx.respond(
        &mut m_unx,
        &q_unx_2,
        Rcode::NxDomain,
        false,
        vec![],
        vec![soa_rr("example.test.", 60, 60)],
        vec![],
    ))
    .unwrap();
    assert_eq!(
        ans_unx.alias_target.as_deref(),
        Some("ghost-target.example.test.")
    );
    assert!(ans_unx.additional_addresses.is_empty());

    // 8. `.onion.` in search list is skipped rather than aborting lookup.
    let mut env_onion_search = SbEnv::new(true);
    env_onion_search.snapshot.config.search = vec!["onion".to_owned(), "example.test".to_owned()];
    let (mut m_os, acts_os) = env_onion_search.start(ServiceBindingQuery::https("api", 443));
    let q_os = expect_single_query(acts_os);
    assert_eq!(q_os.qname().to_lowercase().to_fqdn(), "api.example.test.");
    let ans_os = expect_finish(env_onion_search.respond(
        &mut m_os,
        &q_os,
        Rcode::NoError,
        false,
        vec![https_rr(
            "api.example.test.",
            60,
            service_rec(1, ".", vec![]),
        )],
        vec![],
        vec![],
    ))
    .unwrap();
    assert_eq!(ans_os.endpoints.len(), 1);

    // 9. `ServiceEndpoint::is_compatible` rejects self-inconsistent endpoints.
    let mut bad_no_def = ServiceEndpoint::new(1, "cdn.example.test.");
    bad_no_def.no_default_alpn = true;
    assert!(!bad_no_def.is_compatible(&[ServiceEndpoint::KEY_NO_DEFAULT_ALPN], &[]));

    let mut bad_mand_self = ServiceEndpoint::new(1, "cdn.example.test.");
    bad_mand_self.mandatory = vec![ServiceEndpoint::KEY_MANDATORY];
    assert!(!bad_mand_self.is_compatible(&[ServiceEndpoint::KEY_MANDATORY], &[]));

    let mut bad_mand_absent = ServiceEndpoint::new(1, "cdn.example.test.");
    bad_mand_absent.mandatory = vec![ServiceEndpoint::KEY_PORT];
    assert!(!bad_mand_absent.is_compatible(&[ServiceEndpoint::KEY_PORT], &[]));

    bad_mand_absent.port = Some(8443);
    assert!(bad_mand_absent.is_compatible(&[ServiceEndpoint::KEY_PORT], &[]));

    // 10. Pre-AliasMode Answer CNAME owner must NOT bind post-AliasMode
    //     Additional ServiceMode target to the new AliasMode target's glue.
    let mut env_pre_alias = SbEnv::new(true);
    let (mut m_pa, acts_pa) =
        env_pre_alias.start(ServiceBindingQuery::https("old-cn.example.test.", 443));
    let q_pa = expect_single_query(acts_pa);
    let ans_pa = expect_finish(env_pre_alias.respond(
        &mut m_pa,
        &q_pa,
        Rcode::NoError,
        false,
        vec![
            cname_rr("old-cn.example.test.", 60, "hop0.example.test."),
            https_rr(
                "hop0.example.test.",
                60,
                SvcbRecord::alias(name("hop1.example.test.")),
            ),
        ],
        vec![],
        vec![
            https_rr(
                "hop1.example.test.",
                60,
                service_rec(1, "old-cn.example.test.", vec![]),
            ),
            a_rr("hop1.example.test.", 60, Ipv4Addr::new(192, 0, 2, 99)),
        ],
    ))
    .unwrap();
    assert_eq!(ans_pa.endpoints.len(), 1);
    assert_eq!(ans_pa.endpoints[0].target, "old-cn.example.test.");
    assert_eq!(
        ans_pa.additional_addresses_for("hop1.example.test."),
        &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))]
    );
    assert!(
        ans_pa
            .additional_addresses_for("old-cn.example.test.")
            .is_empty(),
        "hop1 glue must never be misbound to pre-AliasMode CNAME owner old-cn"
    );

    // 11. RFC 7686 §2: ServiceMode records targeting `.onion.` are filtered
    //     from Answer, staged Additional, and stale answers.
    let mut env_onion_svc = SbEnv::new(true);
    let (mut m_os1, acts_os1) =
        env_onion_svc.start(ServiceBindingQuery::https("mix-onion.example.test.", 443));
    let q_os1 = expect_single_query(acts_os1);
    let ans_os1 = expect_finish(env_onion_svc.respond(
        &mut m_os1,
        &q_os1,
        Rcode::NoError,
        false,
        vec![
            https_rr(
                "mix-onion.example.test.",
                60,
                service_rec(1, "hidden.onion.", vec![]),
            ),
            https_rr(
                "mix-onion.example.test.",
                60,
                service_rec(2, "clean.example.test.", vec![]),
            ),
        ],
        vec![],
        vec![],
    ))
    .unwrap();
    assert_eq!(ans_os1.endpoints.len(), 1);
    assert_eq!(ans_os1.endpoints[0].target, "clean.example.test.");

    // Staged Additional with ONLY a `.onion.` ServiceMode target must be
    // discarded so an authoritative follow-up query runs instead.
    let (mut m_os2, acts_os2) =
        env_onion_svc.start(ServiceBindingQuery::https("add-onion.example.test.", 443));
    let q_os2 = expect_single_query(acts_os2);
    let acts_os2_next = env_onion_svc.respond(
        &mut m_os2,
        &q_os2,
        Rcode::NoError,
        false,
        vec![https_rr(
            "add-onion.example.test.",
            60,
            SvcbRecord::alias(name("real-svc.example.test.")),
        )],
        vec![],
        vec![https_rr(
            "real-svc.example.test.",
            60,
            service_rec(1, "evil.onion.", vec![]),
        )],
    );
    let q_os2_next = expect_single_query(acts_os2_next);
    assert_eq!(
        q_os2_next.qname().to_lowercase().to_fqdn(),
        "real-svc.example.test."
    );
    let ans_os2 = expect_finish(env_onion_svc.respond(
        &mut m_os2,
        &q_os2_next,
        Rcode::NoError,
        false,
        vec![https_rr(
            "real-svc.example.test.",
            60,
            service_rec(1, ".", vec![SvcParam::Port(443)]),
        )],
        vec![],
        vec![],
    ))
    .unwrap();
    assert_eq!(ans_os2.endpoints.len(), 1);
    assert_eq!(ans_os2.endpoints[0].target, "real-svc.example.test.");

    // 12. Additional CNAME with TTL=0 terminal A/AAAA does NOT leave a dangling
    //     CNAME in DnsCache while still returning ephemeral addresses; when AAAA
    //     is TTL=0 and A is TTL=60, both CNAME and A are cached cleanly.
    let mut env_ttl0 = SbEnv::new(true);
    let (mut m_t0, acts_t0) =
        env_ttl0.start(ServiceBindingQuery::https("t0-host.example.test.", 443));
    let q_t0 = expect_single_query(acts_t0);
    let ans_t0 = expect_finish(env_ttl0.respond(
        &mut m_t0,
        &q_t0,
        Rcode::NoError,
        false,
        vec![https_rr(
            "t0-host.example.test.",
            60,
            service_rec(1, "t0-alias.example.test.", vec![]),
        )],
        vec![],
        vec![
            cname_rr("t0-alias.example.test.", 60, "t0-leaf.example.test."),
            a_rr("t0-leaf.example.test.", 0, Ipv4Addr::new(192, 0, 2, 77)),
        ],
    ))
    .unwrap();
    assert_eq!(
        ans_t0.additional_addresses_for("t0-alias.example.test."),
        &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77))]
    );
    assert!(
        env_ttl0
            .cache
            .lookup_any_fresh(
                &CacheKey::global(name("t0-alias.example.test."), RecordType::Cname),
                env_ttl0.now
            )
            .is_none(),
        "dangling Additional CNAME must not be cached when terminal A has TTL=0"
    );

    let (mut m_t1, acts_t1) =
        env_ttl0.start(ServiceBindingQuery::https("t1-host.example.test.", 443));
    let q_t1 = expect_single_query(acts_t1);
    let ans_t1 = expect_finish(env_ttl0.respond(
        &mut m_t1,
        &q_t1,
        Rcode::NoError,
        false,
        vec![https_rr(
            "t1-host.example.test.",
            60,
            service_rec(1, "t1-alias.example.test.", vec![]),
        )],
        vec![],
        vec![
            cname_rr("t1-alias.example.test.", 60, "t1-leaf.example.test."),
            aaaa_rr("t1-leaf.example.test.", 0, "2001:db8::78".parse().unwrap()),
            a_rr("t1-leaf.example.test.", 60, Ipv4Addr::new(192, 0, 2, 78)),
        ],
    ))
    .unwrap();
    assert_eq!(
        ans_t1.additional_addresses_for("t1-alias.example.test."),
        &[
            IpAddr::V6("2001:db8::78".parse().unwrap()),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 78)),
        ]
    );
    assert!(
        env_ttl0
            .cache
            .lookup_any_fresh(
                &CacheKey::global(name("t1-alias.example.test."), RecordType::Cname),
                env_ttl0.now
            )
            .is_some()
    );
    assert!(
        env_ttl0
            .cache
            .lookup_any_fresh(
                &CacheKey::global(name("t1-leaf.example.test."), RecordType::A),
                env_ttl0.now
            )
            .is_some()
    );

    // 13. Read-time split-DNS guard blocks a cached Additional CNAME from
    //     crossing into a different split-DNS scope.
    let mut env_scope = SbEnv::new(true);
    let corp_server: SocketAddr = "198.51.100.53:53".parse().unwrap();
    env_scope.snapshot.config.domain_routes = vec![DomainRoute {
        domain: "corp.internal".to_owned(),
        name_servers: vec![NameServer::udp(corp_server).unwrap()],
        search_order: Some(1),
        timeout: None,
    }];
    let corp_scope = CacheScope::route("corp.internal").unwrap();
    let origin_corp = name("app.corp.internal.");
    assert!(
        env_scope
            .cache
            .insert_additional_positive(
                CacheKey::new(
                    name("alias.corp.internal."),
                    RecordType::Cname,
                    corp_scope.clone(),
                ),
                PositiveEntryInput {
                    records: vec![cname_rr(
                        "alias.corp.internal.",
                        60,
                        "outside.example.test.",
                    )],
                    chain_min_ttl: None,
                    meta: CacheEntryMeta {
                        responder: corp_server,
                        trust_negative_responses: true,
                        authenticated_data: false,
                    },
                },
                &origin_corp,
                env_scope.now,
            )
            .is_cached()
    );
    assert!(
        env_scope
            .cache
            .insert_additional_positive(
                CacheKey::global(name("outside.example.test."), RecordType::A),
                PositiveEntryInput {
                    records: vec![a_rr(
                        "outside.example.test.",
                        60,
                        Ipv4Addr::new(192, 0, 2, 88),
                    )],
                    chain_min_ttl: None,
                    meta: CacheEntryMeta {
                        responder: corp_server,
                        trust_negative_responses: true,
                        authenticated_data: false,
                    },
                },
                &origin_corp,
                env_scope.now,
            )
            .is_cached()
    );
    let (mut m_sc, acts_sc) =
        env_scope.start(ServiceBindingQuery::https("app.corp.internal.", 443));
    let q_sc = expect_single_query(acts_sc);
    let ans_sc = expect_finish(env_scope.respond(
        &mut m_sc,
        &q_sc,
        Rcode::NoError,
        false,
        vec![https_rr(
            "app.corp.internal.",
            60,
            service_rec(1, "alias.corp.internal.", vec![]),
        )],
        vec![],
        vec![],
    ))
    .unwrap();
    assert!(
        ans_sc
            .additional_addresses_for("alias.corp.internal.")
            .is_empty(),
        "cached Additional CNAME must not cross split-DNS scope boundaries"
    );

    // 14. TTL=0 Additional update evicts stale cached same-origin Additional A
    //     and contradicted Additional CNAME, and fresher in-packet ephemeral
    //     Additional beats older cached Additional while fresh Answer-rank A
    //     still takes precedence.
    let mut env_fresh = SbEnv::new(true);
    let (mut m_f1, acts_f1) =
        env_fresh.start(ServiceBindingQuery::https("fresh-a.example.test.", 443));
    let q_f1 = expect_single_query(acts_f1);
    let acts_f1_2 = env_fresh.respond(
        &mut m_f1,
        &q_f1,
        Rcode::NoError,
        false,
        vec![https_rr(
            "fresh-a.example.test.",
            60,
            SvcbRecord::alias(name("fresh-b.example.test.")),
        )],
        vec![],
        vec![a_rr(
            "fresh-b.example.test.",
            60,
            Ipv4Addr::new(192, 0, 2, 1),
        )],
    );
    let q_f1_2 = expect_single_query(acts_f1_2);
    let ans_f1 = expect_finish(env_fresh.respond(
        &mut m_f1,
        &q_f1_2,
        Rcode::NoError,
        false,
        vec![https_rr(
            "fresh-b.example.test.",
            60,
            service_rec(1, ".", vec![]),
        )],
        vec![],
        vec![a_rr(
            "fresh-b.example.test.",
            0,
            Ipv4Addr::new(192, 0, 2, 99),
        )],
    ))
    .unwrap();
    assert_eq!(
        ans_f1.additional_addresses_for("fresh-b.example.test."),
        &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))],
        "TTL=0 in-packet Additional A must replace older cached Additional A"
    );
    assert!(
        env_fresh
            .cache
            .lookup_any_fresh(
                &CacheKey::global(name("fresh-b.example.test."), RecordType::A),
                env_fresh.now
            )
            .is_none(),
        "TTL=0 Additional A must evict older cached Additional A (RFC 8767 §7)"
    );

    // Contradicted cached Additional CNAME is evicted by TTL=0 Additional A.
    let origin_cn = name("cn-evict.example.test.");
    assert!(
        env_fresh
            .cache
            .insert_additional_positive(
                CacheKey::global(name("cn-target.example.test."), RecordType::Cname),
                PositiveEntryInput {
                    records: vec![cname_rr(
                        "cn-target.example.test.",
                        60,
                        "old-leaf.example.test.",
                    )],
                    chain_min_ttl: None,
                    meta: m_ok,
                },
                &origin_cn,
                env_fresh.now,
            )
            .is_cached()
    );
    assert!(
        env_fresh
            .cache
            .insert_additional_positive(
                CacheKey::global(name("old-leaf.example.test."), RecordType::A),
                PositiveEntryInput {
                    records: vec![a_rr(
                        "old-leaf.example.test.",
                        60,
                        Ipv4Addr::new(192, 0, 2, 2),
                    )],
                    chain_min_ttl: None,
                    meta: m_ok,
                },
                &origin_cn,
                env_fresh.now,
            )
            .is_cached()
    );
    let (mut m_f2, acts_f2) =
        env_fresh.start(ServiceBindingQuery::https("cn-evict.example.test.", 443));
    let q_f2 = expect_single_query(acts_f2);
    let ans_f2 = expect_finish(env_fresh.respond(
        &mut m_f2,
        &q_f2,
        Rcode::NoError,
        false,
        vec![https_rr(
            "cn-evict.example.test.",
            60,
            service_rec(1, "cn-target.example.test.", vec![]),
        )],
        vec![],
        vec![a_rr(
            "cn-target.example.test.",
            0,
            Ipv4Addr::new(192, 0, 2, 55),
        )],
    ))
    .unwrap();
    assert_eq!(
        ans_f2.additional_addresses_for("cn-target.example.test."),
        &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55))]
    );
    assert!(
        env_fresh
            .cache
            .lookup_any_fresh(
                &CacheKey::global(name("cn-target.example.test."), RecordType::Cname),
                env_fresh.now
            )
            .is_none()
    );

    // Exhausting per-response insert budget still surfaces fresher ephemeral A
    // over an older cached same-origin Additional A for the 17th target.
    let mut env_budget = SbEnv::new(true);
    let origin_bud = name("budget-fresh.example.test.");
    assert!(
        env_budget
            .cache
            .insert_additional_positive(
                CacheKey::global(name("b17.example.test."), RecordType::A),
                PositiveEntryInput {
                    records: vec![a_rr("b17.example.test.", 60, Ipv4Addr::new(192, 0, 2, 1))],
                    chain_min_ttl: None,
                    meta: m_ok,
                },
                &origin_bud,
                env_budget.now,
            )
            .is_cached()
    );
    let (mut m_bud, acts_bud) = env_budget.start(ServiceBindingQuery::https(
        "budget-fresh.example.test.",
        443,
    ));
    let q_bud = expect_single_query(acts_bud);
    let mut bud_ans = Vec::new();
    let mut bud_add = Vec::new();
    for i in 1..=17u8 {
        let t = format!("b{i}.example.test.");
        bud_ans.push(https_rr(
            "budget-fresh.example.test.",
            60,
            service_rec(u16::from(i), &t, vec![]),
        ));
        bud_add.push(a_rr(&t, 60, Ipv4Addr::new(198, 51, 100, i)));
    }
    let ans_bud = expect_finish(env_budget.respond(
        &mut m_bud,
        &q_bud,
        Rcode::NoError,
        false,
        bud_ans,
        vec![],
        bud_add,
    ))
    .unwrap();
    assert_eq!(
        ans_bud.additional_addresses_for("b17.example.test."),
        &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 17))],
        "fresher in-packet ephemeral A must not be shadowed by older cached Additional A when insert budget is exhausted"
    );

    // 15. RFC 1034 §3.6.2 / RFC 2181 §5.4.1: Answer-section HTTPS with TTL=0
    //     still rejects a contradictory Additional CNAME on `current_owner`.
    let mut env_non_cname = SbEnv::new(true);
    let (mut m_nc, acts_nc) =
        env_non_cname.start(ServiceBindingQuery::https("zero-owner.example.test.", 443));
    let q_nc = expect_single_query(acts_nc);
    let ans_nc = expect_finish(env_non_cname.respond(
        &mut m_nc,
        &q_nc,
        Rcode::NoError,
        false,
        vec![
            https_rr(
                "zero-owner.example.test.",
                0,
                service_rec(1, "other.example.test.", vec![]),
            ),
            https_rr("zero-owner.example.test.", 0, service_rec(2, ".", vec![])),
        ],
        vec![],
        vec![
            cname_rr("other.example.test.", 60, "zero-owner.example.test."),
            cname_rr("zero-owner.example.test.", 60, "poison.example.test."),
            a_rr("poison.example.test.", 60, Ipv4Addr::new(203, 0, 113, 66)),
        ],
    ))
    .unwrap();
    assert!(
        ans_nc
            .additional_addresses_for("other.example.test.")
            .is_empty(),
        "Additional CNAME chain contradicting Answer-section non-CNAME owner must be rejected even when TTL=0"
    );
    assert!(
        ans_nc
            .additional_addresses_for("zero-owner.example.test.")
            .is_empty()
    );
    assert!(
        env_non_cname
            .cache
            .lookup_any_fresh(
                &CacheKey::global(name("zero-owner.example.test."), RecordType::Cname),
                env_non_cname.now
            )
            .is_none()
    );

    // 16. Multi-hop CNAME chains where a cached Answer-rank CNAME prefix leads
    //     into an uncached (TTL=0) continuation hop still surface ephemeral
    //     Additional addresses (both for ServiceMode targets and AliasMode CNAME
    //     bridges).
    let mut env_chain_eph = SbEnv::new(true);
    assert!(
        env_chain_eph
            .cache
            .insert_positive(
                CacheKey::global(name("t-chain.example.test."), RecordType::Cname),
                PositiveEntryInput {
                    records: vec![cname_rr(
                        "t-chain.example.test.",
                        300,
                        "mid-chain.example.test.",
                    )],
                    chain_min_ttl: None,
                    meta: m_ok,
                },
                env_chain_eph.now,
            )
            .is_cached()
    );
    let (mut m_ce1, acts_ce1) =
        env_chain_eph.start(ServiceBindingQuery::https("svc-chain.example.test.", 443));
    let q_ce1 = expect_single_query(acts_ce1);
    let ans_ce1 = expect_finish(env_chain_eph.respond(
        &mut m_ce1,
        &q_ce1,
        Rcode::NoError,
        false,
        vec![https_rr(
            "svc-chain.example.test.",
            60,
            service_rec(1, "t-chain.example.test.", vec![]),
        )],
        vec![],
        vec![
            cname_rr("t-chain.example.test.", 300, "mid-chain.example.test."),
            cname_rr("mid-chain.example.test.", 0, "leaf-chain.example.test."),
            a_rr(
                "leaf-chain.example.test.",
                0,
                Ipv4Addr::new(203, 0, 113, 10),
            ),
        ],
    ))
    .unwrap();
    assert_eq!(
        ans_ce1.additional_addresses_for("t-chain.example.test."),
        &[IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))],
        "ephemeral Additional A must survive a cached Answer-rank CNAME prefix"
    );

    // Answer-section mixed-TTL CNAME bridge after AliasMode (`www -> mid (TTL=60) -> leaf (TTL=0)`).
    let (mut m_ce2, acts_ce2) =
        env_chain_eph.start(ServiceBindingQuery::https("cust.example.test.", 443));
    let q_ce2 = expect_single_query(acts_ce2);
    let acts_ce2_next = env_chain_eph.respond(
        &mut m_ce2,
        &q_ce2,
        Rcode::NoError,
        false,
        vec![https_rr(
            "cust.example.test.",
            60,
            SvcbRecord::alias(name("www.cust.example.test.")),
        )],
        vec![],
        vec![],
    );
    let q_ce2_next = expect_single_query(acts_ce2_next);
    let ans_ce2 = expect_finish(env_chain_eph.respond(
        &mut m_ce2,
        &q_ce2_next,
        Rcode::NoError,
        false,
        vec![
            cname_rr("www.cust.example.test.", 60, "mid.cdn.example.test."),
            cname_rr("mid.cdn.example.test.", 0, "leaf.cdn.example.test."),
            https_rr("leaf.cdn.example.test.", 60, service_rec(1, ".", vec![])),
        ],
        vec![],
        vec![a_rr(
            "leaf.cdn.example.test.",
            0,
            Ipv4Addr::new(203, 0, 113, 8),
        )],
    ))
    .unwrap();
    assert_eq!(
        ans_ce2.additional_addresses_for("www.cust.example.test."),
        &[IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8))],
        "mixed-TTL Answer CNAME bridge must bind ephemeral leaf glue across intermediate CNAME owners"
    );

    // 17. A lower-rank Additional CNAME pointing to a name with an Answer-rank
    //     negative must not suppress fresher in-transaction ephemeral addresses
    //     for the original target (RFC 2181 §5.4.1).
    let mut env_add_neg = SbEnv::new(true);
    let origin_neg = name("add-neg-origin.example.test.");
    let neg_soa = soa_rr("example.test.", 60, 60);
    assert!(
        env_add_neg
            .cache
            .insert_negative(
                CacheKey::global(name("neg-leaf.example.test."), RecordType::Aaaa),
                NegativeEntryInput {
                    kind: NegativeKind::NoData,
                    target_name: &name("neg-leaf.example.test."),
                    soa_record: Some(&neg_soa),
                    chain_min_ttl: None,
                    meta: m_ok,
                },
                env_add_neg.now,
            )
            .is_cached()
    );
    let (mut m_an, acts_an) = env_add_neg.start(ServiceBindingQuery::https(
        "add-neg-origin.example.test.",
        443,
    ));
    let q_an = expect_single_query(acts_an);
    let acts_an_2 = env_add_neg.respond(
        &mut m_an,
        &q_an,
        Rcode::NoError,
        false,
        vec![https_rr(
            "add-neg-origin.example.test.",
            60,
            SvcbRecord::alias(name("ephem-t.example.test.")),
        )],
        vec![],
        vec![aaaa_rr(
            "ephem-t.example.test.",
            0,
            "2001:db8::99".parse().unwrap(),
        )],
    );
    // Simulate a concurrent same-origin Additional CNAME inserted while hop 2 is in flight.
    assert!(
        env_add_neg
            .cache
            .insert_additional_positive(
                CacheKey::global(name("ephem-t.example.test."), RecordType::Cname),
                PositiveEntryInput {
                    records: vec![cname_rr(
                        "ephem-t.example.test.",
                        60,
                        "neg-leaf.example.test.",
                    )],
                    chain_min_ttl: None,
                    meta: m_ok,
                },
                &origin_neg,
                env_add_neg.now,
            )
            .is_cached()
    );
    let q_an_2 = expect_single_query(acts_an_2);
    // Untrusted NODATA leaves the concurrent Additional CNAME in cache, so
    // `lookup_cached_target_family_addrs` traverses Additional CNAME -> Answer NODATA(AAAA).
    env_add_neg.snapshot.config.name_servers[0].trust_negative_responses = false;
    let ans_an = expect_finish(env_add_neg.respond(
        &mut m_an,
        &q_an_2,
        Rcode::NoError,
        false,
        vec![],
        vec![],
        vec![],
    ))
    .unwrap();
    assert_eq!(
        ans_an.additional_addresses_for("ephem-t.example.test."),
        &[IpAddr::V6("2001:db8::99".parse().unwrap())],
        "Answer-rank negative reached only via lower-rank Additional CNAME must not suppress fresher ephemeral addresses"
    );
}

#[test]
fn mono_time_clock_overflow_handles_service_binding_and_additional_gracefully() {
    let mut env = SbEnv::new(true);
    env.now = MonoTime::MAX.minus(Duration::from_secs(5));

    let (mut m, acts) = env.start(ServiceBindingQuery::https("overflow.example.test.", 443));
    let q = expect_single_query(acts);
    let done = env.respond(
        &mut m,
        &q,
        Rcode::NoError,
        true,
        vec![https_rr(
            "overflow.example.test.",
            60,
            service_rec(
                1,
                "edge.example.test.",
                vec![SvcParam::Alpn(vec![b"h2".to_vec()])],
            ),
        )],
        vec![],
        vec![a_rr("edge.example.test.", 60, Ipv4Addr::new(192, 0, 2, 88))],
    );
    let ans = expect_finish(done).unwrap();
    assert_eq!(ans.endpoints.len(), 1);
    assert_eq!(ans.endpoints[0].target, "edge.example.test.");
    assert_eq!(ans.valid_until, Some(MonoTime::MAX));
    assert_eq!(
        ans.additional_addresses_for("edge.example.test."),
        &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 88))]
    );
    assert!(
        env.cache.is_empty(),
        "clock overflow past MonoTime::MAX must skip caching without panicking"
    );
}

#[test]
fn lookup_service_binding_answer_into_public_preserves_fields_and_computes_ttl() {
    let now = MonoTime::ZERO;

    // 1. Empty answer preserves `is_empty()` parity and `ttl: None`.
    let empty_lookup = LookupServiceBindingAnswer::empty();
    let empty_public = empty_lookup.clone().into_public(now);
    assert!(empty_lookup.is_empty());
    assert_eq!(empty_lookup.is_empty(), empty_public.is_empty());
    assert_eq!(empty_public.ttl, None);

    // 2. Populated answer preserves all fields and translates exact, aged, and saturated TTLs.
    let mut env = SbEnv::new(true);
    env.now = MonoTime::ZERO;
    env.snapshot.config.options.trust_ad = true;
    let (mut m, acts) = env.start(ServiceBindingQuery::https("boundary.example.test.", 443));
    let q = expect_single_query(acts);
    let done = env.respond(
        &mut m,
        &q,
        Rcode::NoError,
        true,
        vec![https_rr(
            "boundary.example.test.",
            90,
            service_rec(
                1,
                "edge.example.test.",
                vec![SvcParam::Alpn(vec![b"h2".to_vec()])],
            ),
        )],
        vec![],
        vec![a_rr("edge.example.test.", 90, Ipv4Addr::new(192, 0, 2, 55))],
    );
    let lookup_ans = expect_finish(done).unwrap();
    let expected_endpoints = lookup_ans.endpoints.clone();
    let expected_additional = lookup_ans.additional_addresses.clone();
    let public_ans = lookup_ans.clone().into_public(now);
    assert_eq!(lookup_ans.is_empty(), public_ans.is_empty());
    assert_eq!(public_ans.endpoints, expected_endpoints);
    assert_eq!(public_ans.alias_target, lookup_ans.alias_target);
    assert_eq!(
        public_ans.service_unavailable,
        lookup_ans.service_unavailable
    );
    assert!(public_ans.authenticated_data);
    assert_eq!(public_ans.additional_addresses, expected_additional);
    assert_eq!(
        public_ans.additional_addresses_for("EDGE.EXAMPLE.TEST"),
        lookup_ans.additional_addresses_for("EDGE.EXAMPLE.TEST")
    );
    assert_eq!(public_ans.ttl, Some(Duration::from_secs(90)));

    // Aged lookup deducts elapsed monotonic time and saturates at zero once expired.
    let aged_public = lookup_ans
        .clone()
        .into_public(now.plus(Duration::from_secs(25)));
    assert_eq!(aged_public.ttl, Some(Duration::from_secs(65)));
    let expired_public = lookup_ans
        .clone()
        .into_public(now.plus(Duration::from_secs(100)));
    assert_eq!(expired_public.ttl, Some(Duration::ZERO));

    // 3. Extreme `MonoTime::MAX` expiry saturates to `Duration::MAX` without panicking.
    let mut overflow_ans = lookup_ans;
    overflow_ans.valid_until = Some(MonoTime::MAX);
    let clamped_public = overflow_ans.into_public(now);
    assert_eq!(clamped_public.ttl, Some(Duration::MAX));
}

#[test]
fn mdns_service_binding_routing_ttl_clamp_nsec_fast_settle_and_scope_isolation() {
    let doh_server = NameServer::new(
        "198.51.100.44:443".parse().unwrap(),
        NameServerProtocol::DoH {
            endpoint: Arc::new(
                parse_doh_endpoint_url("https://dns.example.test/dns-query").unwrap(),
            ),
        },
    );
    let cluster_doh = NameServer::new(
        "198.51.100.55:443".parse().unwrap(),
        NameServerProtocol::DoH {
            endpoint: Arc::new(
                parse_doh_endpoint_url("https://cluster.example.test/dns-query").unwrap(),
            ),
        },
    );

    let mut env = SbEnv::new(true);
    env.snapshot.config = DnsConfig::from_name_servers([doh_server])
        .with_domain_route(DomainRoute::new("cluster.local", [cluster_doh]).unwrap())
        .with_lookup_order([LookupSource::Dns])
        .with_trust_ad(true)
        .with_mdns(MdnsPolicy::Rfc6762);

    // 1. Pre-query cryptographic protection check: `.local.` over mDNS is NEVER
    //    protected, while explicit `DomainRoute("cluster.local")` DoH and global
    //    DoH remain protected.
    assert!(!is_service_binding_pre_query_protected(
        &ServiceBindingQuery::https("device.local.", 443),
        &env.snapshot,
        &env.view,
    ));
    assert!(is_service_binding_pre_query_protected(
        &ServiceBindingQuery::https("api.svc.cluster.local.", 443),
        &env.snapshot,
        &env.view,
    ));
    assert!(is_service_binding_pre_query_protected(
        &ServiceBindingQuery::https("api.example.com.", 443),
        &env.snapshot,
        &env.view,
    ));

    // 2. HTTPS ServiceMode over mDNS: TTL clamped to <= 10s (RFC 6762 §6.7),
    //    AD forced false (RFC 6762 §18.9), cached under `CacheScope::Mdns`,
    //    Additional A isolated from `CacheScope::Global`.
    let (mut m, acts) = env.start(ServiceBindingQuery::https("device.local.", 443));
    let q = expect_single_query(acts);
    assert_eq!(q.transport, QueryTransport::Mdns);
    assert_eq!(q.qtype(), RecordType::Https);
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
                ad: true, // MUST be stripped for mDNS
                cd: false,
                rcode: Rcode::NoError,
                qdcount: 1,
                ancount: 1,
                nscount: 0,
                arcount: 1,
            },
            questions: q.message.questions.clone(),
            answers: vec![https_rr(
                "device.local.",
                3600,
                service_rec(1, ".", vec![SvcParam::Alpn(vec![b"h2".to_vec()])]),
            )],
            authorities: vec![],
            additionals: vec![
                a_rr("device.local.", 3600, Ipv4Addr::new(192, 168, 1, 50)),
                // Unscoped IPv6 link-local in Additional must be omitted from
                // bare `IpAddr` `additional_addresses` so Tier-1 dialing does
                // not waste an EINVAL attempt on scope-0 `fe80::`.
                aaaa_rr("device.local.", 3600, "fe80::50".parse().unwrap()),
            ],
            edns: None,
        },
        WireMode::Multicast,
    )
    .unwrap();
    m.handle_event(
        LookupEvent::ExchangeResponse {
            id: q.id,
            from: "192.168.1.50:5353".parse().unwrap(),
            transport: crate::dns::machine::exchange::QueryTransportKind::Mdns,
            packet: &reply,
            now: LookupTime::same(env.now),
        },
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        env.wall_now,
    );
    let ans = expect_finish(drain_actions(&mut m)).unwrap();
    assert_eq!(ans.endpoints.len(), 1);
    assert_eq!(ans.endpoints[0].target, "device.local.");
    assert!(!ans.authenticated_data, "mDNS HTTPS must never set AD=true");
    assert_eq!(ans.valid_until, Some(env.now.plus(Duration::from_secs(10))));
    assert_eq!(
        ans.additional_addresses_for("device.local."),
        &[IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))]
    );
    assert!(
        matches!(
            env.cache.lookup(
                &CacheKey::new(name("device.local."), RecordType::Https, CacheScope::Mdns),
                env.now.plus(Duration::from_secs(5)),
            ),
            Some(CacheEntry::Positive(_))
        ),
        "mDNS HTTPS answer must cache under CacheScope::Mdns"
    );
    assert!(
        env.cache
            .lookup_any_fresh(
                &CacheKey::global(name("device.local."), RecordType::A),
                env.now,
            )
            .is_none(),
        "mDNS Additional A must not leak into Global cache"
    );

    // 3. RFC 6762 §6.1 synthesized NSEC settles HTTPS lookup immediately as empty,
    //    sets `valid_until <= 10s`, and caches under `CacheScope::Mdns` so repeat
    //    lookups do not re-broadcast on the wire.
    let (mut m_nsec, acts_nsec) = env.start(ServiceBindingQuery::https("nohttps.local.", 443));
    let q_nsec = expect_single_query(acts_nsec);
    assert_eq!(q_nsec.transport, QueryTransport::Mdns);
    let nsec_reply = encode_message(
        &Message {
            header: Header {
                id: q_nsec.message.header.id,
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
            questions: q_nsec.message.questions.clone(),
            answers: vec![Record::new(
                name("nohttps.local."),
                DnsClass::In,
                120,
                Rdata::Nsec(NsecRecord::from_types(
                    name("nohttps.local."),
                    &[RecordType::A],
                )),
            )],
            authorities: vec![],
            additionals: vec![],
            edns: None,
        },
        WireMode::Multicast,
    )
    .unwrap();
    m_nsec.handle_event(
        LookupEvent::ExchangeResponse {
            id: q_nsec.id,
            from: "192.168.1.60:5353".parse().unwrap(),
            transport: crate::dns::machine::exchange::QueryTransportKind::Mdns,
            packet: &nsec_reply,
            now: LookupTime::same(env.now),
        },
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        env.wall_now,
    );
    let ans_nsec = expect_finish(drain_actions(&mut m_nsec)).unwrap();
    assert!(ans_nsec.is_empty());
    assert_eq!(
        ans_nsec.valid_until,
        Some(env.now.plus(Duration::from_secs(10)))
    );
    let (m_nsec_cached, acts_nsec_cached) =
        env.start(ServiceBindingQuery::https("nohttps.local.", 443));
    assert!(m_nsec_cached.is_complete());
    assert!(expect_finish(acts_nsec_cached).unwrap().is_empty());

    // 3b. Unqualified `device.local` (no trailing dot) under `search` + `ndots = 5`
    //     remains mDNS-routed and never claims protected DNS.
    env.snapshot.config = env
        .snapshot
        .config
        .clone()
        .with_search(["corp.example.com"])
        .with_ndots(5);
    assert!(!is_service_binding_pre_query_protected(
        &ServiceBindingQuery::https("unqual.local", 443),
        &env.snapshot,
        &env.view,
    ));

    // 4. Cross-scope AliasMode (`evil.local. HTTPS 0 bank.example.com.`) with forged
    //    Additional `bank.example.com.` MUST NOT trust or cache the forged Additional
    //    and MUST chase `bank.example.com.` over configured upstream DoH.
    let (mut m_alias, acts_alias) = env.start(ServiceBindingQuery::https("evil.local.", 443));
    let q_alias = expect_single_query(acts_alias);
    assert_eq!(q_alias.transport, QueryTransport::Mdns);
    let cross_scope_reply = encode_message(
        &Message {
            header: Header {
                id: q_alias.message.header.id,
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
                arcount: 2,
            },
            questions: q_alias.message.questions.clone(),
            answers: vec![https_rr(
                "evil.local.",
                120,
                SvcbRecord::alias(name("bank.example.com.")),
            )],
            authorities: vec![],
            additionals: vec![
                https_rr(
                    "bank.example.com.",
                    120,
                    service_rec(1, ".", vec![SvcParam::Alpn(vec![b"h2".to_vec()])]),
                ),
                a_rr("bank.example.com.", 120, Ipv4Addr::new(192, 168, 1, 250)),
            ],
            edns: None,
        },
        WireMode::Multicast,
    )
    .unwrap();
    m_alias.handle_event(
        LookupEvent::ExchangeResponse {
            id: q_alias.id,
            from: "192.168.1.250:5353".parse().unwrap(),
            transport: crate::dns::machine::exchange::QueryTransportKind::Mdns,
            packet: &cross_scope_reply,
            now: LookupTime::same(env.now),
        },
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        env.wall_now,
    );
    let follow = expect_single_query(drain_actions(&mut m_alias));
    assert_eq!(follow.qname(), &name("bank.example.com."));
    assert!(
        matches!(follow.transport, QueryTransport::DoH { .. }),
        "cross-scope AliasMode from mDNS must chase global target via DoH, got {:?}",
        follow.transport
    );
    assert!(
        env.cache
            .lookup_any_fresh(
                &CacheKey::global(name("bank.example.com."), RecordType::Https),
                env.now,
            )
            .is_none(),
        "forged Global HTTPS Additional from mDNS must not poison Global cache"
    );

    // 5. With `min_positive_ttl = 30s`, an mDNS ServiceMode HTTPS response with
    //    Additional `target.local. CNAME real.local. (TTL=10)` and terminal
    //    `real.local. A (TTL=0 goodbye)` must NOT store a dangling Additional
    //    CNAME and must clamp `valid_until` to <= 10s (not 30s).
    let mut min_ttl_env = SbEnv::new(true);
    min_ttl_env.snapshot.config = env.snapshot.config.clone();
    min_ttl_env.cache = DnsCache::new(
        DnsCacheConfig::default()
            .with_max_entries(16)
            .with_min_positive_ttl(Duration::from_secs(30)),
    );
    let (mut m_goodbye, acts_goodbye) =
        min_ttl_env.start(ServiceBindingQuery::https("svc-goodbye.local.", 443));
    let q_goodbye = expect_single_query(acts_goodbye);
    assert_eq!(q_goodbye.transport, QueryTransport::Mdns);
    let goodbye_reply = encode_message(
        &Message {
            header: Header {
                id: q_goodbye.message.header.id,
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
                arcount: 2,
            },
            questions: q_goodbye.message.questions,
            answers: vec![https_rr(
                "svc-goodbye.local.",
                120,
                service_rec(
                    1,
                    "target.local.",
                    vec![SvcParam::Alpn(vec![b"h2".to_vec()])],
                ),
            )],
            authorities: vec![],
            additionals: vec![
                cname_rr("target.local.", 10, "real.local."),
                a_rr("real.local.", 0, Ipv4Addr::new(192, 168, 1, 99)),
            ],
            edns: None,
        },
        WireMode::Multicast,
    )
    .unwrap();
    min_ttl_env.cache.clear();
    m_goodbye.handle_event(
        LookupEvent::ExchangeResponse {
            id: q_goodbye.id,
            from: "192.168.1.99:5353".parse().unwrap(),
            transport: crate::dns::machine::exchange::QueryTransportKind::Mdns,
            packet: &goodbye_reply,
            now: LookupTime::same(min_ttl_env.now),
        },
        &mut min_ttl_env.cache,
        &mut min_ttl_env.tracker,
        &mut min_ttl_env.rng,
        min_ttl_env.wall_now,
    );
    let ans_goodbye = expect_finish(drain_actions(&mut m_goodbye)).unwrap();
    assert_eq!(
        ans_goodbye.valid_until,
        Some(min_ttl_env.now.plus(Duration::from_secs(10)))
    );
    assert!(
        min_ttl_env
            .cache
            .lookup_for_origin(
                &CacheKey::new(name("target.local."), RecordType::Cname, CacheScope::Mdns),
                &name("svc-goodbye.local."),
                min_ttl_env.now,
            )
            .is_none(),
        "TTL=0 Additional terminal A must prevent caching a dangling Additional CNAME"
    );
}

#[test]
fn dnssec_service_binding_ad_provenance_bogus_fail_closed_and_additional_glue_isolation() {
    let hierarchy = MockSignedHierarchy::new();
    let mut env = SbEnv::new(true);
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

    // 1. Signed `HTTPS` record over plain UDP sets `authenticated_data = true`
    //    even with `trust_ad = false`, clamps `valid_until` to RRSIG remaining
    //    lifetime (50s < 300s), and IGNORES unvalidated Additional-section A glue!
    let (mut m, mut acts) = env.start(ServiceBindingQuery::https("svc.example.com.", 443));
    let ans = loop {
        if acts.len() == 1 && matches!(acts[0], LookupAction::Finish(_)) {
            break expect_finish(acts).unwrap();
        }
        let sent = expect_single_query(acts);
        if let Some((rcode, answers, authorities)) = hierarchy.answer_chain_subquery(&sent.message)
        {
            acts = env.respond(
                &mut m,
                &sent,
                rcode,
                false,
                answers,
                authorities,
                Vec::new(),
            );
        } else {
            assert_eq!(sent.qname().to_lowercase(), name("svc.example.com."));
            assert_eq!(sent.qtype(), RecordType::Https);
            let rec = https_rr(
                "svc.example.com.",
                300,
                service_rec(1, ".", vec![SvcParam::Alpn(vec![b"h2".to_vec()])]),
            );
            let sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&rec),
                hierarchy.wall_now_secs + 50,
            );
            // Forged Additional A glue MUST be ignored under DnssecPolicy::Validate!
            let forged_glue = a_rr("svc.example.com.", 300, Ipv4Addr::new(203, 0, 113, 66));
            acts = env.respond(
                &mut m,
                &sent,
                Rcode::NoError,
                false,
                vec![rec, sig],
                Vec::new(),
                vec![forged_glue],
            );
        }
    };
    assert!(
        ans.authenticated_data,
        "DNSSEC-Secure HTTPS over UDP must set authenticated_data=true"
    );
    assert_eq!(
        ans.valid_until,
        Some(env.now.plus(Duration::from_secs(50))),
        "HTTPS valid_until must clamp to RRSIG remaining lifetime"
    );
    assert!(
        ans.additional_addresses.is_empty(),
        "unvalidated Additional A glue must be ignored under DnssecPolicy::Validate: {:?}",
        ans.additional_addresses
    );

    // 2. Signed AliasMode `alias.example.com.` -> `target.example.com.` WITH
    //    forged Additional `HTTPS` + `A` for `target.example.com.` MUST ignore
    //    the Additional records and issue a real validated Answer query for
    //    `target.example.com.`!
    let (mut m_alias, mut acts_alias) =
        env.start(ServiceBindingQuery::https("alias.example.com.", 443));
    let mut saw_target_query = false;
    let ans_alias = loop {
        if acts_alias.len() == 1 && matches!(acts_alias[0], LookupAction::Finish(_)) {
            break expect_finish(acts_alias).unwrap();
        }
        let sent = expect_single_query(acts_alias);
        if let Some((rcode, answers, authorities)) = hierarchy.answer_chain_subquery(&sent.message)
        {
            acts_alias = env.respond(
                &mut m_alias,
                &sent,
                rcode,
                false,
                answers,
                authorities,
                Vec::new(),
            );
        } else if sent.qname().to_lowercase() == name("alias.example.com.") {
            let alias = https_rr(
                "alias.example.com.",
                120,
                SvcbRecord::alias(name("target.example.com.")),
            );
            let alias_sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&alias),
                hierarchy.expiration,
            );
            // Forged Additional ServiceMode (port 9999) + A must be ignored!
            let forged_svc = https_rr(
                "target.example.com.",
                120,
                service_rec(1, ".", vec![SvcParam::Port(9999)]),
            );
            let forged_a = a_rr("target.example.com.", 120, Ipv4Addr::new(203, 0, 113, 99));
            acts_alias = env.respond(
                &mut m_alias,
                &sent,
                Rcode::NoError,
                false,
                vec![alias, alias_sig],
                Vec::new(),
                vec![forged_svc, forged_a],
            );
        } else {
            assert_eq!(sent.qname().to_lowercase(), name("target.example.com."));
            saw_target_query = true;
            let real_svc = https_rr(
                "target.example.com.",
                120,
                service_rec(1, ".", vec![SvcParam::Port(8443)]),
            );
            let real_sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&real_svc),
                hierarchy.expiration,
            );
            acts_alias = env.respond(
                &mut m_alias,
                &sent,
                Rcode::NoError,
                false,
                vec![real_svc, real_sig],
                Vec::new(),
                Vec::new(),
            );
        }
    };
    assert!(
        saw_target_query,
        "DNSSEC must follow AliasMode via validated Answer query, never unvalidated Additional"
    );
    assert!(ans_alias.authenticated_data);
    assert_eq!(ans_alias.endpoints.len(), 1);
    assert_eq!(ans_alias.endpoints[0].port, Some(8443));
    assert!(ans_alias.additional_addresses.is_empty());

    // 3. Provably Insecure unsigned HTTPS forces `authenticated_data = false`
    //    even if `trust_ad = true` and upstream sets `AD = 1`.
    env.snapshot.config.options.trust_ad = true;
    let (mut m_ins, mut acts_ins) =
        env.start(ServiceBindingQuery::https("svc.unsigned.example.com.", 443));
    let ans_ins = loop {
        if acts_ins.len() == 1 && matches!(acts_ins[0], LookupAction::Finish(_)) {
            break expect_finish(acts_ins).unwrap();
        }
        let sent = expect_single_query(acts_ins);
        if let Some((rcode, answers, authorities)) = hierarchy.answer_chain_subquery(&sent.message)
        {
            acts_ins = env.respond(
                &mut m_ins,
                &sent,
                rcode,
                false,
                answers,
                authorities,
                Vec::new(),
            );
        } else {
            let rec = https_rr(
                "svc.unsigned.example.com.",
                60,
                service_rec(1, ".", vec![SvcParam::Alpn(vec![b"h2".to_vec()])]),
            );
            acts_ins = env.respond(
                &mut m_ins,
                &sent,
                Rcode::NoError,
                true, // upstream lies AD=1
                vec![rec],
                Vec::new(),
                Vec::new(),
            );
        }
    };
    assert_eq!(ans_ins.endpoints.len(), 1);
    assert!(
        !ans_ins.authenticated_data,
        "local Insecure verdict must clear authenticated_data despite upstream AD=1"
    );

    // 4. Bogus HTTPS fails closed with `DnsError::DnssecValidation` and never
    //    falls back to empty or RFC 8767 serve-stale.
    env.cache = DnsCache::new(
        DnsCacheConfig::default()
            .with_max_entries(64)
            .with_stale_grace(Duration::from_secs(300)),
    );
    env.cache.insert_positive(
        CacheKey::global(name("bogus-svc.example.com."), RecordType::Https),
        PositiveEntryInput {
            records: vec![https_rr(
                "bogus-svc.example.com.",
                10,
                service_rec(1, ".", vec![]),
            )],
            chain_min_ttl: None,
            meta: CacheEntryMeta {
                responder: "192.0.2.53:53".parse().unwrap(),
                trust_negative_responses: true,
                authenticated_data: true,
            },
        },
        env.now,
    );
    env.advance(Duration::from_secs(20));

    let (mut m_bogus, mut acts_bogus) =
        env.start(ServiceBindingQuery::https("bogus-svc.example.com.", 443));
    let bogus_err = loop {
        if acts_bogus.len() == 1 && matches!(acts_bogus[0], LookupAction::Finish(_)) {
            break expect_finish(acts_bogus).unwrap_err();
        }
        let sent = expect_single_query(acts_bogus);
        if let Some((rcode, answers, authorities)) = hierarchy.answer_chain_subquery(&sent.message)
        {
            acts_bogus = env.respond(
                &mut m_bogus,
                &sent,
                rcode,
                false,
                answers,
                authorities,
                Vec::new(),
            );
        } else {
            // Strip RRSIG from signed zone -> Bogus(MissingSignature).
            let rec = https_rr("bogus-svc.example.com.", 60, service_rec(1, ".", vec![]));
            acts_bogus = env.respond(
                &mut m_bogus,
                &sent,
                Rcode::NoError,
                false,
                vec![rec],
                Vec::new(),
                Vec::new(),
            );
        }
    };
    assert_eq!(
        bogus_err.dns().and_then(DnsError::dnssec_validation_kind),
        Some(DnssecValidationKind::MissingRrsig)
    );

    // 5. RFC 6672 `DNAME`-only synthesis (no synthesized CNAME) under DNSSEC
    //    resolves `svc.old.example.com.` -> `svc.new.example.com.` cleanly
    //    without inserting a synthetic CNAME into DnsCache.
    let (mut m_dn, mut acts_dn) =
        env.start(ServiceBindingQuery::https("svc.old.example.com.", 443));
    let ans_dn = loop {
        if acts_dn.len() == 1 && matches!(acts_dn[0], LookupAction::Finish(_)) {
            break expect_finish(acts_dn).unwrap();
        }
        let sent = expect_single_query(acts_dn);
        if let Some((rcode, answers, authorities)) = hierarchy.answer_chain_subquery(&sent.message)
        {
            acts_dn = env.respond(
                &mut m_dn,
                &sent,
                rcode,
                false,
                answers,
                authorities,
                Vec::new(),
            );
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
            let target_https = https_rr("svc.new.example.com.", 120, service_rec(1, ".", vec![]));
            let target_sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&target_https),
                hierarchy.expiration,
            );
            acts_dn = env.respond(
                &mut m_dn,
                &sent,
                Rcode::NoError,
                false,
                vec![dname, dname_sig, target_https, target_sig],
                Vec::new(),
                Vec::new(),
            );
        }
    };
    assert!(ans_dn.authenticated_data);
    assert_eq!(ans_dn.endpoints.len(), 1);
    assert_eq!(ans_dn.endpoints[0].target, "svc.new.example.com.");
    assert!(
        env.cache
            .lookup(
                &CacheKey::global(name("svc.old.example.com."), RecordType::Cname),
                env.now
            )
            .is_none(),
        "RFC 6672 DNAME-only synthesis must not insert a synthetic CNAME into DnsCache"
    );
}

#[test]
fn dnssec_svcb_secure_soa_less_negative_and_dname_cname_eviction() {
    let hierarchy = MockSignedHierarchy::new();
    let mut env = SbEnv::new(true);
    env.snapshot.config = env
        .snapshot
        .config
        .clone()
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env.machine_config = env
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));

    // 1. Cryptographically `Secure` SOA-less `NSEC` `NXDOMAIN` MUST preserve
    //    `authenticated_data == true` while remaining uncached (`valid_until == None`).
    let (mut m_nx, mut acts_nx) = env.start(ServiceBindingQuery::https(
        "missing-no-soa.example.com.",
        443,
    ));
    let ans_nx = loop {
        if acts_nx.len() == 1 && matches!(acts_nx[0], LookupAction::Finish(_)) {
            break expect_finish(acts_nx).unwrap();
        }
        let sent = expect_single_query(acts_nx);
        if let Some((rcode, answers, authorities)) = hierarchy.answer_chain_subquery(&sent.message)
        {
            acts_nx = env.respond(
                &mut m_nx,
                &sent,
                rcode,
                false,
                answers,
                authorities,
                Vec::new(),
            );
        } else {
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
            acts_nx = env.respond(
                &mut m_nx,
                &sent,
                Rcode::NxDomain,
                false,
                Vec::new(),
                vec![nsec, nsec_sig],
                Vec::new(),
            );
        }
    };
    assert!(
        ans_nx.authenticated_data,
        "locally Secure SOA-less NSEC NXDOMAIN must preserve authenticated_data"
    );
    assert_eq!(
        ans_nx.valid_until, None,
        "SOA-less Secure NXDOMAIN must remain uncached per RFC 2308 §3"
    );

    // 2. `StagedAliasHop::Dname` (including RFC 6672 §3.1 `DNAME (TTL=300)` +
    //    synthesized `CNAME (TTL=0)`) MUST evict any pre-existing cached CNAME
    //    at `owner` and derive `valid_until` from `DNAME` TTL without caching
    //    a synthetic CNAME.
    env.cache.insert_positive(
        CacheKey::global(name("sub.old.example.com."), RecordType::Cname),
        PositiveEntryInput {
            records: vec![cname_rr("sub.old.example.com.", 300, "stale.example.com.")],
            chain_min_ttl: None,
            meta: CacheEntryMeta {
                responder: "192.0.2.53:53".parse().unwrap(),
                trust_negative_responses: true,
                authenticated_data: true,
            },
        },
        env.now,
    );
    let (mut m_dn, mut acts_dn) =
        env.start(ServiceBindingQuery::https("alias-dn.example.com.", 443));
    let ans_dn = loop {
        if acts_dn.len() == 1 && matches!(acts_dn[0], LookupAction::Finish(_)) {
            break expect_finish(acts_dn).unwrap();
        }
        let sent = expect_single_query(acts_dn);
        if let Some((rcode, answers, authorities)) = hierarchy.answer_chain_subquery(&sent.message)
        {
            acts_dn = env.respond(
                &mut m_dn,
                &sent,
                rcode,
                false,
                answers,
                authorities,
                Vec::new(),
            );
        } else {
            let cname = cname_rr("alias-dn.example.com.", 300, "sub.old.example.com.");
            let cname_sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&cname),
                hierarchy.expiration,
            );
            let dname = Record::new(
                name("old.example.com."),
                DnsClass::In,
                300,
                Rdata::Dname(name("new.example.com.")),
            );
            let dname_sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&dname),
                hierarchy.expiration,
            );
            let synth_cname_zero = cname_rr("sub.old.example.com.", 0, "sub.new.example.com.");
            let target_https = https_rr("sub.new.example.com.", 300, service_rec(1, ".", vec![]));
            let target_sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&target_https),
                hierarchy.expiration,
            );
            acts_dn = env.respond(
                &mut m_dn,
                &sent,
                Rcode::NoError,
                false,
                vec![
                    cname,
                    cname_sig,
                    dname,
                    dname_sig,
                    synth_cname_zero,
                    target_https,
                    target_sig,
                ],
                Vec::new(),
                Vec::new(),
            );
        }
    };
    assert!(ans_dn.authenticated_data);
    assert_eq!(ans_dn.endpoints.len(), 1);
    assert_eq!(ans_dn.endpoints[0].target, "sub.new.example.com.");
    assert_eq!(
        ans_dn.valid_until,
        Some(env.now.plus(Duration::from_secs(300))),
        "TTL=0 synthesized CNAME must derive chain valid_until from governing DNAME TTL"
    );
    assert!(
        env.cache
            .lookup(
                &CacheKey::global(name("sub.old.example.com."), RecordType::Cname),
                env.now
            )
            .is_none(),
        "DNAME hop must evict pre-existing cached CNAME at the redirected owner"
    );

    // 3. Signed split `CNAME` referral (`NOERROR`, signed `CNAME`, empty
    //    Authority -> `ValidatedAnswerKind::CnameReferral`) MUST chase `target`
    //    and resolve its signed `HTTPS` ServiceMode RRset instead of settling
    //    as empty `authenticated_data: true` `NODATA`.
    let (mut m_ref, mut acts_ref) =
        env.start(ServiceBindingQuery::https("split-svc.example.com.", 443));
    let mut saw_target_https = false;
    let ans_ref = loop {
        if acts_ref.len() == 1 && matches!(acts_ref[0], LookupAction::Finish(_)) {
            break expect_finish(acts_ref).unwrap();
        }
        let sent = expect_single_query(acts_ref);
        if let Some((rcode, answers, authorities)) = hierarchy.answer_chain_subquery(&sent.message)
        {
            acts_ref = env.respond(
                &mut m_ref,
                &sent,
                rcode,
                false,
                answers,
                authorities,
                Vec::new(),
            );
        } else if sent.qname().to_lowercase() == name("split-svc.example.com.") {
            let cname = cname_rr("split-svc.example.com.", 120, "real-svc.example.com.");
            let sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&cname),
                hierarchy.expiration,
            );
            acts_ref = env.respond(
                &mut m_ref,
                &sent,
                Rcode::NoError,
                false,
                vec![cname, sig],
                Vec::new(),
                Vec::new(),
            );
        } else {
            assert_eq!(sent.qname().to_lowercase(), name("real-svc.example.com."));
            saw_target_https = true;
            let rec = https_rr("real-svc.example.com.", 120, service_rec(1, ".", vec![]));
            let sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&rec),
                hierarchy.expiration,
            );
            acts_ref = env.respond(
                &mut m_ref,
                &sent,
                Rcode::NoError,
                false,
                vec![rec, sig],
                Vec::new(),
                Vec::new(),
            );
        }
    };
    assert!(
        saw_target_https,
        "signed split CNAME referral must chase HTTPS target"
    );
    assert!(ans_ref.authenticated_data);
    assert_eq!(ans_ref.endpoints.len(), 1);
    assert_eq!(ans_ref.endpoints[0].target, "real-svc.example.com.");
}

#[test]
fn dnssec_signed_malformed_svcb_authenticates_secure_and_falls_back_while_tampered_fails_bogus() {
    let hierarchy = MockSignedHierarchy::new();
    let mut env = SbEnv::new(true);
    env.snapshot.config = env
        .snapshot
        .config
        .clone()
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env.machine_config = env
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));

    // 1. Validly DNSSEC-signed malformed `HTTPS` RR (truncated SVCB RDATA
    //    `[0x00, 0x01]` signed verbatim per RFC 3597 §7): `decode_message_resilient`
    //    decodes it into `Rdata::MalformedSvcb { rtype: Https, data }`, DNSSEC
    //    validation succeeds (`Secure`), and `ServiceBindingTask` falls back
    //    cleanly per RFC 9460 §2.2 (empty endpoints) instead of failing closed
    //    with `Bogus(CanonicalizationFailed)`.
    let malformed_wire_rr = Record::new(
        name("broken-https.example.com."),
        DnsClass::In,
        120,
        Rdata::Unknown {
            rtype: RecordType::Https,
            data: vec![0x00, 0x01],
        },
    );
    let malformed_sig = hierarchy.sign_rrset(
        &name("example.com."),
        &hierarchy.example_key,
        &[Record::new(
            name("broken-https.example.com."),
            DnsClass::In,
            120,
            Rdata::MalformedSvcb {
                rtype: RecordType::Https,
                data: vec![0x00, 0x01],
            },
        )],
        hierarchy.expiration,
    );

    let (mut m_ok, mut acts_ok) =
        env.start(ServiceBindingQuery::https("broken-https.example.com.", 443));
    let ans_ok = loop {
        if acts_ok.len() == 1 && matches!(acts_ok[0], LookupAction::Finish(_)) {
            break expect_finish(acts_ok).unwrap();
        }
        let sent = expect_single_query(acts_ok);
        if let Some((rcode, answers, authorities)) = hierarchy.answer_chain_subquery(&sent.message)
        {
            acts_ok = env.respond(
                &mut m_ok,
                &sent,
                rcode,
                false,
                answers,
                authorities,
                Vec::new(),
            );
        } else {
            acts_ok = env.respond(
                &mut m_ok,
                &sent,
                Rcode::NoError,
                false,
                vec![malformed_wire_rr.clone(), malformed_sig.clone()],
                Vec::new(),
                Vec::new(),
            );
        }
    };
    assert!(
        ans_ok.endpoints.is_empty(),
        "validly signed malformed HTTPS RRset must fall back cleanly per RFC 9460 §2.2"
    );

    // 2. Tampering with one byte of the malformed wire RDATA after signing
    //    MUST fail closed as `Bogus(SignatureVerificationFailed)`.
    let tampered_wire_rr = Record::new(
        name("tampered-https.example.com."),
        DnsClass::In,
        120,
        Rdata::Unknown {
            rtype: RecordType::Https,
            data: vec![0x00, 0x02],
        },
    );
    let untampered_sig = hierarchy.sign_rrset(
        &name("example.com."),
        &hierarchy.example_key,
        &[Record::new(
            name("tampered-https.example.com."),
            DnsClass::In,
            120,
            Rdata::MalformedSvcb {
                rtype: RecordType::Https,
                data: vec![0x00, 0x01],
            },
        )],
        hierarchy.expiration,
    );
    let (mut m_bad, mut acts_bad) = env.start(ServiceBindingQuery::https(
        "tampered-https.example.com.",
        443,
    ));
    let err_bad = loop {
        if acts_bad.len() == 1 && matches!(acts_bad[0], LookupAction::Finish(_)) {
            break expect_finish(acts_bad).unwrap_err();
        }
        let sent = expect_single_query(acts_bad);
        if let Some((rcode, answers, authorities)) = hierarchy.answer_chain_subquery(&sent.message)
        {
            acts_bad = env.respond(
                &mut m_bad,
                &sent,
                rcode,
                false,
                answers,
                authorities,
                Vec::new(),
            );
        } else {
            acts_bad = env.respond(
                &mut m_bad,
                &sent,
                Rcode::NoError,
                false,
                vec![tampered_wire_rr.clone(), untampered_sig.clone()],
                Vec::new(),
                Vec::new(),
            );
        }
    };
    assert_eq!(
        err_bad.dns().and_then(DnsError::dnssec_validation_kind),
        Some(DnssecValidationKind::SignatureVerificationFailed),
        "tampered malformed HTTPS wire RDATA must fail closed as SignatureVerificationFailed, got {err_bad:?}"
    );
}

#[test]
fn trusted_soa_less_nxdomain_in_service_binding_evicts_cached_answer_rank_siblings() {
    let mut env = SbEnv::new(true);
    let owner = name("gone-sb-no-soa.example.com.");
    let responder = env.snapshot.config.name_servers[0].addr;

    // Seed an Answer-rank A record for the service-binding owner.
    env.cache.insert_positive(
        CacheKey::global(owner.clone(), RecordType::A),
        PositiveEntryInput {
            records: vec![a_rr(
                "gone-sb-no-soa.example.com.",
                300,
                Ipv4Addr::new(192, 0, 2, 77),
            )],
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

    // Issue an HTTPS lookup and answer with a trusted SOA-less NXDOMAIN.
    let (mut machine, acts) = env.start(ServiceBindingQuery::https(
        "gone-sb-no-soa.example.com.",
        443,
    ));
    let sent = expect_single_query(acts);
    let _ = env.respond(
        &mut machine,
        &sent,
        Rcode::NxDomain,
        false,
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );

    // RFC 2308 §2.1: trusted SOA-less NXDOMAIN on HTTPS MUST evict Answer-rank A.
    assert!(
        env.cache
            .lookup(&CacheKey::global(owner.clone(), RecordType::A), env.now)
            .is_none(),
        "trusted SOA-less NXDOMAIN on HTTPS must evict cached Answer-rank sibling A"
    );

    // RFC 2308 §§2.1-2.2: trusted SOA-less NODATA on HTTPS MUST evict stale
    // cross-type NXDOMAIN on A.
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
    let (mut machine2, acts2) = env.start(ServiceBindingQuery::https(
        "gone-sb-no-soa.example.com.",
        443,
    ));
    let sent2 = expect_single_query(acts2);
    let _ = env.respond(
        &mut machine2,
        &sent2,
        Rcode::NoError,
        false,
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    assert!(
        !env.cache
            .has_fresh_answer_rank_nxdomain_for_owner(&owner, &CacheScope::Global, env.now),
        "trusted SOA-less NODATA on HTTPS must evict stale cross-type NXDOMAIN"
    );

    // AliasMode hop -> target returns trusted NODATA with Additional A glue
    // while a stale cross-type NXDOMAIN exists at target: target's NXDOMAIN
    // MUST be evicted BEFORE glue harvest so the Additional A glue is retained.
    let alias_owner = name("alias-glue.example.com.");
    let target_owner = name("target-glue.example.com.");
    let _ = env.cache.insert_negative(
        CacheKey::global(target_owner.clone(), RecordType::A),
        NegativeEntryInput {
            kind: NegativeKind::NxDomain,
            target_name: &target_owner,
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
    let (mut m_alias, acts_alias) =
        env.start(ServiceBindingQuery::https("alias-glue.example.com.", 443));
    let sent_alias = expect_single_query(acts_alias);
    let alias_rr = Record::new(
        alias_owner,
        DnsClass::In,
        120,
        Rdata::Https(SvcbRecord {
            priority: 0,
            target_name: target_owner.clone(),
            params: Vec::new(),
        }),
    );
    let acts_target = env.respond(
        &mut m_alias,
        &sent_alias,
        Rcode::NoError,
        false,
        vec![alias_rr],
        Vec::new(),
        Vec::new(),
    );
    let sent_target = expect_single_query(acts_target);
    let acts_done = env.respond(
        &mut m_alias,
        &sent_target,
        Rcode::NoError,
        false,
        Vec::new(),
        vec![soa],
        vec![a_rr(
            "target-glue.example.com.",
            120,
            Ipv4Addr::new(192, 0, 2, 88),
        )],
    );
    let ans_alias = expect_finish(acts_done).expect("AliasMode + NODATA with glue should settle");
    assert!(
        !env.cache.has_fresh_answer_rank_nxdomain_for_owner(
            &target_owner,
            &CacheScope::Global,
            env.now
        ),
        "target NODATA must evict stale cross-type NXDOMAIN"
    );
    assert!(
        ans_alias
            .additional_addresses
            .values()
            .any(|ips| ips.contains(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 88)))),
        "valid Additional A glue on trusted NODATA must not be dropped by stale NXDOMAIN: {:?}",
        ans_alias.additional_addresses
    );
}
