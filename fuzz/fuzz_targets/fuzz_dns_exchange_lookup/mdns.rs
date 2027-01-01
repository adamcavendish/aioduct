use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use aioduct::__fuzz::dns_machine::cache::{
    CacheInsertOutcome, CacheKey, CacheScope, DnsCache, DnsCacheConfig,
};
use aioduct::__fuzz::dns_machine::exchange::{
    ExchangeAction, ExchangeConfig, ExchangeEvent, ExchangeMachine, QueryTransport,
    QueryTransportKind, SeededDnsRng,
};
use aioduct::__fuzz::dns_machine::fuzz_shim::{name_server_addr, name_server_mdns};
use aioduct::__fuzz::dns_machine::lookup::LookupTime;
use aioduct::__fuzz::dns_machine::mdns::{
    DEFAULT_MDNS_ATTEMPT_TIMEOUT, DEFAULT_MDNS_MAX_ATTEMPTS, DEFAULT_MDNS_PORT, Ipv4Subnet,
    Ipv6Prefix, MAX_MDNS_CACHE_TTL_SECS, MAX_MDNS_INTERFACES, MDNS_IPV4_ADDR,
    MdnsInterfaceSnapshot, MdnsSourceScope, contiguous_v4_prefix_len, contiguous_v6_prefix_len,
    has_mdns_nsec_negative_proof, ipv4_in_subnet, ipv6_in_prefix, is_dot_local, is_ipv6_link_local,
    is_mdns_name, mdns_nsec_contradicts_answer, mdns_nsec_negative_proof_ttl, socket_addr_scope_id,
};
use aioduct::__fuzz::dns_machine::servers::ServerTracker;
use aioduct::__fuzz::dns_machine::time::MonoTime;
use aioduct::__fuzz::dns_machine::wire::{
    DnsClass, Header, Message, Name, NsecRecord, Opcode, Rcode, Rdata, Record, RecordType,
    WireMode, decode_message, decode_message_resilient, effective_ttl, encode_message_compressed,
};
use aioduct::__fuzz::dns_machine::{DnsError, LookupOptions, NameServer};
use arbitrary::Unstructured;

use crate::mdns_lookup::run_structured_mdns_lookup_scenario;

pub(crate) fn fuzz_structured_mdns(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(seed) = u.arbitrary::<u64>() else {
        return;
    };
    let Ok(raw_scenario) = u.int_in_range(0u8..=8) else {
        return;
    };
    let res = check_structured_mdns(StructuredMdnsInput {
        seed,
        scenario: FuzzMdnsScenario::from_u8(raw_scenario),
        host_variant: u.arbitrary().unwrap_or(0),
        ttl_secs: match u.int_in_range(0u8..=3).unwrap_or(0) {
            0 => 0,
            1 => 10,
            2 => 120,
            _ => u.arbitrary().unwrap_or(30),
        },
        cache_flush: u.arbitrary().unwrap_or(false),
        flip_case: u.arbitrary().unwrap_or(false),
        scope_id: match u.int_in_range(0u8..=2).unwrap_or(0) {
            0 => 0,
            1 => 22,
            _ => u.arbitrary().unwrap_or(5),
        },
        nsec_in_authority: u.arbitrary().unwrap_or(false),
        include_nsec_bit: u.arbitrary().unwrap_or(false),
        include_cname_bit: u.arbitrary().unwrap_or(false),
        trust_ad: u.arbitrary().unwrap_or(false),
        no_aaaa: u.arbitrary().unwrap_or(false),
        use_endpoints: u.arbitrary().unwrap_or(false),
        advance_secs: u.int_in_range(0u64..=30).unwrap_or(5),
    });
    assert!(res.is_ok(), "structured mDNS invariant failed: {res:?}");
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FuzzMdnsScenario {
    /// One-shot mDNS `ExchangeMachine` filtering (port/IP/opcode/RCODE/TC/txid/
    /// qtype/qclass/DNSSEC-NSEC/contradiction) and valid answer acceptance.
    ExchangeFilters,
    /// One-shot mDNS `ExchangeMachine` case-flip tolerance, cache-flush bit
    /// (`0x8000`), high TTL clamping (`<= 10s`), and explicit `scope_id`
    /// preservation.
    ExchangeCaseFlushAndTtl,
    /// Synthesized RFC 6762 §6.1 `NSEC` negative proofs (Answer vs Authority,
    /// multi-window `> 255`, DNSSEC `NSEC` bit rejection, contradictory pairs,
    /// and `CacheScope::Mdns` caching + expiry).
    NsecNegativeAndCache,
    /// Dual-stack `A` + `AAAA` mDNS `LookupMachine` resolution with `fe80::`
    /// `scope_id` propagation vs fail-closed `0`.
    LookupDualStackScope,
    /// Policy precedence: `MdnsPolicy::Disabled` keeps `.local.` off mDNS,
    /// split-DNS `DomainRoute` (`svc.cluster.local.`) overrides mDNS, and
    /// RFC 6762 §21 suppresses appending `.local.` to multi-label relative
    /// names.
    PolicyPrecedenceAndSearch,
    /// Cross-scope `CNAME` chasing (`.local.` -> `.local.`, `.local.` ->
    /// unicast, unicast -> `.local.`, CNAME loops, and in-packet CNAME +
    /// contradicting `NSEC`).
    CnameCrossScope,
    /// `TTL == 0` goodbye records are never retained in `CacheScope::Mdns`
    /// even when `min_positive_ttl > 0`.
    GoodbyeTtlZero,
    /// RFC 9460 `ServiceBinding` (`HTTPS`) over mDNS with AliasMode
    /// cross-scope, `fe80::` `ipv6hint` suppression, and synthesized `NSEC`
    /// negative proof.
    ServiceBindingMdns,
    /// Exchange timeouts and `TransportError`s cap at 2 rounds (1s floor) and
    /// never poison `ServerTracker`.
    TimeoutAndNoPoison,
}

impl FuzzMdnsScenario {
    /// Map a raw byte to a [`FuzzMdnsScenario`].
    pub const fn from_u8(raw: u8) -> Self {
        match raw % 9 {
            0 => Self::ExchangeFilters,
            1 => Self::ExchangeCaseFlushAndTtl,
            2 => Self::NsecNegativeAndCache,
            3 => Self::LookupDualStackScope,
            4 => Self::PolicyPrecedenceAndSearch,
            5 => Self::CnameCrossScope,
            6 => Self::GoodbyeTtlZero,
            7 => Self::ServiceBindingMdns,
            _ => Self::TimeoutAndNoPoison,
        }
    }
}

/// Structured fuzz input driving RFC 6762 mDNS `ExchangeMachine`,
/// `LookupMachine`, `DnsCache` (`CacheScope::Mdns`), and `ServiceBinding`.
#[derive(Clone, Debug)]
pub(crate) struct StructuredMdnsInput {
    pub seed: u64,
    pub scenario: FuzzMdnsScenario,
    pub host_variant: u8,
    pub ttl_secs: u32,
    pub cache_flush: bool,
    pub flip_case: bool,
    pub scope_id: u32,
    pub nsec_in_authority: bool,
    pub include_nsec_bit: bool,
    pub include_cname_bit: bool,
    pub trust_ad: bool,
    pub no_aaaa: bool,
    pub use_endpoints: bool,
    pub advance_secs: u64,
}

/// Directly fuzz pure RFC 6762 primitives in `dns::mdns`, `CacheScope::Mdns`,
/// and `dns::system_conf::mdns_if::normalize_kame_link_local` (when compiled
/// with `dns` on native targets).
pub(crate) fn check_mdns_primitives(data: &[u8]) -> Result<(), String> {
    // 1. Domain routing predicates (case-insensitivity, trailing dot, single
    //    label, IPv4/IPv6 link-local reverse zones, near-misses).
    let lossy = String::from_utf8_lossy(data);
    let candidate_line = lossy.lines().next().unwrap_or("");
    let fixed_domains = [
        "local.",
        "local",
        "printer.local.",
        "PRINTER.LOCAL.",
        "_http._tcp.local.",
        "sub.svc.cluster.local.",
        "254.169.in-addr.arpa.",
        "10.1.254.169.IN-ADDR.ARPA.",
        "8.e.f.ip6.arpa.",
        "9.e.f.ip6.arpa.",
        "a.e.f.ip6.arpa.",
        "b.e.f.ip6.arpa.",
        "1.0.0.0.B.E.F.IP6.ARPA.",
        "1.0.0.0.A.e.F.ip6.arpa",
        ".",
        "example.com.",
        "notlocal.",
        "local.example.com.",
        "localhost.",
        "253.169.in-addr.arpa.",
        "169.254.in-addr.arpa.",
        "c.e.f.ip6.arpa.",
        "7.e.f.ip6.arpa.",
        "8.d.f.ip6.arpa.",
        "e.f.ip6.arpa.",
    ];
    for text in fixed_domains
        .into_iter()
        .chain(std::iter::once(candidate_line))
    {
        let Ok(name) = Name::from_ascii(text) else {
            continue;
        };
        let lower = name.to_lowercase();
        let dot_local = is_dot_local(&name);
        let mdns = is_mdns_name(&name);
        if dot_local && !mdns {
            return Err(format!(
                "is_dot_local(true) but is_mdns_name(false) for {text}"
            ));
        }
        if dot_local != is_dot_local(&lower) || mdns != is_mdns_name(&lower) {
            return Err(format!(
                "mDNS domain predicate lost case-insensitivity for {text}"
            ));
        }
    }

    // 2. Subnet masks, prefix helpers, and link-local / scope-id helpers.
    let byte_at = |i: usize| data.get(i).copied().unwrap_or(0);
    let v4_ip = Ipv4Addr::new(byte_at(0), byte_at(1), byte_at(2), byte_at(3));
    let v4_mask = Ipv4Addr::new(byte_at(4), byte_at(5), byte_at(6), byte_at(7));
    if let Some(prefix) = contiguous_v4_prefix_len(v4_mask) {
        if !(1..=32).contains(&prefix) {
            return Err(format!("contiguous_v4_prefix_len out of range: {prefix}"));
        }
        if !ipv4_in_subnet(v4_ip, v4_ip, prefix) {
            return Err("ipv4_in_subnet failed reflexivity check".to_owned());
        }
    }
    if ipv4_in_subnet(v4_ip, v4_ip, 0) || ipv4_in_subnet(v4_ip, v4_ip, 33) {
        return Err("ipv4_in_subnet accepted invalid prefix length".to_owned());
    }

    let mut v6_octets = [0u8; 16];
    let mut v6_mask_octets = [0u8; 16];
    for i in 0..16 {
        v6_octets[i] = byte_at(i);
        v6_mask_octets[i] = byte_at(16 + i);
    }
    let v6_ip = Ipv6Addr::from(v6_octets);
    let v6_mask = Ipv6Addr::from(v6_mask_octets);
    if let Some(prefix) = contiguous_v6_prefix_len(v6_mask) {
        if !(1..=128).contains(&prefix) {
            return Err(format!("contiguous_v6_prefix_len out of range: {prefix}"));
        }
        if !ipv6_in_prefix(v6_ip, v6_ip, prefix) {
            return Err("ipv6_in_prefix failed reflexivity check".to_owned());
        }
    }
    if ipv6_in_prefix(v6_ip, v6_ip, 0) || ipv6_in_prefix(v6_ip, v6_ip, 129) {
        return Err("ipv6_in_prefix accepted invalid prefix length".to_owned());
    }
    let scope_in = u32::from(byte_at(8));
    let v6_sock = SocketAddr::V6(std::net::SocketAddrV6::new(
        v6_ip,
        DEFAULT_MDNS_PORT,
        0,
        scope_in,
    ));
    if socket_addr_scope_id(v6_sock) != scope_in
        || socket_addr_scope_id(SocketAddr::new(IpAddr::V4(v4_ip), DEFAULT_MDNS_PORT)) != 0
    {
        return Err("socket_addr_scope_id mismatch".to_owned());
    }
    let is_ll = is_ipv6_link_local(v6_ip);

    #[cfg(not(target_arch = "wasm32"))]
    {
        let (norm_addr, norm_scope) =
            aioduct::__fuzz::dns_machine::normalize_kame_link_local(v6_octets, scope_in);
        if is_ll {
            let norm_octets = norm_addr.octets();
            if norm_octets[2] != 0 || norm_octets[3] != 0 {
                return Err(
                    "normalize_kame_link_local failed to clear embedded scope bytes".to_owned(),
                );
            }
            if scope_in != 0 && norm_scope != scope_in {
                return Err("normalize_kame_link_local overwrote explicit scope_id".to_owned());
            }
            let embedded = u32::from(u16::from_be_bytes([v6_octets[2], v6_octets[3]]));
            if scope_in == 0 && norm_scope != embedded {
                return Err("normalize_kame_link_local failed to extract embedded scope".to_owned());
            }
        } else if norm_addr != v6_ip || norm_scope != scope_in {
            return Err(
                "normalize_kame_link_local modified non-link-local IPv6 address".to_owned(),
            );
        }
    }
    #[cfg(target_arch = "wasm32")]
    let _ = is_ll;

    // 3. MdnsInterfaceSnapshot invariants (egress dedup/cap, RFC 6762 §11
    //    source validation, and unambiguous scope_id inference).
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    // Always include a link-local + LAN upgrade pair on if_index 2.
    ipv4.push(Ipv4Subnet {
        addr: Ipv4Addr::new(169, 254, 1, byte_at(0).max(1)),
        prefix_len: 16,
        if_index: 2,
        ipv6_scope_id: 22,
    });
    ipv4.push(Ipv4Subnet {
        addr: Ipv4Addr::new(192, 168, 1, byte_at(1).max(1)),
        prefix_len: if byte_at(2) % 8 == 0 {
            0
        } else {
            (byte_at(2) % 32).max(1)
        },
        if_index: 2,
        ipv6_scope_id: if byte_at(3) % 4 == 0 { 0 } else { 22 },
    });
    // Include data-driven entries and exercise the MAX_MDNS_INTERFACES cap.
    let extra_count = usize::from(byte_at(4) % 72);
    for idx in 0..extra_count {
        let b = byte_at(5 + idx % 24);
        let addr = match idx % 6 {
            0 => Ipv4Addr::UNSPECIFIED,
            1 => Ipv4Addr::LOCALHOST,
            2 => Ipv4Addr::new(224, 0, 0, 251),
            _ => Ipv4Addr::new(10, (idx / 16) as u8, b, ((idx % 254) + 1) as u8),
        };
        ipv4.push(Ipv4Subnet {
            addr,
            prefix_len: 24,
            if_index: if idx % 7 == 0 { 0 } else { (idx as u32) + 10 },
            ipv6_scope_id: if idx % 5 == 0 { 0 } else { (idx as u32) + 100 },
        });
        ipv6.push(Ipv6Prefix {
            addr: if idx % 2 == 0 {
                Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, (idx as u16) + 1)
            } else {
                Ipv6Addr::new(0x2001, 0x0db8, idx as u16, 0, 0, 0, 0, 1)
            },
            prefix_len: if idx % 9 == 0 { 0 } else { 64 },
            if_index: if idx % 7 == 0 { 0 } else { (idx as u32) + 100 },
        });
    }
    let snapshot = MdnsInterfaceSnapshot { ipv4, ipv6 };

    #[cfg(not(target_arch = "wasm32"))]
    {
        let v4_egress = snapshot.ipv4_egress_addrs();
        if v4_egress.len() > aioduct::__fuzz::dns_machine::mdns::MAX_MDNS_INTERFACES {
            return Err(format!(
                "ipv4_egress_addrs exceeded cap: {}",
                v4_egress.len()
            ));
        }
        for addr in &v4_egress {
            if addr.is_unspecified() || addr.is_loopback() || addr.is_multicast() {
                return Err(format!("ipv4_egress_addrs emitted invalid address {addr}"));
            }
        }
        let v6_egress = snapshot.ipv6_egress_if_indices();
        if v6_egress.len() > MAX_MDNS_INTERFACES {
            return Err(format!(
                "ipv6_egress_if_indices exceeded cap: {}",
                v6_egress.len()
            ));
        }
        let mut seen_v6 = BTreeSet::new();
        for &idx in &v6_egress {
            if idx == 0 || !seen_v6.insert(idx) {
                return Err(format!(
                    "ipv6_egress_if_indices emitted invalid/duplicate index {idx}"
                ));
            }
        }
    }

    for src in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), DEFAULT_MDNS_PORT),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)), DEFAULT_MDNS_PORT),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), DEFAULT_MDNS_PORT),
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb)),
            DEFAULT_MDNS_PORT,
        ),
    ] {
        if snapshot.is_source_on_local_link(src, MdnsSourceScope::LocalLink)
            || snapshot.is_source_on_local_link(src, MdnsSourceScope::Loopback)
        {
            return Err(format!("unspecified/multicast source accepted: {src}"));
        }
    }
    let lo4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_MDNS_PORT);
    let lo6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), DEFAULT_MDNS_PORT);
    if !snapshot.is_source_on_local_link(lo4, MdnsSourceScope::Loopback)
        || !snapshot.is_source_on_local_link(lo6, MdnsSourceScope::Loopback)
        || snapshot.is_source_on_local_link(lo4, MdnsSourceScope::LocalLink)
        || snapshot.is_source_on_local_link(lo6, MdnsSourceScope::LocalLink)
    {
        return Err("loopback scope validation invariant failed".to_owned());
    }
    let mapped_v6 = SocketAddr::new(
        IpAddr::V6(Ipv4Addr::new(192, 168, 1, 99).to_ipv6_mapped()),
        DEFAULT_MDNS_PORT,
    );
    if snapshot.is_source_on_local_link(mapped_v6, MdnsSourceScope::LocalLink) {
        return Err("IPv4-mapped IPv6 accepted under LocalLink".to_owned());
    }
    let _ = snapshot.is_source_on_local_link(v6_sock, MdnsSourceScope::LocalLink);
    let inferred = snapshot.infer_scope_id(v6_sock);
    if scope_in != 0 && inferred != 0 && inferred != scope_in {
        return Err(format!(
            "infer_scope_id fabricated {inferred} for scoped source {scope_in}"
        ));
    }
    let _ = snapshot.infer_scope_id(SocketAddr::new(IpAddr::V4(v4_ip), DEFAULT_MDNS_PORT));
    let _ = snapshot.infer_scope_id(SocketAddr::V6(std::net::SocketAddrV6::new(
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
        DEFAULT_MDNS_PORT,
        0,
        0,
    )));

    // Empty-v6 snapshot must never accept IPv6 LocalLink sources.
    let v4_only = MdnsInterfaceSnapshot {
        ipv4: snapshot.ipv4,
        ipv6: Vec::new(),
    };
    if v4_only.is_source_on_local_link(v6_sock, MdnsSourceScope::LocalLink) {
        return Err("v4-only snapshot accepted IPv6 source".to_owned());
    }

    // 4. NSEC inspection invariants against raw decoded multicast packets.
    if let Ok(msg) = decode_message_resilient(data, WireMode::Multicast) {
        let printer = Name::from_ascii("printer.local.")
            .map_err(|err| format!("static printer.local. failed: {err}"))?;
        for qtype in [
            RecordType::A,
            RecordType::Aaaa,
            RecordType::Cname,
            RecordType::Https,
            RecordType::Any,
            RecordType::Nsec,
            RecordType::Opt,
            RecordType::Unknown(257),
        ] {
            let ttl_opt = mdns_nsec_negative_proof_ttl(&msg, &printer, qtype);
            let flag = has_mdns_nsec_negative_proof(&msg, &printer, qtype);
            if ttl_opt.is_some() != flag {
                return Err(
                    "mdns_nsec_negative_proof_ttl/has_mdns_nsec_negative_proof mismatch".to_owned(),
                );
            }
            if let Some(ttl) = ttl_opt
                && (qtype == RecordType::Any || ttl > MAX_MDNS_CACHE_TTL_SECS)
            {
                return Err(format!(
                    "invalid NSEC negative proof ttl={ttl} for qtype={qtype:?}"
                ));
            }
            let contradicts = mdns_nsec_contradicts_answer(&msg, &printer, qtype);
            if contradicts && matches!(qtype, RecordType::Any | RecordType::Nsec | RecordType::Opt)
            {
                return Err(format!(
                    "mdns_nsec_contradicts_answer flagged pseudo-type {qtype:?}"
                ));
            }
        }
    }

    // 5. CacheScope::Mdns TTL clamping & goodbye TTL==0 invariants.
    let cache_cfg = DnsCacheConfig::default()
        .with_max_entries(8)
        .with_min_positive_ttl(Duration::from_secs(5))
        .with_max_positive_ttl(Duration::from_secs(600))
        .with_max_negative_ttl(Duration::from_secs(300));
    if cache_cfg.effective_positive_ttl(&CacheScope::Mdns, 0) != Duration::ZERO {
        return Err("CacheScope::Mdns overrode TTL=0 goodbye via min_positive_ttl".to_owned());
    }
    if cache_cfg.effective_positive_ttl(&CacheScope::Mdns, 120)
        != Duration::from_secs(u64::from(MAX_MDNS_CACHE_TTL_SECS))
    {
        return Err("CacheScope::Mdns failed to clamp high positive TTL to 10s".to_owned());
    }
    let mut cache = DnsCache::new(cache_cfg);
    let printer = Name::from_ascii("printer.local.")
        .map_err(|err| format!("static printer.local. failed: {err}"))?;
    let responder = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
        DEFAULT_MDNS_PORT,
    );
    let ttl_in = u32::from(byte_at(0)) * 2;
    let out = cache.insert_mdns_nsec_negative(
        printer.clone(),
        RecordType::Aaaa,
        ttl_in,
        responder,
        MonoTime::ZERO,
    );
    if ttl_in == 0 && out.is_cached() {
        return Err("insert_mdns_nsec_negative cached TTL=0 record".to_owned());
    }
    if let CacheInsertOutcome::Cached { valid_until } = out {
        let dur = valid_until.saturating_duration_since(MonoTime::ZERO);
        if dur > Duration::from_secs(u64::from(MAX_MDNS_CACHE_TTL_SECS)) {
            return Err(format!(
                "insert_mdns_nsec_negative exceeded 10s cap: {dur:?}"
            ));
        }
        // Global scope must stay isolated from CacheScope::Mdns.
        if cache
            .lookup(&CacheKey::global(printer, RecordType::Aaaa), MonoTime::ZERO)
            .is_some()
        {
            return Err("CacheScope::Mdns leaked into CacheScope::Global".to_owned());
        }
    }

    Ok(())
}

/// Structured RFC 6762 mDNS verification covering `ExchangeMachine`,
/// `LookupMachine`, `DnsCache` (`CacheScope::Mdns`), and `ServiceBinding`.
pub(crate) fn check_structured_mdns(input: StructuredMdnsInput) -> Result<(), String> {
    let base_now = MonoTime::ZERO;
    let mdns_server = name_server_mdns();
    let unicast_server = NameServer::udp(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)),
        53,
    ))
    .map_err(|err| format!("static UDP server failed: {err}"))?;
    let valid_peer_v4 = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
        DEFAULT_MDNS_PORT,
    );
    let valid_peer_v6 = SocketAddr::V6(std::net::SocketAddrV6::new(
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x50),
        DEFAULT_MDNS_PORT,
        0,
        input.scope_id,
    ));

    let make_response_for_query = |query_bytes: &[u8],
                                   rcode: Rcode,
                                   qr: bool,
                                   tc: bool,
                                   opcode: Opcode,
                                   txid_xor: u16,
                                   qtype_override: Option<RecordType>,
                                   qclass_override: Option<DnsClass>,
                                   flip_case: bool,
                                   answers: Vec<Record>,
                                   authorities: Vec<Record>|
     -> Result<Vec<u8>, String> {
        let req = decode_message(query_bytes, WireMode::Multicast)
            .map_err(|err| format!("decode mDNS query failed: {err}"))?;
        let mut q = req.questions.first().cloned().ok_or("missing question")?;
        if flip_case {
            q.qname = q.qname.apply_0x20_bits(&[0xFF]);
        }
        if let Some(qt) = qtype_override {
            q.qtype = qt;
        }
        if let Some(qc) = qclass_override {
            q.qclass = qc;
        }
        let header = Header {
            id: req.header.id ^ txid_xor,
            qr,
            opcode,
            aa: true,
            tc,
            rd: false,
            ra: false,
            z: false,
            ad: true,
            cd: false,
            rcode,
            qdcount: 1,
            ancount: answers.len() as u16,
            nscount: authorities.len() as u16,
            arcount: 0,
        };
        let msg = Message {
            header,
            questions: vec![q],
            answers,
            authorities,
            additionals: Vec::new(),
            edns: None,
        };
        encode_message_compressed(&msg, WireMode::Multicast)
            .map_err(|err| format!("encode mDNS response failed: {err}"))
    };

    let verify_outbound_mdns_query =
        |packet: &[u8], deadline: MonoTime, now: MonoTime| -> Result<Message, String> {
            let wire_q = decode_message(packet, WireMode::Multicast)
                .map_err(|err| format!("invalid outbound mDNS query: {err}"))?;
            if wire_q.header.id == 0 {
                return Err("outbound one-shot mDNS query used reserved TXID 0".to_owned());
            }
            if wire_q.header.rd || wire_q.header.ad || wire_q.header.cd || wire_q.edns.is_some() {
                return Err("outbound mDNS query violated RFC 6762 flags/EDNS".to_owned());
            }
            let wait = deadline.saturating_duration_since(now);
            if wait > DEFAULT_MDNS_ATTEMPT_TIMEOUT {
                return Err(format!("mDNS attempt timeout exceeded 1s floor: {wait:?}"));
            }
            Ok(wire_q)
        };

    match input.scenario {
        FuzzMdnsScenario::ExchangeFilters => {
            let qname = Name::from_ascii("printer.local.")
                .map_err(|err| format!("static qname failed: {err}"))?;
            let mut tracker = ServerTracker::new();
            let mut rng = SeededDnsRng::new(input.seed);
            let mut machine = ExchangeMachine::new(
                qname.clone(),
                RecordType::A,
                DnsClass::In,
                vec![mdns_server.clone()],
                ExchangeConfig {
                    use_0x20: true,
                    wire_mode: WireMode::Multicast,
                    options: LookupOptions {
                        attempts: DEFAULT_MDNS_MAX_ATTEMPTS,
                        timeout: Duration::from_secs(5),
                        trust_ad: input.trust_ad,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                Some(base_now.saturating_add(Duration::from_secs(3))),
            );
            let ExchangeAction::SendQuery {
                transport,
                packet,
                deadline,
                ..
            } = machine.start(&mut tracker, &mut rng, LookupTime::same(base_now))
            else {
                return Err("mDNS ExchangeMachine did not start with SendQuery".to_owned());
            };
            if transport != QueryTransport::Mdns {
                return Err("mDNS ExchangeMachine selected non-mDNS transport".to_owned());
            }
            verify_outbound_mdns_query(&packet, deadline, base_now)?;

            let a_rr = Record::new(
                qname.clone(),
                DnsClass::In,
                input.ttl_secs.max(10),
                Rdata::A(Ipv4Addr::new(192, 168, 1, 77)),
            );
            // Every invalid/spoofed packet below MUST be silently ignored.
            let bad_cases: Vec<(SocketAddr, QueryTransportKind, Vec<u8>)> = vec![
                // Wrong port
                (
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 5354),
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                // Wrong transport kind
                (
                    valid_peer_v4,
                    QueryTransportKind::Udp,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                // Unspecified, multicast, loopback, IPv4-mapped sources
                (
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), DEFAULT_MDNS_PORT),
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                (
                    MDNS_IPV4_ADDR,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                (
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_MDNS_PORT),
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                (
                    SocketAddr::new(
                        IpAddr::V6(Ipv4Addr::new(192, 168, 1, 50).to_ipv6_mapped()),
                        DEFAULT_MDNS_PORT,
                    ),
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                // qr=false, tc=true, non-zero opcode, non-zero rcode
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        false,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        true,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Status,
                        0,
                        None,
                        None,
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NxDomain,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![],
                        vec![],
                    )?,
                ),
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::ServFail,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![],
                        vec![],
                    )?,
                ),
                // txid, qtype, qclass mismatches
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0x0001,
                        None,
                        None,
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        Some(RecordType::Aaaa),
                        None,
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        Some(DnsClass::Ch),
                        false,
                        vec![a_rr.clone()],
                        vec![],
                    )?,
                ),
                // Empty packet without NSEC
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![],
                        vec![],
                    )?,
                ),
                // DNSSEC NSEC (with NSEC bit set) is not valid mDNS proof
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![Record::new(
                            qname.clone(),
                            DnsClass::In,
                            10,
                            Rdata::Nsec(NsecRecord::from_types(
                                qname.clone(),
                                &[RecordType::Aaaa, RecordType::Nsec],
                            )),
                        )],
                        vec![],
                    )?,
                ),
                // Contradictory positive A + synthesized NSEC asserting only AAAA
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![
                            a_rr.clone(),
                            Record::new(
                                qname.clone(),
                                DnsClass::In,
                                10,
                                Rdata::Nsec(NsecRecord::from_types(
                                    qname.clone(),
                                    &[RecordType::Aaaa],
                                )),
                            ),
                        ],
                        vec![],
                    )?,
                ),
                // Conflicting duplicate CNAME targets at one owner
                (
                    valid_peer_v4,
                    QueryTransportKind::Mdns,
                    make_response_for_query(
                        &packet,
                        Rcode::NoError,
                        true,
                        false,
                        Opcode::Query,
                        0,
                        None,
                        None,
                        false,
                        vec![
                            Record::new(
                                qname.clone(),
                                DnsClass::In,
                                10,
                                Rdata::Cname(
                                    Name::from_ascii("a.local.").map_err(|e| e.to_string())?,
                                ),
                            ),
                            Record::new(
                                qname.clone(),
                                DnsClass::In,
                                10,
                                Rdata::Cname(
                                    Name::from_ascii("b.local.").map_err(|e| e.to_string())?,
                                ),
                            ),
                        ],
                        vec![],
                    )?,
                ),
            ];

            for (idx, (from, kind, pkt)) in bad_cases.into_iter().enumerate() {
                let res = if kind == QueryTransportKind::Mdns {
                    machine.handle_event(
                        ExchangeEvent::MdnsResponse {
                            from,
                            scope_id: input.scope_id,
                            packet: &pkt,
                            now: LookupTime::same(base_now),
                        },
                        &mut tracker,
                        &mut rng,
                    )
                } else {
                    machine.handle_event(
                        ExchangeEvent::Response {
                            from,
                            transport: kind,
                            packet: &pkt,
                            now: LookupTime::same(base_now),
                        },
                        &mut tracker,
                        &mut rng,
                    )
                };
                if res.is_some() {
                    return Err(format!(
                        "mDNS ExchangeMachine failed to ignore bad case #{idx}"
                    ));
                }
            }

            // Now deliver valid answer and verify acceptance + TTL clamping.
            let good_pkt = make_response_for_query(
                &packet,
                Rcode::NoError,
                true,
                false,
                Opcode::Query,
                0,
                None,
                None,
                input.flip_case,
                vec![a_rr],
                vec![],
            )?;
            let Some(ExchangeAction::Complete(Ok(resp))) = machine.handle_event(
                ExchangeEvent::MdnsResponse {
                    from: valid_peer_v4,
                    scope_id: input.scope_id,
                    packet: &good_pkt,
                    now: LookupTime::same(base_now),
                },
                &mut tracker,
                &mut rng,
            ) else {
                return Err("mDNS ExchangeMachine rejected valid response".to_owned());
            };
            if resp.used_tcp || resp.edns0_used || resp.responder_scope_id != input.scope_id {
                return Err("mDNS ExchangeResponse metadata mismatch".to_owned());
            }
            for rr in &resp.message.answers {
                if rr.ttl() > MAX_MDNS_CACHE_TTL_SECS {
                    return Err(format!(
                        "mDNS ExchangeResponse failed to clamp TTL: {}",
                        rr.ttl()
                    ));
                }
            }
            Ok(())
        }
        FuzzMdnsScenario::ExchangeCaseFlushAndTtl => {
            let qname = Name::from_ascii("Printer.Local.")
                .map_err(|err| format!("static qname failed: {err}"))?;
            let mut tracker = ServerTracker::new();
            let mut rng = SeededDnsRng::new(input.seed);
            let mut machine = ExchangeMachine::new(
                qname.clone(),
                RecordType::Aaaa,
                DnsClass::In,
                vec![mdns_server],
                ExchangeConfig {
                    use_0x20: true,
                    wire_mode: WireMode::Multicast,
                    options: LookupOptions {
                        attempts: 2,
                        timeout: Duration::from_secs(1),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                Some(base_now.saturating_add(Duration::from_secs(3))),
            );
            let ExchangeAction::SendQuery {
                packet, deadline, ..
            } = machine.start(&mut tracker, &mut rng, LookupTime::same(base_now))
            else {
                return Err("mDNS ExchangeMachine did not emit SendQuery".to_owned());
            };
            verify_outbound_mdns_query(&packet, deadline, base_now)?;
            let rr = Record::new(
                qname,
                DnsClass::In,
                input.ttl_secs,
                Rdata::Aaaa(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x42)),
            )
            .with_cache_flush(input.cache_flush);
            let pkt = make_response_for_query(
                &packet,
                Rcode::NoError,
                true,
                false,
                Opcode::Query,
                0,
                None,
                None,
                input.flip_case,
                vec![rr],
                vec![],
            )?;
            let Some(ExchangeAction::Complete(Ok(resp))) = machine.handle_event(
                ExchangeEvent::MdnsResponse {
                    from: valid_peer_v6,
                    scope_id: input.scope_id,
                    packet: &pkt,
                    now: LookupTime::same(base_now),
                },
                &mut tracker,
                &mut rng,
            ) else {
                return Err("mDNS case-flipped/cache-flush response rejected".to_owned());
            };
            if resp.responder_scope_id != input.scope_id {
                return Err("mDNS ExchangeMachine altered explicit responder scope_id".to_owned());
            }
            let got = resp.message.answers.first().ok_or("missing answer")?;
            if got.cache_flush != input.cache_flush || got.ttl() > MAX_MDNS_CACHE_TTL_SECS {
                return Err("cache_flush or TTL clamping invariant failed".to_owned());
            }
            Ok(())
        }
        FuzzMdnsScenario::NsecNegativeAndCache => {
            let name = Name::from_ascii("sensor.local.")
                .map_err(|err| format!("static qname failed: {err}"))?;
            let mut types = vec![RecordType::A];
            if input.include_nsec_bit {
                types.push(RecordType::Nsec);
            }
            if input.include_cname_bit {
                types.push(RecordType::Cname);
            }
            if input.host_variant % 2 == 0 {
                types.push(RecordType::Unknown(257));
            }
            let nsec_rr = Record::new(
                name.clone(),
                DnsClass::In,
                input.ttl_secs,
                Rdata::Nsec(NsecRecord::from_types(
                    Name::from_ascii("other.local.").map_err(|e| e.to_string())?,
                    &types,
                )),
            );
            let msg = Message {
                header: Header::new_query(1),
                questions: Vec::new(),
                answers: if input.nsec_in_authority {
                    Vec::new()
                } else {
                    vec![nsec_rr.clone()]
                },
                authorities: if input.nsec_in_authority {
                    vec![nsec_rr]
                } else {
                    Vec::new()
                },
                additionals: Vec::new(),
                edns: None,
            };
            let expected_effective = effective_ttl(input.ttl_secs).min(MAX_MDNS_CACHE_TTL_SECS);
            let ttl_opt = mdns_nsec_negative_proof_ttl(&msg, &name, RecordType::Aaaa);
            let should_prove = !input.include_nsec_bit && !input.include_cname_bit;
            if should_prove {
                if ttl_opt != Some(expected_effective) {
                    return Err(format!(
                        "unexpected NSEC proof TTL: got={ttl_opt:?}, expected=Some({expected_effective})"
                    ));
                }
            } else if ttl_opt.is_some() {
                return Err(format!(
                    "unexpected NSEC proof result: got={ttl_opt:?}, expected=None"
                ));
            }

            let mut cache = DnsCache::new(
                DnsCacheConfig::default()
                    .with_max_entries(8)
                    .with_max_negative_ttl(Duration::from_secs(60)),
            );
            let out = cache.insert_mdns_nsec_negative(
                name.clone(),
                RecordType::Aaaa,
                input.ttl_secs,
                valid_peer_v4,
                base_now,
            );
            let key = CacheKey::new(name, RecordType::Aaaa, CacheScope::Mdns);
            if expected_effective == 0 {
                if !matches!(out, CacheInsertOutcome::NotCachedZeroTtl) {
                    return Err(format!(
                        "insert_mdns_nsec_negative did not reject zero/MSB-set TTL: raw={}, got={out:?}",
                        input.ttl_secs
                    ));
                }
                if cache.lookup(&key, base_now).is_some() {
                    return Err(
                        "CacheScope::Mdns NSEC negative entry cached zero/MSB-set TTL".to_owned(),
                    );
                }
            } else {
                if !out.is_cached() {
                    return Err(format!(
                        "insert_mdns_nsec_negative failed on positive effective TTL: raw={}, effective={expected_effective}, got={out:?}",
                        input.ttl_secs
                    ));
                }
                if cache.lookup(&key, base_now).is_none() {
                    return Err(
                        "CacheScope::Mdns NSEC negative entry missing immediately after insert"
                            .to_owned(),
                    );
                }
                let advance_secs = input.advance_secs.min(30);
                let later = base_now.saturating_add(Duration::from_secs(advance_secs));
                let hit = cache.lookup(&key, later);
                if advance_secs >= u64::from(expected_effective) {
                    if hit.is_some() {
                        return Err(
                            "CacheScope::Mdns NSEC negative entry stayed fresh past expiry"
                                .to_owned(),
                        );
                    }
                } else if hit.is_none() {
                    return Err(
                        "CacheScope::Mdns NSEC negative entry expired before expected TTL"
                            .to_owned(),
                    );
                }
            }
            Ok(())
        }
        FuzzMdnsScenario::LookupDualStackScope
        | FuzzMdnsScenario::PolicyPrecedenceAndSearch
        | FuzzMdnsScenario::CnameCrossScope
        | FuzzMdnsScenario::GoodbyeTtlZero
        | FuzzMdnsScenario::ServiceBindingMdns => run_structured_mdns_lookup_scenario(
            input,
            &unicast_server,
            valid_peer_v4,
            valid_peer_v6,
        ),
        FuzzMdnsScenario::TimeoutAndNoPoison => {
            let qname = Name::from_ascii("missing.local.")
                .map_err(|err| format!("static qname failed: {err}"))?;
            let mut tracker = ServerTracker::new();
            let mut rng = SeededDnsRng::new(input.seed);
            let mut machine = ExchangeMachine::new(
                qname,
                RecordType::A,
                DnsClass::In,
                vec![mdns_server.clone()],
                ExchangeConfig {
                    wire_mode: WireMode::Multicast,
                    options: LookupOptions {
                        attempts: DEFAULT_MDNS_MAX_ATTEMPTS,
                        timeout: Duration::from_secs(5),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                Some(base_now.saturating_add(Duration::from_secs(3))),
            );
            let mut now = base_now;
            let mut rounds = 0u8;
            let mut action = machine.start(&mut tracker, &mut rng, LookupTime::same(now));
            loop {
                match action {
                    ExchangeAction::SendQuery {
                        server,
                        transport,
                        packet,
                        deadline,
                    } => {
                        rounds += 1;
                        if rounds > DEFAULT_MDNS_MAX_ATTEMPTS {
                            return Err("mDNS ExchangeMachine exceeded 2 attempt rounds".to_owned());
                        }
                        verify_outbound_mdns_query(&packet, deadline, now)?;
                        if rounds == 1 {
                            // Wrong addr transport error must be ignored.
                            let ignored = machine.handle_event(
                                ExchangeEvent::TransportError {
                                    server: name_server_addr(&unicast_server),
                                    transport: transport.kind(),
                                    error: DnsError::TimedOut,
                                    now: LookupTime::same(now),
                                },
                                &mut tracker,
                                &mut rng,
                            );
                            if ignored.is_some() {
                                return Err(
                                    "mDNS ExchangeMachine accepted wrong-server TransportError"
                                        .to_owned(),
                                );
                            }
                            now = deadline;
                            action = machine
                                .handle_event(
                                    ExchangeEvent::Timeout {
                                        now: LookupTime::same(now),
                                    },
                                    &mut tracker,
                                    &mut rng,
                                )
                                .ok_or("mDNS ExchangeMachine ignored first Timeout")?;
                        } else {
                            action = machine
                                .handle_event(
                                    ExchangeEvent::TransportError {
                                        server: name_server_addr(&server),
                                        transport: transport.kind(),
                                        error: DnsError::Io {
                                            kind: std::io::ErrorKind::NetworkUnreachable,
                                            os_code: None,
                                            message: "fuzz".to_owned(),
                                        },
                                        now: LookupTime::same(now),
                                    },
                                    &mut tracker,
                                    &mut rng,
                                )
                                .ok_or("mDNS ExchangeMachine ignored second TransportError")?;
                        }
                    }
                    ExchangeAction::Complete(Err(_)) => {
                        if rounds != DEFAULT_MDNS_MAX_ATTEMPTS {
                            return Err(format!(
                                "expected {DEFAULT_MDNS_MAX_ATTEMPTS} mDNS rounds, got {rounds}"
                            ));
                        }
                        if !tracker.edns0_allowed(&mdns_server, now) {
                            return Err("mDNS failures poisoned ServerTracker".to_owned());
                        }
                        break;
                    }
                    ExchangeAction::Complete(Ok(_)) => {
                        return Err("unexpected Ok without response".to_owned());
                    }
                }
            }
            Ok(())
        }
    }
}
