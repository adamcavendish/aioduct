use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use aioduct::__fuzz::dns_machine::time::UnixTime;

pub(crate) const MAX_EXCHANGE_STEPS: usize = 256;
pub(crate) const MAX_LOOKUP_STEPS: usize = 512;
pub(crate) const MAX_SYNTHETIC_ADVANCE_SECS: u64 = 86_400;
pub(crate) const FUZZ_WALL_TIME: UnixTime = UnixTime::from_secs(1_700_000_000);
pub(crate) const LABEL_ALPHABET: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-";

/// Transport protocol selector for structured fuzz server specs.
#[derive(Clone, Copy, Debug)]
pub(crate) enum FuzzServerProtocol {
    Udp,
    Tcp,
    DoT,
    DoH,
    DoH3,
    DoQ,
}

/// Initial health profile seeded into [`ServerTracker`] before a fuzz run.
#[derive(Clone, Copy, Debug)]
pub(crate) enum FuzzServerHealth {
    Fresh,
    FastMeasured,
    SlowMeasured,
    BackedOff,
    Edns0Disabled,
}

/// Upstream server specification for structured exchange/lookup fuzzing.
#[derive(Clone, Debug)]
pub(crate) struct FuzzServerSpec {
    pub addr: SocketAddr,
    pub protocol: FuzzServerProtocol,
    pub trust_negative_responses: bool,
    pub initial_health: FuzzServerHealth,
}

/// Scripted RCODE selection for crafted exchange responses.
#[derive(Clone, Copy, Debug)]
pub(crate) enum FuzzRcode {
    NoError,
    NxDomain,
    FormErr,
    ServFail,
    NotImp,
    Refused,
    BadVers,
    Custom(u16),
}

/// Scripted answer payload for crafted exchange responses.
#[derive(Clone, Debug)]
pub(crate) enum FuzzExchangeAnswer {
    Empty,
    MatchingA(Ipv4Addr),
    MatchingAaaa(Ipv6Addr),
    Cname(String),
    UnrelatedTxt,
}

/// Single scripted event fed to [`ExchangeMachine`].
#[derive(Clone, Debug)]
pub(crate) enum FuzzExchangeStepKind {
    CraftedResponse {
        rcode: FuzzRcode,
        tc: bool,
        ad: bool,
        with_edns: bool,
        answer: FuzzExchangeAnswer,
        with_enclosing_soa: bool,
        txid_xor: u16,
        flip_0x20_case: bool,
        tamper_qname: bool,
        tamper_qtype: bool,
        tamper_qclass: bool,
        qr_false: bool,
        tamper_opcode: bool,
        forged_ip: bool,
        forged_port: bool,
        wrong_transport: bool,
        compress: bool,
    },
    RawResponse {
        packet: Vec<u8>,
        tcp_framed: bool,
        forged_ip: bool,
        wrong_transport: bool,
    },
    Timeout,
    TransportError {
        kind: u8,
        stale_addr: bool,
        wrong_transport: bool,
    },
}

/// Timed scripted step for [`ExchangeMachine`].
#[derive(Clone, Debug)]
pub(crate) struct FuzzExchangeStep {
    pub advance_ms: u64,
    pub kind: FuzzExchangeStepKind,
}

/// Structured fuzz input driving [`ExchangeMachine`] and [`ServerTracker`].
#[derive(Clone, Debug)]
pub(crate) struct StructuredExchangeInput {
    pub rng_seed: u64,
    pub qname: String,
    pub qtype: u16,
    pub servers: Vec<FuzzServerSpec>,
    pub attempts: u8,
    pub timeout_ms: u64,
    pub rotate: bool,
    pub edns0: bool,
    pub use_vc: bool,
    pub trust_ad: bool,
    pub use_0x20: bool,
    pub dnssec_ok: bool,
    pub edns_udp_payload_size: u16,
    pub overall_deadline_ms: Option<u64>,
    pub steps: Vec<FuzzExchangeStep>,
}

/// Address-family policy mirror for structured lookup fuzzing.
#[derive(Clone, Copy, Debug)]
pub(crate) enum FuzzAddressFamily {
    Any,
    Ipv4Only,
    Ipv6Only,
    PreferIpv4,
    PreferIpv6,
}

/// Endpoint discovery selection mirror for structured lookup fuzzing.
#[derive(Clone, Debug)]
pub(crate) enum FuzzEndpointSelection {
    Initial,
    Refresh {
        same_view: bool,
        fqdn: Option<String>,
        families: u8,
    },
    Pinned {
        same_view: bool,
        fqdn: Option<String>,
        families: u8,
    },
}

/// Lookup source order selector for structured lookup fuzzing.
#[derive(Clone, Copy, Debug)]
pub(crate) enum FuzzLookupOrder {
    FilesThenDns,
    DnsThenFiles,
    FilesOnly,
    DnsOnly,
    Empty,
    DuplicatedFilesDns,
}

/// Split-DNS domain route specification for structured lookup fuzzing.
#[derive(Clone, Debug)]
pub(crate) struct FuzzDomainRouteSpec {
    pub domain: String,
    pub servers: Vec<FuzzServerSpec>,
    pub search_order: Option<u32>,
    pub timeout_ms: Option<u64>,
}

/// Pre-populated [`DnsCache`] entry specification.
#[derive(Clone, Debug)]
pub(crate) struct FuzzPreCacheSpec {
    pub owner: String,
    pub rtype_kind: u8,
    pub route_domain: Option<String>,
    pub negative: bool,
    pub neg_nxdomain: bool,
    pub soa_enclosing: bool,
    pub soa_in_class: bool,
    pub ttl_secs: u32,
    pub soa_minimum: u32,
    pub trust_negative: bool,
    pub ipv4: Ipv4Addr,
    pub ipv6: Ipv6Addr,
    pub cname_target: String,
}

/// Scripted per-query reply behavior for [`LookupMachine`].
#[derive(Clone, Debug)]
pub(crate) enum FuzzLookupReply {
    DirectAddress {
        ips_v4: Vec<Ipv4Addr>,
        ips_v6: Vec<Ipv6Addr>,
        ttl: u32,
        ad: bool,
    },
    InPacketCnameChain {
        hops: u8,
        terminal_kind: u8,
        ttl: u32,
        loop_back: bool,
        to_onion: bool,
        to_localhost: bool,
        to_route: bool,
    },
    SplitCnameHop {
        hop_id: u8,
        loop_back: bool,
        to_onion: bool,
        to_localhost: bool,
        to_route: bool,
        ttl: u32,
    },
    ConflictingCname {
        with_address: bool,
        with_second_cname: bool,
        with_txt: bool,
        with_rrsig: bool,
        ttl: u32,
    },
    Negative {
        nxdomain: bool,
        soa_mode: u8,
        soa_ttl: u32,
        soa_min: u32,
        ad: bool,
    },
    TruncatedUdp {
        ips_v4: Vec<Ipv4Addr>,
        ips_v6: Vec<Ipv6Addr>,
        ttl: u32,
    },
    EdnsFormErr {
        ips_v4: Vec<Ipv4Addr>,
        ips_v6: Vec<Ipv6Addr>,
        ttl: u32,
    },
    ServerError {
        rcode_idx: u8,
    },
    SpoofedThenTimeout {
        tamper_kind: u8,
    },
    Timeout,
    TransportError {
        kind: u8,
    },
    RawBytes {
        packet: Vec<u8>,
    },
    TriggerOverallDeadline,
}

/// Structured fuzz input driving [`LookupMachine`], [`DnsCache`], and
/// [`ServerTracker`].
#[derive(Clone, Debug)]
pub(crate) struct StructuredLookupInput {
    pub rng_seed: u64,
    pub is_endpoints: bool,
    pub host: String,
    pub port: u16,
    pub address_family: FuzzAddressFamily,
    pub selection: FuzzEndpointSelection,
    pub overall_deadline_ms: Option<u64>,
    pub servers: Vec<FuzzServerSpec>,
    pub search: Vec<String>,
    pub domain_routes: Vec<FuzzDomainRouteSpec>,
    pub ndots: u8,
    pub timeout_ms: u64,
    pub attempts: u8,
    pub rotate: bool,
    pub edns0: bool,
    pub use_vc: bool,
    pub trust_ad: bool,
    pub no_aaaa: bool,
    pub use_0x20: bool,
    pub lookup_order: FuzzLookupOrder,
    pub hosts_text: String,
    pub cache_max_entries: usize,
    pub cache_min_positive_ttl_secs: u64,
    pub cache_max_positive_ttl_secs: u64,
    pub cache_max_negative_ttl_secs: u64,
    pub cache_stale_grace_secs: u64,
    pub pre_cache: Vec<FuzzPreCacheSpec>,
    pub pre_cache_advance_secs: u64,
    pub replies: Vec<FuzzLookupReply>,
    pub pick_order_bits: u64,
    pub inject_stale_id: bool,
    pub second_lookup_advance_secs: u64,
    pub bump_generation_on_second: bool,
}
