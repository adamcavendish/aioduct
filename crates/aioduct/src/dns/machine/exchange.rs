//! Sans-IO single-query DNS exchange state machine.
//!
//! Drives a single `(QNAME, QTYPE, QCLASS)` transaction across configured
//! upstream name servers with zero sockets, zero hidden clock reads, and
//! `#![forbid(unsafe_code)]`:
//! - Fresh random 16-bit transaction ID per transmission
//! - DNS 0x20 QNAME case randomization and strict echo verification
//! - RFC 5452 §9.1 source address/port, transport, and wire response matching
//! - RFC 6891 §6.2.2 / §7 EDNS0 fallback on `FORMERR`/`BADVERS`/`NOTIMP`
//! - RFC 1035 §4.2.1 / RFC 7766 `TC=1` UDP-to-TCP fallback and `use-vc` TCP
//! - Untrusted negative response (`!trust_negative_responses`) continuation
//! - Multi-server, multi-round failover with strict overall deadline clamping

#![forbid(unsafe_code)]

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use crate::core::entropy::SplitMix64;
use crate::core::time::MonoTime;
use crate::dns::config::{
    LookupOptions, NameServer, NameServerProtocol, ValidatedDohEndpoint, ValidatedTlsServerName,
};
use crate::dns::mdns::{
    DEFAULT_MDNS_ATTEMPT_TIMEOUT, DEFAULT_MDNS_MAX_ATTEMPTS, MAX_MDNS_CACHE_TTL_SECS,
    has_mdns_nsec_negative_proof, is_mdns_name, mdns_nsec_contradicts_answer, socket_addr_scope_id,
};
use crate::dns::servers::ServerTracker;
use crate::dns::wire::{
    DEFAULT_EDNS_UDP_PAYLOAD_SIZE, DOQ_QUERY_PADDING_BLOCK_SIZE, DnsClass, MAX_DNS_MESSAGE_LEN,
    Message, Name, Opcode, OptRecord, QueryOptions, Rcode, Rdata, RecordType, WireMode,
    build_query, decode_message_resilient, decode_truncated_header_and_question, encode_message,
    encode_message_with_block_padding, validate_response_matches_query,
    wire_has_edns_tcp_keepalive,
};
use crate::dns::{DnsError, DnsQuicKind, DnsResponseMismatchKind, DnsSection, DnsWireKind};

/// Randomness source for DNS transaction IDs and DNS 0x20 QNAME case bits.
///
/// Production drivers supply cryptographic entropy; deterministic tests and
/// Miri runs use [`SeededDnsRng`].
pub trait DnsRng {
    /// Generate a 16-bit random value (used for DNS transaction IDs).
    fn next_u16(&mut self) -> Result<u16, DnsError>;
    /// Generate a 64-bit random value (used for DNS 0x20 case entropy).
    fn next_u64(&mut self) -> Result<u64, DnsError>;
}

/// Pure-`std` deterministic SplitMix64 PRNG for reproducible tests and Miri
/// verification without external RNG dependencies.
///
/// Not cryptographically secure; network drivers must inject a cryptographic
/// [`DnsRng`] implementation for live traffic.
#[derive(Clone, Debug)]
pub struct SeededDnsRng {
    inner: SplitMix64,
}

impl SeededDnsRng {
    /// Create a new deterministic RNG seeded with `seed`.
    pub const fn new(seed: u64) -> Self {
        Self {
            inner: SplitMix64::new(seed),
        }
    }
}

impl DnsRng for SeededDnsRng {
    fn next_u16(&mut self) -> Result<u16, DnsError> {
        Ok(self.inner.next_u16())
    }

    fn next_u64(&mut self) -> Result<u64, DnsError> {
        Ok(self.inner.next_u64())
    }
}

/// Apply DNS 0x20 ASCII case randomization to `name` using fresh bits from
/// `rng`, preserving exact wire structure and non-alphabetic octets.
pub fn randomize_name_case(
    name: &Name,
    rng: &mut (impl DnsRng + ?Sized),
) -> Result<Name, DnsError> {
    let alpha_count: usize = name
        .labels()
        .flat_map(|label| label.iter())
        .filter(|byte| byte.is_ascii_alphabetic())
        .count();
    if alpha_count == 0 {
        return Ok(name.clone());
    }

    // A valid DNS wire name has at most 253 label octets (<= 253 ASCII letters),
    // so at most four 64-bit words (32 bytes = 256 bits) suffice without bit reuse.
    let words = alpha_count.div_ceil(64).min(4);
    let mut entropy = [0u8; 32];
    for word_idx in 0..words {
        let bytes = rng.next_u64()?.to_le_bytes();
        let start = word_idx * 8;
        entropy[start..start + 8].copy_from_slice(&bytes);
    }
    Ok(name.apply_0x20_bits(&entropy[..words * 8]))
}

/// Configuration for a single-query Sans-IO DNS exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExchangeConfig {
    /// Resolver options (`timeout`, `attempts`, `rotate`, `edns0`, `use_vc`,
    /// `trust_ad`).
    pub options: LookupOptions,
    /// Randomize ASCII letter case on outbound QNAMEs (DNS 0x20) and enforce
    /// exact-case echo on responses (default `true`).
    pub use_0x20: bool,
    /// Set the EDNS0 `DO` (DNSSEC OK) bit on outbound OPT records (default
    /// `false`).
    pub dnssec_ok: bool,
    /// Enable client-side DNSSEC validation wire semantics on non-mDNS
    /// queries: always emit EDNS0 `DO=1` + `CD=1` (RFC 4035 §§3.2.1–3.2.2),
    /// omit `AD` and never downgrade past EDNS0 on `FORMERR`/`BADVERS`/`NOTIMP`,
    /// allow RFC 6672 `YXDOMAIN` responses to reach the validator, and treat
    /// server failures as cryptographically protected per RFC 9460 §3.1.
    pub dnssec_validating: bool,
    /// Wire encoding/decoding mode (default [`WireMode::Unicast`]).
    pub wire_mode: WireMode,
    /// Advertised EDNS0 UDP payload size in octets (default `1232`; clamped up
    /// to `512` per RFC 6891 §6.2.3).
    pub edns_udp_payload_size: u16,
}

impl Default for ExchangeConfig {
    fn default() -> Self {
        Self::from_options(LookupOptions::default())
    }
}

impl ExchangeConfig {
    /// Construct an [`ExchangeConfig`] from [`LookupOptions`] with safe
    /// defaults (`use_0x20: true`, `dnssec_ok: false`, `WireMode::Unicast`,
    /// `edns_udp_payload_size: 1232`).
    pub fn from_options(options: LookupOptions) -> Self {
        Self {
            options,
            use_0x20: true,
            dnssec_ok: false,
            dnssec_validating: false,
            wire_mode: WireMode::Unicast,
            edns_udp_payload_size: DEFAULT_EDNS_UDP_PAYLOAD_SIZE,
        }
    }
}

/// Transport protocol to use when executing an [`ExchangeAction::SendQuery`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum QueryTransport {
    /// Standard DNS over UDP (RFC 1035 §4.2.1).
    Udp,
    /// DNS over TCP (RFC 1035 §4.2.2, RFC 7766); stream drivers apply 2-byte
    /// length framing via `dns::wire::encode_tcp_frame` / `decode_tcp_frame`.
    Tcp,
    /// DNS over TLS (RFC 7858).
    DoT {
        /// Pre-validated TLS server name (SNI / certificate identity) for verification.
        tls_server_name: Arc<ValidatedTlsServerName>,
    },
    /// DNS over HTTPS (RFC 8484, HTTP/2 or HTTP/1.1 over TLS).
    DoH {
        /// Pre-validated HTTPS endpoint URL, SNI, authority, and HTTP/1.1 + HTTP/2 URIs.
        endpoint: Arc<ValidatedDohEndpoint>,
    },
    /// DNS over HTTP/3 (RFC 8484 over RFC 9114 HTTP/3 and QUIC).
    DoH3 {
        /// Pre-validated HTTPS endpoint URL, SNI, authority, and HTTP/3 request URI.
        endpoint: Arc<ValidatedDohEndpoint>,
    },
    /// DNS over QUIC (RFC 9250).
    DoQ {
        /// Pre-validated TLS server name (SNI / certificate identity) for verification.
        tls_server_name: Arc<ValidatedTlsServerName>,
    },
    /// Multicast DNS transport seam (RFC 6762).
    Mdns,
}

impl QueryTransport {
    /// Return the discriminant [`QueryTransportKind`] for this transport.
    pub fn kind(&self) -> QueryTransportKind {
        match self {
            Self::Udp => QueryTransportKind::Udp,
            Self::Tcp => QueryTransportKind::Tcp,
            Self::DoT { .. } => QueryTransportKind::DoT,
            Self::DoH { .. } => QueryTransportKind::DoH,
            Self::DoH3 { .. } => QueryTransportKind::DoH3,
            Self::DoQ { .. } => QueryTransportKind::DoQ,
            Self::Mdns => QueryTransportKind::Mdns,
        }
    }

    /// Returns `true` for connectionless datagram transports (`Udp`, `Mdns`).
    pub fn is_datagram(&self) -> bool {
        self.kind().is_datagram()
    }

    /// Returns `true` for connected stream/request-response transports
    /// (`Tcp`, `DoT`, `DoH`, `DoH3`, `DoQ`).
    pub fn is_stream(&self) -> bool {
        self.kind().is_stream()
    }

    /// Returns `true` for transports whose outer framing/stream layer provides
    /// unambiguous query/response correlation with DNS Message ID `0` and
    /// without DNS 0x20 QNAME case randomization (DoH and DoH3 per RFC 8484
    /// §4.1; DoQ per RFC 9250 §4.2.1).
    pub const fn uses_zero_message_id(&self) -> bool {
        matches!(
            self,
            Self::DoH { .. } | Self::DoH3 { .. } | Self::DoQ { .. }
        )
    }

    /// Select the initial [`QueryTransport`] for `server` given `use_vc` and
    /// `wire_mode`.
    fn from_server(server: &NameServer, use_vc: bool, wire_mode: WireMode) -> Self {
        match &server.protocol {
            NameServerProtocol::Udp => {
                if wire_mode == WireMode::Multicast {
                    Self::Mdns
                } else if use_vc {
                    //= references/rfc/rfc7766.txt#section-5
                    //# Stub resolvers and recursive
                    //# resolvers MAY elect to send either TCP or UDP queries depending on
                    //# local operational reasons.  TCP MAY be used before sending any UDP
                    //# queries.
                    Self::Tcp
                } else {
                    Self::Udp
                }
            }
            NameServerProtocol::Tcp => {
                //= references/rfc/rfc7766.txt#section-5
                //# o  Stub resolver implementations (e.g., an operating system's DNS
                //#    resolution library) MUST support TCP since to do otherwise would
                //#    limit the interoperability between their own clients and upstream
                //#    servers.
                Self::Tcp
            }
            NameServerProtocol::DoT { tls_server_name } => Self::DoT {
                tls_server_name: Arc::clone(tls_server_name),
            },
            NameServerProtocol::DoH { endpoint } => Self::DoH {
                endpoint: Arc::clone(endpoint),
            },
            NameServerProtocol::DoH3 { endpoint } => Self::DoH3 {
                endpoint: Arc::clone(endpoint),
            },
            NameServerProtocol::DoQ { tls_server_name } => Self::DoQ {
                tls_server_name: Arc::clone(tls_server_name),
            },
            NameServerProtocol::Mdns => Self::Mdns,
        }
    }
}

/// Tag identifying which transport delivered a response or transport error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QueryTransportKind {
    Udp,
    Tcp,
    DoT,
    DoH,
    DoH3,
    DoQ,
    Mdns,
}

impl QueryTransportKind {
    /// Returns `true` for connectionless datagram transports (`Udp`, `Mdns`).
    pub const fn is_datagram(self) -> bool {
        matches!(self, Self::Udp | Self::Mdns)
    }

    /// Returns `true` for connected stream/request-response transports
    /// (`Tcp`, `DoT`, `DoH`, `DoH3`, `DoQ`).
    pub const fn is_stream(self) -> bool {
        !self.is_datagram()
    }
}

/// Validated response produced by a completed [`ExchangeMachine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExchangeResponse {
    /// Decoded and RFC 5452-validated DNS response message.
    pub message: Message,
    /// Upstream server that answered (preserving `trust_negative_responses`).
    pub server: NameServer,
    /// Concrete sender socket address that delivered this response (equals
    /// `server.addr` for unicast transports; carries the responder's unicast
    /// address including any IPv6 `scope_id` for Multicast DNS).
    pub responder_addr: SocketAddr,
    /// Resolved IPv6 interface `scope_id` for link-local `fe80::` answers
    /// returned over Multicast DNS (`0` when unavailable, ambiguous, or
    /// non-mDNS).
    pub responder_scope_id: u32,
    /// Measured round-trip time of the successful transmission.
    pub rtt: Duration,
    /// `true` if the response arrived over plain DNS-over-TCP.
    pub used_tcp: bool,
    /// `true` if an EDNS0 OPT record was advertised on the query that elicited
    /// this response.
    pub edns0_used: bool,
    /// HTTP `Age` header value in seconds reported on a DoH response (`0` for
    /// non-DoH or unaged responses). When `dnssec_validating` is active, RR
    /// TTLs are aged immediately while `SOA` `MINIMUM` aging is deferred until
    /// after cryptographic verification completes.
    pub age_secs: u32,
    /// Fatal failure observed on a sibling protected server while retaining an
    /// untrusted negative fallback under `dnssec_validating`. If the fallback
    /// validates `Secure`, cryptographic proof supersedes this failure; if it
    /// validates `Insecure`, `ValidatedExchange` fails closed with this error
    /// per RFC 9460 §3.1.
    pub suppressed_protected_failure: Option<Box<(SocketAddr, DnsError)>>,
    /// Per-server failed attempt counts accumulated before this response
    /// arrived under `dnssec_validating`, so failover after a `Bogus` verdict
    /// deducts already-consumed attempts instead of retrying dead servers past
    /// their configured attempt budget (`None` when zero prior attempts failed).
    pub failed_server_attempts: Option<Box<[(NameServer, u8)]>>,
}

/// Dual monotonic timestamps separating per-lookup execution timers from
/// persistent resolver store timestamps (`DnsCache`, `ServerTracker`).
///
/// - `execution` is anchored to the driving runtime/transport clock (`T::now()`)
///   and governs overall deadlines, per-attempt deadlines, and measured RTTs.
/// - `store` is anchored to the resolver's persistent clock domain
///   (`MonoClock::system()` for `DnsResolver<SystemClock>`, or the shared
///   runtime timeline for `DnsResolver<R>`) and governs `DnsCache` TTLs,
///   `ServerTracker` backoff/SRTT/EDNS0 cooldowns, and emitted answer TTLs.
///
/// When a resolver is bound to a single runtime (`DnsResolver<R>`), both fields
/// carry the exact same `MonoTime` sampled from one clock read ([`Self::same`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LookupTime {
    pub execution: MonoTime,
    pub store: MonoTime,
}

impl LookupTime {
    /// Constructs a [`LookupTime`] where both execution and persistent store
    /// share the same monotonic timestamp.
    pub const fn same(now: MonoTime) -> Self {
        Self {
            execution: now,
            store: now,
        }
    }
}

/// Action emitted by [`ExchangeMachine::start`] or
/// [`ExchangeMachine::handle_event`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExchangeAction {
    /// Transmit raw DNS wire `packet` (unframed; stream drivers apply 2-byte
    /// TCP length framing) to `server` via `transport`, waiting until
    /// `deadline` (in the lookup's `execution` clock domain).
    SendQuery {
        server: NameServer,
        transport: QueryTransport,
        packet: Vec<u8>,
        deadline: MonoTime,
    },
    /// The exchange reached a terminal result.
    Complete(Result<ExchangeResponse, DnsError>),
}

/// I/O or timer event fed into [`ExchangeMachine::handle_event`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExchangeEvent<'a> {
    /// A raw DNS wire message (deframed for stream transports) arrived from
    /// `from` over `transport` at `now`.
    Response {
        from: SocketAddr,
        transport: QueryTransportKind,
        packet: &'a [u8],
        now: LookupTime,
    },
    /// A DNS-over-HTTPS wire message arrived from `from` with an HTTP `Age`
    /// header value `age_secs` (RFC 8484 §5.1) at `now`.
    DohResponse {
        from: SocketAddr,
        packet: &'a [u8],
        age_secs: u32,
        now: LookupTime,
    },
    /// A DNS-over-HTTP/3 wire message arrived from `from` with an HTTP `Age`
    /// header value `age_secs` (RFC 8484 §5.1) at `now`.
    Doh3Response {
        from: SocketAddr,
        packet: &'a [u8],
        age_secs: u32,
        now: LookupTime,
    },
    /// A Multicast DNS wire message arrived from `from` with resolved IPv6
    /// link-local interface `scope_id` (`0` if unavailable or ambiguous) at
    /// `now`.
    MdnsResponse {
        from: SocketAddr,
        scope_id: u32,
        packet: &'a [u8],
        now: LookupTime,
    },
    /// The active attempt deadline elapsed at `now`.
    Timeout { now: LookupTime },
    /// A transport-layer error occurred for `(server, transport)` at `now`.
    TransportError {
        server: SocketAddr,
        transport: QueryTransportKind,
        error: DnsError,
        now: LookupTime,
    },
}

struct TransmissionPlan {
    server_idx: usize,
    transport: QueryTransport,
    edns0_used: bool,
    edns0_retried: bool,
    tcp_fallback_used: bool,
    attempt_deadline: MonoTime,
}

#[derive(Debug)]
struct InFlightAttempt {
    server_idx: usize,
    transport: QueryTransport,
    query: Message,
    sent_at: MonoTime,
    attempt_deadline: MonoTime,
    edns0_used: bool,
    edns0_retried: bool,
    tcp_fallback_used: bool,
}

#[derive(Debug)]
enum MachineState {
    Idle,
    InFlight(Box<InFlightAttempt>),
    Completed,
}

/// Pure Sans-IO state machine for one `(QNAME, QTYPE, QCLASS)` DNS exchange.
#[derive(Debug)]
pub struct ExchangeMachine {
    name: Name,
    qtype: RecordType,
    qclass: DnsClass,
    servers: Vec<NameServer>,
    config: ExchangeConfig,
    deadline: Option<MonoTime>,
    state: MachineState,
    server_order: Vec<usize>,
    untrusted_negative_servers: Vec<bool>,
    failed_attempts: Vec<u8>,
    round: usize,
    max_rounds: usize,
    cursor: usize,
    fallback_negative: Option<ExchangeResponse>,
    last_failure: Option<(SocketAddr, DnsError)>,
    fatal_protected_failure: Option<(SocketAddr, DnsError)>,
    fatal_encrypted_failure: Option<(SocketAddr, DnsError)>,
    any_non_timeout_failure: bool,
    had_timeout_failure: bool,
}

impl ExchangeMachine {
    /// Create a new idle exchange state machine for `(name, qtype, qclass)`
    /// against `servers` under `config` and optional overall `deadline`.
    pub fn new(
        name: Name,
        qtype: RecordType,
        qclass: DnsClass,
        servers: Vec<NameServer>,
        config: ExchangeConfig,
        deadline: Option<MonoTime>,
    ) -> Self {
        let server_count = servers.len();
        let max_rounds = if is_all_mdns_servers(&servers) {
            usize::from(config.options.attempts.clamp(1, DEFAULT_MDNS_MAX_ATTEMPTS))
        } else {
            usize::from(config.options.attempts.max(1))
        };
        Self {
            name,
            qtype,
            qclass,
            servers,
            config,
            deadline,
            state: MachineState::Idle,
            server_order: Vec::new(),
            untrusted_negative_servers: vec![false; server_count],
            failed_attempts: vec![0; server_count],
            round: 0,
            max_rounds,
            cursor: 0,
            fallback_negative: None,
            last_failure: None,
            fatal_protected_failure: None,
            fatal_encrypted_failure: None,
            any_non_timeout_failure: false,
            had_timeout_failure: false,
        }
    }

    /// Returns `true` once the exchange has reached a terminal state.
    pub fn is_complete(&self) -> bool {
        matches!(self.state, MachineState::Completed)
    }

    /// Start the exchange at `now`, returning the first [`ExchangeAction`]
    /// (`SendQuery` or immediate `Complete`).
    pub fn start(
        &mut self,
        tracker: &mut ServerTracker,
        rng: &mut (impl DnsRng + ?Sized),
        now: LookupTime,
    ) -> ExchangeAction {
        if !matches!(self.state, MachineState::Idle) {
            return ExchangeAction::Complete(Err(DnsError::TimedOut));
        }
        if self.servers.is_empty() {
            return self.finish_err(DnsError::NoNameServers);
        }
        if self.is_deadline_expired(now.execution) {
            return self.finish_err(DnsError::TimedOut);
        }

        self.server_order =
            tracker.select_order(&self.servers, self.config.options.rotate, now.store);
        self.round = 0;
        self.cursor = 0;
        self.dispatch_next_server(tracker, rng, now)
    }

    /// Process an incoming I/O or timer [`ExchangeEvent`].
    ///
    /// Returns `None` when the event is ignored (for example, a spoofed or
    /// malformed UDP packet, a stale event from an earlier server, or any
    /// event delivered after completion) so the driver continues waiting.
    pub fn handle_event(
        &mut self,
        event: ExchangeEvent<'_>,
        tracker: &mut ServerTracker,
        rng: &mut (impl DnsRng + ?Sized),
    ) -> Option<ExchangeAction> {
        let MachineState::InFlight(attempt) = &self.state else {
            return None;
        };

        match event {
            ExchangeEvent::Timeout { now } => {
                let server_idx = attempt.server_idx;
                if attempt.transport != QueryTransport::Mdns {
                    tracker.record_failure(&self.servers[server_idx], now.store);
                }
                self.record_attempt_failure(server_idx, DnsError::TimedOut);
                Some(self.dispatch_next_server(tracker, rng, now))
            }
            ExchangeEvent::TransportError {
                server: err_addr,
                transport: err_transport,
                error,
                now,
            } => {
                if self.is_deadline_expired(now.execution) {
                    return Some(self.finish_deadline_expired(None));
                }
                let server_idx = attempt.server_idx;
                let expected_addr = self.servers[server_idx].addr;
                if err_addr != expected_addr || err_transport != attempt.transport.kind() {
                    return None;
                }
                if attempt.transport != QueryTransport::Mdns {
                    tracker.record_failure(&self.servers[server_idx], now.store);
                }
                self.record_attempt_failure(server_idx, error);
                Some(self.dispatch_next_server(tracker, rng, now))
            }
            ExchangeEvent::Response {
                from,
                transport,
                packet,
                now,
            } => {
                let scope_id = socket_addr_scope_id(from);
                self.handle_response(from, scope_id, transport, packet, 0, now, tracker, rng)
            }
            ExchangeEvent::DohResponse {
                from,
                packet,
                age_secs,
                now,
            } => self.handle_response(
                from,
                0,
                QueryTransportKind::DoH,
                packet,
                age_secs,
                now,
                tracker,
                rng,
            ),
            ExchangeEvent::Doh3Response {
                from,
                packet,
                age_secs,
                now,
            } => self.handle_response(
                from,
                0,
                QueryTransportKind::DoH3,
                packet,
                age_secs,
                now,
                tracker,
                rng,
            ),
            ExchangeEvent::MdnsResponse {
                from,
                scope_id,
                packet,
                now,
            } => {
                // Respect the driver's validated `scope_id` verbatim so an
                // explicitly cleared `0` (ambiguous or excluded interface) is
                // never overwritten with raw unvalidated `from.scope_id()`.
                self.handle_response(
                    from,
                    scope_id,
                    QueryTransportKind::Mdns,
                    packet,
                    0,
                    now,
                    tracker,
                    rng,
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_response(
        &mut self,
        from: SocketAddr,
        responder_scope_id: u32,
        transport: QueryTransportKind,
        packet: &[u8],
        age_secs: u32,
        now: LookupTime,
        tracker: &mut ServerTracker,
        rng: &mut (impl DnsRng + ?Sized),
    ) -> Option<ExchangeAction> {
        if self.is_deadline_expired(now.execution) {
            return Some(self.finish_deadline_expired(None));
        }

        let MachineState::InFlight(attempt) = &self.state else {
            return None;
        };

        let server_idx = attempt.server_idx;
        let expected_addr = self.servers[server_idx].addr;
        let expected_transport = attempt.transport.kind();
        let is_mdns = attempt.transport == QueryTransport::Mdns;

        if is_mdns {
            //= references/rfc/rfc6762.txt#section-6
            //# The source UDP port in all Multicast DNS responses MUST be 5353 (the
            //# well-known port assigned to mDNS).  Multicast DNS implementations
            //# MUST silently ignore any Multicast DNS responses they receive where
            //# the source UDP port is not 5353.
            if transport != QueryTransportKind::Mdns
                || from.port() != expected_addr.port()
                || from.ip().is_unspecified()
                || from.ip().is_multicast()
            {
                return None;
            }
            if expected_addr.ip().is_loopback() {
                if !from.ip().is_loopback() || from.is_ipv4() != expected_addr.is_ipv4() {
                    return None;
                }
            } else if !expected_addr.ip().is_multicast() {
                if from != expected_addr {
                    return None;
                }
            } else if from.ip().is_loopback()
                || matches!(from.ip(), IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
            {
                return None;
            }
        } else {
            //= references/rfc/rfc5452.txt#section-9.1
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
            if from != expected_addr || transport != expected_transport {
                return None;
            }
        }

        let decode_mode = if is_mdns {
            WireMode::Multicast
        } else {
            self.config.wire_mode
        };
        let mut response = match decode_message_resilient(packet, decode_mode) {
            Ok(msg) => msg,
            Err(wire_err) => {
                // RFC 1035 §4.2.1 / RFC 7766 §4 / RFC 9250: some servers and
                // forwarders cut a `TC=1` response mid-section or mid-RR while
                // leaving the 12-byte header and Question intact. Recover the
                // header + Question so full RFC 5452 / 0x20 validation runs
                // before triggering UDP->TCP fallback or classifying a
                // truncated stream response (`TruncatedTcpResponse`).
                let is_truncation_wire_err = matches!(
                    &wire_err,
                    DnsError::Wire(
                        DnsWireKind::TruncatedSection {
                            section: DnsSection::Answer
                                | DnsSection::Authority
                                | DnsSection::Additional,
                        } | DnsWireKind::UnexpectedEof
                            | DnsWireKind::RecordLimitExceeded { .. }
                    )
                );
                if !is_mdns
                    && is_truncation_wire_err
                    && let Some(truncated_msg) =
                        decode_truncated_header_and_question(packet, decode_mode)
                {
                    truncated_msg
                } else {
                    if attempt.transport.is_datagram() {
                        return None;
                    }
                    tracker.record_failure(&self.servers[server_idx], now.store);
                    let failure = match wire_err {
                        DnsError::Wire(kind) => DnsError::MalformedResponse(kind),
                        other => other,
                    };
                    self.record_attempt_failure(server_idx, failure);
                    return Some(self.dispatch_next_server(tracker, rng, now));
                }
            }
        };

        if is_mdns {
            //= references/rfc/rfc6762.txt#section-18.3
            //# Multicast DNS messages received with an OPCODE other than zero MUST
            //# be silently ignored.
            //
            //= references/rfc/rfc6762.txt#section-18.11
            //# Multicast DNS messages received with non-zero Response Codes MUST be
            //# silently ignored.
            //
            // RFC 6762 §18.5 / RFC 2181 §9: never cache partial RRsets or
            // accept empty truncated (`TC=1`) legacy unicast replies as NODATA.
            if !response.header.qr
                || response.header.tc
                || response.header.opcode != Opcode::Query
                || response.rcode() != Rcode::NoError
            {
                return None;
            }
        }

        if matches!(attempt.transport, QueryTransport::DoQ { .. })
            && (response.has_edns_tcp_keepalive() || wire_has_edns_tcp_keepalive(packet))
        {
            //= references/rfc/rfc9250.txt#section-5.5.2
            //# Clients and servers MUST NOT send
            //# the edns-tcp-keepalive EDNS(0) Option [RFC7828] in any messages sent
            //# on a DoQ connection (because it is specific to the use of TCP/TLS as
            //# a transport).
            tracker.record_failure(&self.servers[server_idx], now.store);
            self.record_attempt_failure(
                server_idx,
                DnsError::Quic {
                    kind: DnsQuicKind::Protocol,
                    message: "DoQ response contained forbidden edns-tcp-keepalive option (RFC 9250 §5.5.2)".to_owned(),
                },
            );
            return Some(self.dispatch_next_server(tracker, rng, now));
        }

        //= references/rfc/rfc7858.txt#section-3.3
        //# Since pipelined responses can arrive out of order, clients MUST match
        //# responses to outstanding queries on the same TLS connection using the
        //# Message ID.  If the response contains a Question Section, the client
        //# MUST match the QNAME, QCLASS, and QTYPE fields.
        // Outbound DoH queries skip 0x20 randomization for HTTP cache
        // friendliness (RFC 8484 §4.1), DoQ uses stream-level correlation with
        // Message ID 0 (RFC 9250 §4.2.1), and mDNS responders routinely echo
        // their canonical capitalization (RFC 6762 §16); all enforce standard
        // RFC 4343 case-insensitive QNAME matching.
        let enforce_0x20 =
            self.config.use_0x20 && !is_mdns && !attempt.transport.uses_zero_message_id();
        if let Err(mismatch) = validate_exchange_response(&attempt.query, &response, enforce_0x20) {
            if attempt.transport.is_datagram() {
                return None;
            }
            tracker.record_failure(&self.servers[server_idx], now.store);
            self.record_attempt_failure(server_idx, mismatch);
            return Some(self.dispatch_next_server(tracker, rng, now));
        }

        if age_secs > 0 {
            if self.config.dnssec_validating {
                // Keep `SOA` wire RDATA intact until DNSSEC verification
                // finishes; `ValidatedExchange` ages `SOA` `MINIMUM` afterwards.
                response.apply_age_secs_ttls_only(age_secs);
            } else {
                response.apply_age_secs(age_secs);
            }
        }
        if is_mdns {
            // RFC 6762 §6.7: clamp all RR TTLs in legacy unicast responses to
            // at most 10 seconds so one-shot clients without a continuous port
            // 5353 listener never retain long-lived stale records.
            response.clamp_ttl_secs(MAX_MDNS_CACHE_TTL_SECS);
        }

        let sent_at = attempt.sent_at;
        let attempt_deadline = attempt.attempt_deadline;
        let edns0_used = attempt.edns0_used;
        let edns0_retried = attempt.edns0_retried;
        let tcp_fallback_used = attempt.tcp_fallback_used;
        let active_transport = attempt.transport.clone();
        let rcode = response.rcode();

        if is_mdns {
            let rtt = now.execution.saturating_duration_since(sent_at);
            let negative = is_negative_response(
                &response,
                &self.name,
                self.qtype,
                self.qclass,
                NegativeCheckScope::Mdns,
            );
            let exchange_response = ExchangeResponse {
                message: response,
                server: self.servers[server_idx].clone(),
                responder_addr: from,
                responder_scope_id,
                rtt,
                used_tcp: false,
                edns0_used: false,
                age_secs: 0,
                suppressed_protected_failure: None,
                failed_server_attempts: None,
            };
            if !negative {
                // Reject contradictory packets that pair any matching positive
                // answer RR (`qtype` or `CNAME`, or any non-NSEC/pseudo RR for
                // `QTYPE=ANY`, including across in-packet mDNS CNAME hops) with
                // a synthesized RFC 6762 §6.1/§6.2 `NSEC` asserting that same
                // record type does not exist.
                if mdns_answer_chain_contradicted_by_nsec(
                    &exchange_response.message,
                    &self.name,
                    self.qtype,
                    self.qclass,
                ) {
                    return None;
                }
                return Some(self.finish_ok(exchange_response));
            }
            if has_mdns_nsec_negative_proof(&exchange_response.message, &self.name, self.qtype) {
                return Some(self.finish_ok(exchange_response));
            }
            // RFC 6762 §§6, 6.1: mDNS responders only emit positive records or
            // synthesized NSEC negative proofs; silently discard empty or
            // unrelated non-NSEC packets so timeout / RFC 8767 serve-stale
            // semantics remain intact.
            return None;
        }

        // RFC 6891 §6.2.2 / §7: if EDNS0 was advertised and the server returns
        // FORMERR, BADVERS, or NOTIMP, cache EDNS0 downgrade and retry the same
        // server once without an OPT record (except when validating DNSSEC,
        // which mandates EDNS0 `DO=1` per RFC 4035 §3.2.1, or on DoQ, which
        // mandates EDNS(0) Padding per RFC 9250 §5.4).
        if edns0_used
            && !edns0_retried
            && !self.config.dnssec_validating
            && !matches!(active_transport, QueryTransport::DoQ { .. })
            && matches!(rcode, Rcode::FormErr | Rcode::BadVers | Rcode::NotImp)
        {
            //= references/rfc/rfc6891.txt#section-7
            //# Extended agents MUST be prepared for handling interactions with
            //# unextended clients in the face of new protocol elements and fall back
            //# gracefully to unextended DNS when needed.
            tracker.record_edns0_failure(&self.servers[server_idx], now.store);
            return Some(self.emit_transmission(
                TransmissionPlan {
                    server_idx,
                    transport: active_transport,
                    edns0_used: false,
                    edns0_retried: true,
                    tcp_fallback_used,
                    attempt_deadline,
                },
                rng,
                now.execution,
            ));
        }

        // Server-side error RCODEs fail this attempt and advance to the next server.
        // When validating DNSSEC, allow `RCODE=YXDOMAIN` through so the
        // validator can verify RFC 6672 signed `DNAME` overflow proofs.
        let rcode_allowed = matches!(rcode, Rcode::NoError | Rcode::NxDomain)
            || (self.config.dnssec_validating && rcode == Rcode::YxDomain);
        if !rcode_allowed {
            tracker.record_failure(&self.servers[server_idx], now.store);
            self.record_attempt_failure(
                server_idx,
                DnsError::ServerRcode {
                    rcode: rcode.raw_u16(),
                },
            );
            return Some(self.dispatch_next_server(tracker, rng, now));
        }

        // RFC 1035 §4.2.1 / RFC 7766 §4: truncated UDP response triggers an
        // immediate TCP retry against the same server with a fresh TXID.
        if response.header.tc {
            //= references/rfc/rfc1035.txt#section-4.2.1
            //# Messages carried by UDP are restricted to 512 bytes (not counting the IP
            //# or UDP headers).  Longer messages are truncated and the TC bit is set in
            //# the header.
            if active_transport == QueryTransport::Udp && !tcp_fallback_used {
                //= references/rfc/rfc7766.txt#section-4
                //# When the client receives
                //# such a response, it takes the TC flag as an indication that it should
                //# retry over TCP instead.
                let next_edns0 = self.config.dnssec_validating
                    || (edns0_used
                        && self.config.options.edns0
                        && tracker.edns0_allowed(&self.servers[server_idx], now.store));
                return Some(self.emit_transmission(
                    TransmissionPlan {
                        server_idx,
                        transport: QueryTransport::Tcp,
                        edns0_used: next_edns0,
                        edns0_retried,
                        tcp_fallback_used: true,
                        attempt_deadline,
                    },
                    rng,
                    now.execution,
                ));
            }
            if active_transport.is_stream() || tcp_fallback_used {
                tracker.record_failure(&self.servers[server_idx], now.store);
                self.record_attempt_failure(server_idx, DnsError::TruncatedTcpResponse);
                return Some(self.dispatch_next_server(tracker, rng, now));
            }
        }

        let rtt = now.execution.saturating_duration_since(sent_at);
        // When DNSSEC validation is active, defer `record_success` until
        // `ValidatedExchange` verifies the response so a persistently `Bogus`
        // upstream never resets its exponential backoff or poisons SRTT.
        if !self.config.dnssec_validating {
            tracker.record_success(&self.servers[server_idx], rtt, now.store);
        }

        let negative = is_negative_response(
            &response,
            &self.name,
            self.qtype,
            self.qclass,
            NegativeCheckScope::Unicast,
        );
        let exchange_response = ExchangeResponse {
            message: response,
            server: self.servers[server_idx].clone(),
            responder_addr: from,
            responder_scope_id: 0,
            rtt,
            used_tcp: active_transport == QueryTransport::Tcp,
            edns0_used,
            age_secs,
            suppressed_protected_failure: None,
            failed_server_attempts: None,
        };

        if negative && !exchange_response.server.trust_negative_responses {
            self.untrusted_negative_servers[server_idx] = true;
            let should_store = self.fallback_negative.as_ref().is_none_or(|existing| {
                !existing.server.is_encrypted() && exchange_response.server.is_encrypted()
            });
            if should_store {
                self.fallback_negative = Some(exchange_response);
            }
            return Some(self.dispatch_next_server(tracker, rng, now));
        }

        Some(self.finish_ok(exchange_response))
    }

    fn dispatch_next_server(
        &mut self,
        tracker: &ServerTracker,
        rng: &mut (impl DnsRng + ?Sized),
        now: LookupTime,
    ) -> ExchangeAction {
        // Any prior attempt has already settled (succeeded with untrusted
        // negative or recorded its failure) before reaching dispatch; clear
        // `InFlight` so deadline expiry only treats genuinely remaining or
        // in-progress servers as unanswered.
        self.state = MachineState::Idle;
        if self.is_deadline_expired(now.execution) {
            return self.finish_deadline_expired(None);
        }

        //= references/rfc/rfc1035.txt#section-4.2.1
        //# - The client should try other servers and server addresses
        //#   before repeating a query to a specific address of a server.
        while self.round < self.max_rounds {
            while self.cursor < self.server_order.len() {
                let server_idx = self.server_order[self.cursor];
                self.cursor += 1;
                if !self.untrusted_negative_servers[server_idx] {
                    return self.send_fresh_attempt(server_idx, tracker, rng, now);
                }
            }
            self.round += 1;
            self.cursor = 0;
        }

        if let Some(fallback) = self.take_fallback_response(None) {
            return self.finish_ok(fallback);
        }

        self.finish_exhausted()
    }

    fn send_fresh_attempt(
        &mut self,
        server_idx: usize,
        tracker: &ServerTracker,
        rng: &mut (impl DnsRng + ?Sized),
        now: LookupTime,
    ) -> ExchangeAction {
        let server = &self.servers[server_idx];
        let transport =
            QueryTransport::from_server(server, self.config.options.use_vc, self.config.wire_mode);
        let is_doq = matches!(transport, QueryTransport::DoQ { .. });
        let edns0_used = transport != QueryTransport::Mdns
            && (self.config.dnssec_validating
                || is_doq
                || (self.config.options.edns0 && tracker.edns0_allowed(server, now.store)));
        let attempt_timeout = if transport == QueryTransport::Mdns {
            self.config
                .options
                .timeout
                .min(DEFAULT_MDNS_ATTEMPT_TIMEOUT)
        } else {
            self.config.options.timeout
        };
        let attempt_deadline =
            clamp_deadline(now.execution.saturating_add(attempt_timeout), self.deadline);
        self.emit_transmission(
            TransmissionPlan {
                server_idx,
                transport,
                edns0_used,
                edns0_retried: false,
                tcp_fallback_used: false,
                attempt_deadline,
            },
            rng,
            now.execution,
        )
    }

    fn emit_transmission(
        &mut self,
        plan: TransmissionPlan,
        rng: &mut (impl DnsRng + ?Sized),
        now: MonoTime,
    ) -> ExchangeAction {
        if self.is_deadline_expired(now) {
            return self.finish_deadline_expired(Some(plan.server_idx));
        }

        let is_mdns = plan.transport == QueryTransport::Mdns;
        let encode_mode = if is_mdns {
            WireMode::Multicast
        } else {
            self.config.wire_mode
        };
        let edns = if plan.edns0_used && !is_mdns {
            let effective_size =
                OptRecord::new(self.config.edns_udp_payload_size).effective_udp_payload_size();
            Some(
                OptRecord::new(effective_size)
                    .with_dnssec_ok(self.config.dnssec_ok || self.config.dnssec_validating),
            )
        } else {
            None
        };

        //= references/rfc/rfc6762.txt#section-18.6
        //# In both multicast query and multicast response messages, the
        //# Recursion Desired bit SHOULD be zero on transmission, and MUST be
        //# ignored on reception.
        //
        //= references/rfc/rfc6762.txt#section-18.9
        //# In both multicast query and multicast response messages, the
        //# Authentic Data bit [RFC2535] MUST be zero on transmission, and MUST
        //# be ignored on reception.
        //
        //= references/rfc/rfc6762.txt#section-18.10
        //# In both multicast query and multicast response messages, the Checking
        //# Disabled bit [RFC2535] MUST be zero on transmission, and MUST be
        //# ignored on reception.
        //
        //= references/rfc/rfc4035.txt#section-3.2.2
        //# The CD bit exists in order to allow a security-aware resolver to
        //# disable signature validation in a security-aware name server's
        //# processing of a particular query.
        let query_options = QueryOptions {
            rd: !is_mdns,
            cd: !is_mdns && self.config.dnssec_validating,
            ad: !is_mdns && !self.config.dnssec_validating && self.config.options.trust_ad,
            edns,
            mode: encode_mode,
            unicast_response: false,
        };

        let (txid, qname) = if plan.transport.uses_zero_message_id() {
            //= references/rfc/rfc8484.txt#section-4.1
            //# In order to maximize HTTP cache friendliness, DoH clients using media
            //# formats that include the ID field from the DNS message header, such
            //# as "application/dns-message", SHOULD use a DNS ID of 0 in every DNS
            //# request.
            //
            //= references/rfc/rfc9250.txt#section-4.2.1
            //# When sending queries over a QUIC connection, the DNS Message ID MUST
            //# be set to 0.  The stream mapping for DoQ allows for unambiguous
            //# correlation of queries and responses, so the Message ID field is not
            //# required.
            (0, self.name.clone())
        } else if is_mdns {
            //= references/rfc/rfc6762.txt#section-18.1
            //# In legacy unicast response messages generated specifically in
            //# response to a particular (unicast or multicast) query, the Query
            //# Identifier MUST match the ID from the query message.
            // Use a non-zero random ID so unsolicited multicast responses
            // (which carry ID = 0 per RFC 6762 §18.1) can never match.
            let txid = match rng.next_u16() {
                Ok(0) => 1,
                Ok(id) => id,
                Err(err) => return self.finish_err(err),
            };
            (txid, self.name.clone())
        } else {
            let txid = match rng.next_u16() {
                Ok(id) => id,
                Err(err) => return self.finish_err(err),
            };
            let qname = if self.config.use_0x20 {
                match randomize_name_case(&self.name, rng) {
                    Ok(name) => name,
                    Err(err) => return self.finish_err(err),
                }
            } else {
                self.name.clone()
            };
            (txid, qname)
        };

        let mut query = build_query(txid, qname, self.qtype, self.qclass, &query_options);
        let packet = if matches!(plan.transport, QueryTransport::DoQ { .. }) && plan.edns0_used {
            //= references/rfc/rfc7830.txt#section-6
            //# Therefore, implementations MUST NOT use this option if the DNS
            //# transport is not encrypted.
            //
            //= references/rfc/rfc9250.txt#section-5.4
            //# *  If padding at the QUIC packet level is not available or not used,
            //#    DoQ MUST ensure that all DNS queries and responses are padded to a
            //#    small set of fixed sizes, using the EDNS(0) padding extension as
            //#    specified in [RFC7830].
            match encode_message_with_block_padding(
                &mut query,
                encode_mode,
                DOQ_QUERY_PADDING_BLOCK_SIZE,
                MAX_DNS_MESSAGE_LEN,
            ) {
                Ok(packet) => packet,
                Err(err) => return self.finish_err(err),
            }
        } else {
            match encode_message(&query, encode_mode) {
                Ok(packet) => packet,
                Err(err) => return self.finish_err(err),
            }
        };

        let bounded_deadline = clamp_deadline(plan.attempt_deadline.max(now), self.deadline);
        let server = self.servers[plan.server_idx].clone();

        self.state = MachineState::InFlight(Box::new(InFlightAttempt {
            server_idx: plan.server_idx,
            transport: plan.transport.clone(),
            query,
            sent_at: now,
            attempt_deadline: bounded_deadline,
            edns0_used: plan.edns0_used,
            edns0_retried: plan.edns0_retried,
            tcp_fallback_used: plan.tcp_fallback_used,
        }));

        ExchangeAction::SendQuery {
            server,
            transport: plan.transport,
            packet,
            deadline: bounded_deadline,
        }
    }

    fn is_deadline_expired(&self, now: MonoTime) -> bool {
        self.deadline.is_some_and(|deadline| now >= deadline)
    }

    fn record_attempt_failure(&mut self, server_idx: usize, failure: DnsError) {
        self.failed_attempts[server_idx] = self.failed_attempts[server_idx].saturating_add(1);
        let server = &self.servers[server_idx];
        let server_addr = server.addr;
        let is_mdns = server.protocol == NameServerProtocol::Mdns;
        let protected_attempt = !is_mdns
            && (self.config.options.trust_ad
                || self.config.dnssec_validating
                || server.is_encrypted());
        if protected_attempt && failure.is_fatal_service_binding_error(true) {
            if server.is_encrypted() {
                self.fatal_encrypted_failure = Some((server_addr, failure.clone()));
            }
            self.fatal_protected_failure = Some((server_addr, failure.clone()));
        }
        if matches!(failure, DnsError::TimedOut) {
            self.had_timeout_failure = true;
        } else {
            self.any_non_timeout_failure = true;
        }
        self.last_failure = Some((server_addr, failure));
    }

    fn finish_ok(&mut self, mut response: ExchangeResponse) -> ExchangeAction {
        if self.config.dnssec_validating {
            let failed: Vec<(NameServer, u8)> = self
                .servers
                .iter()
                .zip(self.failed_attempts.iter().copied())
                .filter(|&(_, count)| count > 0)
                .map(|(server, count)| (server.clone(), count))
                .collect();
            if !failed.is_empty() {
                response.failed_server_attempts = Some(failed.into_boxed_slice());
            }
        }
        self.state = MachineState::Completed;
        ExchangeAction::Complete(Ok(response))
    }

    fn finish_err(&mut self, err: DnsError) -> ExchangeAction {
        self.state = MachineState::Completed;
        ExchangeAction::Complete(Err(err))
    }

    fn is_all_mdns(&self) -> bool {
        is_all_mdns_servers(&self.servers)
    }

    fn is_server_unanswered_at_deadline(
        &self,
        idx: usize,
        pending_server_idx: Option<usize>,
    ) -> bool {
        if self.untrusted_negative_servers[idx] {
            return false;
        }
        if pending_server_idx == Some(idx) {
            return true;
        }
        if matches!(&self.state, MachineState::InFlight(attempt) if attempt.server_idx == idx) {
            return true;
        }
        if self.round.saturating_add(1) < self.max_rounds {
            return true;
        }
        self.round < self.max_rounds
            && self
                .server_order
                .get(self.cursor..)
                .is_some_and(|remaining| remaining.contains(&idx))
    }

    fn first_unanswered_matching_server(
        &self,
        pending_server_idx: Option<usize>,
        mut matches_server: impl FnMut(&NameServer) -> bool,
    ) -> Option<SocketAddr> {
        if self.is_all_mdns() {
            return None;
        }
        self.servers.iter().enumerate().find_map(|(idx, server)| {
            (self.is_server_unanswered_at_deadline(idx, pending_server_idx)
                && matches_server(server))
            .then_some(server.addr)
        })
    }

    fn first_unanswered_encrypted_server(
        &self,
        pending_server_idx: Option<usize>,
    ) -> Option<SocketAddr> {
        self.first_unanswered_matching_server(pending_server_idx, NameServer::is_encrypted)
    }

    fn first_unanswered_protected_server(
        &self,
        pending_server_idx: Option<usize>,
    ) -> Option<SocketAddr> {
        let trust_ad = self.config.options.trust_ad;
        let dnssec_validating = self.config.dnssec_validating;
        self.first_unanswered_matching_server(pending_server_idx, move |server| {
            server.protocol != NameServerProtocol::Mdns
                && (trust_ad || dnssec_validating || server.is_encrypted())
        })
    }

    /// Resolve any saved untrusted negative fallback symmetrically across both
    /// server exhaustion (`round == max_rounds`, `state == Idle`,
    /// `pending_server_idx == None`) and deadline expiry:
    /// - Under `dnssec_validating`, return the fallback to `ValidatedExchange`
    ///   carrying any blocking protected failure or unanswered protected server
    ///   timeout so cryptographically `Secure` negatives succeed while
    ///   `Insecure` fallbacks fail closed (RFC 9460 §3.1). Encrypted fallbacks
    ///   are only blocked by sibling encrypted servers, never by plaintext UDP.
    /// - Without `dnssec_validating`, suppress an encrypted fallback when a
    ///   sibling encrypted server failed fatally or remains unanswered, and
    ///   suppress a plaintext fallback when any protected server failed fatally
    ///   or remains unanswered.
    fn take_fallback_response(
        &mut self,
        pending_server_idx: Option<usize>,
    ) -> Option<ExchangeResponse> {
        let mut fallback = self.fallback_negative.take()?;
        if self.config.dnssec_validating {
            fallback.suppressed_protected_failure = if fallback.server.is_encrypted() {
                self.fatal_encrypted_failure.take().or_else(|| {
                    self.first_unanswered_encrypted_server(pending_server_idx)
                        .map(|addr| (addr, DnsError::TimedOut))
                })
            } else {
                self.fatal_encrypted_failure
                    .take()
                    .or_else(|| self.fatal_protected_failure.take())
                    .or_else(|| {
                        self.first_unanswered_protected_server(pending_server_idx)
                            .map(|addr| (addr, DnsError::TimedOut))
                    })
            }
            .map(Box::new);
            return Some(fallback);
        }

        let blocked = if fallback.server.is_encrypted() {
            self.fatal_encrypted_failure.is_some()
                || self
                    .first_unanswered_encrypted_server(pending_server_idx)
                    .is_some()
        } else {
            self.fatal_protected_failure.is_some()
                || self
                    .first_unanswered_protected_server(pending_server_idx)
                    .is_some()
        };
        (!blocked).then_some(fallback)
    }

    fn finish_deadline_expired(&mut self, pending_server_idx: Option<usize>) -> ExchangeAction {
        if let Some(fallback) = self.take_fallback_response(pending_server_idx) {
            return self.finish_ok(fallback);
        }
        self.finish_err(DnsError::TimedOut)
    }

    fn finish_exhausted(&mut self) -> ExchangeAction {
        self.state = MachineState::Completed;
        if !self.any_non_timeout_failure && self.had_timeout_failure {
            return ExchangeAction::Complete(Err(DnsError::TimedOut));
        }
        // RFC 9460 §3.1: do not let a secondary server's non-fatal RCODE
        // (e.g. plaintext UDP REFUSED/NOTIMP/FORMERR) overwrite an earlier
        // fatal failure on a cryptographically protected server.
        if let Some((server, failure)) = self.fatal_protected_failure.take()
            && !self
                .last_failure
                .as_ref()
                .is_some_and(|(_, last)| last.is_fatal_service_binding_error(true))
        {
            return ExchangeAction::Complete(Err(DnsError::AllServersFailed {
                last_server: server,
                last_failure: Box::new(failure),
            }));
        }
        match self.last_failure.take() {
            Some((last_server, last_failure)) => {
                ExchangeAction::Complete(Err(DnsError::AllServersFailed {
                    last_server,
                    last_failure: Box::new(last_failure),
                }))
            }
            None => ExchangeAction::Complete(Err(DnsError::NoNameServers)),
        }
    }
}

fn is_all_mdns_servers(servers: &[NameServer]) -> bool {
    !servers.is_empty()
        && servers
            .iter()
            .all(|server| server.protocol == NameServerProtocol::Mdns)
}

fn clamp_deadline(candidate: MonoTime, overall: Option<MonoTime>) -> MonoTime {
    match overall {
        Some(limit) => candidate.min(limit),
        None => candidate,
    }
}

/// Validate `response` against `query` under RFC 5452 §9.1.
///
/// When `enforce_0x20` is `false`, a case-only QNAME difference
/// (`QnameCaseMismatch`) is permitted while still enforcing `QTYPE` and
/// `QCLASS` equality.
fn validate_exchange_response(
    query: &Message,
    response: &Message,
    enforce_0x20: bool,
) -> Result<(), DnsError> {
    match validate_response_matches_query(query, response) {
        Ok(()) => Ok(()),
        Err(DnsError::ResponseMismatch(DnsResponseMismatchKind::QnameCaseMismatch))
            if !enforce_0x20 =>
        {
            let Some(query_q) = query.questions.first() else {
                return Err(DnsError::ResponseMismatch(
                    DnsResponseMismatchKind::InvalidQuery,
                ));
            };
            let Some(resp_q) = response.questions.first() else {
                return Err(DnsError::ResponseMismatch(
                    DnsResponseMismatchKind::QuestionCountMismatch {
                        expected: 1,
                        actual: 0,
                    },
                ));
            };
            if resp_q.qtype != query_q.qtype {
                return Err(DnsError::ResponseMismatch(
                    DnsResponseMismatchKind::QtypeMismatch {
                        expected: query_q.qtype.to_u16(),
                        actual: resp_q.qtype.to_u16(),
                    },
                ));
            }
            if resp_q.qclass != query_q.qclass {
                return Err(DnsError::ResponseMismatch(
                    DnsResponseMismatchKind::QclassMismatch {
                        expected: query_q.qclass.to_u16(),
                        actual: resp_q.qclass.to_u16(),
                    },
                ));
            }
            Ok(())
        }
        Err(mismatch) => Err(mismatch),
    }
}

/// Return `true` if any matching answer record along `qname` or an in-packet
/// mDNS `CNAME` chain (bounded to 8 hops) is contradicted by a synthesized
/// RFC 6762 §6.1/§6.2 `NSEC` record in `message`.
fn mdns_answer_chain_contradicted_by_nsec(
    message: &Message,
    qname: &Name,
    qtype: RecordType,
    qclass: DnsClass,
) -> bool {
    const MAX_CHAIN_HOPS: usize = 8;
    let mut visited: Vec<Name> = Vec::with_capacity(MAX_CHAIN_HOPS + 1);
    let mut owner = qname.clone();

    for _ in 0..=MAX_CHAIN_HOPS {
        let mut next_cname: Option<Name> = None;
        for rr in &message.answers {
            if rr.class != qclass || !rr.name.eq_ignore_ascii_case(&owner) {
                continue;
            }
            let rtype = rr.rtype();
            let matches_query = if qtype == RecordType::Any {
                !matches!(rtype, RecordType::Nsec | RecordType::Any | RecordType::Opt)
            } else {
                rtype == qtype || rtype == RecordType::Cname
            };
            if matches_query && mdns_nsec_contradicts_answer(message, &owner, rtype) {
                return true;
            }
            if let Rdata::Cname(target) = &rr.rdata {
                if let Some(existing) = &next_cname
                    && !existing.eq_ignore_ascii_case(target)
                {
                    // RFC 1034 §3.6.2 forbids multiple distinct CNAME targets
                    // at one owner; reject the malformed mDNS packet so a
                    // compliant responder can still win.
                    return true;
                }
                next_cname = Some(target.clone());
            }
        }
        let Some(target) = next_cname else {
            break;
        };
        if !is_mdns_name(&target)
            || target.eq_ignore_ascii_case(&owner)
            || visited
                .iter()
                .any(|seen| seen.eq_ignore_ascii_case(&target))
        {
            break;
        }
        visited.push(owner);
        owner = target;
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NegativeCheckScope {
    Unicast,
    Mdns,
}

/// Returns `true` if `message` is a negative DNS response (`NXDOMAIN`, or
/// `NOERROR` with no matching answer RR, `CNAME`, or — for unicast — strictly
/// enclosing RFC 6672 `DNAME` for `qname`).
fn is_negative_response(
    message: &Message,
    qname: &Name,
    qtype: RecordType,
    qclass: DnsClass,
    scope: NegativeCheckScope,
) -> bool {
    match message.rcode() {
        Rcode::NxDomain => true,
        Rcode::NoError => !message.answers.iter().any(|record| {
            let class_matches = qclass == DnsClass::Any || record.class == qclass;
            if !class_matches {
                return false;
            }
            if scope == NegativeCheckScope::Unicast
                && record.rtype() == RecordType::Dname
                && qname.is_strict_subdomain_of(&record.name)
            {
                return true;
            }
            let name_matches = record.name.eq_ignore_ascii_case(qname);
            let type_matches = qtype == RecordType::Any
                || record.rtype() == qtype
                || record.rtype() == RecordType::Cname;
            name_matches && type_matches
        }),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::dns::config::parse_tls_server_name;
    use crate::dns::servers::DEFAULT_EDNS0_DISABLE_DURATION;
    use crate::dns::wire::{
        EDNS_OPT_PADDING, EDNS_OPT_TCP_KEEPALIVE, EdnsOption, Opcode, Rdata, Record, SoaRecord,
        decode_message,
    };

    fn ns_udp(addr: &str) -> NameServer {
        NameServer::udp(addr.parse().unwrap()).unwrap()
    }

    fn example_name() -> Name {
        Name::from_ascii("www.example.com.").unwrap()
    }

    fn a_record(owner: &Name, ip: Ipv4Addr, ttl: u32) -> Record {
        Record::new(owner.clone(), DnsClass::In, ttl, Rdata::A(ip))
    }

    fn cname_record(owner: &Name, target: &str, ttl: u32) -> Record {
        Record::new(
            owner.clone(),
            DnsClass::In,
            ttl,
            Rdata::Cname(Name::from_ascii(target).unwrap()),
        )
    }

    fn soa_record(zone: &str) -> Record {
        Record::new(
            Name::from_ascii(zone).unwrap(),
            DnsClass::In,
            300,
            Rdata::Soa(SoaRecord {
                mname: Name::from_ascii("ns1.example.com.").unwrap(),
                rname: Name::from_ascii("hostmaster.example.com.").unwrap(),
                serial: 1,
                refresh: 3600,
                retry: 600,
                expire: 86400,
                minimum: 120,
            }),
        )
    }

    fn build_matching_response(
        query_packet: &[u8],
        rcode: Rcode,
        tc: bool,
        answers: Vec<Record>,
        authorities: Vec<Record>,
        edns: Option<OptRecord>,
    ) -> Vec<u8> {
        let query = decode_message(query_packet, WireMode::Unicast).unwrap();
        let mut header = query.header;
        header.qr = true;
        header.ra = true;
        header.tc = tc;
        header.rcode = rcode;
        let msg = Message {
            header,
            questions: query.questions,
            answers,
            authorities,
            additionals: Vec::new(),
            edns,
        };
        encode_message(&msg, WireMode::Unicast).unwrap()
    }

    fn expect_send(action: ExchangeAction) -> (NameServer, QueryTransport, Vec<u8>, MonoTime) {
        match action {
            ExchangeAction::SendQuery {
                server,
                transport,
                packet,
                deadline,
            } => (server, transport, packet, deadline),
            ExchangeAction::Complete(other) => {
                panic!("expected ExchangeAction::SendQuery, got Complete({other:?})")
            }
        }
    }

    fn expect_complete(action: ExchangeAction) -> Result<ExchangeResponse, DnsError> {
        match action {
            ExchangeAction::Complete(result) => result,
            ExchangeAction::SendQuery {
                server, transport, ..
            } => panic!(
                "expected ExchangeAction::Complete, got SendQuery({}, {:?})",
                server.addr, transport
            ),
        }
    }

    #[test]
    fn randomize_name_case_preserves_wire_validity_and_non_alpha_bytes() {
        let original = Name::from_ascii("api-1.example-99.com.").unwrap();
        let mut rng_a = SeededDnsRng::new(0x1234_5678_9ABC_DEF0);
        let mut rng_b = SeededDnsRng::new(0x1234_5678_9ABC_DEF0);

        let randomized_a = randomize_name_case(&original, &mut rng_a).unwrap();
        let randomized_b = randomize_name_case(&original, &mut rng_b).unwrap();

        // Deterministic for identical seed.
        assert!(randomized_a.eq_exact_case(&randomized_b));
        // Case-insensitively equal, exact-case differs (mixed case applied).
        assert!(randomized_a.eq_ignore_ascii_case(&original));
        assert!(!randomized_a.eq_exact_case(&original));
        // Digits and hyphens remain untouched.
        assert!(randomized_a.to_fqdn().contains("-1."));
        assert!(randomized_a.to_fqdn().contains("-99."));

        // Root and purely numeric labels produce no change and do not panic.
        let root = Name::root();
        assert!(randomize_name_case(&root, &mut rng_a).unwrap().is_root());
        let numeric = Name::from_ascii("1.0.0.127.").unwrap();
        assert!(
            randomize_name_case(&numeric, &mut rng_a)
                .unwrap()
                .eq_exact_case(&numeric)
        );

        // Maximum-length multi-label domain (> 64 alpha letters) uses multiple 64-bit words.
        let long_name = Name::from_ascii(&format!(
            "{}.{}.{}.{}.",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60),
            "d".repeat(60)
        ))
        .unwrap();
        let long_rand = randomize_name_case(&long_name, &mut rng_a).unwrap();
        assert!(long_rand.eq_ignore_ascii_case(&long_name));
        assert!(!long_rand.eq_exact_case(&long_name));
    }

    #[test]
    fn udp_happy_path_sets_edns0_0x20_trust_ad_dnssec_ok_and_records_rtt() {
        let t0 = MonoTime::ZERO;
        let s1 = ns_udp("1.1.1.1:53");
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(1);

        let mut cfg = ExchangeConfig::default();
        cfg.options.trust_ad = true;
        cfg.dnssec_ok = true;
        cfg.edns_udp_payload_size = 256; // Clamped up to 512 per RFC 6891 §6.2.3.

        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone()],
            cfg,
            Some(t0.plus(Duration::from_secs(10))),
        );

        let (server, transport, packet, deadline) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        assert_eq!(server, s1);
        assert_eq!(transport, QueryTransport::Udp);
        assert_eq!(deadline, t0.plus(Duration::from_secs(5)));

        let query = decode_message(&packet, WireMode::Unicast).unwrap();
        assert!(!query.header.qr);
        assert!(query.header.rd);
        assert!(query.header.ad);
        let opt = query.edns.as_ref().expect("OPT record must be present");
        assert_eq!(opt.udp_payload_size, 512);
        assert!(opt.dnssec_ok);
        assert!(!query.questions[0].qname.eq_exact_case(&example_name()));

        let reply = build_matching_response(
            &packet,
            Rcode::NoError,
            false,
            vec![a_record(
                &example_name(),
                Ipv4Addr::new(93, 184, 216, 34),
                300,
            )],
            Vec::new(),
            Some(OptRecord::new(1232)),
        );

        let t1 = t0.plus(Duration::from_millis(25));
        let done = machine
            .handle_event(
                ExchangeEvent::Response {
                    from: s1.addr,
                    transport: QueryTransportKind::Udp,
                    packet: &reply,
                    now: LookupTime::same(t1),
                },
                &mut tracker,
                &mut rng,
            )
            .expect("expected completion");
        let resp = expect_complete(done).unwrap();

        assert!(machine.is_complete());
        assert_eq!(resp.server, s1);
        assert_eq!(resp.rtt, Duration::from_millis(25));
        assert!(!resp.used_tcp);
        assert!(resp.edns0_used);
        assert_eq!(resp.message.answers.len(), 1);
        assert_eq!(
            tracker.health(&s1).unwrap().srtt,
            Some(Duration::from_millis(25))
        );
    }

    #[test]
    fn use_vc_and_tcp_server_start_directly_on_tcp() {
        //= references/rfc/rfc7766.txt#section-5
        //= type=test
        //# Stub resolvers and recursive
        //# resolvers MAY elect to send either TCP or UDP queries depending on
        //# local operational reasons.  TCP MAY be used before sending any UDP
        //# queries.
        //= references/rfc/rfc7766.txt#section-5
        //= type=test
        //# o  Stub resolver implementations (e.g., an operating system's DNS
        //#    resolution library) MUST support TCP since to do otherwise would
        //#    limit the interoperability between their own clients and upstream
        //#    servers.
        let t0 = MonoTime::ZERO;
        let s_udp = ns_udp("1.1.1.1:53");
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(2);

        let mut cfg = ExchangeConfig::default();
        cfg.options.use_vc = true;

        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s_udp.clone()],
            cfg,
            None,
        );

        let (_, transport, packet, _) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        assert_eq!(transport, QueryTransport::Tcp);

        let reply = build_matching_response(
            &packet,
            Rcode::NoError,
            false,
            vec![a_record(&example_name(), Ipv4Addr::new(1, 2, 3, 4), 60)],
            Vec::new(),
            None,
        );
        let resp = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s_udp.addr,
                        transport: QueryTransportKind::Tcp,
                        packet: &reply,
                        now: LookupTime::same(t0.plus(Duration::from_millis(12))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert!(resp.used_tcp);

        // Explicit NameServerProtocol::Tcp also starts on TCP with use_vc=false.
        let s_tcp = NameServer::tcp("8.8.8.8:53".parse().unwrap()).unwrap();
        let mut tcp_machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s_tcp],
            ExchangeConfig::default(),
            None,
        );
        let (_, transport2, _, _) =
            expect_send(tcp_machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        assert_eq!(transport2, QueryTransport::Tcp);
    }

    #[test]
    fn udp_truncation_falls_back_to_tcp_with_fresh_txid_and_bounded_deadline() {
        //= references/rfc/rfc1035.txt#section-4.2.1
        //= type=test
        //# Messages carried by UDP are restricted to 512 bytes (not counting the IP
        //# or UDP headers).  Longer messages are truncated and the TC bit is set in
        //# the header.
        //= references/rfc/rfc7766.txt#section-4
        //= type=test
        //# When the client receives
        //# such a response, it takes the TC flag as an indication that it should
        //# retry over TCP instead.
        let t0 = MonoTime::ZERO;
        let s1 = ns_udp("1.1.1.1:53");
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(3);

        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone()],
            ExchangeConfig::default(),
            Some(t0.plus(Duration::from_secs(3))),
        );

        let (_, transport1, pkt1, deadline1) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        assert_eq!(transport1, QueryTransport::Udp);
        assert_eq!(deadline1, t0.plus(Duration::from_secs(3)));
        let q1 = decode_message(&pkt1, WireMode::Unicast).unwrap();

        let tc_reply = build_matching_response(
            &pkt1,
            Rcode::NoError,
            true,
            Vec::new(),
            Vec::new(),
            Some(OptRecord::new(1232)),
        );

        let t1 = t0.plus(Duration::from_millis(20));
        let (server2, transport2, pkt2, deadline2) = expect_send(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &tc_reply,
                        now: LookupTime::same(t1),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        );
        assert_eq!(server2, s1);
        assert_eq!(transport2, QueryTransport::Tcp);
        assert_eq!(deadline2, deadline1);

        let q2 = decode_message(&pkt2, WireMode::Unicast).unwrap();
        assert_ne!(
            q2.header.id, q1.header.id,
            "TCP fallback must use a fresh TXID"
        );

        // A late UDP response matching the first TXID is ignored while waiting on TCP.
        let late_udp = build_matching_response(
            &pkt1,
            Rcode::NoError,
            false,
            vec![a_record(&example_name(), Ipv4Addr::new(192, 0, 2, 1), 60)],
            Vec::new(),
            None,
        );
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &late_udp,
                        now: LookupTime::same(t1.plus(Duration::from_millis(5))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );

        let tcp_reply = build_matching_response(
            &pkt2,
            Rcode::NoError,
            false,
            vec![a_record(
                &example_name(),
                Ipv4Addr::new(93, 184, 216, 34),
                300,
            )],
            Vec::new(),
            Some(OptRecord::new(1232)),
        );
        let t2 = t1.plus(Duration::from_millis(35));
        let resp = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Tcp,
                        packet: &tcp_reply,
                        now: LookupTime::same(t2),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();

        assert!(resp.used_tcp);
        assert!(resp.edns0_used);
        assert_eq!(resp.rtt, Duration::from_millis(35));
    }

    #[test]
    fn tcp_response_with_tc_set_never_loops_and_fails_over_to_next_server() {
        let t0 = MonoTime::ZERO;
        let s1 = ns_udp("1.1.1.1:53");
        let s2 = ns_udp("8.8.8.8:53");
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(4);

        let mut cfg = ExchangeConfig::default();
        cfg.options.attempts = 1;

        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone(), s2.clone()],
            cfg,
            None,
        );

        let (_, _, pkt1, _) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        let udp_tc =
            build_matching_response(&pkt1, Rcode::NoError, true, Vec::new(), Vec::new(), None);
        let (_, transport2, pkt2, _) = expect_send(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &udp_tc,
                        now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        );
        assert_eq!(transport2, QueryTransport::Tcp);

        // Broken server returns TC=1 over TCP too -> must NOT loop; fails over to s2.
        let tcp_tc =
            build_matching_response(&pkt2, Rcode::NoError, true, Vec::new(), Vec::new(), None);
        let (server3, transport3, pkt3, _) = expect_send(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Tcp,
                        packet: &tcp_tc,
                        now: LookupTime::same(t0.plus(Duration::from_millis(20))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        );
        assert_eq!(server3, s2);
        assert_eq!(transport3, QueryTransport::Udp);
        assert!(tracker.is_backed_off(&s1, t0.plus(Duration::from_millis(20))));

        // If s2 also returns TC=1 over TCP, exchange terminates with TruncatedTcpResponse.
        let s2_udp_tc =
            build_matching_response(&pkt3, Rcode::NoError, true, Vec::new(), Vec::new(), None);
        let (_, _, pkt4, _) = expect_send(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s2.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &s2_udp_tc,
                        now: LookupTime::same(t0.plus(Duration::from_millis(30))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        );
        let s2_tcp_tc =
            build_matching_response(&pkt4, Rcode::NoError, true, Vec::new(), Vec::new(), None);
        let err = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s2.addr,
                        transport: QueryTransportKind::Tcp,
                        packet: &s2_tcp_tc,
                        now: LookupTime::same(t0.plus(Duration::from_millis(40))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap_err();
        assert_eq!(
            err,
            DnsError::AllServersFailed {
                last_server: s2.addr,
                last_failure: Box::new(DnsError::TruncatedTcpResponse),
            },
            "expected TruncatedTcpResponse from {}, got {err:?}",
            s2.addr
        );
    }

    #[test]
    fn edns0_formerr_badvers_notimp_fallback_and_persisted_cooldown_expiry() {
        //= references/rfc/rfc6891.txt#section-7
        //= type=test
        //# Extended agents MUST be prepared for handling interactions with
        //# unextended clients in the face of new protocol elements and fall back
        //# gracefully to unextended DNS when needed.
        for trigger_rcode in [Rcode::FormErr, Rcode::BadVers, Rcode::NotImp] {
            let t0 = MonoTime::ZERO;
            let s1 = ns_udp("9.9.9.9:53");
            let mut tracker = ServerTracker::new();
            let mut rng = SeededDnsRng::new(10);

            let mut machine = ExchangeMachine::new(
                example_name(),
                RecordType::A,
                DnsClass::In,
                vec![s1.clone()],
                ExchangeConfig::default(),
                None,
            );

            let (_, _, pkt1, _) =
                expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
            let q1 = decode_message(&pkt1, WireMode::Unicast).unwrap();
            assert!(q1.edns.is_some());

            let edns_for_reply = if trigger_rcode == Rcode::BadVers {
                Some(OptRecord::new(1232).with_extended_rcode(1))
            } else {
                None
            };
            let reject_pkt = build_matching_response(
                &pkt1,
                trigger_rcode,
                false,
                Vec::new(),
                Vec::new(),
                edns_for_reply,
            );

            let t1 = t0.plus(Duration::from_millis(10));
            let (server2, transport2, pkt2, _) = expect_send(
                machine
                    .handle_event(
                        ExchangeEvent::Response {
                            from: s1.addr,
                            transport: QueryTransportKind::Udp,
                            packet: &reject_pkt,
                            now: LookupTime::same(t1),
                        },
                        &mut tracker,
                        &mut rng,
                    )
                    .unwrap(),
            );
            assert_eq!(server2, s1);
            assert_eq!(transport2, QueryTransport::Udp);
            assert!(!tracker.edns0_allowed(&s1, t1));
            assert!(!tracker.is_backed_off(&s1, t1));

            let q2 = decode_message(&pkt2, WireMode::Unicast).unwrap();
            assert_ne!(q2.header.id, q1.header.id);
            assert!(q2.edns.is_none(), "fallback query must omit OPT record");

            let ok_pkt = build_matching_response(
                &pkt2,
                Rcode::NoError,
                false,
                vec![a_record(
                    &example_name(),
                    Ipv4Addr::new(198, 51, 100, 7),
                    120,
                )],
                Vec::new(),
                None,
            );
            let resp = expect_complete(
                machine
                    .handle_event(
                        ExchangeEvent::Response {
                            from: s1.addr,
                            transport: QueryTransportKind::Udp,
                            packet: &ok_pkt,
                            now: LookupTime::same(t1.plus(Duration::from_millis(15))),
                        },
                        &mut tracker,
                        &mut rng,
                    )
                    .unwrap(),
            )
            .unwrap();
            assert!(!resp.edns0_used);

            // Second exchange during cooldown immediately omits EDNS0.
            let mut m2 = ExchangeMachine::new(
                example_name(),
                RecordType::A,
                DnsClass::In,
                vec![s1.clone()],
                ExchangeConfig::default(),
                None,
            );
            let (_, _, pkt3, _) = expect_send(m2.start(
                &mut tracker,
                &mut rng,
                LookupTime::same(t1.plus(Duration::from_secs(60))),
            ));
            let q3 = decode_message(&pkt3, WireMode::Unicast).unwrap();
            assert!(q3.edns.is_none());

            // Third exchange after cooldown expires re-enables EDNS0 probing.
            let mut m3 = ExchangeMachine::new(
                example_name(),
                RecordType::A,
                DnsClass::In,
                vec![s1.clone()],
                ExchangeConfig::default(),
                None,
            );
            let (_, _, pkt4, _) = expect_send(m3.start(
                &mut tracker,
                &mut rng,
                LookupTime::same(t1.plus(DEFAULT_EDNS0_DISABLE_DURATION)),
            ));
            let q4 = decode_message(&pkt4, WireMode::Unicast).unwrap();
            assert!(q4.edns.is_some());
        }
    }

    #[test]
    fn edns0_fallback_does_not_loop_if_non_edns_retry_also_returns_formerr() {
        let t0 = MonoTime::ZERO;
        let s1 = ns_udp("1.1.1.1:53");
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(11);

        let mut cfg = ExchangeConfig::default();
        cfg.options.attempts = 1;

        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone()],
            cfg,
            None,
        );

        let (_, _, pkt1, _) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        let formerr1 =
            build_matching_response(&pkt1, Rcode::FormErr, false, Vec::new(), Vec::new(), None);
        let (_, _, pkt2, _) = expect_send(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &formerr1,
                        now: LookupTime::same(t0.plus(Duration::from_millis(5))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        );

        let formerr2 =
            build_matching_response(&pkt2, Rcode::FormErr, false, Vec::new(), Vec::new(), None);
        let err = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &formerr2,
                        now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap_err();
        assert_eq!(
            err,
            DnsError::AllServersFailed {
                last_server: s1.addr,
                last_failure: Box::new(DnsError::ServerRcode {
                    rcode: Rcode::FormErr.raw_u16(),
                }),
            },
            "expected FormErr from {}, got {err:?}",
            s1.addr
        );
        assert!(tracker.is_backed_off(&s1, t0.plus(Duration::from_millis(10))));
    }

    #[test]
    fn udp_silently_ignores_all_spoofed_mismatched_and_malformed_packets() {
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
        let t0 = MonoTime::ZERO;
        let s1 = ns_udp("1.1.1.1:53");
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(20);

        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone()],
            ExchangeConfig::default(),
            None,
        );

        let (_, _, pkt, _) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        let query = decode_message(&pkt, WireMode::Unicast).unwrap();
        let genuine_reply = build_matching_response(
            &pkt,
            Rcode::NoError,
            false,
            vec![a_record(
                &example_name(),
                Ipv4Addr::new(93, 184, 216, 34),
                60,
            )],
            Vec::new(),
            None,
        );

        let t_spoof = t0.plus(Duration::from_millis(5));

        // 1. Wrong source IP.
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: "8.8.8.8:53".parse().unwrap(),
                        transport: QueryTransportKind::Udp,
                        packet: &genuine_reply,
                        now: LookupTime::same(t_spoof),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );

        // 2. Wrong source port.
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: "1.1.1.1:5353".parse().unwrap(),
                        transport: QueryTransportKind::Udp,
                        packet: &genuine_reply,
                        now: LookupTime::same(t_spoof),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );

        // 3. Wrong TXID.
        let mut bad_id = decode_message(&genuine_reply, WireMode::Unicast).unwrap();
        bad_id.header.id = query.header.id.wrapping_add(1);
        let bad_id_pkt = encode_message(&bad_id, WireMode::Unicast).unwrap();
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &bad_id_pkt,
                        now: LookupTime::same(t_spoof),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );

        // 4. QR=0 (query echoed back).
        let mut qr0 = decode_message(&genuine_reply, WireMode::Unicast).unwrap();
        qr0.header.qr = false;
        let qr0_pkt = encode_message(&qr0, WireMode::Unicast).unwrap();
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &qr0_pkt,
                        now: LookupTime::same(t_spoof),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );

        // 5. Wrong Opcode.
        let mut bad_opcode = decode_message(&genuine_reply, WireMode::Unicast).unwrap();
        bad_opcode.header.opcode = Opcode::Status;
        let bad_opcode_pkt = encode_message(&bad_opcode, WireMode::Unicast).unwrap();
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &bad_opcode_pkt,
                        now: LookupTime::same(t_spoof),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );

        // 6. Wrong QDCOUNT (0 questions).
        let mut bad_qd = decode_message(&genuine_reply, WireMode::Unicast).unwrap();
        bad_qd.questions.clear();
        let bad_qd_pkt = encode_message(&bad_qd, WireMode::Unicast).unwrap();
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &bad_qd_pkt,
                        now: LookupTime::same(t_spoof),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );

        // 7. Wrong QNAME.
        let mut bad_qname = decode_message(&genuine_reply, WireMode::Unicast).unwrap();
        bad_qname.questions[0].qname = Name::from_ascii("evil.example.com.").unwrap();
        let bad_qname_pkt = encode_message(&bad_qname, WireMode::Unicast).unwrap();
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &bad_qname_pkt,
                        now: LookupTime::same(t_spoof),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );

        // 8. Wrong 0x20 case (lowercased QNAME fails QnameCaseMismatch).
        let mut bad_case = decode_message(&genuine_reply, WireMode::Unicast).unwrap();
        let lowered = bad_case.questions[0].qname.to_lowercase();
        assert!(!lowered.eq_exact_case(&query.questions[0].qname));
        bad_case.questions[0].qname = lowered;
        let bad_case_pkt = encode_message(&bad_case, WireMode::Unicast).unwrap();
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &bad_case_pkt,
                        now: LookupTime::same(t_spoof),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );

        // 9. Wrong QTYPE.
        let mut bad_qtype = decode_message(&genuine_reply, WireMode::Unicast).unwrap();
        bad_qtype.questions[0].qtype = RecordType::Aaaa;
        let bad_qtype_pkt = encode_message(&bad_qtype, WireMode::Unicast).unwrap();
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &bad_qtype_pkt,
                        now: LookupTime::same(t_spoof),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );

        // 10. Wrong QCLASS.
        let mut bad_qclass = decode_message(&genuine_reply, WireMode::Unicast).unwrap();
        bad_qclass.questions[0].qclass = DnsClass::Ch;
        let bad_qclass_pkt = encode_message(&bad_qclass, WireMode::Unicast).unwrap();
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &bad_qclass_pkt,
                        now: LookupTime::same(t_spoof),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );

        // 11. Truncated garbage wire payload.
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &[0xDE, 0xAD, 0xBE, 0xEF],
                        now: LookupTime::same(t_spoof),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );

        // Server was never penalized for ignored spoofed packets.
        assert!(!tracker.is_backed_off(&s1, t_spoof));

        // 12. Genuine response finally arrives and succeeds.
        let resp = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &genuine_reply,
                        now: LookupTime::same(t0.plus(Duration::from_millis(18))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(resp.rtt, Duration::from_millis(18));
    }

    #[test]
    fn stream_transport_malformed_or_mismatched_reply_fails_attempt_and_advances() {
        let t0 = MonoTime::ZERO;
        let s1 = NameServer::tcp("1.1.1.1:53".parse().unwrap()).unwrap();
        let s2_sni = Arc::new(crate::dns::config::parse_tls_server_name("dns.google").unwrap());
        let s2 = NameServer::new(
            "8.8.8.8:853".parse().unwrap(),
            NameServerProtocol::DoT {
                tls_server_name: Arc::clone(&s2_sni),
            },
        );
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(30);

        let mut cfg = ExchangeConfig::default();
        cfg.options.attempts = 1;

        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone(), s2.clone()],
            cfg,
            None,
        );

        let (server1, transport1, _, _) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        assert_eq!(server1, s1);
        assert_eq!(transport1, QueryTransport::Tcp);

        // Corrupt bytes over TCP immediately fail s1 and advance to s2 (DoT).
        let (server2, transport2, pkt2, _) = expect_send(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Tcp,
                        packet: &[0x01, 0x02],
                        now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        );
        assert_eq!(server2, s2);
        assert_eq!(
            transport2,
            QueryTransport::DoT {
                tls_server_name: s2_sni,
            }
        );
        assert!(tracker.is_backed_off(&s1, t0.plus(Duration::from_millis(10))));

        // Mismatched TXID over DoT immediately fails s2 and completes with error.
        let mut bad_reply = decode_message(
            &build_matching_response(&pkt2, Rcode::NoError, false, Vec::new(), Vec::new(), None),
            WireMode::Unicast,
        )
        .unwrap();
        bad_reply.header.id = bad_reply.header.id.wrapping_add(7);
        let bad_reply_pkt = encode_message(&bad_reply, WireMode::Unicast).unwrap();

        let err = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s2.addr,
                        transport: QueryTransportKind::DoT,
                        packet: &bad_reply_pkt,
                        now: LookupTime::same(t0.plus(Duration::from_millis(20))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            DnsError::AllServersFailed {
                last_server,
                ref last_failure,
            } if last_server == s2.addr
                && matches!(
                    last_failure.as_ref(),
                    DnsError::ResponseMismatch(DnsResponseMismatchKind::IdMismatch { .. })
                )
        ));
        assert!(tracker.is_backed_off(&s2, t0.plus(Duration::from_millis(20))));
    }

    #[test]
    fn failover_across_servers_and_attempt_rounds_on_servfail_refused_timeout_and_transport_error()
    {
        //= references/rfc/rfc1035.txt#section-4.2.1
        //= type=test
        //# - The client should try other servers and server addresses
        //#   before repeating a query to a specific address of a server.
        let t0 = MonoTime::ZERO;
        let s1 = ns_udp("1.1.1.1:53");
        let s2 = ns_udp("8.8.8.8:53");
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(40);

        let mut cfg = ExchangeConfig::default();
        cfg.options.attempts = 2;

        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone(), s2.clone()],
            cfg,
            None,
        );

        // Round 0, Server 1 -> SERVFAIL.
        let (srv, _, pkt1, _) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        assert_eq!(srv, s1);
        let servfail =
            build_matching_response(&pkt1, Rcode::ServFail, false, Vec::new(), Vec::new(), None);
        let (srv, _, pkt2, _) = expect_send(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &servfail,
                        now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        );

        // Round 0, Server 2 -> REFUSED.
        assert_eq!(srv, s2);
        let refused =
            build_matching_response(&pkt2, Rcode::Refused, false, Vec::new(), Vec::new(), None);
        let (srv, _, _, _) = expect_send(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s2.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &refused,
                        now: LookupTime::same(t0.plus(Duration::from_millis(20))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        );

        // Round 1, Server 1 -> Timeout.
        assert_eq!(srv, s1);
        let (srv, _, pkt4, _) = expect_send(
            machine
                .handle_event(
                    ExchangeEvent::Timeout {
                        now: LookupTime::same(t0.plus(Duration::from_secs(5))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        );

        // Round 1, Server 2 -> TransportError from wrong server is ignored; genuine succeeds.
        assert_eq!(srv, s2);
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::TransportError {
                        server: s1.addr,
                        transport: QueryTransportKind::Udp,
                        error: DnsError::Io {
                            kind: std::io::ErrorKind::ConnectionReset,
                            os_code: None,
                            message: "stale".to_owned(),
                        },
                        now: LookupTime::same(
                            t0.plus(Duration::from_secs(5))
                                .plus(Duration::from_millis(5))
                        ),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );

        let ok = build_matching_response(
            &pkt4,
            Rcode::NoError,
            false,
            vec![a_record(
                &example_name(),
                Ipv4Addr::new(93, 184, 216, 34),
                300,
            )],
            Vec::new(),
            None,
        );
        let resp = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s2.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &ok,
                        now: LookupTime::same(
                            t0.plus(Duration::from_secs(5))
                                .plus(Duration::from_millis(30)),
                        ),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(resp.server, s2);
        assert!(
            !tracker.is_backed_off(
                &s2,
                t0.plus(Duration::from_secs(5))
                    .plus(Duration::from_millis(30))
            )
        );
        assert!(
            tracker.is_backed_off(
                &s1,
                t0.plus(Duration::from_secs(5))
                    .plus(Duration::from_millis(30))
            )
        );
    }

    #[test]
    fn attempts_zero_clamps_to_one_and_all_timeouts_return_timed_out() {
        let t0 = MonoTime::ZERO;
        let s1 = ns_udp("1.1.1.1:53");
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(41);

        let mut cfg = ExchangeConfig::default();
        cfg.options.attempts = 0;

        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone()],
            cfg,
            None,
        );

        let (srv, _, _, _) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        assert_eq!(srv, s1);

        let err = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::Timeout {
                        now: LookupTime::same(t0.plus(Duration::from_secs(5))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap_err();
        assert!(
            matches!(err, DnsError::TimedOut),
            "expected TimedOut, got {err:?}"
        );
    }

    #[test]
    fn transport_error_completes_with_all_servers_failed_when_exhausted() {
        let t0 = MonoTime::ZERO;
        let s1 = ns_udp("1.1.1.1:53");
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(42);

        let mut cfg = ExchangeConfig::default();
        cfg.options.attempts = 1;

        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone()],
            cfg,
            None,
        );
        let _ = expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));

        let err = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::TransportError {
                        server: s1.addr,
                        transport: QueryTransportKind::Udp,
                        error: DnsError::Connect {
                            kind: std::io::ErrorKind::NetworkUnreachable,
                            os_code: None,
                            message: "network unreachable".to_owned(),
                        },
                        now: LookupTime::same(t0.plus(Duration::from_millis(5))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                DnsError::AllServersFailed {
                    last_server,
                    ref last_failure,
                } if last_server == s1.addr
                    && matches!(
                        last_failure.as_ref(),
                        DnsError::Connect {
                            kind: std::io::ErrorKind::NetworkUnreachable,
                            message,
                            ..
                        } if message == "network unreachable"
                    )
            ),
            "expected Connect error from {}, got {err:?}",
            s1.addr
        );
    }

    #[test]
    fn os_socket_timeout_transport_error_preserves_all_servers_failed_and_io_kind() {
        let s1 = ns_udp("192.0.2.71:53");
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(0x7171);
        let t0 = MonoTime::ZERO;
        let mut cfg = ExchangeConfig::default();
        cfg.options.attempts = 1;

        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone()],
            cfg,
            None,
        );
        let _ = expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        let err = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::TransportError {
                        server: s1.addr,
                        transport: QueryTransportKind::Udp,
                        error: DnsError::Connect {
                            kind: std::io::ErrorKind::TimedOut,
                            os_code: Some(60),
                            message: "connect timed out".to_owned(),
                        },
                        now: LookupTime::same(t0.plus(Duration::from_millis(5))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap_err();
        assert_eq!(err.last_server(), Some(s1.addr));
        assert!(err.is_timeout());
        assert_eq!(err.io_kind(), Some(std::io::ErrorKind::TimedOut));
        assert_eq!(err.os_code(), Some(60));
        assert_eq!(
            crate::EndpointDiscoveryErrorKind::classify_dns(&err),
            crate::EndpointDiscoveryErrorKind::Io(std::io::ErrorKind::TimedOut)
        );
    }

    #[test]
    fn overall_deadline_clamps_send_deadlines_and_expires_immediately() {
        let t0 = MonoTime::ZERO;
        let s1 = ns_udp("1.1.1.1:53");
        let s2 = ns_udp("8.8.8.8:53");
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(50);

        // Already-expired deadline completes immediately on start.
        let mut expired = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone()],
            ExchangeConfig::default(),
            Some(t0),
        );
        assert!(matches!(
            expect_complete(expired.start(&mut tracker, &mut rng, LookupTime::same(t0))),
            Err(DnsError::TimedOut)
        ));
        assert!(expired.is_complete());

        // Active exchange clamps SendQuery.deadline to overall deadline.
        let overall = t0.plus(Duration::from_secs(2));
        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone(), s2],
            ExchangeConfig::default(),
            Some(overall),
        );
        let (_, _, _, deadline1) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        assert_eq!(deadline1, overall);

        // Timeout at overall deadline completes with TimedOut without starting s2.
        let err = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::Timeout {
                        now: LookupTime::same(overall),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap_err();
        assert!(
            matches!(err, DnsError::TimedOut),
            "expected TimedOut, got {err:?}"
        );
    }

    #[test]
    fn untrusted_negative_continues_to_second_server_for_positive_override() {
        let t0 = MonoTime::ZERO;
        let s1 = ns_udp("10.0.0.1:53").with_trust_negative_responses(false);
        let s2 = ns_udp("8.8.8.8:53").with_trust_negative_responses(true);
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(60);

        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone(), s2.clone()],
            ExchangeConfig::default(),
            None,
        );

        let (srv1, _, pkt1, _) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        assert_eq!(srv1, s1);

        // s1 returns untrusted NXDOMAIN -> records RTT/success, continues to s2.
        let nx = build_matching_response(
            &pkt1,
            Rcode::NxDomain,
            false,
            Vec::new(),
            vec![soa_record("example.com.")],
            None,
        );
        let (srv2, _, pkt2, _) = expect_send(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &nx,
                        now: LookupTime::same(t0.plus(Duration::from_millis(8))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        );
        assert_eq!(srv2, s2);
        assert_eq!(
            tracker.health(&s1).unwrap().srtt,
            Some(Duration::from_millis(8))
        );

        // s2 returns positive A answer -> overrides s1's untrusted negative.
        let positive = build_matching_response(
            &pkt2,
            Rcode::NoError,
            false,
            vec![a_record(
                &example_name(),
                Ipv4Addr::new(203, 0, 113, 9),
                300,
            )],
            Vec::new(),
            None,
        );
        let resp = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s2.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &positive,
                        now: LookupTime::same(t0.plus(Duration::from_millis(25))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(resp.server, s2);
        assert_eq!(resp.message.rcode(), Rcode::NoError);
        assert_eq!(resp.message.answers.len(), 1);
    }

    #[test]
    fn untrusted_negative_returns_first_saved_negative_when_remaining_servers_fail_or_are_untrusted()
     {
        let t0 = MonoTime::ZERO;
        let s1 = ns_udp("10.0.0.1:53").with_trust_negative_responses(false);
        let s2 = ns_udp("10.0.0.2:53").with_trust_negative_responses(false);
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(61);

        // Case 1: s1 returns untrusted NODATA, s2 fails with SERVFAIL -> return s1's NODATA.
        let mut cfg = ExchangeConfig::default();
        cfg.options.attempts = 1;
        let mut m1 = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone(), s2.clone()],
            cfg.clone(),
            None,
        );
        let (_, _, pkt1, _) = expect_send(m1.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        let nodata_s1 = build_matching_response(
            &pkt1,
            Rcode::NoError,
            false,
            Vec::new(),
            vec![soa_record("example.com.")],
            None,
        );
        let (srv2, _, pkt2, _) = expect_send(
            m1.handle_event(
                ExchangeEvent::Response {
                    from: s1.addr,
                    transport: QueryTransportKind::Udp,
                    packet: &nodata_s1,
                    now: LookupTime::same(t0.plus(Duration::from_millis(5))),
                },
                &mut tracker,
                &mut rng,
            )
            .unwrap(),
        );
        assert_eq!(srv2, s2);

        let servfail_s2 =
            build_matching_response(&pkt2, Rcode::ServFail, false, Vec::new(), Vec::new(), None);
        let resp1 = expect_complete(
            m1.handle_event(
                ExchangeEvent::Response {
                    from: s2.addr,
                    transport: QueryTransportKind::Udp,
                    packet: &servfail_s2,
                    now: LookupTime::same(t0.plus(Duration::from_millis(12))),
                },
                &mut tracker,
                &mut rng,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(resp1.server, s1);
        assert!(!resp1.server.trust_negative_responses);
        assert_eq!(resp1.message.rcode(), Rcode::NoError);
        assert!(resp1.message.answers.is_empty());

        // Case 2: Both s1 and s2 return untrusted negatives with attempts=2 ->
        // returns s1's first saved negative without re-querying already-answered servers.
        let mut tracker2 = ServerTracker::new();
        let mut cfg2 = ExchangeConfig::default();
        cfg2.options.attempts = 2;
        let mut m2 = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone(), s2.clone()],
            cfg2,
            None,
        );
        let (_, _, pkt_a, _) = expect_send(m2.start(&mut tracker2, &mut rng, LookupTime::same(t0)));
        let nx_s1 =
            build_matching_response(&pkt_a, Rcode::NxDomain, false, Vec::new(), Vec::new(), None);
        let (srv_b, _, pkt_b, _) = expect_send(
            m2.handle_event(
                ExchangeEvent::Response {
                    from: s1.addr,
                    transport: QueryTransportKind::Udp,
                    packet: &nx_s1,
                    now: LookupTime::same(t0.plus(Duration::from_millis(6))),
                },
                &mut tracker2,
                &mut rng,
            )
            .unwrap(),
        );
        assert_eq!(srv_b, s2);
        let nodata_s2 =
            build_matching_response(&pkt_b, Rcode::NoError, false, Vec::new(), Vec::new(), None);
        let resp2 = expect_complete(
            m2.handle_event(
                ExchangeEvent::Response {
                    from: s2.addr,
                    transport: QueryTransportKind::Udp,
                    packet: &nodata_s2,
                    now: LookupTime::same(t0.plus(Duration::from_millis(14))),
                },
                &mut tracker2,
                &mut rng,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(resp2.server, s1);
        assert_eq!(resp2.message.rcode(), Rcode::NxDomain);
        assert!(!resp2.server.trust_negative_responses);
    }

    #[test]
    fn trusted_negative_and_untrusted_cname_complete_immediately() {
        let t0 = MonoTime::ZERO;
        let trusted_s1 = ns_udp("1.1.1.1:53").with_trust_negative_responses(true);
        let s2 = ns_udp("8.8.8.8:53");
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(62);

        // Trusted NXDOMAIN short-circuits immediately without querying s2.
        let mut m1 = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![trusted_s1.clone(), s2.clone()],
            ExchangeConfig::default(),
            None,
        );
        let (_, _, pkt1, _) = expect_send(m1.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        let nx =
            build_matching_response(&pkt1, Rcode::NxDomain, false, Vec::new(), Vec::new(), None);
        let resp1 = expect_complete(
            m1.handle_event(
                ExchangeEvent::Response {
                    from: trusted_s1.addr,
                    transport: QueryTransportKind::Udp,
                    packet: &nx,
                    now: LookupTime::same(t0.plus(Duration::from_millis(9))),
                },
                &mut tracker,
                &mut rng,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(resp1.server, trusted_s1);
        assert_eq!(resp1.message.rcode(), Rcode::NxDomain);

        // Untrusted server returning a CNAME for qname is positive (not NODATA) and completes immediately.
        let untrusted_s1 = ns_udp("10.0.0.1:53").with_trust_negative_responses(false);
        let mut m2 = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![untrusted_s1.clone(), s2],
            ExchangeConfig::default(),
            None,
        );
        let (_, _, pkt2, _) = expect_send(m2.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        let cname_reply = build_matching_response(
            &pkt2,
            Rcode::NoError,
            false,
            vec![cname_record(&example_name(), "cdn.example.net.", 120)],
            Vec::new(),
            None,
        );
        let resp2 = expect_complete(
            m2.handle_event(
                ExchangeEvent::Response {
                    from: untrusted_s1.addr,
                    transport: QueryTransportKind::Udp,
                    packet: &cname_reply,
                    now: LookupTime::same(t0.plus(Duration::from_millis(11))),
                },
                &mut tracker,
                &mut rng,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(resp2.server, untrusted_s1);
        assert_eq!(resp2.message.answers.len(), 1);
    }

    #[test]
    fn emits_dot_doh_doq_and_mdns_transport_actions() {
        let t0 = MonoTime::ZERO;
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(70);

        let dot_sni =
            Arc::new(crate::dns::config::parse_tls_server_name("one.one.one.one").unwrap());
        let doh_ep = Arc::new(
            crate::dns::config::parse_doh_endpoint_url("https://cloudflare-dns.com/dns-query")
                .unwrap(),
        );
        let servers = vec![
            NameServer::new(
                "1.1.1.1:853".parse().unwrap(),
                NameServerProtocol::DoT {
                    tls_server_name: Arc::clone(&dot_sni),
                },
            ),
            NameServer::new(
                "1.1.1.1:443".parse().unwrap(),
                NameServerProtocol::DoH {
                    endpoint: Arc::clone(&doh_ep),
                },
            ),
            NameServer::doq_for_test("9.9.9.9:853".parse().unwrap(), "dns.quad9.net").unwrap(),
        ];

        let mut cfg = ExchangeConfig::default();
        cfg.options.attempts = 1;
        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::Aaaa,
            DnsClass::In,
            servers.clone(),
            cfg,
            None,
        );

        let (_, t1, _, _) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        assert_eq!(
            t1,
            QueryTransport::DoT {
                tls_server_name: dot_sni,
            }
        );

        let (_, t2, _, _) = expect_send(
            machine
                .handle_event(
                    ExchangeEvent::TransportError {
                        server: servers[0].addr,
                        transport: QueryTransportKind::DoT,
                        error: DnsError::UnsupportedTransport,
                        now: LookupTime::same(t0.plus(Duration::from_millis(1))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        );
        assert_eq!(t2, QueryTransport::DoH { endpoint: doh_ep });

        let (_, t3, pkt3, _) = expect_send(
            machine
                .handle_event(
                    ExchangeEvent::TransportError {
                        server: servers[1].addr,
                        transport: QueryTransportKind::DoH,
                        error: DnsError::UnsupportedTransport,
                        now: LookupTime::same(t0.plus(Duration::from_millis(2))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        );
        assert_eq!(
            t3,
            QueryTransport::DoQ {
                tls_server_name: Arc::new(
                    crate::dns::config::parse_tls_server_name("dns.quad9.net").unwrap()
                ),
            }
        );

        //= references/rfc/rfc9250.txt#section-4.2.1
        //= type=test
        //# When sending queries over a QUIC connection, the DNS Message ID MUST
        //# be set to 0.  The stream mapping for DoQ allows for unambiguous
        //# correlation of queries and responses, so the Message ID field is not
        //# required.
        //
        //= references/rfc/rfc9250.txt#section-5.4
        //= type=test
        //# If padding at the QUIC packet level is not available or not used,
        //# DoQ MUST ensure that all DNS queries and responses are padded to a
        //# small set of fixed sizes, using the EDNS(0) padding extension as
        //# specified in [RFC7830].
        assert_eq!(pkt3.len() % DOQ_QUERY_PADDING_BLOCK_SIZE, 0);
        let doq_query = decode_message(&pkt3, WireMode::Unicast).unwrap();
        assert_eq!(doq_query.header.id, 0);
        assert!(
            doq_query
                .edns
                .as_ref()
                .is_some_and(|opt| opt.has_option(crate::dns::wire::EDNS_OPT_PADDING))
        );
        assert!(doq_query.questions[0].qname.eq_exact_case(&example_name()));

        // DoQ response with matching ID = 0 succeeds even with case-variant QNAME.
        let mut doq_msg = decode_message(
            &build_matching_response(&pkt3, Rcode::NoError, false, Vec::new(), Vec::new(), None),
            WireMode::Unicast,
        )
        .unwrap();
        doq_msg.questions[0].qname = Name::from_ascii("WWW.EXAMPLE.COM.").unwrap();
        let doq_reply = encode_message(&doq_msg, WireMode::Unicast).unwrap();
        let resp = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: servers[2].addr,
                        transport: QueryTransportKind::DoQ,
                        packet: &doq_reply,
                        now: LookupTime::same(t0.plus(Duration::from_millis(15))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert!(!resp.used_tcp);
        assert_eq!(resp.server, servers[2]);

        // Multicast wire mode emits QueryTransport::Mdns for UDP server endpoints.
        let mdns_cfg = ExchangeConfig {
            wire_mode: WireMode::Multicast,
            ..Default::default()
        };
        let mut mdns_machine = ExchangeMachine::new(
            Name::from_ascii("printer.local.").unwrap(),
            RecordType::A,
            DnsClass::In,
            vec![ns_udp("224.0.0.251:5353")],
            mdns_cfg,
            None,
        );
        let (_, t_mdns, pkt_mdns, _) =
            expect_send(mdns_machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        assert_eq!(t_mdns, QueryTransport::Mdns);

        // RFC 7830 §6: plaintext UDP/mDNS queries MUST NOT carry EDNS(0) Padding.
        let mut udp_machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![ns_udp("1.1.1.1:53")],
            ExchangeConfig::default(),
            None,
        );
        let (_, t_udp, pkt_udp, _) =
            expect_send(udp_machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        assert_eq!(t_udp, QueryTransport::Udp);
        //= references/rfc/rfc7830.txt#section-6
        //= type=test
        //# Therefore, implementations MUST NOT use this option if the DNS
        //# transport is not encrypted.
        for plaintext_pkt in [&pkt_udp, &pkt_mdns] {
            let decoded = decode_message(plaintext_pkt, WireMode::Unicast).unwrap();
            assert!(
                !decoded
                    .edns
                    .as_ref()
                    .is_some_and(|opt| opt.has_option(crate::dns::wire::EDNS_OPT_PADDING)),
                "cleartext DNS queries MUST NOT include EDNS(0) Padding (RFC 7830 §6)"
            );
        }

        // RFC 9250 §5.5.2: DoQ response carrying `edns-tcp-keepalive` is always
        // classified as `DnsQuicKind::Protocol`, even when `QR=0` would also fail
        // response-matching validation.
        let mut ka_qr0_machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![
                NameServer::doq_for_test("9.9.9.9:853".parse().unwrap(), "dns.quad9.net").unwrap(),
            ],
            ExchangeConfig {
                options: LookupOptions {
                    attempts: 1,
                    ..LookupOptions::default()
                },
                ..ExchangeConfig::default()
            },
            None,
        );
        let (_, _, pkt_ka_q, _) =
            expect_send(ka_qr0_machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        let mut ka_qr0 = decode_message(&pkt_ka_q, WireMode::Unicast).unwrap();
        ka_qr0.header.qr = false;
        ka_qr0.edns = Some(
            OptRecord::new(1232).with_option(crate::dns::wire::EdnsOption {
                code: crate::dns::wire::EDNS_OPT_TCP_KEEPALIVE,
                data: vec![0x00, 0x3c],
            }),
        );
        let ka_qr0_wire = encode_message(&ka_qr0, WireMode::Unicast).unwrap();
        let ka_err = expect_complete(
            ka_qr0_machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: "9.9.9.9:853".parse().unwrap(),
                        transport: QueryTransportKind::DoQ,
                        packet: &ka_qr0_wire,
                        now: LookupTime::same(t0.plus(Duration::from_millis(5))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap_err();
        assert_eq!(ka_err.quic_kind(), Some(DnsQuicKind::Protocol));
    }

    #[test]
    fn empty_servers_and_post_completion_events_never_panic() {
        let t0 = MonoTime::ZERO;
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(80);

        let mut empty = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            Vec::new(),
            ExchangeConfig::default(),
            None,
        );
        assert!(matches!(
            expect_complete(empty.start(&mut tracker, &mut rng, LookupTime::same(t0))),
            Err(DnsError::NoNameServers)
        ));
        assert!(empty.is_complete());

        // Events delivered after completion are cleanly ignored.
        assert!(
            empty
                .handle_event(
                    ExchangeEvent::Timeout {
                        now: LookupTime::same(t0.plus(Duration::from_secs(1))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );
        assert!(
            empty
                .handle_event(
                    ExchangeEvent::Response {
                        from: "1.1.1.1:53".parse().unwrap(),
                        transport: QueryTransportKind::Udp,
                        packet: &[0u8; 12],
                        now: LookupTime::same(t0.plus(Duration::from_secs(1))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );
        assert!(
            empty
                .handle_event(
                    ExchangeEvent::TransportError {
                        server: "1.1.1.1:53".parse().unwrap(),
                        transport: QueryTransportKind::Udp,
                        error: DnsError::UnexpectedEof,
                        now: LookupTime::same(t0.plus(Duration::from_secs(1))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );
    }

    #[test]
    fn rotate_option_distributes_initial_server_across_exchanges() {
        let t0 = MonoTime::ZERO;
        let servers = vec![
            ns_udp("1.1.1.1:53"),
            ns_udp("8.8.8.8:53"),
            ns_udp("9.9.9.9:53"),
        ];
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(90);

        let mut cfg = ExchangeConfig::default();
        cfg.options.rotate = true;

        let mut first_servers = Vec::new();
        for _ in 0..4 {
            let mut m = ExchangeMachine::new(
                example_name(),
                RecordType::A,
                DnsClass::In,
                servers.clone(),
                cfg.clone(),
                None,
            );
            let (server, _, _, _) =
                expect_send(m.start(&mut tracker, &mut rng, LookupTime::same(t0)));
            first_servers.push(server.addr);
        }

        assert_eq!(
            first_servers,
            vec![
                servers[0].addr,
                servers[1].addr,
                servers[2].addr,
                servers[0].addr,
            ]
        );
    }

    #[test]
    fn compound_edns0_fallback_then_tc_tcp_fallback_preserves_no_edns0_and_fresh_txids() {
        let t0 = MonoTime::ZERO;
        let s1 = ns_udp("1.1.1.1:53");
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(100);

        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone()],
            ExchangeConfig::default(),
            Some(t0.plus(Duration::from_secs(4))),
        );

        // 1. Initial UDP + EDNS0 -> FORMERR.
        let (_, tr1, pkt1, d1) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        assert_eq!(tr1, QueryTransport::Udp);
        let q1 = decode_message(&pkt1, WireMode::Unicast).unwrap();
        assert!(q1.edns.is_some());

        let formerr =
            build_matching_response(&pkt1, Rcode::FormErr, false, Vec::new(), Vec::new(), None);
        let (_, tr2, pkt2, d2) = expect_send(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &formerr,
                        now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        );
        // 2. Non-EDNS0 UDP -> TC=1.
        assert_eq!(tr2, QueryTransport::Udp);
        assert_eq!(d2, d1);
        let q2 = decode_message(&pkt2, WireMode::Unicast).unwrap();
        assert!(q2.edns.is_none());
        assert_ne!(q2.header.id, q1.header.id);

        let truncated =
            build_matching_response(&pkt2, Rcode::NoError, true, Vec::new(), Vec::new(), None);
        let (_, tr3, pkt3, d3) = expect_send(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &truncated,
                        now: LookupTime::same(t0.plus(Duration::from_millis(20))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        );
        // 3. Non-EDNS0 TCP -> positive answer.
        assert_eq!(tr3, QueryTransport::Tcp);
        assert_eq!(d3, d1);
        let q3 = decode_message(&pkt3, WireMode::Unicast).unwrap();
        assert!(q3.edns.is_none());
        assert_ne!(q3.header.id, q2.header.id);
        assert_ne!(q3.header.id, q1.header.id);

        let answer = build_matching_response(
            &pkt3,
            Rcode::NoError,
            false,
            vec![a_record(
                &example_name(),
                Ipv4Addr::new(93, 184, 216, 34),
                300,
            )],
            Vec::new(),
            None,
        );
        let resp = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Tcp,
                        packet: &answer,
                        now: LookupTime::same(t0.plus(Duration::from_millis(45))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert!(resp.used_tcp);
        assert!(!resp.edns0_used);
        assert_eq!(resp.rtt, Duration::from_millis(25));
    }

    #[test]
    fn disabled_0x20_and_disabled_edns0_and_tcp_framing_error_failover() {
        let t0 = MonoTime::ZERO;
        let s1 = NameServer::tcp("1.1.1.1:53".parse().unwrap()).unwrap();
        let s2 = ns_udp("8.8.8.8:53");
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(101);

        let mut cfg = ExchangeConfig {
            use_0x20: false,
            ..Default::default()
        };
        cfg.options.edns0 = false;
        cfg.options.attempts = 1;

        let mixed = Name::from_ascii("Api.Example.COM.").unwrap();
        let mut machine = ExchangeMachine::new(
            mixed.clone(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone(), s2.clone()],
            cfg,
            None,
        );

        let (_, tr1, pkt1, _) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        assert_eq!(tr1, QueryTransport::Tcp);
        let q1 = decode_message(&pkt1, WireMode::Unicast).unwrap();
        assert!(q1.edns.is_none());
        assert!(q1.questions[0].qname.eq_exact_case(&mixed));

        // TCP framing error advances to s2.
        let (srv2, _, pkt2, _) = expect_send(
            machine
                .handle_event(
                    ExchangeEvent::TransportError {
                        server: s1.addr,
                        transport: QueryTransportKind::Tcp,
                        error: DnsError::Framing(crate::dns::DnsFramingKind::ZeroLengthFrame),
                        now: LookupTime::same(t0.plus(Duration::from_millis(5))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        );
        assert_eq!(srv2, s2);

        // With edns0=false, FORMERR fails immediately without retrying s2.
        let formerr =
            build_matching_response(&pkt2, Rcode::FormErr, false, Vec::new(), Vec::new(), None);
        let err = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s2.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &formerr,
                        now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap_err();
        assert_eq!(
            err,
            DnsError::AllServersFailed {
                last_server: s2.addr,
                last_failure: Box::new(DnsError::ServerRcode {
                    rcode: Rcode::FormErr.raw_u16(),
                }),
            },
            "expected FormErr from {}, got {err:?}",
            s2.addr
        );
    }

    #[test]
    fn untrusted_negative_skips_answered_server_on_retry_round_and_detects_mismatched_rr_nodata() {
        let t0 = MonoTime::ZERO;
        let s1 = ns_udp("10.0.0.1:53").with_trust_negative_responses(false);
        let s2 = ns_udp("8.8.8.8:53").with_trust_negative_responses(true);
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(102);

        let mut cfg = ExchangeConfig::default();
        cfg.options.attempts = 2;
        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone(), s2.clone()],
            cfg,
            None,
        );

        let (_, _, pkt1, _) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        // s1 returns NOERROR containing only an unrelated-owner A record -> treated as NODATA.
        let unrelated = Record::new(
            Name::from_ascii("other.example.com.").unwrap(),
            DnsClass::In,
            60,
            Rdata::A(Ipv4Addr::new(192, 0, 2, 99)),
        );
        let nodata_unrelated = build_matching_response(
            &pkt1,
            Rcode::NoError,
            false,
            vec![unrelated],
            Vec::new(),
            None,
        );
        let (srv2_r0, _, _, _) = expect_send(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &nodata_unrelated,
                        now: LookupTime::same(t0.plus(Duration::from_millis(5))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        );
        assert_eq!(srv2_r0, s2);

        // s2 times out in Round 0 -> Round 1 skips already-answered s1 and retries s2 directly.
        let (srv2_r1, _, pkt_r1, _) = expect_send(
            machine
                .handle_event(
                    ExchangeEvent::Timeout {
                        now: LookupTime::same(t0.plus(Duration::from_secs(5))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        );
        assert_eq!(srv2_r1, s2);

        let positive = build_matching_response(
            &pkt_r1,
            Rcode::NoError,
            false,
            vec![a_record(
                &example_name(),
                Ipv4Addr::new(93, 184, 216, 34),
                300,
            )],
            Vec::new(),
            None,
        );
        let resp = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s2.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &positive,
                        now: LookupTime::same(
                            t0.plus(Duration::from_secs(5))
                                .plus(Duration::from_millis(20)),
                        ),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(resp.server, s2);
    }

    #[test]
    fn response_and_transport_error_at_overall_deadline_return_timed_out() {
        let t0 = MonoTime::ZERO;
        let overall = t0.plus(Duration::from_secs(1));
        let s1 = ns_udp("1.1.1.1:53");
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(103);

        let mut m1 = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone()],
            ExchangeConfig::default(),
            Some(overall),
        );
        let (_, _, pkt, _) = expect_send(m1.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        let ok = build_matching_response(
            &pkt,
            Rcode::NoError,
            false,
            vec![a_record(&example_name(), Ipv4Addr::new(1, 1, 1, 1), 60)],
            Vec::new(),
            None,
        );
        let err1 = expect_complete(
            m1.handle_event(
                ExchangeEvent::Response {
                    from: s1.addr,
                    transport: QueryTransportKind::Udp,
                    packet: &ok,
                    now: LookupTime::same(overall),
                },
                &mut tracker,
                &mut rng,
            )
            .unwrap(),
        )
        .unwrap_err();
        assert!(
            matches!(err1, DnsError::TimedOut),
            "expected TimedOut, got {err1:?}"
        );

        let mut m2 = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone()],
            ExchangeConfig::default(),
            Some(overall),
        );
        let _ = expect_send(m2.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        let err2 = expect_complete(
            m2.handle_event(
                ExchangeEvent::TransportError {
                    server: s1.addr,
                    transport: QueryTransportKind::Udp,
                    error: DnsError::UnexpectedEof,
                    now: LookupTime::same(overall),
                },
                &mut tracker,
                &mut rng,
            )
            .unwrap(),
        )
        .unwrap_err();
        assert!(
            matches!(err2, DnsError::TimedOut),
            "expected TimedOut, got {err2:?}"
        );
    }

    #[test]
    fn disabled_0x20_accepts_case_folded_qname_echo_while_rejecting_different_qname() {
        let t0 = MonoTime::ZERO;
        let s1 = ns_udp("1.1.1.1:53");
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(104);

        let mixed = Name::from_ascii("Api.Example.COM.").unwrap();
        let cfg = ExchangeConfig {
            use_0x20: false,
            ..Default::default()
        };
        let mut machine = ExchangeMachine::new(
            mixed.clone(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone()],
            cfg,
            None,
        );

        let (_, _, pkt, _) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        let base_reply = build_matching_response(
            &pkt,
            Rcode::NoError,
            false,
            vec![a_record(&mixed, Ipv4Addr::new(93, 184, 216, 34), 300)],
            Vec::new(),
            None,
        );

        // A genuinely different QNAME is still rejected (ignored over UDP).
        let mut wrong_qname = decode_message(&base_reply, WireMode::Unicast).unwrap();
        wrong_qname.questions[0].qname = Name::from_ascii("other.example.com.").unwrap();
        let wrong_qname_pkt = encode_message(&wrong_qname, WireMode::Unicast).unwrap();
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &wrong_qname_pkt,
                        now: LookupTime::same(t0.plus(Duration::from_millis(5))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );

        // Case-folded QNAME with wrong QTYPE must still be rejected under RFC 5452 §9.1.
        let mut wrong_qtype = decode_message(&base_reply, WireMode::Unicast).unwrap();
        wrong_qtype.questions[0].qname = Name::from_ascii("api.example.com.").unwrap();
        wrong_qtype.questions[0].qtype = RecordType::Aaaa;
        let wrong_qtype_pkt = encode_message(&wrong_qtype, WireMode::Unicast).unwrap();
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &wrong_qtype_pkt,
                        now: LookupTime::same(t0.plus(Duration::from_millis(6))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );

        // Case-folded QNAME with wrong QCLASS must still be rejected under RFC 5452 §9.1.
        let mut wrong_qclass = decode_message(&base_reply, WireMode::Unicast).unwrap();
        wrong_qclass.questions[0].qname = Name::from_ascii("api.example.com.").unwrap();
        wrong_qclass.questions[0].qclass = DnsClass::Ch;
        let wrong_qclass_pkt = encode_message(&wrong_qclass, WireMode::Unicast).unwrap();
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &wrong_qclass_pkt,
                        now: LookupTime::same(t0.plus(Duration::from_millis(7))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );

        // Case-only difference (`api.example.com.` vs `Api.Example.COM.`) with matching
        // QTYPE/QCLASS succeeds when use_0x20=false.
        let mut lower_qname = decode_message(&base_reply, WireMode::Unicast).unwrap();
        lower_qname.questions[0].qname = Name::from_ascii("api.example.com.").unwrap();
        let lower_qname_pkt = encode_message(&lower_qname, WireMode::Unicast).unwrap();
        let resp = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &lower_qname_pkt,
                        now: LookupTime::same(t0.plus(Duration::from_millis(12))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(resp.server, s1);
        assert_eq!(resp.message.answers.len(), 1);
    }

    #[test]
    fn overall_deadline_expiry_preserves_saved_untrusted_negative_fallback() {
        let t0 = MonoTime::ZERO;
        let overall = t0.plus(Duration::from_secs(2));
        let s1 = ns_udp("10.0.0.1:53").with_trust_negative_responses(false);
        let s2 = ns_udp("8.8.8.8:53").with_trust_negative_responses(true);
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(105);

        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone(), s2.clone()],
            ExchangeConfig::default(),
            Some(overall),
        );

        let (_, _, pkt1, _) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        let nx_s1 = build_matching_response(
            &pkt1,
            Rcode::NxDomain,
            false,
            Vec::new(),
            vec![soa_record("example.com.")],
            None,
        );
        let (srv2, _, _, deadline2) = expect_send(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &nx_s1,
                        now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        );
        assert_eq!(srv2, s2);
        assert_eq!(deadline2, overall);

        // s2 times out right at the overall deadline -> returns saved s1 negative fallback.
        let resp = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::Timeout {
                        now: LookupTime::same(overall),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(resp.server, s1);
        assert!(!resp.server.trust_negative_responses);
        assert_eq!(resp.message.rcode(), Rcode::NxDomain);
    }

    #[test]
    fn doh_uses_zero_txid_canonical_qname_and_applies_http_age_to_positive_and_negative_ttls() {
        //= references/rfc/rfc8484.txt#section-4.1
        //= type=test
        //# In order to maximize HTTP cache friendliness, DoH clients using media
        //# formats that include the ID field from the DNS message header, such
        //# as "application/dns-message", SHOULD use a DNS ID of 0 in every DNS
        //# request.
        //= references/rfc/rfc8484.txt#section-5.1
        //= type=test
        //# DoH clients MUST account for the Age response header field's value
        //# [RFC7234] when calculating the DNS TTL of a response.
        let t0 = MonoTime::ZERO;
        let doh = NameServer::new(
            "1.1.1.1:443".parse().unwrap(),
            NameServerProtocol::DoH {
                endpoint: Arc::new(
                    crate::dns::config::parse_doh_endpoint_url(
                        "https://cloudflare-dns.com/dns-query",
                    )
                    .unwrap(),
                ),
            },
        );
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(0x00D0_4001);

        // Positive response with Age=250 reduces 600s TTL to 350s.
        let cfg = ExchangeConfig {
            use_0x20: true,
            ..Default::default()
        };
        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![doh.clone()],
            cfg.clone(),
            None,
        );
        let (_, transport, pkt, _) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        assert!(matches!(transport, QueryTransport::DoH { .. }));
        let decoded_q = decode_message(&pkt, WireMode::Unicast).unwrap();
        assert_eq!(decoded_q.header.id, 0);
        assert!(decoded_q.questions[0].qname.eq_exact_case(&example_name()));

        let reply = build_matching_response(
            &pkt,
            Rcode::NoError,
            false,
            vec![a_record(
                &example_name(),
                Ipv4Addr::new(93, 184, 216, 34),
                600,
            )],
            Vec::new(),
            None,
        );
        let resp = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::DohResponse {
                        from: doh.addr,
                        packet: &reply,
                        age_secs: 250,
                        now: LookupTime::same(t0.plus(Duration::from_millis(12))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(resp.message.answers[0].ttl(), 350);

        // Negative NXDOMAIN with SOA(ttl=300, minimum=120) and Age=50 yields effective 70s.
        let mut neg_machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![doh.clone()],
            cfg,
            None,
        );
        let (_, _, neg_pkt, _) =
            expect_send(neg_machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        let neg_reply = build_matching_response(
            &neg_pkt,
            Rcode::NxDomain,
            false,
            Vec::new(),
            vec![soa_record("example.com.")],
            None,
        );
        let neg_resp = expect_complete(
            neg_machine
                .handle_event(
                    ExchangeEvent::DohResponse {
                        from: doh.addr,
                        packet: &neg_reply,
                        age_secs: 50,
                        now: LookupTime::same(t0.plus(Duration::from_millis(15))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(neg_resp.message.authorities[0].ttl(), 250);
        let Rdata::Soa(soa) = &neg_resp.message.authorities[0].rdata else {
            panic!("expected SOA record");
        };
        assert_eq!(soa.minimum, 70);

        // RFC 4343 case-variant QNAME echoed by a DoH cache/upstream is accepted
        // even when use_0x20 is enabled, while wrong TXID/QNAME/QTYPE/QCLASS are rejected.
        let mut case_cfg = ExchangeConfig {
            use_0x20: true,
            ..Default::default()
        };
        case_cfg.options.attempts = 1;
        let mut case_machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![doh.clone()],
            case_cfg.clone(),
            None,
        );
        let (_, _, case_pkt, _) =
            expect_send(case_machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        let mut case_msg = decode_message(&case_pkt, WireMode::Unicast).unwrap();
        case_msg.header.qr = true;
        case_msg.header.ra = true;
        case_msg.questions[0].qname = Name::from_ascii("WwW.ExAmPlE.CoM.").unwrap();
        case_msg.answers.push(a_record(
            &Name::from_ascii("WwW.ExAmPlE.CoM.").unwrap(),
            Ipv4Addr::new(93, 184, 216, 35),
            120,
        ));
        case_msg.header.ancount = 1;
        let case_wire = encode_message(&case_msg, WireMode::Unicast).unwrap();
        let case_resp = expect_complete(
            case_machine
                .handle_event(
                    ExchangeEvent::DohResponse {
                        from: doh.addr,
                        packet: &case_wire,
                        age_secs: 0,
                        now: LookupTime::same(t0.plus(Duration::from_millis(20))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(case_resp.message.answers.len(), 1);

        // Wrong TXID (!= 0), wrong QNAME, wrong QTYPE, and wrong QCLASS still fail on DoH.
        type MismatchCase = (fn(&mut Message), fn(&DnsResponseMismatchKind) -> bool);
        let doh_mismatch_cases: [MismatchCase; 4] = [
            (
                |m| m.header.id = 0x1234,
                |mm| {
                    matches!(
                        mm,
                        DnsResponseMismatchKind::IdMismatch {
                            expected: 0,
                            actual: 0x1234
                        }
                    )
                },
            ),
            (
                |m| m.questions[0].qname = Name::from_ascii("other.example.com.").unwrap(),
                |mm| matches!(mm, DnsResponseMismatchKind::QnameMismatch),
            ),
            (
                |m| m.questions[0].qtype = RecordType::Aaaa,
                |mm| {
                    matches!(
                        mm,
                        DnsResponseMismatchKind::QtypeMismatch {
                            expected: 1,
                            actual: 28,
                        }
                    )
                },
            ),
            (
                |m| m.questions[0].qclass = DnsClass::Ch,
                |mm| {
                    matches!(
                        mm,
                        DnsResponseMismatchKind::QclassMismatch {
                            expected: 1,
                            actual: 3,
                        }
                    )
                },
            ),
        ];
        for (mutate, expect_kind) in doh_mismatch_cases {
            let mut local_tracker = ServerTracker::new();
            let mut m = ExchangeMachine::new(
                example_name(),
                RecordType::A,
                DnsClass::In,
                vec![doh.clone()],
                case_cfg.clone(),
                None,
            );
            let (_, _, qp, _) =
                expect_send(m.start(&mut local_tracker, &mut rng, LookupTime::same(t0)));
            let mut bad = decode_message(&qp, WireMode::Unicast).unwrap();
            bad.header.qr = true;
            bad.header.ra = true;
            mutate(&mut bad);
            let bad_wire = encode_message(&bad, WireMode::Unicast).unwrap();
            let err = expect_complete(
                m.handle_event(
                    ExchangeEvent::DohResponse {
                        from: doh.addr,
                        packet: &bad_wire,
                        age_secs: 0,
                        now: LookupTime::same(t0.plus(Duration::from_millis(25))),
                    },
                    &mut local_tracker,
                    &mut rng,
                )
                .unwrap(),
            )
            .unwrap_err();
            assert!(
                matches!(
                    err.last_failure(),
                    Some(DnsError::ResponseMismatch(mm)) if expect_kind(mm)
                ),
                "unexpected DoH mismatch error: {err:?}"
            );
        }
    }

    #[test]
    fn dot_matches_message_id_and_question_fields_and_fails_over_on_mismatch() {
        //= references/rfc/rfc7858.txt#section-3.3
        //= type=test
        //# Since pipelined responses can arrive out of order, clients MUST match
        //# responses to outstanding queries on the same TLS connection using the
        //# Message ID.  If the response contains a Question Section, the client
        //# MUST match the QNAME, QCLASS, and QTYPE fields.
        let t0 = MonoTime::ZERO;
        let dot_primary = NameServer::new(
            "1.1.1.1:853".parse().unwrap(),
            NameServerProtocol::DoT {
                tls_server_name: Arc::new(
                    crate::dns::config::parse_tls_server_name("one.one.one.one").unwrap(),
                ),
            },
        );
        let dot_backup = NameServer::new(
            "9.9.9.9:853".parse().unwrap(),
            NameServerProtocol::DoT {
                tls_server_name: Arc::new(
                    crate::dns::config::parse_tls_server_name("dns.quad9.net").unwrap(),
                ),
            },
        );
        let mut cfg = ExchangeConfig {
            use_0x20: false,
            ..Default::default()
        };
        cfg.options.attempts = 1;
        let mut rng = SeededDnsRng::new(0x00D0_7033);

        type MismatchCase = (fn(&mut Message), fn(&DnsResponseMismatchKind) -> bool);
        let dot_mismatch_cases: [MismatchCase; 4] = [
            (
                |m| m.header.id = m.header.id.wrapping_add(1),
                |mm| matches!(mm, DnsResponseMismatchKind::IdMismatch { .. }),
            ),
            (
                |m| m.questions[0].qname = Name::from_ascii("spoofed.example.com.").unwrap(),
                |mm| matches!(mm, DnsResponseMismatchKind::QnameMismatch),
            ),
            (
                |m| m.questions[0].qtype = RecordType::Aaaa,
                |mm| {
                    matches!(
                        mm,
                        DnsResponseMismatchKind::QtypeMismatch {
                            expected: 1,
                            actual: 28,
                        }
                    )
                },
            ),
            (
                |m| m.questions[0].qclass = DnsClass::Ch,
                |mm| {
                    matches!(
                        mm,
                        DnsResponseMismatchKind::QclassMismatch {
                            expected: 1,
                            actual: 3,
                        }
                    )
                },
            ),
        ];
        for (mutate, expect_kind) in dot_mismatch_cases {
            // 1. Single-server DoT surfaces exact DnsError::ResponseMismatch and backs off.
            let mut tracker_single = ServerTracker::new();
            let mut single = ExchangeMachine::new(
                example_name(),
                RecordType::A,
                DnsClass::In,
                vec![dot_primary.clone()],
                cfg.clone(),
                None,
            );
            let (_, _, qp, _) =
                expect_send(single.start(&mut tracker_single, &mut rng, LookupTime::same(t0)));
            let mut bad = decode_message(&qp, WireMode::Unicast).unwrap();
            bad.header.qr = true;
            bad.header.ra = true;
            mutate(&mut bad);
            let bad_wire = encode_message(&bad, WireMode::Unicast).unwrap();
            let err = expect_complete(
                single
                    .handle_event(
                        ExchangeEvent::Response {
                            from: dot_primary.addr,
                            transport: QueryTransportKind::DoT,
                            packet: &bad_wire,
                            now: LookupTime::same(t0.plus(Duration::from_millis(5))),
                        },
                        &mut tracker_single,
                        &mut rng,
                    )
                    .unwrap(),
            )
            .unwrap_err();
            assert!(
                err.last_server() == Some(dot_primary.addr)
                    && matches!(
                        err.last_failure(),
                        Some(DnsError::ResponseMismatch(mm)) if expect_kind(mm)
                    ),
                "unexpected DoT mismatch error: {err:?}"
            );
            assert!(tracker_single.is_backed_off(&dot_primary, t0.plus(Duration::from_millis(5))));

            // 2. Multi-server DoT backs off primary and fails over to backup DoT server.
            let mut tracker_failover = ServerTracker::new();
            let mut multi = ExchangeMachine::new(
                example_name(),
                RecordType::A,
                DnsClass::In,
                vec![dot_primary.clone(), dot_backup.clone()],
                cfg.clone(),
                None,
            );
            let (_, _, qp2, _) =
                expect_send(multi.start(&mut tracker_failover, &mut rng, LookupTime::same(t0)));
            let mut bad2 = decode_message(&qp2, WireMode::Unicast).unwrap();
            bad2.header.qr = true;
            bad2.header.ra = true;
            mutate(&mut bad2);
            let bad_wire2 = encode_message(&bad2, WireMode::Unicast).unwrap();
            let (next_srv, next_tr, _, _) = expect_send(
                multi
                    .handle_event(
                        ExchangeEvent::Response {
                            from: dot_primary.addr,
                            transport: QueryTransportKind::DoT,
                            packet: &bad_wire2,
                            now: LookupTime::same(t0.plus(Duration::from_millis(5))),
                        },
                        &mut tracker_failover,
                        &mut rng,
                    )
                    .unwrap(),
            );
            assert_eq!(next_srv, dot_backup);
            assert!(matches!(next_tr, QueryTransport::DoT { .. }));
            assert!(
                tracker_failover.is_backed_off(&dot_primary, t0.plus(Duration::from_millis(5)))
            );
        }
    }

    #[test]
    fn dot_and_doh_never_downgrade_to_plaintext_on_tc_use_vc_or_tls_http_errors() {
        let t0 = MonoTime::ZERO;
        let dot = NameServer::new(
            "1.1.1.1:853".parse().unwrap(),
            NameServerProtocol::DoT {
                tls_server_name: Arc::new(
                    crate::dns::config::parse_tls_server_name("one.one.one.one").unwrap(),
                ),
            },
        );
        let doh = NameServer::new(
            "8.8.8.8:443".parse().unwrap(),
            NameServerProtocol::DoH {
                endpoint: Arc::new(
                    crate::dns::config::parse_doh_endpoint_url("https://dns.google/dns-query")
                        .unwrap(),
                ),
            },
        );
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(0x00D0_7002);

        // Even with use_vc=true, DoT and DoH stay encrypted (never plain TCP/UDP).
        let mut cfg = ExchangeConfig::default();
        cfg.options.use_vc = true;
        cfg.options.attempts = 1;

        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![dot.clone(), doh.clone()],
            cfg.clone(),
            None,
        );

        let (s1, t1, pkt1, _) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        assert_eq!(s1, dot);
        assert!(matches!(t1, QueryTransport::DoT { .. }));

        // TC=1 on DoT fails the DoT attempt and advances to DoH — never falls back to TCP/UDP.
        let tc_dot =
            build_matching_response(&pkt1, Rcode::NoError, true, Vec::new(), Vec::new(), None);
        let (s2, t2, pkt2, _) = expect_send(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: dot.addr,
                        transport: QueryTransportKind::DoT,
                        packet: &tc_dot,
                        now: LookupTime::same(t0.plus(Duration::from_millis(5))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        );
        assert_eq!(s2, doh);
        assert!(matches!(t2, QueryTransport::DoH { .. }));
        assert!(tracker.is_backed_off(&dot, t0.plus(Duration::from_millis(5))));

        // TC=1 on DoH also fails without plaintext fallback.
        let tc_doh =
            build_matching_response(&pkt2, Rcode::NoError, true, Vec::new(), Vec::new(), None);
        let err = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::DohResponse {
                        from: doh.addr,
                        packet: &tc_doh,
                        age_secs: 0,
                        now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap_err();
        assert_eq!(
            err,
            DnsError::AllServersFailed {
                last_server: doh.addr,
                last_failure: Box::new(DnsError::TruncatedTcpResponse),
            }
        );

        // Tls and Http transport errors trigger failover and record backoff cleanly.
        let mut tracker2 = ServerTracker::new();
        let mut m2 = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![dot.clone(), doh.clone()],
            cfg,
            None,
        );
        let _ = expect_send(m2.start(&mut tracker2, &mut rng, LookupTime::same(t0)));
        let (next_srv, next_tr, _, _) = expect_send(
            m2.handle_event(
                ExchangeEvent::TransportError {
                    server: dot.addr,
                    transport: QueryTransportKind::DoT,
                    error: DnsError::Tls {
                        kind: crate::dns::DnsTlsKind::Certificate,
                        message: "certificate verify failed".to_owned(),
                    },
                    now: LookupTime::same(t0.plus(Duration::from_millis(4))),
                },
                &mut tracker2,
                &mut rng,
            )
            .unwrap(),
        );
        assert_eq!(next_srv, doh);
        assert!(matches!(next_tr, QueryTransport::DoH { .. }));
        assert!(tracker2.is_backed_off(&dot, t0.plus(Duration::from_millis(4))));

        let err2 = expect_complete(
            m2.handle_event(
                ExchangeEvent::TransportError {
                    server: doh.addr,
                    transport: QueryTransportKind::DoH,
                    error: DnsError::Http {
                        kind: crate::dns::DnsHttpKind::UnexpectedStatus { status: 503 },
                        message: "upstream unavailable".to_owned(),
                    },
                    now: LookupTime::same(t0.plus(Duration::from_millis(9))),
                },
                &mut tracker2,
                &mut rng,
            )
            .unwrap(),
        )
        .unwrap_err();
        assert!(
            err2.last_server() == Some(doh.addr)
                && err2.http_status() == Some(503)
                && matches!(
                    err2.last_failure(),
                    Some(DnsError::Http {
                        kind: crate::dns::DnsHttpKind::UnexpectedStatus { status: 503 },
                        ..
                    })
                )
        );
    }

    #[test]
    fn fallible_dns_rng_returns_entropy_error_without_emitting_query() {
        struct FailingRng {
            remaining: usize,
        }

        impl DnsRng for FailingRng {
            fn next_u16(&mut self) -> Result<u16, DnsError> {
                if self.remaining == 0 {
                    return Err(DnsError::Entropy {
                        os_code: None,
                        message: "entropy exhausted".to_owned(),
                    });
                }
                self.remaining -= 1;
                Ok(0x1234)
            }

            fn next_u64(&mut self) -> Result<u64, DnsError> {
                if self.remaining == 0 {
                    return Err(DnsError::Entropy {
                        os_code: None,
                        message: "entropy exhausted".to_owned(),
                    });
                }
                self.remaining -= 1;
                Ok(0x0123_4567_89ab_cdef)
            }
        }

        let t0 = MonoTime::ZERO;
        let mut tracker = ServerTracker::new();

        // Fail immediately on TXID draw (`remaining = 0`).
        let mut rng_txid_fail = FailingRng { remaining: 0 };
        let mut m1 = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![ns_udp("1.1.1.1:53")],
            ExchangeConfig::default(),
            None,
        );
        let err1 =
            expect_complete(m1.start(&mut tracker, &mut rng_txid_fail, LookupTime::same(t0)))
                .unwrap_err();
        assert_eq!(
            err1,
            DnsError::Entropy {
                os_code: None,
                message: "entropy exhausted".to_owned(),
            }
        );
        assert!(m1.is_complete());

        // Fail on 0x20 QNAME draw after TXID succeeds (`remaining = 1`).
        let mut rng_0x20_fail = FailingRng { remaining: 1 };
        let mut m2 = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![ns_udp("1.1.1.1:53")],
            ExchangeConfig::default(),
            None,
        );
        let err2 =
            expect_complete(m2.start(&mut tracker, &mut rng_0x20_fail, LookupTime::same(t0)))
                .unwrap_err();
        assert_eq!(
            err2,
            DnsError::Entropy {
                os_code: None,
                message: "entropy exhausted".to_owned(),
            }
        );
        assert!(m2.is_complete());

        //= references/rfc/rfc9250.txt#section-4.2.1
        //= type=test
        //# When sending queries over a QUIC connection, the DNS Message ID MUST
        //# be set to 0.  The stream mapping for DoQ allows for unambiguous
        //# correlation of queries and responses, so the Message ID field is not
        //# required.
        // DoQ sets ID = 0 and skips 0x20, requiring zero RNG draws.
        let mut rng_zero = FailingRng { remaining: 0 };
        let mut m_doq = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![
                NameServer::doq_for_test("9.9.9.9:853".parse().unwrap(), "dns.quad9.net").unwrap(),
            ],
            ExchangeConfig::default(),
            None,
        );
        let (_, _, pkt, _) =
            expect_send(m_doq.start(&mut tracker, &mut rng_zero, LookupTime::same(t0)));
        let decoded = decode_message(&pkt, WireMode::Unicast).unwrap();
        assert_eq!(decoded.header.id, 0);
        assert!(decoded.questions[0].qname.eq_exact_case(&example_name()));
    }

    #[test]
    fn mixed_encrypted_and_udp_preserves_fatal_protected_failure_over_later_udp_refused() {
        let t0 = MonoTime::ZERO;
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(0x1234);

        let encrypted_server =
            NameServer::doq_for_test("192.0.2.1:853".parse().unwrap(), "doq.example.test").unwrap();
        let udp_server = ns_udp("192.0.2.2:53");
        let mut cfg = ExchangeConfig::default();
        cfg.options.attempts = 1;

        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::Https,
            DnsClass::In,
            vec![encrypted_server.clone(), udp_server.clone()],
            cfg.clone(),
            None,
        );
        let (srv1, transport1, _, _) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        assert_eq!(srv1.addr, encrypted_server.addr);
        assert!(matches!(transport1, QueryTransport::DoQ { .. }));

        // Primary encrypted server fails with a TLS handshake error; machine fails over to UDP.
        let (srv2, transport2, pkt2, _) = expect_send(
            machine
                .handle_event(
                    ExchangeEvent::TransportError {
                        server: encrypted_server.addr,
                        transport: QueryTransportKind::DoQ,
                        error: DnsError::Tls {
                            kind: crate::dns::DnsTlsKind::Handshake,
                            message: "cert verify failed".to_owned(),
                        },
                        now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .expect("should advance to UDP secondary"),
        );
        assert_eq!(srv2.addr, udp_server.addr);
        assert_eq!(transport2, QueryTransport::Udp);

        // Secondary UDP responds REFUSED; machine must preserve the fatal protected
        // failure rather than letting plaintext REFUSED downgrade RFC 9460 §3.1.
        let refused_pkt =
            build_matching_response(&pkt2, Rcode::Refused, false, Vec::new(), Vec::new(), None);
        let err = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: udp_server.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &refused_pkt,
                        now: LookupTime::same(t0.plus(Duration::from_millis(20))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .expect("exchange should exhaust"),
        )
        .unwrap_err();
        assert!(
            err.is_fatal_service_binding_error(true),
            "mixed [encrypted TLS fail, UDP REFUSED] must preserve fatal error, got {err:?}"
        );

        // Contrast: a single encrypted DoQ server cleanly returning NOTIMP
        // (no fatal protected failure occurred) MUST NOT strip mandatory
        // RFC 9250 §5.4 EDNS0 padding and remains non-fatal for SVCB-optional
        // fallback.
        let mut tracker2 = ServerTracker::new();
        let mut single_enc = ExchangeMachine::new(
            example_name(),
            RecordType::Https,
            DnsClass::In,
            vec![encrypted_server.clone()],
            cfg.clone(),
            None,
        );
        let (_, _, pkt_edns, _) =
            expect_send(single_enc.start(&mut tracker2, &mut rng, LookupTime::same(t0)));
        let notimp1 = build_matching_response(
            &pkt_edns,
            Rcode::NotImp,
            false,
            Vec::new(),
            Vec::new(),
            None,
        );
        let err_notimp = expect_complete(
            single_enc
                .handle_event(
                    ExchangeEvent::Response {
                        from: encrypted_server.addr,
                        transport: QueryTransportKind::DoQ,
                        packet: &notimp1,
                        now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                    },
                    &mut tracker2,
                    &mut rng,
                )
                .expect("DoQ NOTIMP must not strip EDNS0 and should complete immediately"),
        )
        .unwrap_err();
        assert!(
            tracker2.edns0_allowed(&encrypted_server, t0.plus(Duration::from_millis(10))),
            "RFC 9250 §5.4: DoQ must never record an EDNS0 downgrade failure"
        );
        assert!(
            !err_notimp.is_fatal_service_binding_error(true),
            "single encrypted NOTIMP without fatal failure should stay non-fatal, got {err_notimp:?}"
        );

        // Untrusted plaintext negative (`trust_negative_responses = false`) must
        // not hide a later fatal failure on a protected server (RFC 9460 §3.1).
        let mut tracker3 = ServerTracker::new();
        let untrusted_udp = udp_server.with_trust_negative_responses(false);
        let mut mixed_untrusted = ExchangeMachine::new(
            example_name(),
            RecordType::Https,
            DnsClass::In,
            vec![untrusted_udp.clone(), encrypted_server.clone()],
            cfg.clone(),
            None,
        );
        let (srv_u, _, pkt_u, _) =
            expect_send(mixed_untrusted.start(&mut tracker3, &mut rng, LookupTime::same(t0)));
        assert_eq!(srv_u.addr, untrusted_udp.addr);
        let nxdomain =
            build_matching_response(&pkt_u, Rcode::NxDomain, false, Vec::new(), Vec::new(), None);
        let (srv_e, _, _, _) = expect_send(
            mixed_untrusted
                .handle_event(
                    ExchangeEvent::Response {
                        from: untrusted_udp.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &nxdomain,
                        now: LookupTime::same(t0.plus(Duration::from_millis(5))),
                    },
                    &mut tracker3,
                    &mut rng,
                )
                .expect("untrusted negative advances to encrypted server"),
        );
        assert_eq!(srv_e.addr, encrypted_server.addr);
        let err_untrusted = expect_complete(
            mixed_untrusted
                .handle_event(
                    ExchangeEvent::TransportError {
                        server: encrypted_server.addr,
                        transport: QueryTransportKind::DoQ,
                        error: DnsError::Tls {
                            kind: crate::dns::DnsTlsKind::Handshake,
                            message: "bad cert".to_owned(),
                        },
                        now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                    },
                    &mut tracker3,
                    &mut rng,
                )
                .expect("exchange should complete"),
        )
        .unwrap_err();
        assert!(
            err_untrusted.is_fatal_service_binding_error(true),
            "untrusted plaintext negative must not hide fatal encrypted failure, got {err_untrusted:?}"
        );

        // Deadline expiry while an encrypted server is in flight must also fail
        // closed with `TimedOut` instead of returning an untrusted plaintext negative.
        let mut tracker4 = ServerTracker::new();
        let deadline = t0.plus(Duration::from_millis(10));
        let mut deadline_mixed = ExchangeMachine::new(
            example_name(),
            RecordType::Https,
            DnsClass::In,
            vec![untrusted_udp.clone(), encrypted_server.clone()],
            cfg,
            Some(deadline),
        );
        let (_, _, pkt_u2, _) =
            expect_send(deadline_mixed.start(&mut tracker4, &mut rng, LookupTime::same(t0)));
        let nx2 = build_matching_response(
            &pkt_u2,
            Rcode::NxDomain,
            false,
            Vec::new(),
            Vec::new(),
            None,
        );
        let (srv_e2, _, _, _) = expect_send(
            deadline_mixed
                .handle_event(
                    ExchangeEvent::Response {
                        from: untrusted_udp.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &nx2,
                        now: LookupTime::same(t0.plus(Duration::from_millis(5))),
                    },
                    &mut tracker4,
                    &mut rng,
                )
                .expect("untrusted negative advances to encrypted server"),
        );
        assert_eq!(srv_e2.addr, encrypted_server.addr);
        let err_deadline = expect_complete(
            deadline_mixed
                .handle_event(
                    ExchangeEvent::TransportError {
                        server: encrypted_server.addr,
                        transport: QueryTransportKind::DoQ,
                        error: DnsError::Tls {
                            kind: crate::dns::DnsTlsKind::Handshake,
                            message: "bad cert at deadline".to_owned(),
                        },
                        now: LookupTime::same(deadline),
                    },
                    &mut tracker4,
                    &mut rng,
                )
                .expect("exchange should complete at deadline"),
        )
        .unwrap_err();
        assert_eq!(
            err_deadline,
            DnsError::TimedOut,
            "deadline expiry with encrypted server in flight must not return untrusted negative"
        );
    }

    #[test]
    fn mono_time_pre_zero_rtt_and_max_deadline_clamping() {
        let server = ns_udp("192.0.2.53:53");
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(0x4d6f_6e6f_5469_6d65);

        // 1. Exchange crossing `MonoTime::ZERO` measures exact RTT and records health cleanly.
        let sent_at = MonoTime::ZERO
            .checked_sub(Duration::from_millis(10))
            .unwrap();
        let recv_at = MonoTime::ZERO.plus(Duration::from_millis(15));
        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![server.clone()],
            ExchangeConfig::default(),
            Some(MonoTime::ZERO.plus(Duration::from_secs(5))),
        );
        let (_, _, packet, deadline) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(sent_at)));
        assert_eq!(deadline, sent_at.plus(Duration::from_secs(5)));
        let query = decode_message(&packet, WireMode::Unicast).unwrap();
        let reply = build_matching_response(
            &packet,
            Rcode::NoError,
            false,
            vec![a_record(
                &query.questions[0].qname,
                Ipv4Addr::new(192, 0, 2, 1),
                60,
            )],
            vec![],
            None,
        );
        let response = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: server.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &reply,
                        now: LookupTime::same(recv_at),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(response.rtt, Duration::from_millis(25));
        assert_eq!(
            tracker.health(&server).and_then(|h| h.srtt),
            Some(Duration::from_millis(25))
        );

        // 2. Near-`MonoTime::MAX` attempt deadline clamps cleanly to `MonoTime::MAX`,
        //    and `now == MonoTime::MAX` with overall deadline `MonoTime::MAX` expires immediately.
        let near_max = MonoTime::MAX.checked_sub(Duration::from_secs(2)).unwrap();
        let mut m_clamp = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![server.clone()],
            ExchangeConfig::default(),
            None,
        );
        let (_, _, _, clamped_dl) =
            expect_send(m_clamp.start(&mut tracker, &mut rng, LookupTime::same(near_max)));
        assert_eq!(clamped_dl, MonoTime::MAX);

        let mut m_expired = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![server.clone()],
            ExchangeConfig::default(),
            Some(MonoTime::MAX),
        );
        let err = expect_complete(m_expired.start(
            &mut tracker,
            &mut rng,
            LookupTime::same(MonoTime::MAX),
        ))
        .unwrap_err();
        assert_eq!(err, DnsError::TimedOut);

        // 3. Backward clock step (`recv_at < sent_at`) clamps measured RTT to
        //    `Duration::ZERO` and updates SRTT EWMA cleanly without underflow.
        let mut back_tracker = ServerTracker::new();
        let back_sent = MonoTime::ZERO.plus(Duration::from_millis(50));
        let back_recv = MonoTime::ZERO.plus(Duration::from_millis(10));
        let mut m_back = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![server.clone()],
            ExchangeConfig::default(),
            None,
        );
        let (_, _, back_pkt, _) =
            expect_send(m_back.start(&mut back_tracker, &mut rng, LookupTime::same(back_sent)));
        let back_q = decode_message(&back_pkt, WireMode::Unicast).unwrap();
        let back_reply = build_matching_response(
            &back_pkt,
            Rcode::NoError,
            false,
            vec![a_record(
                &back_q.questions[0].qname,
                Ipv4Addr::new(192, 0, 2, 2),
                60,
            )],
            vec![],
            None,
        );
        let back_resp = expect_complete(
            m_back
                .handle_event(
                    ExchangeEvent::Response {
                        from: server.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &back_reply,
                        now: LookupTime::same(back_recv),
                    },
                    &mut back_tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(back_resp.rtt, Duration::ZERO);
        assert_eq!(
            back_tracker.health(&server).and_then(|h| h.srtt),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn mdns_exchange_enforces_rfc6762_wire_flags_filters_and_ttl_clamping() {
        //= references/rfc/rfc6762.txt#section-6
        //= type=test
        //# The source UDP port in all Multicast DNS responses MUST be 5353 (the
        //# well-known port assigned to mDNS).  Multicast DNS implementations
        //# MUST silently ignore any Multicast DNS responses they receive where
        //# the source UDP port is not 5353.
        //
        //= references/rfc/rfc6762.txt#section-6.7
        //= type=test
        //# The resource record TTL given in a legacy unicast response SHOULD NOT
        //# be greater than ten seconds, even if the true TTL of the Multicast
        //# DNS resource record is higher.
        //
        //= references/rfc/rfc6762.txt#section-18.1
        //= type=test
        //# In legacy unicast response messages generated specifically in
        //# response to a particular (unicast or multicast) query, the Query
        //# Identifier MUST match the ID from the query message.
        //
        //= references/rfc/rfc6762.txt#section-18.3
        //= type=test
        //# Multicast DNS messages received with an OPCODE other than zero MUST
        //# be silently ignored.
        //
        //= references/rfc/rfc6762.txt#section-18.6
        //= type=test
        //# In both multicast query and multicast response messages, the
        //# Recursion Desired bit SHOULD be zero on transmission, and MUST be
        //# ignored on reception.
        //
        //= references/rfc/rfc6762.txt#section-18.9
        //= type=test
        //# In both multicast query and multicast response messages, the
        //# Authentic Data bit [RFC2535] MUST be zero on transmission, and MUST
        //# be ignored on reception.
        //
        //= references/rfc/rfc6762.txt#section-18.10
        //= type=test
        //# In both multicast query and multicast response messages, the Checking
        //# Disabled bit [RFC2535] MUST be zero on transmission, and MUST be
        //# ignored on reception.
        //
        //= references/rfc/rfc6762.txt#section-18.11
        //= type=test
        //# Multicast DNS messages received with non-zero Response Codes MUST be
        //# silently ignored.
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(0x6762);
        let t0 = MonoTime::ZERO;
        let qname = Name::from_ascii("printer.local.").unwrap();
        let opts = LookupOptions {
            trust_ad: true,
            edns0: true,
            timeout: Duration::from_secs(1),
            attempts: 5, // mDNS caps attempts at DEFAULT_MDNS_MAX_ATTEMPTS (2)
            ..LookupOptions::default()
        };

        let mdns_server = NameServer::mdns();
        let mut machine = ExchangeMachine::new(
            qname.clone(),
            RecordType::A,
            DnsClass::In,
            vec![mdns_server.clone()],
            ExchangeConfig::from_options(opts),
            None,
        );
        let (server, transport, packet, dl) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        assert_eq!(server, mdns_server);
        assert_eq!(transport, QueryTransport::Mdns);
        assert_eq!(dl, t0.plus(Duration::from_secs(1)));

        let query = decode_message(&packet, WireMode::Multicast).unwrap();
        assert_ne!(
            query.header.id, 0,
            "one-shot mDNS query must use non-zero TXID"
        );
        assert!(!query.header.rd, "RFC 6762 §18.6 requires RD=0");
        assert!(!query.header.ad, "RFC 6762 §18.9 requires AD=0");
        assert!(!query.header.cd, "RFC 6762 §18.10 requires CD=0");
        assert!(query.edns.is_none(), "one-shot mDNS omits EDNS0 OPT");
        assert!(
            query.questions[0].qname.eq_exact_case(&qname),
            "mDNS must not apply DNS 0x20 case randomization"
        );
        assert!(!query.questions[0].unicast_response);

        let responder: SocketAddr = "192.168.1.50:5353".parse().unwrap();

        // 1. Non-5353 source port silently ignored.
        let canonical_qname = Name::from_ascii("Printer.Local.").unwrap();
        let build_mdns_reply = |id: u16, opcode: Opcode, rcode: Rcode, answers: Vec<Record>| {
            let msg = Message {
                header: crate::dns::wire::Header {
                    id,
                    qr: true,
                    opcode,
                    aa: true,
                    tc: false,
                    rd: true, // ignored on reception per §18.6
                    ra: true, // ignored on reception per §18.7
                    z: true,  // ignored on reception per §18.8
                    ad: true, // ignored on reception per §18.9
                    cd: true, // ignored on reception per §18.10
                    rcode,
                    qdcount: 1,
                    ancount: answers.len() as u16,
                    nscount: 0,
                    arcount: 0,
                },
                questions: vec![crate::dns::wire::Question::new(
                    canonical_qname.clone(),
                    RecordType::A,
                    DnsClass::In,
                )],
                answers,
                authorities: Vec::new(),
                additionals: Vec::new(),
                edns: None,
            };
            encode_message(&msg, WireMode::Multicast).unwrap()
        };

        let valid_reply = build_mdns_reply(
            query.header.id,
            Opcode::Query,
            Rcode::NoError,
            vec![a_record(
                &canonical_qname,
                Ipv4Addr::new(192, 168, 1, 50),
                4500,
            )],
        );

        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: "192.168.1.50:5354".parse().unwrap(),
                        transport: QueryTransportKind::Mdns,
                        packet: &valid_reply,
                        now: LookupTime::same(t0.plus(Duration::from_millis(5))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );
        // 2. Non-zero RCODE (NXDOMAIN/SERVFAIL) silently ignored per §18.11.
        let nxdomain_reply =
            build_mdns_reply(query.header.id, Opcode::Query, Rcode::NxDomain, vec![]);
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: responder,
                        transport: QueryTransportKind::Mdns,
                        packet: &nxdomain_reply,
                        now: LookupTime::same(t0.plus(Duration::from_millis(6))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );
        // 3. Non-zero OPCODE silently ignored per §18.3.
        let bad_opcode = build_mdns_reply(query.header.id, Opcode::Status, Rcode::NoError, vec![]);
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: responder,
                        transport: QueryTransportKind::Mdns,
                        packet: &bad_opcode,
                        now: LookupTime::same(t0.plus(Duration::from_millis(7))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );
        // 4. Unsolicited ID=0 multicast reply ignored per §18.1.
        let id_zero = build_mdns_reply(
            0,
            Opcode::Query,
            Rcode::NoError,
            vec![a_record(
                &canonical_qname,
                Ipv4Addr::new(192, 168, 1, 99),
                120,
            )],
        );
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: responder,
                        transport: QueryTransportKind::Mdns,
                        packet: &id_zero,
                        now: LookupTime::same(t0.plus(Duration::from_millis(8))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );
        // 5. Empty non-NSEC NOERROR and contradictory positive/CNAME + synthesized
        //    NSEC packets are silently ignored without stopping listening or
        //    being saved as fallback.
        let empty_noerror =
            build_mdns_reply(query.header.id, Opcode::Query, Rcode::NoError, vec![]);
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: responder,
                        transport: QueryTransportKind::Mdns,
                        packet: &empty_noerror,
                        now: LookupTime::same(t0.plus(Duration::from_millis(9))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );
        let contradictory_a_nsec = build_mdns_reply(
            query.header.id,
            Opcode::Query,
            Rcode::NoError,
            vec![
                a_record(&canonical_qname, Ipv4Addr::new(192, 168, 1, 50), 120),
                Record::new(
                    canonical_qname.clone(),
                    DnsClass::In,
                    120,
                    Rdata::Nsec(crate::dns::wire::NsecRecord::from_types(
                        canonical_qname.clone(),
                        &[RecordType::Aaaa],
                    )),
                ),
            ],
        );
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: responder,
                        transport: QueryTransportKind::Mdns,
                        packet: &contradictory_a_nsec,
                        now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none(),
            "positive A paired with synthesized NSEC omitting A must be ignored"
        );
        let contradictory_cname_nsec = build_mdns_reply(
            query.header.id,
            Opcode::Query,
            Rcode::NoError,
            vec![
                Record::new(
                    canonical_qname.clone(),
                    DnsClass::In,
                    120,
                    Rdata::Cname(Name::from_ascii("target.local.").unwrap()),
                ),
                Record::new(
                    canonical_qname.clone(),
                    DnsClass::In,
                    120,
                    Rdata::Nsec(crate::dns::wire::NsecRecord::from_types(
                        canonical_qname.clone(),
                        &[RecordType::Aaaa],
                    )),
                ),
            ],
        );
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: responder,
                        transport: QueryTransportKind::Mdns,
                        packet: &contradictory_cname_nsec,
                        now: LookupTime::same(t0.plus(Duration::from_millis(11))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none(),
            "CNAME paired with synthesized NSEC omitting CNAME must be ignored"
        );

        // 6. Genuine reply with canonical mixed-case QNAME (`Printer.Local.`)
        //    and large TTL (4500s) completes immediately with TTL clamped to 10s
        //    and concrete `responder_addr` preserved, without polluting tracker.
        let resp = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: responder,
                        transport: QueryTransportKind::Mdns,
                        packet: &valid_reply,
                        now: LookupTime::same(t0.plus(Duration::from_millis(12))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(resp.responder_addr, responder);
        assert_eq!(resp.message.answers[0].ttl(), MAX_MDNS_CACHE_TTL_SECS);
        assert!(tracker.health(&mdns_server).is_none());
    }

    #[test]
    fn mdns_exchange_settles_fast_on_nsec_and_caps_retries_at_two_rounds() {
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(0x1234);
        let t0 = MonoTime::ZERO;
        let qname = Name::from_ascii("ipv4only.local.").unwrap();
        let opts = LookupOptions {
            timeout: Duration::from_secs(1),
            attempts: 5,
            ..LookupOptions::default()
        };

        // 1. RFC 6762 §6.1 synthesized NSEC negative proof settles immediately.
        let mut m_nsec = ExchangeMachine::new(
            qname.clone(),
            RecordType::Aaaa,
            DnsClass::In,
            vec![NameServer::mdns()],
            ExchangeConfig::from_options(opts.clone()),
            None,
        );
        let (_, _, pkt, _) =
            expect_send(m_nsec.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        let req = decode_message(&pkt, WireMode::Multicast).unwrap();
        let nsec = crate::dns::wire::NsecRecord::from_types(qname.clone(), &[RecordType::A]);
        let nsec_reply = encode_message(
            &Message {
                header: crate::dns::wire::Header {
                    id: req.header.id,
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
                questions: vec![crate::dns::wire::Question::new(
                    qname.clone(),
                    RecordType::Aaaa,
                    DnsClass::In,
                )],
                answers: vec![Record::new(
                    qname.clone(),
                    DnsClass::In,
                    120,
                    Rdata::Nsec(nsec),
                )],
                authorities: Vec::new(),
                additionals: Vec::new(),
                edns: None,
            },
            WireMode::Multicast,
        )
        .unwrap();
        let resp = expect_complete(
            m_nsec
                .handle_event(
                    ExchangeEvent::Response {
                        from: "192.168.1.50:5353".parse().unwrap(),
                        transport: QueryTransportKind::Mdns,
                        packet: &nsec_reply,
                        now: LookupTime::same(t0.plus(Duration::from_millis(3))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(resp.message.answers[0].ttl(), MAX_MDNS_CACHE_TTL_SECS);

        // 2. Unanswered mDNS query retries once at 1s and times out after 2 rounds (2s),
        //    and truncated (`TC=1`) legacy unicast replies (both partial and empty)
        //    are silently ignored without caching or turning into `fallback_negative`.
        let mut m_to = ExchangeMachine::new(
            qname.clone(),
            RecordType::A,
            DnsClass::In,
            vec![NameServer::mdns()],
            ExchangeConfig::from_options(opts.clone()),
            None,
        );
        let (_, _, pkt1, dl1) =
            expect_send(m_to.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        assert_eq!(dl1, t0.plus(Duration::from_secs(1)));
        let req1 = decode_message(&pkt1, WireMode::Multicast).unwrap();
        for tc_answers in [
            vec![a_record(&qname, Ipv4Addr::new(192, 168, 1, 77), 120)],
            Vec::new(),
        ] {
            let tc_pkt = encode_message(
                &Message {
                    header: crate::dns::wire::Header {
                        id: req1.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: true,
                        tc: true,
                        rd: false,
                        ra: false,
                        z: false,
                        ad: false,
                        cd: false,
                        rcode: Rcode::NoError,
                        qdcount: 1,
                        ancount: tc_answers.len() as u16,
                        nscount: 0,
                        arcount: 0,
                    },
                    questions: req1.questions.clone(),
                    answers: tc_answers,
                    authorities: Vec::new(),
                    additionals: Vec::new(),
                    edns: None,
                },
                WireMode::Multicast,
            )
            .unwrap();
            assert!(
                m_to.handle_event(
                    ExchangeEvent::Response {
                        from: "192.168.1.77:5353".parse().unwrap(),
                        transport: QueryTransportKind::Mdns,
                        packet: &tc_pkt,
                        now: LookupTime::same(t0.plus(Duration::from_millis(20))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none(),
                "truncated TC=1 mDNS reply must be ignored rather than cached or saved"
            );
        }
        let (_, _, pkt2, dl2) = expect_send(
            m_to.handle_event(
                ExchangeEvent::Timeout {
                    now: LookupTime::same(dl1),
                },
                &mut tracker,
                &mut rng,
            )
            .unwrap(),
        );
        assert_eq!(dl2, t0.plus(Duration::from_secs(2)));
        assert_ne!(
            req1.header.id,
            decode_message(&pkt2, WireMode::Multicast)
                .unwrap()
                .header
                .id
        );
        let err = expect_complete(
            m_to.handle_event(
                ExchangeEvent::Timeout {
                    now: LookupTime::same(dl2),
                },
                &mut tracker,
                &mut rng,
            )
            .unwrap(),
        )
        .unwrap_err();
        assert_eq!(err, DnsError::TimedOut);

        // 3. Contradictory `[CNAME, A, NSEC[CNAME]]` packet (NSEC omits `A`)
        //    MUST be silently discarded so a genuine reply can still win;
        //    `QTYPE=ANY` accepts `[A, NSEC[A]]` and rejects `[A, NSEC[AAAA]]`.
        let mut m_cname_a = ExchangeMachine::new(
            qname.clone(),
            RecordType::A,
            DnsClass::In,
            vec![NameServer::mdns()],
            ExchangeConfig::from_options(opts.clone()),
            None,
        );
        let (_, _, pkt_ca, _) =
            expect_send(m_cname_a.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        let req_ca = decode_message(&pkt_ca, WireMode::Multicast).unwrap();
        let bad_ca = encode_message(
            &Message {
                header: crate::dns::wire::Header {
                    id: req_ca.header.id,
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
                    ancount: 3,
                    nscount: 0,
                    arcount: 0,
                },
                questions: req_ca.questions.clone(),
                answers: vec![
                    cname_record(&qname, "alias.local.", 10),
                    a_record(&qname, Ipv4Addr::new(192, 168, 1, 50), 10),
                    Record::new(
                        qname.clone(),
                        DnsClass::In,
                        10,
                        Rdata::Nsec(crate::dns::wire::NsecRecord::from_types(
                            qname.clone(),
                            &[RecordType::Cname],
                        )),
                    ),
                ],
                authorities: Vec::new(),
                additionals: Vec::new(),
                edns: None,
            },
            WireMode::Multicast,
        )
        .unwrap();
        assert!(
            m_cname_a
                .handle_event(
                    ExchangeEvent::Response {
                        from: "192.168.1.50:5353".parse().unwrap(),
                        transport: QueryTransportKind::Mdns,
                        packet: &bad_ca,
                        now: LookupTime::same(t0.plus(Duration::from_millis(5))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none(),
            "CNAME+A paired with NSEC[CNAME] omitting A must be silently discarded"
        );
        let good_a = encode_message(
            &Message {
                header: crate::dns::wire::Header {
                    id: req_ca.header.id,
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
                questions: req_ca.questions,
                answers: vec![a_record(&qname, Ipv4Addr::new(192, 168, 1, 51), 10)],
                authorities: Vec::new(),
                additionals: Vec::new(),
                edns: None,
            },
            WireMode::Multicast,
        )
        .unwrap();
        let accepted = expect_complete(
            m_cname_a
                .handle_event(
                    ExchangeEvent::Response {
                        from: "192.168.1.51:5353".parse().unwrap(),
                        transport: QueryTransportKind::Mdns,
                        packet: &good_a,
                        now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            accepted.message.answers[0].rdata,
            Rdata::A(Ipv4Addr::new(192, 168, 1, 51))
        );

        let mut m_any = ExchangeMachine::new(
            qname.clone(),
            RecordType::Any,
            DnsClass::In,
            vec![NameServer::mdns()],
            ExchangeConfig::from_options(opts.clone()),
            None,
        );
        let (_, _, pkt_any, _) =
            expect_send(m_any.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        let req_any = decode_message(&pkt_any, WireMode::Multicast).unwrap();
        let bad_any = encode_message(
            &Message {
                header: crate::dns::wire::Header {
                    id: req_any.header.id,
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
                questions: req_any.questions.clone(),
                answers: vec![
                    a_record(&qname, Ipv4Addr::new(192, 168, 1, 52), 10),
                    Record::new(
                        qname.clone(),
                        DnsClass::In,
                        10,
                        Rdata::Nsec(crate::dns::wire::NsecRecord::from_types(
                            qname.clone(),
                            &[RecordType::Aaaa],
                        )),
                    ),
                ],
                authorities: Vec::new(),
                additionals: Vec::new(),
                edns: None,
            },
            WireMode::Multicast,
        )
        .unwrap();
        assert!(
            m_any
                .handle_event(
                    ExchangeEvent::Response {
                        from: "192.168.1.52:5353".parse().unwrap(),
                        transport: QueryTransportKind::Mdns,
                        packet: &bad_any,
                        now: LookupTime::same(t0.plus(Duration::from_millis(5))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none(),
            "QTYPE=ANY reply with [A, NSEC[AAAA]] contradicts A and must be discarded"
        );
        let good_any = encode_message(
            &Message {
                header: crate::dns::wire::Header {
                    id: req_any.header.id,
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
                questions: req_any.questions,
                answers: vec![
                    a_record(&qname, Ipv4Addr::new(192, 168, 1, 52), 10),
                    Record::new(
                        qname.clone(),
                        DnsClass::In,
                        10,
                        Rdata::Nsec(crate::dns::wire::NsecRecord::from_types(
                            qname.clone(),
                            &[RecordType::A],
                        )),
                    ),
                ],
                authorities: Vec::new(),
                additionals: Vec::new(),
                edns: None,
            },
            WireMode::Multicast,
        )
        .unwrap();
        let any_resp = expect_complete(
            m_any
                .handle_event(
                    ExchangeEvent::Response {
                        from: "192.168.1.52:5353".parse().unwrap(),
                        transport: QueryTransportKind::Mdns,
                        packet: &good_any,
                        now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            any_resp.message.answers[0].rdata,
            Rdata::A(Ipv4Addr::new(192, 168, 1, 52))
        );

        // 4. Contradictory in-packet CNAME target (`alias.local. CNAME target.local.`,
        //    `target.local. A`, `target.local. NSEC[AAAA]`) MUST be silently
        //    discarded by `ExchangeMachine` so a genuine reply can still win.
        let alias = Name::from_ascii("alias.local.").unwrap();
        let target = Name::from_ascii("target.local.").unwrap();
        let mut m_chain = ExchangeMachine::new(
            alias.clone(),
            RecordType::A,
            DnsClass::In,
            vec![NameServer::mdns()],
            ExchangeConfig::from_options(opts),
            None,
        );
        let (_, _, pkt_chain, _) =
            expect_send(m_chain.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        let req_chain = decode_message(&pkt_chain, WireMode::Multicast).unwrap();
        let bad_chain = encode_message(
            &Message {
                header: crate::dns::wire::Header {
                    id: req_chain.header.id,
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
                    ancount: 3,
                    nscount: 0,
                    arcount: 0,
                },
                questions: req_chain.questions.clone(),
                answers: vec![
                    cname_record(&alias, "target.local.", 10),
                    a_record(&target, Ipv4Addr::new(192, 168, 1, 60), 10),
                    Record::new(
                        target.clone(),
                        DnsClass::In,
                        10,
                        Rdata::Nsec(crate::dns::wire::NsecRecord::from_types(
                            target.clone(),
                            &[RecordType::Aaaa],
                        )),
                    ),
                ],
                authorities: Vec::new(),
                additionals: Vec::new(),
                edns: None,
            },
            WireMode::Multicast,
        )
        .unwrap();
        assert!(
            m_chain
                .handle_event(
                    ExchangeEvent::Response {
                        from: "192.168.1.60:5353".parse().unwrap(),
                        transport: QueryTransportKind::Mdns,
                        packet: &bad_chain,
                        now: LookupTime::same(t0.plus(Duration::from_millis(5))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none(),
            "in-packet CNAME target contradicted by synthesized NSEC must be silently discarded"
        );
        // Conflicting multiple distinct CNAME targets at `alias.local.` MUST
        // also be silently discarded before aborting the listening window.
        let conflicting_cnames = encode_message(
            &Message {
                header: crate::dns::wire::Header {
                    id: req_chain.header.id,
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
                questions: req_chain.questions.clone(),
                answers: vec![
                    cname_record(&alias, "target.local.", 10),
                    cname_record(&alias, "other.local.", 10),
                ],
                authorities: Vec::new(),
                additionals: Vec::new(),
                edns: None,
            },
            WireMode::Multicast,
        )
        .unwrap();
        assert!(
            m_chain
                .handle_event(
                    ExchangeEvent::Response {
                        from: "192.168.1.60:5353".parse().unwrap(),
                        transport: QueryTransportKind::Mdns,
                        packet: &conflicting_cnames,
                        now: LookupTime::same(t0.plus(Duration::from_millis(6))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none(),
            "conflicting distinct CNAME targets in mDNS reply must be silently discarded"
        );
        let good_chain = encode_message(
            &Message {
                header: crate::dns::wire::Header {
                    id: req_chain.header.id,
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
                questions: req_chain.questions,
                answers: vec![
                    cname_record(&alias, "target.local.", 10),
                    a_record(&target, Ipv4Addr::new(192, 168, 1, 61), 10),
                ],
                authorities: Vec::new(),
                additionals: Vec::new(),
                edns: None,
            },
            WireMode::Multicast,
        )
        .unwrap();
        let chain_resp = expect_complete(
            m_chain
                .handle_event(
                    ExchangeEvent::Response {
                        from: "192.168.1.61:5353".parse().unwrap(),
                        transport: QueryTransportKind::Mdns,
                        packet: &good_chain,
                        now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            chain_resp.message.answers[1].rdata,
            Rdata::A(Ipv4Addr::new(192, 168, 1, 61))
        );
    }

    #[test]
    fn dnssec_validating_sets_do_cd_clears_ad_suppresses_edns_downgrade_and_allows_yxdomain() {
        let t0 = MonoTime::ZERO;
        let s1 = ns_udp("192.0.2.53:53");
        let s2 = ns_udp("198.51.100.53:53");
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(4035);

        // Even with edns0=false and trust_ad=true, `dnssec_validating=true`
        // forces EDNS0 + DO=1 + CD=1 and AD=0, suppresses EDNS0 downgrade on
        // FORMERR/BADVERS/NOTIMP, and passes RCODE=YXDOMAIN through.
        let mut cfg = ExchangeConfig::default();
        cfg.options.edns0 = false;
        cfg.options.trust_ad = true;
        cfg.options.attempts = 1;
        cfg.dnssec_validating = true;

        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone(), s2.clone()],
            cfg.clone(),
            None,
        );
        let (server1, _tr1, pkt1, _) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        assert_eq!(server1, s1);
        //= references/rfc/rfc4035.txt#section-3.2.2
        //= type=test
        //# The CD bit exists in order to allow a security-aware resolver to
        //# disable signature validation in a security-aware name server's
        //# processing of a particular query.
        let q1 = decode_message(&pkt1, WireMode::Unicast).unwrap();
        assert!(q1.header.cd, "DNSSEC validating query must set CD=1");
        assert!(!q1.header.ad, "DNSSEC validating query must clear AD=0");
        assert!(
            q1.edns.as_ref().is_some_and(|opt| opt.dnssec_ok),
            "DNSSEC validating query must emit EDNS0 with DO=1 even if options.edns0=false"
        );

        // FORMERR on s1 must NOT downgrade EDNS0 or record edns0_disabled on s1;
        // it must fail over directly to s2 with DO=1 + CD=1 still set!
        let formerr_wire =
            build_matching_response(&pkt1, Rcode::FormErr, false, Vec::new(), Vec::new(), None);
        let (server2, _tr2, pkt2, _) = expect_send(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &formerr_wire,
                        now: LookupTime::same(t0.plus(Duration::from_millis(5))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        );
        assert_eq!(server2, s2);
        assert!(
            tracker.edns0_allowed(&s1, t0.plus(Duration::from_millis(5))),
            "DNSSEC validating mode must not persist EDNS0 downgrade for s1"
        );
        let q2 = decode_message(&pkt2, WireMode::Unicast).unwrap();
        assert!(q2.header.cd);
        assert!(!q2.header.ad);
        assert!(q2.edns.as_ref().is_some_and(|opt| opt.dnssec_ok));

        // RCODE=YXDOMAIN on s2 passes through as Ok(ExchangeResponse) so the
        // DNSSEC validator can verify RFC 6672 DNAME proofs.
        let yx_wire =
            build_matching_response(&pkt2, Rcode::YxDomain, false, Vec::new(), Vec::new(), None);
        let resp = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s2.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &yx_wire,
                        now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(resp.server, s2);
        assert_eq!(resp.message.rcode(), Rcode::YxDomain);
    }

    #[test]
    fn divergent_execution_and_store_clocks_separate_deadlines_rtt_from_tracker() {
        let exec_t0 = MonoTime::ZERO;
        let store_t0 = MonoTime::ZERO.plus(Duration::from_secs(10_000));
        let s1 = ns_udp("192.0.2.53:53");
        let s2 = ns_udp("198.51.100.53:53");
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(777);

        let mut cfg = ExchangeConfig::default();
        cfg.options.timeout = Duration::from_secs(2);
        cfg.options.attempts = 1;
        cfg.options.edns0 = true;

        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone(), s2.clone()],
            cfg,
            Some(exec_t0.plus(Duration::from_secs(5))),
        );

        let (server1, _tr1, pkt1, dl1) = expect_send(machine.start(
            &mut tracker,
            &mut rng,
            LookupTime {
                execution: exec_t0,
                store: store_t0,
            },
        ));
        assert_eq!(server1, s1);
        // Attempt deadline lives strictly on the execution timeline.
        assert_eq!(dl1, exec_t0.plus(Duration::from_secs(2)));

        // FORMERR downgrades EDNS0 at `store_t0 + 50ms` while retrying on
        // `exec_t0 + 100ms` (with attempt deadline unchanged on execution clock).
        let formerr =
            build_matching_response(&pkt1, Rcode::FormErr, false, Vec::new(), Vec::new(), None);
        let (server1_retry, _tr1_retry, pkt1_retry, dl1_retry) = expect_send(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &formerr,
                        now: LookupTime {
                            execution: exec_t0.plus(Duration::from_millis(100)),
                            store: store_t0.plus(Duration::from_millis(50)),
                        },
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        );
        assert_eq!(server1_retry, s1);
        assert_eq!(dl1_retry, exec_t0.plus(Duration::from_secs(2)));
        // EDNS0 cooldown is tracked on `store` time, not `execution` time.
        assert!(!tracker.edns0_allowed(&s1, store_t0.plus(Duration::from_millis(50))));
        assert!(
            tracker.edns0_allowed(
                &s1,
                store_t0
                    .plus(Duration::from_millis(50))
                    .plus(DEFAULT_EDNS0_DISABLE_DURATION),
            )
        );

        // Successful answer at `exec + 350ms` (250ms after retry send) and `store + 60ms`:
        // measured RTT must come from `execution` delta, while tracker SRTT updates on `store`.
        let answer_wire = build_matching_response(
            &pkt1_retry,
            Rcode::NoError,
            false,
            vec![a_record(&example_name(), Ipv4Addr::new(192, 0, 2, 10), 60)],
            Vec::new(),
            None,
        );
        let resp = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &answer_wire,
                        now: LookupTime {
                            execution: exec_t0.plus(Duration::from_millis(350)),
                            store: store_t0.plus(Duration::from_millis(60)),
                        },
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(resp.rtt, Duration::from_millis(250));
        assert!(!tracker.is_backed_off(&s1, store_t0.plus(Duration::from_millis(60))));

        // Timeout records server backoff on `store` time while checking deadline on `execution`.
        let mut timeout_machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s2.clone()],
            ExchangeConfig {
                options: LookupOptions {
                    timeout: Duration::from_secs(2),
                    attempts: 1,
                    ..LookupOptions::default()
                },
                ..ExchangeConfig::default()
            },
            Some(exec_t0.plus(Duration::from_secs(5))),
        );
        let _ = expect_send(timeout_machine.start(
            &mut tracker,
            &mut rng,
            LookupTime {
                execution: exec_t0,
                store: store_t0,
            },
        ));
        let err = expect_complete(
            timeout_machine
                .handle_event(
                    ExchangeEvent::Timeout {
                        now: LookupTime {
                            execution: exec_t0.plus(Duration::from_secs(2)),
                            store: store_t0.plus(Duration::from_secs(2)),
                        },
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap_err();
        assert_eq!(err, DnsError::TimedOut);
        assert!(tracker.is_backed_off(&s2, store_t0.plus(Duration::from_secs(2))));
    }

    #[test]
    fn doh3_exchange_zero_id_no_padding_age_deduction_mismatch_edns_downgrade_and_failover() {
        let t0 = MonoTime::ZERO;
        let s1 = NameServer::doh3_for_test(
            "192.0.2.43:443".parse().unwrap(),
            "https://doh3-primary.example.test/dns-query",
        )
        .unwrap();
        let s2 = NameServer::doh3_for_test(
            "198.51.100.43:443".parse().unwrap(),
            "https://doh3-backup.example.test/dns-query",
        )
        .unwrap();
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(8484);

        // 1. Happy path + Age TTL deduction + mismatched transport rejection +
        //    Message ID 0 + no 0x20 + no forced 128-byte EDNS0 padding.
        let mut cfg = ExchangeConfig::default();
        cfg.options.attempts = 1;
        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone()],
            cfg.clone(),
            None,
        );
        let (server, transport, packet, _) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        assert_eq!(server, s1);
        assert!(matches!(transport, QueryTransport::DoH3 { .. }));
        let query = decode_message(&packet, WireMode::Unicast).unwrap();
        assert_eq!(
            query.header.id, 0,
            "DoH3 queries should use DNS Message ID 0 (RFC 8484 §4.1)"
        );
        assert!(
            query.questions[0].qname.eq_exact_case(&example_name()),
            "DoH3 queries do not use 0x20 case randomization"
        );
        let opt = query.edns.as_ref().expect("EDNS0 OPT should be present");
        assert!(
            !opt.options.iter().any(|o| o.code == 12),
            "DoH3 must not force EDNS(0) padding (matches DoH)"
        );

        let reply_wire = build_matching_response(
            &packet,
            Rcode::NoError,
            false,
            vec![a_record(&example_name(), Ipv4Addr::new(192, 0, 2, 84), 60)],
            Vec::new(),
            None,
        );

        // Stray UDP response and mismatched DoH response must be ignored!
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &reply_wire,
                        now: LookupTime::same(t0.plus(Duration::from_millis(5))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::DohResponse {
                        from: s1.addr,
                        packet: &reply_wire,
                        age_secs: 0,
                        now: LookupTime::same(t0.plus(Duration::from_millis(6))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none(),
            "DoH event must not satisfy an in-flight DoH3 attempt"
        );

        // Matching DoH3 response with `Age: 25` deducts 25s from answer TTL (60 -> 35).
        let resp = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::Doh3Response {
                        from: s1.addr,
                        packet: &reply_wire,
                        age_secs: 25,
                        now: LookupTime::same(t0.plus(Duration::from_millis(12))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(resp.server, s1);
        assert_eq!(resp.message.answers[0].ttl(), 35);

        // 2. EDNS0 downgrade on FORMERR works over DoH3 (same as DoH).
        let mut edns_machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone()],
            cfg.clone(),
            None,
        );
        let (_, tr1, pkt1, _) = expect_send(edns_machine.start(
            &mut tracker,
            &mut rng,
            LookupTime::same(t0.plus(Duration::from_millis(20))),
        ));
        assert!(matches!(tr1, QueryTransport::DoH3 { .. }));
        let formerr =
            build_matching_response(&pkt1, Rcode::FormErr, false, Vec::new(), Vec::new(), None);
        let (retry_srv, retry_tr, pkt2, _) = expect_send(
            edns_machine
                .handle_event(
                    ExchangeEvent::Doh3Response {
                        from: s1.addr,
                        packet: &formerr,
                        age_secs: 0,
                        now: LookupTime::same(t0.plus(Duration::from_millis(25))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        );
        assert_eq!(retry_srv, s1);
        assert!(matches!(retry_tr, QueryTransport::DoH3 { .. }));
        assert!(
            decode_message(&pkt2, WireMode::Unicast)
                .unwrap()
                .edns
                .is_none(),
            "DoH3 FORMERR must downgrade EDNS0 for retry"
        );

        // 3. TC=1 on DoH3 fails cleanly as TruncatedTcpResponse (never falls back to TCP/UDP).
        let tc_wire = build_matching_response(
            &pkt2,
            Rcode::NoError,
            true,
            vec![a_record(&example_name(), Ipv4Addr::new(192, 0, 2, 85), 60)],
            Vec::new(),
            None,
        );
        let tc_err = expect_complete(
            edns_machine
                .handle_event(
                    ExchangeEvent::Doh3Response {
                        from: s1.addr,
                        packet: &tc_wire,
                        age_secs: 0,
                        now: LookupTime::same(t0.plus(Duration::from_millis(30))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap_err();
        assert!(
            matches!(
                tc_err,
                DnsError::AllServersFailed { ref last_failure, .. }
                    if matches!(**last_failure, DnsError::TruncatedTcpResponse)
            ),
            "TC=1 over DoH3 must fail with TruncatedTcpResponse, got {tc_err:?}"
        );

        // 4. Ordered failover on H3_VERSION_FALLBACK (0x0110) from primary DoH3 to
        //    secondary server (fail-closed per server, explicit list failover).
        let mut tracker2 = ServerTracker::new();
        let mut failover_machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone(), s2.clone()],
            cfg,
            None,
        );
        let (first_srv, first_tr, _, _) =
            expect_send(failover_machine.start(&mut tracker2, &mut rng, LookupTime::same(t0)));
        assert_eq!(first_srv, s1);
        assert!(matches!(first_tr, QueryTransport::DoH3 { .. }));

        let (second_srv, second_tr, second_pkt, _) = expect_send(
            failover_machine
                .handle_event(
                    ExchangeEvent::TransportError {
                        server: s1.addr,
                        transport: QueryTransportKind::DoH3,
                        error: DnsError::Http {
                            kind: crate::dns::DnsHttpKind::StreamReset {
                                reason: Some(0x0110),
                            },
                            message: "H3_VERSION_FALLBACK".to_owned(),
                        },
                        now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                    },
                    &mut tracker2,
                    &mut rng,
                )
                .unwrap(),
        );
        assert_eq!(second_srv, s2);
        assert!(matches!(second_tr, QueryTransport::DoH3 { .. }));
        let backup_wire = build_matching_response(
            &second_pkt,
            Rcode::NoError,
            false,
            vec![a_record(
                &example_name(),
                Ipv4Addr::new(198, 51, 100, 84),
                60,
            )],
            Vec::new(),
            None,
        );
        let failover_ok = expect_complete(
            failover_machine
                .handle_event(
                    ExchangeEvent::Doh3Response {
                        from: s2.addr,
                        packet: &backup_wire,
                        age_secs: 0,
                        now: LookupTime::same(t0.plus(Duration::from_millis(20))),
                    },
                    &mut tracker2,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(failover_ok.server, s2);
    }

    #[test]
    fn mid_rr_truncated_tc_response_falls_back_to_tcp_and_classifies_stream_transports() {
        let t0 = MonoTime::ZERO;
        let s1 = ns_udp("192.0.2.53:53");
        let mut tracker = ServerTracker::new();
        let mut rng = SeededDnsRng::new(7101);

        // 1. UDP mid-RR truncated `TC=1` response (ANCOUNT=2, cut mid-Answer RR):
        //    - Spoofed ID or 0x20 mismatch is silently ignored (no TCP downgrade);
        //    - `TC=0` mid-RR truncation is silently ignored on UDP;
        //    - Valid RFC 5452 match triggers immediate TCP fallback with fresh TXID.
        let mut machine = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![s1.clone()],
            ExchangeConfig::default(),
            None,
        );
        let (_, tr1, pkt1, _) =
            expect_send(machine.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        assert_eq!(tr1, QueryTransport::Udp);

        let full_tc = build_matching_response(
            &pkt1,
            Rcode::NoError,
            true,
            vec![
                a_record(&example_name(), Ipv4Addr::new(192, 0, 2, 1), 60),
                a_record(&example_name(), Ipv4Addr::new(192, 0, 2, 2), 60),
            ],
            Vec::new(),
            None,
        );
        // Cut right in the middle of the second Answer RR.
        let mid_rr_tc = full_tc[..full_tc.len() - 5].to_vec();
        assert!(decode_message_resilient(&mid_rr_tc, WireMode::Unicast).is_err());

        // Spoofed TXID must be silently ignored on UDP.
        let mut bad_id_tc = mid_rr_tc.clone();
        bad_id_tc[0] ^= 0xFF;
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &bad_id_tc,
                        now: LookupTime::same(t0.plus(Duration::from_millis(5))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );

        // `TC=1` with 0x20 QNAME case mismatch must be silently ignored on UDP.
        let mut bad_case_tc = mid_rr_tc.clone();
        // Flip ASCII case of the first label letter (`'e'` / `'E'` at offset 13).
        bad_case_tc[13] ^= 0x20;
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &bad_case_tc,
                        now: LookupTime::same(t0.plus(Duration::from_millis(6))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );

        // `TC=0` mid-RR truncated response must NOT trigger TCP fallback.
        let mut no_tc_trunc = mid_rr_tc.clone();
        no_tc_trunc[2] &= !0x02;
        assert!(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &no_tc_trunc,
                        now: LookupTime::same(t0.plus(Duration::from_millis(7))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .is_none()
        );

        // Valid RFC 5452 mid-RR `TC=1` triggers TCP retry with a fresh TXID.
        let (tcp_srv, tcp_tr, tcp_pkt, _) = expect_send(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Udp,
                        packet: &mid_rr_tc,
                        now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        );
        assert_eq!(tcp_srv, s1);
        assert_eq!(tcp_tr, QueryTransport::Tcp);
        assert_ne!(&tcp_pkt[..2], &pkt1[..2]);

        let tcp_ok = build_matching_response(
            &tcp_pkt,
            Rcode::NoError,
            false,
            vec![a_record(&example_name(), Ipv4Addr::new(192, 0, 2, 1), 60)],
            Vec::new(),
            None,
        );
        let resp = expect_complete(
            machine
                .handle_event(
                    ExchangeEvent::Response {
                        from: s1.addr,
                        transport: QueryTransportKind::Tcp,
                        packet: &tcp_ok,
                        now: LookupTime::same(t0.plus(Duration::from_millis(20))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap();
        assert!(resp.used_tcp);

        // 2. Mid-RR `TC=1` over DoQ classifies as `TruncatedTcpResponse` (not
        //    `MalformedResponse`), while a DoQ `TC=1` packet carrying forbidden
        //    `edns-tcp-keepalive` (even if truncated mid-OPT) still fails as
        //    `DnsQuicKind::Protocol`.
        let doq_srv =
            NameServer::doq_for_test("192.0.2.85:853".parse().unwrap(), "dns.example").unwrap();
        let mut doq_cfg = ExchangeConfig::default();
        doq_cfg.options.attempts = 1;
        let mut doq_m = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![doq_srv.clone()],
            doq_cfg.clone(),
            None,
        );
        let (_, _, doq_pkt, _) =
            expect_send(doq_m.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        let doq_full_tc = build_matching_response(
            &doq_pkt,
            Rcode::NoError,
            true,
            vec![a_record(&example_name(), Ipv4Addr::new(192, 0, 2, 9), 60)],
            Vec::new(),
            None,
        );
        let doq_mid_rr_tc = doq_full_tc[..doq_full_tc.len() - 4].to_vec();
        let doq_err = expect_complete(
            doq_m
                .handle_event(
                    ExchangeEvent::Response {
                        from: doq_srv.addr,
                        transport: QueryTransportKind::DoQ,
                        packet: &doq_mid_rr_tc,
                        now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap_err();
        assert!(
            matches!(
                doq_err,
                DnsError::AllServersFailed { ref last_failure, .. }
                    if matches!(**last_failure, DnsError::TruncatedTcpResponse)
            ),
            "mid-RR TC=1 over DoQ must classify as TruncatedTcpResponse, got {doq_err:?}"
        );

        // Forbidden `edns-tcp-keepalive` inside a mid-OPT truncated DoQ `TC=1`
        // response MUST still classify as `DnsQuicKind::Protocol` (RFC 9250 §5.5.2).
        let mut doq_keepalive_m = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![doq_srv.clone()],
            doq_cfg,
            None,
        );
        let (_, _, doq_ka_pkt, _) =
            expect_send(doq_keepalive_m.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        let mut ka_opt = OptRecord::new(1232);
        ka_opt.options.push(EdnsOption {
            code: EDNS_OPT_TCP_KEEPALIVE,
            data: vec![0x00, 0x0a],
        });
        ka_opt.options.push(EdnsOption {
            code: EDNS_OPT_PADDING,
            data: vec![0u8; 8],
        });
        let doq_ka_full = build_matching_response(
            &doq_ka_pkt,
            Rcode::NoError,
            true,
            Vec::new(),
            Vec::new(),
            Some(ka_opt),
        );
        // Truncate inside the trailing EDNS padding option so OPT rdlength
        // overruns the packet while `edns-tcp-keepalive` is already present.
        let doq_ka_mid_opt = doq_ka_full[..doq_ka_full.len() - 4].to_vec();
        assert!(decode_message_resilient(&doq_ka_mid_opt, WireMode::Unicast).is_err());
        let doq_ka_err = expect_complete(
            doq_keepalive_m
                .handle_event(
                    ExchangeEvent::Response {
                        from: doq_srv.addr,
                        transport: QueryTransportKind::DoQ,
                        packet: &doq_ka_mid_opt,
                        now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                    },
                    &mut tracker,
                    &mut rng,
                )
                .unwrap(),
        )
        .unwrap_err();
        assert!(
            matches!(
                doq_ka_err,
                DnsError::AllServersFailed { ref last_failure, .. }
                    if last_failure.quic_kind() == Some(DnsQuicKind::Protocol)
            ),
            "mid-OPT truncated DoQ TC=1 with edns-tcp-keepalive must fail as DnsQuicKind::Protocol, got {doq_ka_err:?}"
        );
    }

    #[test]
    fn deadline_expiry_preserves_encrypted_and_dnssec_fallback_symmetry() {
        let t0 = MonoTime::ZERO;
        let overall = t0.plus(Duration::from_secs(2));
        let make_dot = |addr: &str, sni: &str, trust_neg: bool| {
            NameServer::new(
                addr.parse().unwrap(),
                NameServerProtocol::DoT {
                    tls_server_name: Arc::new(parse_tls_server_name(sni).unwrap()),
                },
            )
            .with_trust_negative_responses(trust_neg)
        };
        let dot1 = make_dot("192.0.2.10:853", "dns1.example", false);
        let dot2 = make_dot("192.0.2.11:853", "dns2.example", true);
        let udp2 = ns_udp("192.0.2.20:53").with_trust_negative_responses(true);
        let udp1 = ns_udp("192.0.2.21:53").with_trust_negative_responses(false);
        let mut rng = SeededDnsRng::new(7102);

        // 1. `[DoT_1(untrusted_neg), UDP_2(timed out at deadline)]` with DNSSEC:
        //    DoT_1's encrypted fallback MUST NOT be discarded or suppressed by
        //    an unanswered plaintext UDP sibling.
        let mut tracker = ServerTracker::new();
        let cfg = ExchangeConfig {
            dnssec_validating: true,
            ..Default::default()
        };
        let mut m1 = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![dot1.clone(), udp2.clone()],
            cfg.clone(),
            Some(overall),
        );
        let (_, _, pkt1, _) = expect_send(m1.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        let nx_dot1 = build_matching_response(
            &pkt1,
            Rcode::NxDomain,
            false,
            Vec::new(),
            vec![soa_record("example.com.")],
            None,
        );
        let (next_srv, _, _, _) = expect_send(
            m1.handle_event(
                ExchangeEvent::Response {
                    from: dot1.addr,
                    transport: QueryTransportKind::DoT,
                    packet: &nx_dot1,
                    now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                },
                &mut tracker,
                &mut rng,
            )
            .unwrap(),
        );
        assert_eq!(next_srv, udp2);
        let resp1 = expect_complete(
            m1.handle_event(
                ExchangeEvent::Timeout {
                    now: LookupTime::same(overall),
                },
                &mut tracker,
                &mut rng,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(resp1.server, dot1);
        assert!(resp1.suppressed_protected_failure.is_none());

        // 2. `[DoT_1(untrusted_neg), DoT_2(timed out at deadline)]` with DNSSEC:
        //    returns DoT_1 with `suppressed_protected_failure = Some((DoT_2, TimedOut))`
        //    so `ValidatedExchange` accepts if Secure and fails closed if Insecure.
        let mut m2 = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![dot1.clone(), dot2.clone()],
            cfg.clone(),
            Some(overall),
        );
        let (_, _, pkt2, _) = expect_send(m2.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        let nx_dot1_b = build_matching_response(
            &pkt2,
            Rcode::NxDomain,
            false,
            Vec::new(),
            vec![soa_record("example.com.")],
            None,
        );
        let _ = expect_send(
            m2.handle_event(
                ExchangeEvent::Response {
                    from: dot1.addr,
                    transport: QueryTransportKind::DoT,
                    packet: &nx_dot1_b,
                    now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                },
                &mut tracker,
                &mut rng,
            )
            .unwrap(),
        );
        let resp2 = expect_complete(
            m2.handle_event(
                ExchangeEvent::Timeout {
                    now: LookupTime::same(overall),
                },
                &mut tracker,
                &mut rng,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(resp2.server, dot1);
        assert_eq!(
            resp2.suppressed_protected_failure.as_deref(),
            Some(&(dot2.addr, DnsError::TimedOut))
        );

        // 3. `[UDP_1(untrusted_neg), DoT_2(timed out)]` without DNSSEC still fails
        //    closed with `DnsError::TimedOut`.
        let plain_cfg = ExchangeConfig {
            dnssec_validating: false,
            ..Default::default()
        };
        let mut m3 = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![udp1.clone(), dot2.clone()],
            plain_cfg,
            Some(overall),
        );
        let (_, _, pkt3, _) = expect_send(m3.start(&mut tracker, &mut rng, LookupTime::same(t0)));
        let nx_udp1 = build_matching_response(
            &pkt3,
            Rcode::NxDomain,
            false,
            Vec::new(),
            vec![soa_record("example.com.")],
            None,
        );
        let _ = expect_send(
            m3.handle_event(
                ExchangeEvent::Response {
                    from: udp1.addr,
                    transport: QueryTransportKind::Udp,
                    packet: &nx_udp1,
                    now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                },
                &mut tracker,
                &mut rng,
            )
            .unwrap(),
        );
        let err3 = expect_complete(
            m3.handle_event(
                ExchangeEvent::Timeout {
                    now: LookupTime::same(overall),
                },
                &mut tracker,
                &mut rng,
            )
            .unwrap(),
        )
        .unwrap_err();
        assert_eq!(err3, DnsError::TimedOut);

        // 4. Already-finished non-fatal `DoT_2` (`NOTIMP`, 0 rounds left) +
        //    in-flight `UDP_3` hitting deadline MUST NOT fabricate `TimedOut`
        //    suppression for `DoT_2` on either DNSSEC or non-DNSSEC paths.
        for dnssec_validating in [true, false] {
            let mut single_tracker = ServerTracker::new();
            let mut single_cfg = ExchangeConfig::default();
            single_cfg.options.attempts = 1;
            single_cfg.options.edns0 = false;
            single_cfg.dnssec_validating = dnssec_validating;
            let mut m4 = ExchangeMachine::new(
                example_name(),
                RecordType::A,
                DnsClass::In,
                vec![dot1.clone(), dot2.clone(), udp2.clone()],
                single_cfg,
                Some(overall),
            );
            let (_, _, p1, _) =
                expect_send(m4.start(&mut single_tracker, &mut rng, LookupTime::same(t0)));
            let nx1 = build_matching_response(
                &p1,
                Rcode::NxDomain,
                false,
                Vec::new(),
                vec![soa_record("example.com.")],
                None,
            );
            let (s_next, _, p2, _) = expect_send(
                m4.handle_event(
                    ExchangeEvent::Response {
                        from: dot1.addr,
                        transport: QueryTransportKind::DoT,
                        packet: &nx1,
                        now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                    },
                    &mut single_tracker,
                    &mut rng,
                )
                .unwrap(),
            );
            assert_eq!(s_next, dot2);
            // `DoT_2` returns non-fatal `REFUSED` (never retried with attempts=1).
            let refused2 =
                build_matching_response(&p2, Rcode::Refused, false, Vec::new(), Vec::new(), None);
            let (s_third, _, _, _) = expect_send(
                m4.handle_event(
                    ExchangeEvent::Response {
                        from: dot2.addr,
                        transport: QueryTransportKind::DoT,
                        packet: &refused2,
                        now: LookupTime::same(t0.plus(Duration::from_millis(20))),
                    },
                    &mut single_tracker,
                    &mut rng,
                )
                .unwrap(),
            );
            assert_eq!(s_third, udp2);
            let resp4 = expect_complete(
                m4.handle_event(
                    ExchangeEvent::Timeout {
                        now: LookupTime::same(overall),
                    },
                    &mut single_tracker,
                    &mut rng,
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(resp4.server, dot1);
            assert!(
                resp4.suppressed_protected_failure.is_none(),
                "already-finished non-fatal DoT_2 must not fabricate TimedOut suppression (dnssec={dnssec_validating})"
            );
        }

        // 5. Exhaustion vs deadline symmetry without DNSSEC:
        //    `[DoT_1(untrusted_neg), DoT_2(ServFail)]` fails closed on
        //    exhaustion just as it does on deadline expiry.
        let mut sym_tracker = ServerTracker::new();
        let mut sym_cfg = ExchangeConfig::default();
        sym_cfg.options.attempts = 1;
        sym_cfg.dnssec_validating = false;
        let mut m5 = ExchangeMachine::new(
            example_name(),
            RecordType::A,
            DnsClass::In,
            vec![dot1.clone(), dot2.clone()],
            sym_cfg,
            Some(overall),
        );
        let (_, _, p1, _) = expect_send(m5.start(&mut sym_tracker, &mut rng, LookupTime::same(t0)));
        let nx1 = build_matching_response(
            &p1,
            Rcode::NxDomain,
            false,
            Vec::new(),
            vec![soa_record("example.com.")],
            None,
        );
        let (_, _, p2, _) = expect_send(
            m5.handle_event(
                ExchangeEvent::Response {
                    from: dot1.addr,
                    transport: QueryTransportKind::DoT,
                    packet: &nx1,
                    now: LookupTime::same(t0.plus(Duration::from_millis(10))),
                },
                &mut sym_tracker,
                &mut rng,
            )
            .unwrap(),
        );
        let servfail2 =
            build_matching_response(&p2, Rcode::ServFail, false, Vec::new(), Vec::new(), None);
        let err5 = expect_complete(
            m5.handle_event(
                ExchangeEvent::Response {
                    from: dot2.addr,
                    transport: QueryTransportKind::DoT,
                    packet: &servfail2,
                    now: LookupTime::same(t0.plus(Duration::from_millis(20))),
                },
                &mut sym_tracker,
                &mut rng,
            )
            .unwrap(),
        )
        .unwrap_err();
        assert!(
            matches!(
                err5,
                DnsError::AllServersFailed { last_server, ref last_failure }
                    if last_server == dot2.addr
                        && matches!(**last_failure, DnsError::ServerRcode { rcode } if rcode == Rcode::ServFail.raw_u16())
            ),
            "non-DNSSEC sibling fatal encrypted failure must block encrypted untrusted negative fallback, got {err5:?}"
        );
    }
}
