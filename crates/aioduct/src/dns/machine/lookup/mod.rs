//! Pure synchronous, deterministic, zero-I/O Sans-IO DNS lookup and endpoint
//! discovery state machine.
//!
//! Strictly internal (`pub(crate)`), `#![forbid(unsafe_code)]`, `Send + 'static`,
//! and portable across all targets including `wasm32-unknown-unknown`,
//! `wasm32-wasip2`, and `__internal-no-runtime`. Every time-dependent operation
//! accepts an explicit `now: MonoTime` with zero hidden clock reads.
//!
//! Serves ordinary address resolution (`ResolveRequest`), streaming endpoint
//! discovery (`EndpointQuery`), and RFC 9460 / RFC 9461 SVCB / HTTPS
//! service-binding resolution (`ServiceBindingQuery`) from one unified state
//! machine:
//! - IP literal short-circuiting respecting `AddressFamily` and `Pinned` views
//! - RFC 7686 §2 `.onion.` zero-wire-leak rejection (direct, search, and CNAME)
//! - RFC 6761 §6.3 `.localhost.` hosts-override and local loopback resolution
//! - `LookupOptions::lookup_order` (`Files` / `Dns`) and `HostsTable` support
//! - Search list + `ndots` expansion matching ordinary and discovery selection
//! - `EndpointSelection::{Initial, Refresh, Pinned}` and `options.no_aaaa`
//! - Split-DNS `DomainRoute` routing (servers, timeout, and `CacheScope`)
//! - Concurrent `AAAA` + `A` sub-exchanges multiplexed by monotonic `ExchangeId`
//! - Immediate streaming on unambiguous/locked scopes and search-candidate buffering
//! - RFC 1034 §3.6.2 CNAME chain chasing (`MAX_CNAME_HOPS = 8`), loop & exclusivity checks
//! - RFC 2308 verified negative evidence (`trust_negative_responses` + enclosing `IN` SOA)
//! - `DnsCache` positive/negative/zone-trust lookup, insertion, topology sync, and RFC 8767 serve-stale
//! - End-to-end Sans-IO DNSSEC validation (`DnssecPolicy`) and RFC 6724 destination sorting (`AddressSorter`)

#![forbid(unsafe_code)]

mod family;
mod plan;
mod service_binding;
#[cfg(test)]
mod service_binding_tests;
#[cfg(test)]
mod tests;
mod validated_exchange;

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use self::family::{FamilyProgress, FamilySettlement, FamilyTask, StepContext, route_scope_for};
use self::plan::{
    filter_allowed_family, finalize_addresses, incompatible_family_error, is_localhost, is_onion,
    localhost_raw_loopback_addrs, lookup_hosts_raw_candidates, no_addresses_error,
    normalize_lookup_order, onion_forbidden_error, parse_ip_literal, plan_candidates,
    plan_families, push_unique_addr, query_types_for_families, record_family,
    unavailable_pinned_scope_error,
};
#[cfg(any(test, feature = "__fuzz"))]
pub(crate) use self::service_binding::MAX_SVCB_CHAIN_HOPS;
use self::service_binding::{
    ServiceBindingPlanInit, ServiceBindingProgress, ServiceBindingSettlement, ServiceBindingTask,
    plan_service_binding,
};
use crate::core::time::{MonoTime, UnixTime};
use crate::dns::DnsError;
use crate::dns::addr_select::{SourceAddressInfo, sort_destinations};
use crate::dns::cache::DnsCache;
#[cfg(any(feature = "dns", test))]
use crate::dns::config::SystemConfigSnapshot;
use crate::dns::config::{CurrentSystemConfig, LookupSource, NameServer};
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
use crate::dns::dnssec::DnssecCrypto;
pub(crate) use crate::dns::machine::exchange::LookupTime;
use crate::dns::machine::exchange::{
    DnsRng, ExchangeConfig, ExchangeEvent, QueryTransport, QueryTransportKind,
};
use crate::dns::servers::ServerTracker;
use crate::dns::wire::{Name, RecordType};
#[cfg(any(feature = "dns", test))]
use crate::endpoint_discovery::service_binding::ServiceBindingQuery;
use crate::endpoint_discovery::service_binding::{ServiceBindingScheme, ServiceEndpoint};
use crate::endpoint_discovery::types::{
    EndpointFamilies, EndpointOutcome, EndpointScope, EndpointSelection,
};
#[cfg(any(feature = "dns", test))]
use crate::endpoint_discovery::types::{EndpointView, ResolveRequest};
use crate::{AddressFamily, AioductError};

/// Maximum cumulative CNAME links permitted in a single family resolution
/// chain (`8` links succeed; a `9`th fails).
pub(crate) const MAX_CNAME_HOPS: usize = 8;

/// Unique monotonic identifier correlating an in-flight sub-exchange between
/// [`LookupAction::SendQuery`], [`LookupAction::CancelExchange`], and
/// [`LookupEvent`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct ExchangeId(pub(super) u64);

impl ExchangeId {
    /// Returns the raw numeric identifier.
    pub(crate) const fn as_u64(self) -> u64 {
        self.0
    }
}

/// Unique monotonic identifier correlating an in-flight kernel route probe
/// between [`LookupAction::ProbeRoutes`], [`LookupAction::CancelRouteProbe`],
/// and [`LookupEvent::RouteProbed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct RouteProbeId(pub(super) u64);

impl RouteProbeId {
    /// Returns the raw numeric identifier.
    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) const fn as_u64(self) -> u64 {
        self.0
    }

    /// Constructs a synthetic probe identifier for unit tests.
    #[cfg(all(test, feature = "dns", not(target_arch = "wasm32")))]
    pub(crate) const fn from_raw(id: u64) -> Self {
        Self(id)
    }
}

/// Extension seam for destination address ordering (for example RFC 6724 §6
/// `ProbeRoutes` source-address selection).
pub(crate) trait AddressSorter: Send + Sync + 'static {
    /// Sorts resolved destination socket addresses in place.
    fn sort(&self, addrs: &mut [SocketAddr]);
}

/// Zero-cost default [`AddressSorter`] preserving resolved order unchanged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct IdentityAddressSorter;

impl AddressSorter for IdentityAddressSorter {
    fn sort(&self, _addrs: &mut [SocketAddr]) {}
}

/// Configuration for [`LookupMachine`].
#[derive(Clone, Default)]
pub(crate) struct LookupMachineConfig {
    /// Default exchange wire parameters (`use_0x20`, `dnssec_ok`, `wire_mode`,
    /// `edns_udp_payload_size`). Per-lookup resolver options (`timeout`,
    /// `attempts`, `rotate`, `edns0`, `use_vc`, `trust_ad`, `ndots`, `no_aaaa`,
    /// `lookup_order`) and DNSSEC policy/trust anchors come from
    /// [`CurrentSystemConfig::snapshot`].
    pub(crate) exchange: ExchangeConfig,
    /// Optional destination address sorter (default `None`, equivalent to
    /// [`IdentityAddressSorter`]).
    pub(crate) address_sorter: Option<Arc<dyn AddressSorter>>,
    /// Optional DNSSEC cryptographic backend override (used by Miri and
    /// deterministic tests; production `dnssec` builds default to
    /// `DefaultDnssecCrypto` with zero heap allocation).
    #[cfg(any(
        feature = "dnssec",
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    pub(crate) dnssec_crypto: Option<Arc<dyn DnssecCrypto>>,
    /// Test override replacing the default RFC 6762 link-local multicast
    /// endpoint(s) with explicit mDNS target server(s).
    #[cfg(all(test, feature = "dns", not(target_arch = "wasm32")))]
    pub(crate) mdns_servers: Option<Vec<NameServer>>,
}

impl fmt::Debug for LookupMachineConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut dbg = f.debug_struct("LookupMachineConfig");
        dbg.field("exchange", &self.exchange)
            .field("has_address_sorter", &self.address_sorter.is_some());
        #[cfg(any(
            feature = "dnssec",
            feature = "__fuzz",
            all(test, not(target_arch = "wasm32"))
        ))]
        dbg.field("has_dnssec_crypto_override", &self.dnssec_crypto.is_some());
        dbg.finish()
    }
}

impl LookupMachineConfig {
    /// Overrides the base [`ExchangeConfig`] defaults.
    pub(crate) fn with_exchange(mut self, exchange: ExchangeConfig) -> Self {
        self.exchange = exchange;
        self
    }

    /// Attaches a custom destination [`AddressSorter`].
    pub(crate) fn with_address_sorter(mut self, sorter: Arc<dyn AddressSorter>) -> Self {
        self.address_sorter = Some(sorter);
        self
    }

    /// Attaches a custom [`DnssecCrypto`] backend (for deterministic Miri and
    /// unit tests without FFI).
    #[cfg(any(
        feature = "dnssec",
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    pub(crate) fn with_dnssec_crypto(mut self, crypto: Arc<dyn DnssecCrypto>) -> Self {
        self.dnssec_crypto = Some(crypto);
        self
    }

    /// Return the active [`DnssecCrypto`] backend: explicit override if set,
    /// otherwise the zero-allocation static `DefaultDnssecCrypto` when the
    /// `dnssec` feature is enabled on native targets.
    #[cfg(any(
        feature = "dnssec",
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    pub(crate) fn effective_dnssec_crypto(&self) -> Option<&dyn DnssecCrypto> {
        if let Some(crypto) = self.dnssec_crypto.as_deref() {
            return Some(crypto);
        }
        #[cfg(all(
            feature = "dnssec",
            not(target_arch = "wasm32"),
            any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")
        ))]
        {
            static DEFAULT_CRYPTO: crate::dns::dnssec::DefaultDnssecCrypto =
                crate::dns::dnssec::DefaultDnssecCrypto;
            Some(&DEFAULT_CRYPTO)
        }
        #[cfg(not(all(
            feature = "dnssec",
            not(target_arch = "wasm32"),
            any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")
        )))]
        {
            None
        }
    }

    /// Overrides the Multicast DNS target server list for deterministic
    /// loopback unit tests.
    #[cfg(all(test, feature = "dns", not(target_arch = "wasm32")))]
    pub(crate) fn with_mdns_servers(mut self, servers: Vec<NameServer>) -> Self {
        self.mdns_servers = Some(servers);
        self
    }
}

/// Pure `MonoTime`-domain endpoint discovery observation emitted by
/// [`LookupMachine`], converted at the driver boundary into public
/// `EndpointAnswer` using the resolver's `store` clock domain.
#[derive(Debug)]
pub(crate) struct LookupEndpointAnswer {
    pub(crate) scope: EndpointScope,
    pub(crate) families: EndpointFamilies,
    pub(crate) outcome: EndpointOutcome,
    /// Expiry timestamp in the resolver's persistent `store` clock domain.
    pub(crate) valid_until: Option<MonoTime>,
}

impl LookupEndpointAnswer {
    /// Convert this pure `MonoTime` observation into a public `EndpointAnswer`
    /// by computing remaining `ttl` relative to `now` (skipping `now` when
    /// `valid_until` is `None`).
    #[cfg(any(feature = "dns", test))]
    pub(crate) fn into_public_lazy(
        self,
        now: impl FnOnce() -> MonoTime,
    ) -> crate::endpoint_discovery::types::EndpointAnswer {
        let Self {
            scope,
            families,
            outcome,
            valid_until,
        } = self;
        crate::endpoint_discovery::types::EndpointAnswer {
            scope,
            families,
            outcome,
            ttl: valid_until.map(|vu| vu.saturating_duration_since(now())),
        }
    }

    /// Convert this pure `MonoTime` observation into a public `EndpointAnswer`
    /// by computing remaining `ttl` relative to `now`.
    #[cfg(test)]
    pub(crate) fn into_public(
        self,
        now: MonoTime,
    ) -> crate::endpoint_discovery::types::EndpointAnswer {
        self.into_public_lazy(|| now)
    }
}

/// Pure `MonoTime`-domain RFC 9460 SVCB / HTTPS service-binding answer emitted
/// by [`LookupMachine`], converted at the driver boundary into public
/// `ServiceBindingAnswer` using the resolver's `store` clock domain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LookupServiceBindingAnswer {
    pub(crate) endpoints: Vec<ServiceEndpoint>,
    pub(crate) alias_target: Option<String>,
    pub(crate) service_unavailable: bool,
    /// Expiry timestamp in the resolver's persistent `store` clock domain.
    pub(crate) valid_until: Option<MonoTime>,
    pub(crate) authenticated_data: bool,
    pub(crate) additional_addresses: BTreeMap<String, Vec<IpAddr>>,
}

impl LookupServiceBindingAnswer {
    /// Construct an empty service-binding answer with no endpoints, no alias
    /// target, and no expiry.
    pub(crate) fn empty() -> Self {
        Self::default()
    }

    /// Return `true` when this answer carries no ServiceMode endpoints, no
    /// AliasMode fallback target, and no `service_unavailable` advisory signal.
    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn is_empty(&self) -> bool {
        self.endpoints.is_empty() && self.alias_target.is_none() && !self.service_unavailable
    }

    /// Look up Additional-section or cached addresses for `target`
    /// (case-insensitive, with or without a trailing dot).
    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn additional_addresses_for(&self, target: &str) -> &[IpAddr] {
        crate::endpoint_discovery::service_binding::lookup_additional_addresses(
            &self.additional_addresses,
            target,
        )
    }

    /// Convert this pure `MonoTime` answer into a public `ServiceBindingAnswer`
    /// by computing remaining `ttl` relative to `now` (skipping `now` when
    /// `valid_until` is `None`).
    #[cfg(any(feature = "dns", test))]
    pub(crate) fn into_public_lazy(
        self,
        now: impl FnOnce() -> MonoTime,
    ) -> crate::endpoint_discovery::service_binding::ServiceBindingAnswer {
        let Self {
            endpoints,
            alias_target,
            service_unavailable,
            valid_until,
            authenticated_data,
            additional_addresses,
        } = self;
        crate::endpoint_discovery::service_binding::ServiceBindingAnswer {
            endpoints,
            alias_target,
            service_unavailable,
            ttl: valid_until.map(|vu| vu.saturating_duration_since(now())),
            authenticated_data,
            additional_addresses,
        }
    }

    /// Convert this pure `MonoTime` answer into a public `ServiceBindingAnswer`
    /// by computing remaining `ttl` relative to `now`.
    #[cfg(test)]
    pub(crate) fn into_public(
        self,
        now: MonoTime,
    ) -> crate::endpoint_discovery::service_binding::ServiceBindingAnswer {
        self.into_public_lazy(|| now)
    }
}

/// Terminal outcome emitted via [`LookupAction::Finish`].
#[derive(Debug)]
pub(crate) enum LookupResult {
    /// Result of an ordinary address resolution (`ResolveRequest`).
    Addresses(Result<Vec<SocketAddr>, AioductError>),
    /// Result of a streaming endpoint discovery lookup (`EndpointQuery`).
    ///
    /// Scoped family answers were delivered via [`LookupAction::EmitAnswer`].
    /// `Ok(())` indicates clean stream termination (including deadline expiry
    /// after at least one answer was delivered); `Err(err)` reports an
    /// unscoped failure or deadline expiry before any answer was delivered.
    Endpoints(Result<(), AioductError>),
    /// Result of an RFC 9460 SVCB / HTTPS service-binding resolution
    /// (`ServiceBindingQuery`).
    ServiceBinding(Result<LookupServiceBindingAnswer, AioductError>),
}

/// Action emitted by [`LookupMachine`] for the runtime I/O driver to execute.
#[derive(Debug)]
pub(crate) enum LookupAction {
    /// Transmit raw DNS wire `packet` (unframed; stream drivers apply 2-byte
    /// TCP length framing) to `server` via `transport`, waiting until
    /// `deadline`.
    SendQuery {
        id: ExchangeId,
        server: NameServer,
        transport: QueryTransport,
        packet: Vec<u8>,
        deadline: MonoTime,
    },
    /// Abandon an active sub-exchange so the driver releases its socket/task
    /// immediately.
    CancelExchange { id: ExchangeId },
    /// Probe the kernel routing table for `Source(D)` corresponding to each
    /// address in `destinations` without transmitting network packets (RFC 6724
    /// §6). Emitted only when RFC 6724 destination address selection is enabled
    /// and `destinations.len() >= 2`.
    ProbeRoutes {
        id: RouteProbeId,
        destinations: Vec<SocketAddr>,
    },
    /// Abandon an active kernel route probe on lookup cancellation or deadline
    /// expiry.
    CancelRouteProbe { id: RouteProbeId },
    /// Deliver a settled per-family endpoint discovery observation immediately.
    EmitAnswer(LookupEndpointAnswer),
    /// The lookup reached its terminal outcome.
    Finish(LookupResult),
}

/// I/O or timer event fed into [`LookupMachine::handle_event`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LookupEvent<'a> {
    /// Raw DNS wire response (deframed for stream transports) arrived for `id`.
    ExchangeResponse {
        id: ExchangeId,
        from: SocketAddr,
        transport: QueryTransportKind,
        packet: &'a [u8],
        now: LookupTime,
    },
    /// DNS-over-HTTPS wire response arrived for `id` with HTTP `Age` value
    /// `age_secs` (RFC 8484 §5.1).
    ExchangeDohResponse {
        id: ExchangeId,
        from: SocketAddr,
        packet: &'a [u8],
        age_secs: u32,
        now: LookupTime,
    },
    /// DNS-over-HTTP/3 wire response arrived for `id` with HTTP `Age` value
    /// `age_secs` (RFC 8484 §5.1).
    ExchangeDoh3Response {
        id: ExchangeId,
        from: SocketAddr,
        packet: &'a [u8],
        age_secs: u32,
        now: LookupTime,
    },
    /// Multicast DNS wire response arrived for `id` from `from` with resolved
    /// IPv6 link-local interface `scope_id` (`0` if unavailable or ambiguous).
    ExchangeMdnsResponse {
        id: ExchangeId,
        from: SocketAddr,
        scope_id: u32,
        packet: &'a [u8],
        now: LookupTime,
    },
    /// Per-attempt timeout elapsed for `id` at `now`.
    ExchangeTimeout { id: ExchangeId, now: LookupTime },
    /// Transport-layer failure occurred for `id` at `now`.
    ExchangeTransportError {
        id: ExchangeId,
        server: SocketAddr,
        transport: QueryTransportKind,
        error: DnsError,
        now: LookupTime,
    },
    /// Kernel route-probe results corresponding 1:1 with `destinations` from
    /// [`LookupAction::ProbeRoutes`].
    RouteProbed {
        id: RouteProbeId,
        sources: &'a [Option<SourceAddressInfo>],
        now: LookupTime,
    },
    /// Overall lookup deadline elapsed at `now` (in the lookup's `execution`
    /// clock domain).
    DeadlineExpired { now: MonoTime },
}

/// Pure `MonoTime`-domain lookup target passed to [`LookupMachine::new`],
/// keeping caller relative `timeout` anchoring strictly at the driver boundary.
#[derive(Debug)]
pub(crate) enum LookupMode {
    /// Ordinary hostname resolution (`ResolveRequest` -> `Vec<SocketAddr>`).
    Resolve {
        host: String,
        port: u16,
        address_family: AddressFamily,
    },
    /// Streaming endpoint discovery (`EndpointQuery` -> per-family
    /// [`LookupEndpointAnswer`]s).
    Endpoints {
        host: String,
        port: u16,
        address_family: AddressFamily,
        selection: EndpointSelection,
    },
    /// RFC 9460 SVCB / HTTPS service-binding resolution (`ServiceBindingQuery`).
    ServiceBinding {
        host: String,
        port: Option<u16>,
        scheme: ServiceBindingScheme,
    },
}

impl LookupMode {
    const fn is_endpoints(&self) -> bool {
        matches!(self, Self::Endpoints { .. })
    }

    const fn is_service_binding(&self) -> bool {
        matches!(self, Self::ServiceBinding { .. })
    }

    const fn selection(&self) -> Option<&EndpointSelection> {
        match self {
            Self::Endpoints { selection, .. } => Some(selection),
            Self::Resolve { .. } | Self::ServiceBinding { .. } => None,
        }
    }
}

/// Controls whether `EndpointQuery` answers stream as each address family
/// settles or buffer until all sibling families of the active candidate settle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EndpointEmissionMode {
    /// Emit each family's answer as soon as the candidate is locked.
    Streaming,
    /// Under `DnssecPolicy::Validate` with multiple sibling families
    /// (`A` + `AAAA`), hold all answers for the active candidate until every
    /// sibling settles so a later `Bogus` verdict on the other family fails
    /// closed with zero partial `EmitAnswer`s leaked.
    WaitAllFamilies,
}

#[derive(Debug)]
enum CandidateMode {
    Ordinary {
        /// Collected positive addresses per family slot (preserving family order
        /// regardless of network arrival order).
        addrs_by_slot: Vec<Option<Vec<SocketAddr>>>,
        /// Last hard failure observed on this candidate.
        failure: Option<AioductError>,
    },
    Endpoints {
        /// Whether this candidate's scope is unambiguous or already locked by
        /// a positive `Addresses` answer.
        locked: bool,
        /// Whether settled answers stream immediately or buffer until every
        /// sibling family on this candidate settles.
        emission_mode: EndpointEmissionMode,
        /// Answers buffered before locking on a multi-candidate search /
        /// `[Dns, Files]` fallback, or while waiting for sibling families to
        /// finish DNSSEC validation.
        buffered: Vec<LookupEndpointAnswer>,
        /// In-flight RFC 6724 kernel route probes for settled multi-address
        /// family results on this candidate.
        pending_probes: Vec<PendingEndpointProbe>,
    },
}

#[derive(Debug)]
struct PendingEndpointProbe {
    id: RouteProbeId,
    scope: EndpointScope,
    families: EndpointFamilies,
    destinations: Vec<SocketAddr>,
    valid_until: Option<MonoTime>,
}

#[derive(Debug)]
enum PendingTerminalProbe {
    Ordinary {
        id: RouteProbeId,
        destinations: Vec<SocketAddr>,
        address_family: AddressFamily,
    },
    LocalEndpoints {
        id: RouteProbeId,
        fqdn: Option<String>,
        scope_families: EndpointFamilies,
        answer_families: EndpointFamilies,
        destinations: Vec<SocketAddr>,
        address_family: AddressFamily,
    },
}

impl PendingTerminalProbe {
    const fn id(&self) -> RouteProbeId {
        match self {
            Self::Ordinary { id, .. } | Self::LocalEndpoints { id, .. } => *id,
        }
    }
}

#[derive(Debug)]
struct CandidateState {
    name: Name,
    tasks: Vec<FamilyTask>,
    mode: CandidateMode,
}

#[derive(Debug)]
struct RunningState {
    address_family: AddressFamily,
    port: u16,
    scope_families: EndpointFamilies,
    query_families: EndpointFamilies,
    query_types: Vec<RecordType>,
    raw_name: Name,
    candidates: Vec<Name>,
    candidate_index: usize,
    files_fallback_after_dns: bool,
    has_matching_files_fallback: bool,
    current_candidate: Option<CandidateState>,
    last_error: Option<AioductError>,
    any_answer_emitted: bool,
}

/// Paired execution/store monotonic and wall-clock timestamps for one
/// synchronous state-machine step.
#[derive(Clone, Copy, Debug)]
struct StepClocks {
    time: LookupTime,
    wall: UnixTime,
}

#[derive(Debug)]
struct ServiceBindingRunningState {
    qtype: RecordType,
    candidates: VecDeque<Name>,
    current_task: Option<ServiceBindingTask>,
    /// Aggregated `NXDOMAIN` metadata across search candidates (all-AND
    /// `authenticated_data` and minimum `valid_until`, `None` if any candidate
    /// lacked a verified expiry). Only returned if EVERY candidate returned
    /// `NXDOMAIN` with zero failures.
    nxdomain_summary: Option<LookupServiceBindingAnswer>,
}

#[derive(Debug)]
enum MachinePhase {
    Idle,
    Running(Box<RunningState>),
    RunningServiceBinding(Box<ServiceBindingRunningState>),
    ProbingRoutes(Box<PendingTerminalProbe>),
    Completed,
}

/// Unified pure Sans-IO DNS lookup and endpoint discovery state machine.
///
/// Always `Send + 'static` so both `Send` (`tokio`, `smol`) and `!Send`
/// (`compio`) runtime drivers can host the same machine without trait splits.
#[derive(Debug)]
pub(crate) struct LookupMachine {
    mode: LookupMode,
    current: CurrentSystemConfig,
    config: LookupMachineConfig,
    deadline: Option<MonoTime>,
    phase: MachinePhase,
    actions: VecDeque<LookupAction>,
    next_exchange_id: u64,
    next_route_probe_id: u64,
    candidate_epoch: u64,
    active_candidate_protected: bool,
}

impl LookupMachine {
    /// Creates an idle [`LookupMachine`] for the given [`LookupMode`] and
    /// optional monotonic overall deadline.
    pub(crate) fn new(
        mode: LookupMode,
        deadline: Option<MonoTime>,
        current: CurrentSystemConfig,
        config: LookupMachineConfig,
    ) -> Self {
        Self {
            mode,
            current,
            config,
            deadline,
            phase: MachinePhase::Idle,
            actions: VecDeque::new(),
            next_exchange_id: 1,
            next_route_probe_id: 1,
            candidate_epoch: 0,
            active_candidate_protected: false,
        }
    }

    /// Monotonically incremented whenever the machine's active search
    /// candidate updates its RFC 9460 §3.1 cryptographic protection state.
    ///
    /// Drivers use this epoch to reset per-candidate `protected_dns` latching
    /// when a protected candidate cleanly proves `NXDOMAIN` and resolution
    /// advances to an unprotected candidate (such as link-local mDNS), while
    /// preserving protection across terminal `Completed` / `ProbingRoutes`
    /// transitions and latching `true` when advancing onto a protected
    /// candidate.
    #[cfg(all(feature = "dns", not(target_arch = "wasm32")))]
    pub(crate) const fn candidate_epoch(&self) -> u64 {
        self.candidate_epoch
    }

    /// Return `true` if the latest search candidate's protection state is
    /// cryptographically protected (`trust_ad`, DoT, DoH, or DoQ).
    #[cfg(all(feature = "dns", not(target_arch = "wasm32")))]
    pub(crate) const fn current_candidate_is_protected(&self) -> bool {
        self.active_candidate_protected
    }

    fn alloc_route_probe_id(&mut self) -> RouteProbeId {
        let id = RouteProbeId(self.next_route_probe_id);
        self.next_route_probe_id = self.next_route_probe_id.saturating_add(1);
        id
    }

    fn should_probe_routes(&self, destinations: &[SocketAddr]) -> bool {
        destinations.len() > 1
            && self.config.address_sorter.is_none()
            && self.current.snapshot.config.address_selection
    }

    /// Returns `true` once the machine has reached its terminal state.
    ///
    /// Callers should continue draining [`Self::poll_action`] until it returns
    /// `None` to observe any queued `CancelExchange`, `EmitAnswer`, and `Finish`
    /// actions.
    pub(crate) fn is_complete(&self) -> bool {
        matches!(self.phase, MachinePhase::Completed)
    }

    /// Returns the overall lookup deadline, if configured.
    pub(crate) const fn deadline(&self) -> Option<MonoTime> {
        self.deadline
    }

    /// Returns the earliest pending timer deadline across the overall lookup
    /// deadline and all active in-flight sub-exchanges.
    pub(crate) fn next_deadline(&self) -> Option<MonoTime> {
        match &self.phase {
            MachinePhase::Running(running) => {
                let mut earliest = self.deadline;
                if let Some(candidate) = &running.current_candidate {
                    for task in &candidate.tasks {
                        if let Some(d) = task.active_deadline() {
                            earliest = Some(earliest.map_or(d, |cur| cur.min(d)));
                        }
                    }
                }
                earliest
            }
            MachinePhase::RunningServiceBinding(running) => {
                let mut earliest = self.deadline;
                if let Some(task) = &running.current_task
                    && let Some(d) = task.active_deadline()
                {
                    earliest = Some(earliest.map_or(d, |cur| cur.min(d)));
                }
                earliest
            }
            MachinePhase::ProbingRoutes(_) => self.deadline,
            MachinePhase::Idle | MachinePhase::Completed => None,
        }
    }

    /// Returns `true` if `id` corresponds to an active in-flight sub-exchange.
    pub(crate) fn is_exchange_active(&self, id: ExchangeId) -> bool {
        match &self.phase {
            MachinePhase::Running(running) => running
                .current_candidate
                .as_ref()
                .is_some_and(|cand| cand.tasks.iter().any(|task| task.active_id() == Some(id))),
            MachinePhase::RunningServiceBinding(running) => running
                .current_task
                .as_ref()
                .is_some_and(|task| task.active_id() == Some(id)),
            MachinePhase::Idle | MachinePhase::ProbingRoutes(_) | MachinePhase::Completed => false,
        }
    }

    /// Returns `true` if `id` corresponds to an active in-flight kernel route
    /// probe.
    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn is_route_probe_active(&self, id: RouteProbeId) -> bool {
        match &self.phase {
            MachinePhase::ProbingRoutes(pending) => pending.id() == id,
            MachinePhase::Running(running) => {
                running
                    .current_candidate
                    .as_ref()
                    .is_some_and(|cand| match &cand.mode {
                        CandidateMode::Endpoints { pending_probes, .. } => {
                            pending_probes.iter().any(|probe| probe.id == id)
                        }
                        CandidateMode::Ordinary { .. } => false,
                    })
            }
            MachinePhase::Idle
            | MachinePhase::RunningServiceBinding(_)
            | MachinePhase::Completed => false,
        }
    }

    /// Pulls the next queued [`LookupAction`] in FIFO order.
    pub(crate) fn poll_action(&mut self) -> Option<LookupAction> {
        self.actions.pop_front()
    }

    /// Starts the lookup at monotonic `now` and UTC wall-clock `wall_now`,
    /// synchronizing cache and server-health topology generations and
    /// enqueueing initial actions.
    ///
    /// Calling `start` more than once is a safe no-op.
    pub(crate) fn start(
        &mut self,
        cache: &mut DnsCache,
        tracker: &mut ServerTracker,
        rng: &mut (impl DnsRng + ?Sized),
        now: LookupTime,
        wall_now: UnixTime,
    ) {
        if !matches!(self.phase, MachinePhase::Idle) {
            return;
        }

        cache.sync_generation(self.current.generation);
        tracker.sync_generation(self.current.generation);

        if self.deadline.is_some_and(|end| now.execution >= end) {
            self.finish_err(AioductError::Timeout);
            return;
        }

        let clocks = StepClocks {
            time: now,
            wall: wall_now,
        };
        let (host, port, address_family, is_endpoints) = match &self.mode {
            LookupMode::ServiceBinding { host, port, scheme } => {
                match plan_service_binding(
                    host,
                    *port,
                    scheme,
                    &self.current.snapshot,
                    &self.current.view,
                ) {
                    ServiceBindingPlanInit::Immediate(result) => {
                        self.phase = MachinePhase::Completed;
                        self.actions
                            .push_back(LookupAction::Finish(LookupResult::ServiceBinding(result)));
                    }
                    ServiceBindingPlanInit::Query { qtype, candidates } => {
                        self.phase = MachinePhase::RunningServiceBinding(Box::new(
                            ServiceBindingRunningState {
                                qtype,
                                candidates: VecDeque::from(candidates),
                                current_task: None,
                                nxdomain_summary: None,
                            },
                        ));
                        self.advance_service_binding_candidates(cache, tracker, rng, clocks);
                    }
                }
                return;
            }
            LookupMode::Resolve {
                host,
                port,
                address_family,
            } => (host.clone(), *port, *address_family, false),
            LookupMode::Endpoints {
                host,
                port,
                address_family,
                ..
            } => (host.clone(), *port, *address_family, true),
        };

        // 1. Short-circuit IP literals without DNS queries.
        if let Some(ip) = parse_ip_literal(&host) {
            self.resolve_ip_literal(ip, port, address_family);
            return;
        }

        // 2. Plan allowed families & validate EndpointSelection view/family compatibility.
        let snapshot = &self.current.snapshot;
        let (query_families, scope_families) = match plan_families(
            address_family,
            snapshot.config.options.no_aaaa,
            self.mode.selection(),
            &self.current.view,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                self.finish_err(err);
                return;
            }
        };

        // 3. Validate hostname and expand search candidates.
        let (raw_name, candidates) = match plan_candidates(
            &host,
            &snapshot.config,
            self.mode.selection(),
            &self.current.view,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                self.finish_err(err);
                return;
            }
        };

        // 4. RFC 7686 §2: never leak `.onion.` or `*.onion.` onto the wire.
        if is_onion(&raw_name) {
            self.finish_err(onion_forbidden_error());
            return;
        }

        let lookup_order = normalize_lookup_order(&snapshot.config.options.lookup_order);

        // 5. RFC 6761 §6.3: honor `HostsTable` first for `.localhost.` when
        //    `Files` is configured; otherwise resolve locally to loopback.
        if is_localhost(&raw_name) {
            if lookup_order.contains(&LookupSource::Files)
                && let Some((matched_name, addrs)) = lookup_hosts_raw_candidates(
                    &snapshot.hosts,
                    &raw_name,
                    &candidates,
                    port,
                    query_families,
                )
            {
                self.deliver_local_addresses(
                    Some(matched_name.to_fqdn()),
                    scope_families,
                    query_families,
                    addrs,
                    address_family,
                );
                return;
            }

            let loopback = localhost_raw_loopback_addrs(port, query_families);
            self.deliver_local_addresses(
                Some(raw_name.to_fqdn()),
                scope_families,
                query_families,
                loopback,
                address_family,
            );
            return;
        }

        // 6. Honor configured `lookup_order` (`Files` vs `Dns`).
        if lookup_order.is_empty() {
            self.finish_err(no_addresses_error("no DNS lookup sources configured"));
            return;
        }

        if lookup_order.first() == Some(&LookupSource::Files) {
            if let Some((matched_name, addrs)) = lookup_hosts_raw_candidates(
                &snapshot.hosts,
                &raw_name,
                &candidates,
                port,
                query_families,
            ) {
                self.deliver_local_addresses(
                    Some(matched_name.to_fqdn()),
                    scope_families,
                    query_families,
                    addrs,
                    address_family,
                );
                return;
            }

            if !lookup_order.contains(&LookupSource::Dns) {
                self.finish_err(no_addresses_error(
                    "DNS lookup: hostname not found in static hosts table",
                ));
                return;
            }
        }

        // 7. Begin DNS lookup (with optional post-DNS `Files` fallback for `[Dns, Files]`).
        let files_fallback_after_dns = lookup_order.first() == Some(&LookupSource::Dns)
            && lookup_order.contains(&LookupSource::Files);
        let has_matching_files_fallback = files_fallback_after_dns
            && is_endpoints
            && lookup_hosts_raw_candidates(
                &snapshot.hosts,
                &raw_name,
                &candidates,
                port,
                query_families,
            )
            .is_some();

        let query_types = query_types_for_families(query_families);
        self.phase = MachinePhase::Running(Box::new(RunningState {
            address_family,
            port,
            scope_families,
            query_families,
            query_types,
            raw_name,
            candidates,
            candidate_index: 0,
            files_fallback_after_dns,
            has_matching_files_fallback,
            current_candidate: None,
            last_error: None,
            any_answer_emitted: false,
        }));

        self.advance_candidates(cache, tracker, rng, clocks);
    }

    /// Processes an incoming I/O or timer [`LookupEvent`] at wall-clock
    /// `wall_now`, queueing any resulting [`LookupAction`]s.
    ///
    /// Events arriving before [`Self::start`], after completion, or for stale /
    /// cancelled [`ExchangeId`]s are safely ignored with zero panics.
    pub(crate) fn handle_event(
        &mut self,
        event: LookupEvent<'_>,
        cache: &mut DnsCache,
        tracker: &mut ServerTracker,
        rng: &mut (impl DnsRng + ?Sized),
        wall_now: UnixTime,
    ) {
        if !matches!(
            self.phase,
            MachinePhase::Running(_)
                | MachinePhase::RunningServiceBinding(_)
                | MachinePhase::ProbingRoutes(_)
        ) {
            return;
        }

        match event {
            LookupEvent::DeadlineExpired { now } => {
                if self.deadline.is_some_and(|end| now >= end) {
                    self.expire_deadline();
                }
            }
            LookupEvent::RouteProbed { id, sources, now } => {
                if self.deadline.is_some_and(|end| now.execution >= end) {
                    self.expire_deadline();
                    return;
                }
                self.handle_route_probed(
                    id,
                    sources,
                    StepClocks {
                        time: now,
                        wall: wall_now,
                    },
                    cache,
                    tracker,
                    rng,
                );
            }
            LookupEvent::ExchangeResponse {
                id,
                from,
                transport,
                packet,
                now,
            } => {
                if self.deadline.is_some_and(|end| now.execution >= end) {
                    self.expire_deadline();
                    return;
                }
                self.dispatch_exchange_event(
                    id,
                    ExchangeEvent::Response {
                        from,
                        transport,
                        packet,
                        now,
                    },
                    StepClocks {
                        time: now,
                        wall: wall_now,
                    },
                    cache,
                    tracker,
                    rng,
                );
            }
            LookupEvent::ExchangeDohResponse {
                id,
                from,
                packet,
                age_secs,
                now,
            } => {
                if self.deadline.is_some_and(|end| now.execution >= end) {
                    self.expire_deadline();
                    return;
                }
                self.dispatch_exchange_event(
                    id,
                    ExchangeEvent::DohResponse {
                        from,
                        packet,
                        age_secs,
                        now,
                    },
                    StepClocks {
                        time: now,
                        wall: wall_now,
                    },
                    cache,
                    tracker,
                    rng,
                );
            }
            LookupEvent::ExchangeDoh3Response {
                id,
                from,
                packet,
                age_secs,
                now,
            } => {
                if self.deadline.is_some_and(|end| now.execution >= end) {
                    self.expire_deadline();
                    return;
                }
                self.dispatch_exchange_event(
                    id,
                    ExchangeEvent::Doh3Response {
                        from,
                        packet,
                        age_secs,
                        now,
                    },
                    StepClocks {
                        time: now,
                        wall: wall_now,
                    },
                    cache,
                    tracker,
                    rng,
                );
            }
            LookupEvent::ExchangeMdnsResponse {
                id,
                from,
                scope_id,
                packet,
                now,
            } => {
                if self.deadline.is_some_and(|end| now.execution >= end) {
                    self.expire_deadline();
                    return;
                }
                self.dispatch_exchange_event(
                    id,
                    ExchangeEvent::MdnsResponse {
                        from,
                        scope_id,
                        packet,
                        now,
                    },
                    StepClocks {
                        time: now,
                        wall: wall_now,
                    },
                    cache,
                    tracker,
                    rng,
                );
            }
            LookupEvent::ExchangeTimeout { id, now } => {
                if self.deadline.is_some_and(|end| now.execution >= end) {
                    self.expire_deadline();
                    return;
                }
                self.dispatch_exchange_event(
                    id,
                    ExchangeEvent::Timeout { now },
                    StepClocks {
                        time: now,
                        wall: wall_now,
                    },
                    cache,
                    tracker,
                    rng,
                );
            }
            LookupEvent::ExchangeTransportError {
                id,
                server,
                transport,
                error,
                now,
            } => {
                if self.deadline.is_some_and(|end| now.execution >= end) {
                    self.expire_deadline();
                    return;
                }
                self.dispatch_exchange_event(
                    id,
                    ExchangeEvent::TransportError {
                        server,
                        transport,
                        error,
                        now,
                    },
                    StepClocks {
                        time: now,
                        wall: wall_now,
                    },
                    cache,
                    tracker,
                    rng,
                );
            }
        }
    }

    fn resolve_ip_literal(&mut self, ip: IpAddr, port: u16, address_family: AddressFamily) {
        let mut filtered = address_family.apply(vec![SocketAddr::new(ip, port)]);
        if !self.mode.is_endpoints() {
            if filtered.is_empty() {
                self.finish_err(incompatible_family_error());
            } else {
                self.phase = MachinePhase::Completed;
                self.actions
                    .push_back(LookupAction::Finish(LookupResult::Addresses(Ok(filtered))));
            }
            return;
        }

        let requested = EndpointFamilies::from_policy(address_family);
        let mut scope_families = requested;
        if let Some(selection) = self.mode.selection()
            && let Some(prev) = selection.scope()
        {
            if prev.view == self.current.view && prev.fqdn.is_none() {
                scope_families = prev.families;
            } else if selection.is_pinned() {
                self.finish_err(unavailable_pinned_scope_error());
                return;
            }
        }

        let Some(answer_families) = requested.intersection(scope_families) else {
            self.finish_err(incompatible_family_error());
            return;
        };

        answer_families.filter_addresses(&mut filtered, scope_families, EndpointFamilies::Both);
        if filtered.is_empty() {
            self.finish_err(incompatible_family_error());
            return;
        }

        self.finish_local_addresses(None, scope_families, answer_families, filtered);
    }

    fn deliver_local_addresses(
        &mut self,
        fqdn: Option<String>,
        scope_families: EndpointFamilies,
        answer_families: EndpointFamilies,
        raw_addrs: Vec<SocketAddr>,
        address_family: AddressFamily,
    ) {
        let filtered = filter_allowed_family(raw_addrs, address_family);
        if filtered.is_empty() {
            self.finish_err(incompatible_family_error());
            return;
        }
        if self.should_probe_routes(&filtered) {
            let id = self.alloc_route_probe_id();
            let pending = if self.mode.is_endpoints() {
                PendingTerminalProbe::LocalEndpoints {
                    id,
                    fqdn,
                    scope_families,
                    answer_families,
                    destinations: filtered.clone(),
                    address_family,
                }
            } else {
                PendingTerminalProbe::Ordinary {
                    id,
                    destinations: filtered.clone(),
                    address_family,
                }
            };
            self.phase = MachinePhase::ProbingRoutes(Box::new(pending));
            self.actions.push_back(LookupAction::ProbeRoutes {
                id,
                destinations: filtered,
            });
            return;
        }

        let ordered = finalize_addresses(
            filtered,
            address_family,
            self.config.address_sorter.as_deref(),
        );
        if ordered.is_empty() {
            self.finish_err(incompatible_family_error());
        } else {
            self.finish_local_addresses(fqdn, scope_families, answer_families, ordered);
        }
    }

    fn finish_local_addresses(
        &mut self,
        fqdn: Option<String>,
        scope_families: EndpointFamilies,
        answer_families: EndpointFamilies,
        addrs: Vec<SocketAddr>,
    ) {
        self.phase = MachinePhase::Completed;
        if self.mode.is_endpoints() {
            let scope = EndpointScope {
                fqdn,
                view: self.current.view.clone(),
                families: scope_families,
            };
            self.actions
                .push_back(LookupAction::EmitAnswer(LookupEndpointAnswer {
                    scope,
                    families: answer_families,
                    outcome: EndpointOutcome::Addresses(addrs),
                    valid_until: None,
                }));
            self.actions
                .push_back(LookupAction::Finish(LookupResult::Endpoints(Ok(()))));
        } else {
            self.actions
                .push_back(LookupAction::Finish(LookupResult::Addresses(Ok(addrs))));
        }
    }

    fn finish_err(&mut self, err: AioductError) {
        self.phase = MachinePhase::Completed;
        let result = if self.mode.is_endpoints() {
            LookupResult::Endpoints(Err(err))
        } else if self.mode.is_service_binding() {
            LookupResult::ServiceBinding(Err(err))
        } else {
            LookupResult::Addresses(Err(err))
        };
        self.actions.push_back(LookupAction::Finish(result));
    }

    fn abort_fatal(&mut self, err: AioductError) {
        // Strip any unsent queries, route probes, or endpoint answers queued
        // earlier in the same synchronous step (for example `AAAA` queued just
        // before `A` hit an RNG or DNSSEC failure) so zero wire packets,
        // probes, or partial answers leak on fail-closed errors, and suppress
        // `CancelExchange` / `CancelRouteProbe` for any stripped ID the driver
        // never observed.
        let mut stripped_exchanges = Vec::new();
        let mut stripped_probes = Vec::new();
        self.actions.retain(|action| match action {
            LookupAction::SendQuery { id, .. } => {
                stripped_exchanges.push(*id);
                false
            }
            LookupAction::ProbeRoutes { id, .. } => {
                stripped_probes.push(*id);
                false
            }
            LookupAction::EmitAnswer(_) => false,
            _ => true,
        });

        match &mut self.phase {
            MachinePhase::Running(running) => {
                if let Some(candidate) = &mut running.current_candidate {
                    let mut active_ids = Vec::new();
                    for task in &mut candidate.tasks {
                        if let Some(id) = task.cancel_active()
                            && !stripped_exchanges.contains(&id)
                        {
                            active_ids.push(id);
                        }
                    }
                    active_ids.sort_unstable();
                    for id in active_ids {
                        self.actions.push_back(LookupAction::CancelExchange { id });
                    }
                    if let CandidateMode::Endpoints { pending_probes, .. } = &mut candidate.mode {
                        let mut probe_ids: Vec<RouteProbeId> = pending_probes
                            .drain(..)
                            .map(|probe| probe.id)
                            .filter(|id| !stripped_probes.contains(id))
                            .collect();
                        probe_ids.sort_unstable();
                        for id in probe_ids {
                            self.actions
                                .push_back(LookupAction::CancelRouteProbe { id });
                        }
                    }
                }
            }
            MachinePhase::ProbingRoutes(pending) => {
                let id = pending.id();
                if !stripped_probes.contains(&id) {
                    self.actions
                        .push_back(LookupAction::CancelRouteProbe { id });
                }
            }
            MachinePhase::RunningServiceBinding(running) => {
                if let Some(task) = &mut running.current_task
                    && let Some(id) = task.cancel_active()
                    && !stripped_exchanges.contains(&id)
                {
                    self.actions.push_back(LookupAction::CancelExchange { id });
                }
            }
            MachinePhase::Idle | MachinePhase::Completed => {}
        }

        self.finish_err(err);
    }

    fn expire_deadline(&mut self) {
        let is_endpoints = self.mode.is_endpoints();
        let any_delivered = match &mut self.phase {
            MachinePhase::Running(running) => {
                if let Some(candidate) = &mut running.current_candidate {
                    let any_validating_dnssec =
                        candidate.tasks.iter().any(FamilyTask::is_validating_dnssec);
                    let mut active_ids = Vec::new();
                    for task in &mut candidate.tasks {
                        if let Some(id) = task.cancel_active() {
                            active_ids.push(id);
                        }
                    }
                    active_ids.sort_unstable();
                    for id in active_ids {
                        self.actions.push_back(LookupAction::CancelExchange { id });
                    }
                    if let CandidateMode::Endpoints {
                        locked,
                        buffered,
                        pending_probes,
                        ..
                    } = &mut candidate.mode
                    {
                        let mut probe_ids: Vec<RouteProbeId> =
                            pending_probes.drain(..).map(|probe| probe.id).collect();
                        probe_ids.sort_unstable();
                        for id in probe_ids {
                            self.actions
                                .push_back(LookupAction::CancelRouteProbe { id });
                        }
                        // If a dual-stack DNSSEC candidate buffered already-validated
                        // positive answers and no sibling family is actively mid-validation
                        // (for example, only a kernel route probe or unanswered wire query
                        // timed out), flush the validated answers instead of dropping them.
                        let has_validated_positive = *locked
                            && buffered.iter().any(|ans| {
                                matches!(&ans.outcome, EndpointOutcome::Addresses(addrs) if !addrs.is_empty())
                            });
                        if has_validated_positive && !any_validating_dnssec {
                            running.any_answer_emitted = true;
                            for answer in buffered.drain(..) {
                                self.actions.push_back(LookupAction::EmitAnswer(answer));
                            }
                        }
                    }
                }
                running.any_answer_emitted
            }
            MachinePhase::RunningServiceBinding(running) => {
                if let Some(task) = &mut running.current_task
                    && let Some(id) = task.cancel_active()
                {
                    self.actions.push_back(LookupAction::CancelExchange { id });
                }
                false
            }
            MachinePhase::ProbingRoutes(pending) => {
                self.actions
                    .push_back(LookupAction::CancelRouteProbe { id: pending.id() });
                false
            }
            MachinePhase::Idle | MachinePhase::Completed => false,
        };

        self.phase = MachinePhase::Completed;
        let result = if is_endpoints {
            if any_delivered {
                LookupResult::Endpoints(Ok(()))
            } else {
                LookupResult::Endpoints(Err(AioductError::Timeout))
            }
        } else if self.mode.is_service_binding() {
            LookupResult::ServiceBinding(Err(AioductError::Timeout))
        } else {
            LookupResult::Addresses(Err(AioductError::Timeout))
        };
        self.actions.push_back(LookupAction::Finish(result));
    }

    fn handle_route_probed(
        &mut self,
        id: RouteProbeId,
        sources: &[Option<SourceAddressInfo>],
        clocks: StepClocks,
        cache: &mut DnsCache,
        tracker: &mut ServerTracker,
        rng: &mut (impl DnsRng + ?Sized),
    ) {
        if let MachinePhase::ProbingRoutes(pending) = &self.phase {
            if pending.id() != id {
                return;
            }
            let MachinePhase::ProbingRoutes(pending) =
                std::mem::replace(&mut self.phase, MachinePhase::Completed)
            else {
                return;
            };
            let policy = &self.current.snapshot.config.address_selection_policy;
            match *pending {
                PendingTerminalProbe::Ordinary {
                    mut destinations,
                    address_family,
                    ..
                } => {
                    sort_destinations(&mut destinations, policy, |idx, _| {
                        sources.get(idx).copied().flatten()
                    });
                    //= references/rfc/rfc6724.txt#section-1
                    //# The selection rules specified in this document MUST NOT be construed
                    //# to override an application or upper layer's explicit choice of a
                    //# legal destination or source address.
                    let final_addrs = address_family.apply(destinations);
                    self.actions
                        .push_back(LookupAction::Finish(LookupResult::Addresses(Ok(
                            final_addrs,
                        ))));
                }
                PendingTerminalProbe::LocalEndpoints {
                    fqdn,
                    scope_families,
                    answer_families,
                    mut destinations,
                    address_family,
                    ..
                } => {
                    sort_destinations(&mut destinations, policy, |idx, _| {
                        sources.get(idx).copied().flatten()
                    });
                    let final_addrs = address_family.apply(destinations);
                    self.finish_local_addresses(fqdn, scope_families, answer_families, final_addrs);
                }
            }
            return;
        }

        let (completed_probe, address_family) = {
            let MachinePhase::Running(running) = &mut self.phase else {
                return;
            };
            let address_family = running.address_family;
            let Some(candidate) = &mut running.current_candidate else {
                return;
            };
            let CandidateMode::Endpoints { pending_probes, .. } = &mut candidate.mode else {
                return;
            };
            let Some(pos) = pending_probes.iter().position(|probe| probe.id == id) else {
                return;
            };
            (pending_probes.swap_remove(pos), address_family)
        };

        let mut destinations = completed_probe.destinations;
        sort_destinations(
            &mut destinations,
            &self.current.snapshot.config.address_selection_policy,
            |idx, _| sources.get(idx).copied().flatten(),
        );
        let destinations = apply_explicit_family_preference(destinations, address_family);
        let answer = LookupEndpointAnswer {
            scope: completed_probe.scope,
            families: completed_probe.families,
            outcome: EndpointOutcome::Addresses(destinations),
            valid_until: completed_probe.valid_until,
        };
        self.deliver_endpoint_answer(answer);
        self.advance_candidates(cache, tracker, rng, clocks);
    }

    fn dispatch_exchange_event(
        &mut self,
        id: ExchangeId,
        event: ExchangeEvent<'_>,
        clocks: StepClocks,
        cache: &mut DnsCache,
        tracker: &mut ServerTracker,
        rng: &mut (impl DnsRng + ?Sized),
    ) {
        if let MachinePhase::RunningServiceBinding(running) = &mut self.phase {
            let progress = running
                .current_task
                .as_mut()
                .filter(|task| task.active_id() == Some(id))
                .and_then(|task| {
                    let mut ctx = StepContext {
                        dns_config: &self.current.snapshot.config,
                        machine_config: &self.config,
                        deadline: self.deadline,
                        wall_now: clocks.wall,
                        allow_stale_fallback: true,
                        cache,
                        tracker,
                        rng,
                        next_exchange_id: &mut self.next_exchange_id,
                    };
                    task.handle_exchange_event(event, clocks.time, &mut ctx)
                });
            if let Some(progress) = progress
                && self.handle_service_binding_progress(progress)
            {
                self.advance_service_binding_candidates(cache, tracker, rng, clocks);
            }
            return;
        }
        let allow_stale_fallback = !self.mode.is_endpoints();
        let progress_and_slot = {
            let MachinePhase::Running(running) = &mut self.phase else {
                return;
            };
            let Some(candidate) = &mut running.current_candidate else {
                return;
            };
            let Some(slot) = candidate
                .tasks
                .iter()
                .position(|task| task.active_id() == Some(id))
            else {
                return;
            };

            let mut ctx = StepContext {
                dns_config: &self.current.snapshot.config,
                machine_config: &self.config,
                deadline: self.deadline,
                wall_now: clocks.wall,
                allow_stale_fallback,
                cache,
                tracker,
                rng,
                next_exchange_id: &mut self.next_exchange_id,
            };
            let progress =
                candidate.tasks[slot].handle_exchange_event(event, clocks.time, &mut ctx);
            progress.map(|p| (slot, p))
        };

        let Some((slot, progress)) = progress_and_slot else {
            return;
        };

        match progress {
            FamilyProgress::SendQuery {
                id,
                server,
                transport,
                packet,
                deadline,
            } => {
                self.actions.push_back(LookupAction::SendQuery {
                    id,
                    server,
                    transport,
                    packet,
                    deadline,
                });
            }
            FamilyProgress::Settled(settlement) => {
                self.record_settlement(slot, settlement);
                self.advance_candidates(cache, tracker, rng, clocks);
            }
            FamilyProgress::Fatal(err) => {
                self.abort_fatal(err);
            }
        }
    }

    /// Iteratively completes settled candidates and starts subsequent search
    /// candidates without recursion (safe for arbitrarily long search lists).
    fn advance_candidates(
        &mut self,
        cache: &mut DnsCache,
        tracker: &mut ServerTracker,
        rng: &mut (impl DnsRng + ?Sized),
        clocks: StepClocks,
    ) {
        let is_endpoints = self.mode.is_endpoints();

        loop {
            // 1. Check whether the active candidate has finished all family
            //    tasks and any in-flight kernel route probes.
            let should_finalize = {
                let MachinePhase::Running(running) = &self.phase else {
                    return;
                };
                match &running.current_candidate {
                    Some(candidate) => {
                        let probes_done = match &candidate.mode {
                            CandidateMode::Endpoints { pending_probes, .. } => {
                                pending_probes.is_empty()
                            }
                            CandidateMode::Ordinary { .. } => true,
                        };
                        probes_done && candidate.tasks.iter().all(FamilyTask::is_settled)
                    }
                    None => false,
                }
            };

            if should_finalize {
                if self.finalize_current_candidate() {
                    return;
                }
            } else {
                let has_active_candidate = matches!(
                    &self.phase,
                    MachinePhase::Running(running) if running.current_candidate.is_some()
                );
                if has_active_candidate {
                    return;
                }
            }

            // 2. Start the next search candidate (or exhaust DNS and try post-DNS fallback).
            let next_candidate = {
                let MachinePhase::Running(running) = &mut self.phase else {
                    return;
                };
                if running.candidate_index >= running.candidates.len() {
                    None
                } else {
                    let name = running.candidates[running.candidate_index].clone();
                    running.candidate_index += 1;
                    let tasks: Vec<FamilyTask> = running
                        .query_types
                        .iter()
                        .map(|&qtype| FamilyTask::new(name.clone(), qtype, running.port))
                        .collect();
                    let unambiguous = running.candidates.len() == 1;
                    let mode = if is_endpoints {
                        let candidate_scope = route_scope_for(&self.current.snapshot.config, &name);
                        let emission_mode = if self
                            .current
                            .snapshot
                            .config
                            .dnssec_validates_scope(&candidate_scope)
                            && tasks.len() > 1
                        {
                            EndpointEmissionMode::WaitAllFamilies
                        } else {
                            EndpointEmissionMode::Streaming
                        };
                        CandidateMode::Endpoints {
                            locked: unambiguous && !running.has_matching_files_fallback,
                            emission_mode,
                            buffered: Vec::new(),
                            pending_probes: Vec::new(),
                        }
                    } else {
                        CandidateMode::Ordinary {
                            addrs_by_slot: vec![None; tasks.len()],
                            failure: None,
                        }
                    };
                    let is_protected = self.current.snapshot.config.is_qname_route_protected(&name);
                    running.current_candidate = Some(CandidateState { name, tasks, mode });
                    let reset_protection = running.last_error.is_none();
                    Some((running.query_types.len(), reset_protection, is_protected))
                }
            };

            let Some((task_count, reset_protection, is_protected)) = next_candidate else {
                self.finish_dns_exhausted();
                return;
            };
            if reset_protection {
                self.active_candidate_protected = is_protected;
                self.candidate_epoch = self.candidate_epoch.saturating_add(1);
            } else if is_protected {
                self.active_candidate_protected = true;
                self.candidate_epoch = self.candidate_epoch.saturating_add(1);
            }

            // 3. Kick off all family tasks for this candidate concurrently.
            for slot in 0..task_count {
                let progress = {
                    let MachinePhase::Running(running) = &mut self.phase else {
                        return;
                    };
                    let Some(candidate) = &mut running.current_candidate else {
                        return;
                    };
                    let mut ctx = StepContext {
                        dns_config: &self.current.snapshot.config,
                        machine_config: &self.config,
                        deadline: self.deadline,
                        wall_now: clocks.wall,
                        allow_stale_fallback: !is_endpoints,
                        cache,
                        tracker,
                        rng,
                        next_exchange_id: &mut self.next_exchange_id,
                    };
                    candidate.tasks[slot].start_or_continue(&mut ctx, clocks.time)
                };

                match progress {
                    FamilyProgress::SendQuery {
                        id,
                        server,
                        transport,
                        packet,
                        deadline,
                    } => {
                        self.actions.push_back(LookupAction::SendQuery {
                            id,
                            server,
                            transport,
                            packet,
                            deadline,
                        });
                    }
                    FamilyProgress::Settled(settlement) => {
                        self.record_settlement(slot, settlement);
                    }
                    FamilyProgress::Fatal(err) => {
                        self.abort_fatal(err);
                        return;
                    }
                }
            }
        }
    }

    fn record_settlement(&mut self, slot: usize, settlement: FamilySettlement) {
        let should_probe_enabled =
            self.config.address_sorter.is_none() && self.current.snapshot.config.address_selection;
        let endpoint_answer_or_probe = {
            let MachinePhase::Running(running) = &mut self.phase else {
                return;
            };
            let Some(candidate) = &mut running.current_candidate else {
                return;
            };

            match &mut candidate.mode {
                CandidateMode::Ordinary {
                    addrs_by_slot,
                    failure,
                } => {
                    match settlement {
                        FamilySettlement::Addresses { addrs, .. } => {
                            if let Some(cell) = addrs_by_slot.get_mut(slot) {
                                *cell = Some(addrs);
                            }
                        }
                        FamilySettlement::NoData { .. }
                        | FamilySettlement::NxDomain { .. }
                        | FamilySettlement::UnverifiedNegative(_) => {}
                        FamilySettlement::Failed(err) => {
                            *failure = Some(err);
                        }
                    }
                    return;
                }
                CandidateMode::Endpoints { .. } => {
                    let qtype = candidate.tasks[slot].qtype();
                    let families = record_family(qtype);
                    let scope = EndpointScope {
                        fqdn: Some(candidate.name.to_fqdn()),
                        view: self.current.view.clone(),
                        families: running.scope_families,
                    };
                    match settlement {
                        FamilySettlement::Addresses { addrs, valid_until } => {
                            let mut deduped = Vec::with_capacity(addrs.len());
                            for addr in addrs {
                                push_unique_addr(&mut deduped, addr);
                            }
                            if deduped.len() > 1 && should_probe_enabled {
                                Err((scope, families, deduped, valid_until))
                            } else {
                                if let Some(sorter) = self.config.address_sorter.as_deref() {
                                    sorter.sort(&mut deduped);
                                }
                                let deduped = apply_explicit_family_preference(
                                    deduped,
                                    running.address_family,
                                );
                                Ok(LookupEndpointAnswer {
                                    scope,
                                    families,
                                    outcome: EndpointOutcome::Addresses(deduped),
                                    valid_until,
                                })
                            }
                        }
                        FamilySettlement::NoData { valid_until } => Ok(LookupEndpointAnswer {
                            scope,
                            families,
                            outcome: EndpointOutcome::NoData,
                            valid_until,
                        }),
                        FamilySettlement::NxDomain { valid_until } => Ok(LookupEndpointAnswer {
                            scope,
                            families,
                            outcome: EndpointOutcome::NxDomain,
                            valid_until,
                        }),
                        FamilySettlement::UnverifiedNegative(err)
                        | FamilySettlement::Failed(err) => Ok(LookupEndpointAnswer {
                            scope,
                            families,
                            outcome: EndpointOutcome::Failed(err),
                            valid_until: None,
                        }),
                    }
                }
            }
        };

        match endpoint_answer_or_probe {
            Ok(answer) => self.deliver_endpoint_answer(answer),
            Err((scope, families, destinations, valid_until)) => {
                let id = self.alloc_route_probe_id();
                if let MachinePhase::Running(running) = &mut self.phase
                    && let Some(candidate) = &mut running.current_candidate
                    && let CandidateMode::Endpoints { pending_probes, .. } = &mut candidate.mode
                {
                    pending_probes.push(PendingEndpointProbe {
                        id,
                        scope,
                        families,
                        destinations: destinations.clone(),
                        valid_until,
                    });
                }
                self.actions
                    .push_back(LookupAction::ProbeRoutes { id, destinations });
            }
        }
    }

    fn deliver_endpoint_answer(&mut self, answer: LookupEndpointAnswer) {
        let MachinePhase::Running(running) = &mut self.phase else {
            return;
        };
        let Some(candidate) = &mut running.current_candidate else {
            return;
        };
        let CandidateMode::Endpoints {
            locked,
            emission_mode,
            buffered,
            ..
        } = &mut candidate.mode
        else {
            return;
        };

        let is_positive =
            matches!(&answer.outcome, EndpointOutcome::Addresses(addrs) if !addrs.is_empty());
        if *emission_mode == EndpointEmissionMode::WaitAllFamilies {
            if is_positive {
                *locked = true;
            }
            buffered.push(answer);
        } else if *locked {
            running.any_answer_emitted = true;
            self.actions.push_back(LookupAction::EmitAnswer(answer));
        } else if is_positive {
            *locked = true;
            running.any_answer_emitted = true;
            self.actions.push_back(LookupAction::EmitAnswer(answer));
            for early in buffered.drain(..) {
                self.actions.push_back(LookupAction::EmitAnswer(early));
            }
        } else {
            buffered.push(answer);
        }
    }

    /// Finalizes a candidate whose family tasks have all settled.
    ///
    /// Returns `true` if the entire [`LookupMachine`] completed or transitioned
    /// into a terminal route-probe phase.
    fn finalize_current_candidate(&mut self) -> bool {
        let (candidate, address_family) = {
            let MachinePhase::Running(running) = &mut self.phase else {
                return true;
            };
            let Some(candidate) = running.current_candidate.take() else {
                return false;
            };
            (candidate, running.address_family)
        };

        match candidate.mode {
            CandidateMode::Ordinary {
                addrs_by_slot,
                failure,
            } => {
                let mut merged = Vec::new();
                for slot_addrs in addrs_by_slot.into_iter().flatten() {
                    for addr in slot_addrs {
                        push_unique_addr(&mut merged, addr);
                    }
                }
                let filtered = filter_allowed_family(merged, address_family);
                if !filtered.is_empty() {
                    if self.should_probe_routes(&filtered) {
                        let id = self.alloc_route_probe_id();
                        self.phase =
                            MachinePhase::ProbingRoutes(Box::new(PendingTerminalProbe::Ordinary {
                                id,
                                destinations: filtered.clone(),
                                address_family,
                            }));
                        self.actions.push_back(LookupAction::ProbeRoutes {
                            id,
                            destinations: filtered,
                        });
                        return true;
                    }
                    let final_addrs = finalize_addresses(
                        filtered,
                        address_family,
                        self.config.address_sorter.as_deref(),
                    );
                    if !final_addrs.is_empty() {
                        self.phase = MachinePhase::Completed;
                        self.actions
                            .push_back(LookupAction::Finish(LookupResult::Addresses(Ok(
                                final_addrs,
                            ))));
                        return true;
                    }
                }
                if let Some(err) = failure
                    && let MachinePhase::Running(running) = &mut self.phase
                {
                    running.last_error = Some(err);
                }
                false
            }
            CandidateMode::Endpoints {
                locked, buffered, ..
            } => {
                if locked {
                    for answer in buffered {
                        self.actions.push_back(LookupAction::EmitAnswer(answer));
                    }
                    self.phase = MachinePhase::Completed;
                    self.actions
                        .push_back(LookupAction::Finish(LookupResult::Endpoints(Ok(()))));
                    return true;
                }
                // Non-winning candidate: remember any hard failure for final
                // reporting if every candidate fails, and discard buffered
                // non-address outcomes so candidate failures never leak into a
                // subsequently selected scope.
                if let MachinePhase::Running(running) = &mut self.phase {
                    for answer in buffered {
                        if let EndpointOutcome::Failed(err) = answer.outcome {
                            running.last_error = Some(err);
                        }
                    }
                }
                false
            }
        }
    }

    fn finish_dns_exhausted(&mut self) {
        let (fallback_hit, last_error) = {
            let MachinePhase::Running(running) = &mut self.phase else {
                return;
            };
            let last_error = running.last_error.take();
            let dnssec_failed = last_error
                .as_ref()
                .and_then(|err| err.dns())
                .and_then(DnsError::dnssec_validation_kind)
                .is_some();
            let hit = if running.files_fallback_after_dns && !dnssec_failed {
                lookup_hosts_raw_candidates(
                    &self.current.snapshot.hosts,
                    &running.raw_name,
                    &running.candidates,
                    running.port,
                    running.query_families,
                )
                .map(|(matched_name, addrs)| {
                    (
                        matched_name.to_fqdn(),
                        running.scope_families,
                        running.query_families,
                        addrs,
                        running.address_family,
                    )
                })
            } else {
                None
            };
            (hit, last_error)
        };

        if let Some((fqdn, scope_families, query_families, addrs, address_family)) = fallback_hit {
            self.deliver_local_addresses(
                Some(fqdn),
                scope_families,
                query_families,
                addrs,
                address_family,
            );
            return;
        }

        let err = last_error.unwrap_or_else(|| {
            if self.mode.is_endpoints() {
                no_addresses_error("no endpoint search name resolved")
            } else {
                no_addresses_error("DNS lookup found no addresses for hostname")
            }
        });
        self.finish_err(err);
    }

    fn advance_service_binding_candidates(
        &mut self,
        cache: &mut DnsCache,
        tracker: &mut ServerTracker,
        rng: &mut (impl DnsRng + ?Sized),
        clocks: StepClocks,
    ) {
        while let MachinePhase::RunningServiceBinding(running) = &mut self.phase {
            let Some(qname) = running.candidates.pop_front() else {
                return;
            };
            self.active_candidate_protected = self
                .current
                .snapshot
                .config
                .is_qname_route_protected(&qname);
            self.candidate_epoch = self.candidate_epoch.saturating_add(1);
            let task = running
                .current_task
                .insert(ServiceBindingTask::new(qname, running.qtype));
            let mut ctx = StepContext {
                dns_config: &self.current.snapshot.config,
                machine_config: &self.config,
                deadline: self.deadline,
                wall_now: clocks.wall,
                allow_stale_fallback: true,
                cache,
                tracker,
                rng,
                next_exchange_id: &mut self.next_exchange_id,
            };
            let progress = task.start_or_continue(&mut ctx, clocks.time);
            if !self.handle_service_binding_progress(progress) {
                return;
            }
        }
    }

    /// Applies one [`ServiceBindingProgress`] step, returning `true` when the
    /// candidate settled with `NxDomain` and more search candidates remain.
    fn handle_service_binding_progress(&mut self, progress: ServiceBindingProgress) -> bool {
        match progress {
            ServiceBindingProgress::SendQuery {
                id,
                server,
                transport,
                packet,
                deadline,
            } => {
                self.actions.push_back(LookupAction::SendQuery {
                    id,
                    server,
                    transport,
                    packet,
                    deadline,
                });
                false
            }
            ServiceBindingProgress::Settled(settlement) => {
                !self.apply_service_binding_settlement(settlement)
            }
            ServiceBindingProgress::Fatal(err) => {
                self.abort_fatal(err);
                false
            }
        }
    }

    /// Applies one settled candidate outcome, returning `true` when the whole
    /// service-binding lookup finished.
    fn apply_service_binding_settlement(&mut self, settlement: ServiceBindingSettlement) -> bool {
        match settlement {
            ServiceBindingSettlement::Resolved(mut answer) => {
                // Fold any preceding NXDOMAIN search-candidate provenance so
                // an unsigned or short-TTL NXDOMAIN on candidate 0 cannot be
                // masked by a later candidate's AD=1 or longer TTL.
                if let MachinePhase::RunningServiceBinding(running) = &mut self.phase
                    && let Some(prior) = running.nxdomain_summary.take()
                {
                    fold_nxdomain_provenance(&mut answer, &prior);
                }
                self.phase = MachinePhase::Completed;
                self.actions
                    .push_back(LookupAction::Finish(LookupResult::ServiceBinding(Ok(
                        answer,
                    ))));
                true
            }
            ServiceBindingSettlement::NxDomain(mut answer) => {
                if let MachinePhase::RunningServiceBinding(running) = &mut self.phase {
                    running.current_task = None;
                    if let Some(prior) = running.nxdomain_summary.take() {
                        fold_nxdomain_provenance(&mut answer, &prior);
                    }
                    if !running.candidates.is_empty() {
                        running.nxdomain_summary = Some(answer);
                        return false;
                    }
                }
                self.phase = MachinePhase::Completed;
                self.actions
                    .push_back(LookupAction::Finish(LookupResult::ServiceBinding(Ok(
                        answer,
                    ))));
                true
            }
            ServiceBindingSettlement::Failed(err) => {
                // RFC 9460 §3.1: never fall through to lower-priority search
                // candidates after a hard DNS error (SERVFAIL, timeout,
                // transport error, or CNAME error) when the higher-priority
                // candidate's non-existence was never proven via NXDOMAIN.
                self.finish_err(err);
                true
            }
        }
    }
}

fn fold_nxdomain_provenance(
    answer: &mut LookupServiceBindingAnswer,
    prior: &LookupServiceBindingAnswer,
) {
    answer.authenticated_data &= prior.authenticated_data;
    answer.valid_until = match (answer.valid_until, prior.valid_until) {
        (Some(a), Some(b)) => Some(a.min(b)),
        _ => None,
    };
}

/// Enforces explicit cross-family caller preference (`PreferIpv4` /
/// `PreferIpv6`) on top of RFC 6724 destination sorting (RFC 6724 §1) without
/// stripping IPv4-mapped `AAAA` entries under `Ipv6Only` (which endpoint
/// discovery evidence projection distinguishes from explicit empty answers).
fn apply_explicit_family_preference(
    addrs: Vec<SocketAddr>,
    address_family: AddressFamily,
) -> Vec<SocketAddr> {
    match address_family {
        AddressFamily::PreferIpv4 | AddressFamily::PreferIpv6 => address_family.apply(addrs),
        AddressFamily::Any | AddressFamily::Ipv4Only | AddressFamily::Ipv6Only => addrs,
    }
}

/// Return `true` when an ordinary hostname lookup (`ResolveRequest`) will
/// initially target a cryptographically protected DNS route
/// (`DnssecPolicy::Validate`, `trust_ad`, DoT, DoH, or DoQ) per RFC 9460 §3.1.
///
/// Matches the exact route and search-list selection of [`LookupMachine`] so
/// unrelated split-DNS routes, IP literals, `.localhost.`, `.onion.`, and
/// `/etc/hosts` overrides do not falsely latch protected-DNS fail-closed
/// semantics on pre-query deadline expiry.
#[cfg(any(feature = "dns", test))]
pub(crate) fn is_resolve_pre_query_protected(
    request: &ResolveRequest,
    snapshot: &SystemConfigSnapshot,
    current_view: &EndpointView,
) -> bool {
    if parse_ip_literal(&request.host).is_some() {
        return false;
    }
    let lookup_order = normalize_lookup_order(&snapshot.config.options.lookup_order);
    if !lookup_order.contains(&LookupSource::Dns) {
        return false;
    }
    let Ok((families, _)) = plan_families(
        request.address_family,
        snapshot.config.options.no_aaaa,
        None,
        current_view,
    ) else {
        return false;
    };
    let Ok((raw_name, candidates)) =
        plan_candidates(&request.host, &snapshot.config, None, current_view)
    else {
        return false;
    };
    if is_onion(&raw_name) || is_localhost(&raw_name) {
        return false;
    }
    if lookup_order.first() == Some(&LookupSource::Files)
        && lookup_hosts_raw_candidates(
            &snapshot.hosts,
            &raw_name,
            &candidates,
            request.port,
            families,
        )
        .is_some()
    {
        return false;
    }
    candidates
        .first()
        .is_some_and(|first| snapshot.config.is_qname_route_protected(first))
}

/// Return `true` when an RFC 9460 SVCB/HTTPS service-binding lookup
/// (`ServiceBindingQuery`) will initially target a cryptographically protected
/// DNS route (`DnssecPolicy::Validate`, `trust_ad`, DoT, DoH, DoH3, or DoQ) per
/// RFC 9460 §3.1.
#[cfg(any(feature = "dns", test))]
pub(crate) fn is_service_binding_pre_query_protected(
    query: &ServiceBindingQuery,
    snapshot: &SystemConfigSnapshot,
    current_view: &EndpointView,
) -> bool {
    match plan_service_binding(
        &query.host,
        query.port,
        &query.scheme,
        snapshot,
        current_view,
    ) {
        ServiceBindingPlanInit::Immediate(_) => false,
        ServiceBindingPlanInit::Query { candidates, .. } => candidates
            .first()
            .is_some_and(|first| snapshot.config.is_qname_route_protected(first)),
    }
}

/// Return `true` when ordinary non-SVCB resolution of `origin_host` tries
/// `dns_target` as its first lookup candidate (i.e. DNS search-list expansion
/// does not prepend a different domain ahead of `dns_target`).
#[cfg(all(feature = "dns", feature = "rustls"))]
pub(crate) fn origin_resolves_directly(
    origin_host: &str,
    dns_target: &str,
    snapshot: &SystemConfigSnapshot,
    current_view: &EndpointView,
) -> bool {
    let Ok((_raw, candidates)) = plan_candidates(origin_host, &snapshot.config, None, current_view)
    else {
        return false;
    };
    let Ok(target_name) = Name::from_ascii(dns_target) else {
        return false;
    };
    candidates.first() == Some(&target_name)
}
