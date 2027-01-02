//! Pure synchronous, deterministic, zero-I/O DNS positive and negative cache.
//!
//! Strictly internal (`pub(crate)`), `#![forbid(unsafe_code)]`, and portable
//! across all targets including `wasm32-unknown-unknown`, `wasm32-wasip2`, and
//! `__internal-no-runtime`. All time-dependent operations accept an explicit
//! `now: MonoTime` and never invoke `Instant::now()` or spawn background tasks.

#![forbid(unsafe_code)]

mod lru;
#[cfg(test)]
mod tests;

use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
use std::sync::Arc;
use std::time::Duration;

use self::lru::BoundedLru;
use super::config::{DomainRoute, canonicalize_domain};
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
use super::dnssec::{ValidatedZoneKeys, VerifiedZoneUpdate, ZoneTrust, ZoneTrustSnapshot};
use super::mdns::{MAX_MDNS_CACHE_TTL_SECS, socket_addr_scope_id};
use super::wire::{DnsClass, MAX_TTL, Name, Record, RecordType, effective_ttl, negative_ttl};
use crate::core::time::MonoTime;
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
use crate::core::time::UnixTime;

/// Default maximum number of cached entries (`positive` + `negative`).
pub const DEFAULT_MAX_ENTRIES: usize = 1024;
/// Maximum number of cached DNSSEC zone trust entries (`ValidatedZoneKeys` and
/// proven `Insecure` delegations) retained across validations (`0` when
/// `max_entries == 0`).
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
pub const DEFAULT_MAX_ZONE_TRUST_ENTRIES: usize = 256;
/// Default minimum TTL applied to positive entries (`0s`, so RFC 1035/2181
/// `TTL == 0` records are not cached unless explicitly configured).
pub const DEFAULT_MIN_POSITIVE_TTL: Duration = Duration::ZERO;
/// Default maximum TTL applied to positive entries (24 hours).
pub const DEFAULT_MAX_POSITIVE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Default maximum TTL applied to negative entries (5 minutes).
pub const DEFAULT_MAX_NEGATIVE_TTL: Duration = Duration::from_secs(300);
/// Default RFC 8767 serve-stale grace window (`0s`, disabling stale retention).
pub const DEFAULT_STALE_GRACE: Duration = Duration::ZERO;
/// Upper bound on any DNS TTL permitted by RFC 2181 §8 (`2^31 - 1` seconds).
pub const MAX_DNS_TTL_DURATION: Duration = Duration::from_secs(MAX_TTL as u64);

/// Canonical scope isolating split-DNS domain routes and Multicast DNS from
/// global answers.
#[derive(Clone, Debug)]
pub enum CacheScope {
    /// Default global upstream resolution scope.
    Global,
    /// Split-DNS domain route scope carrying the canonical lowercase domain
    /// suffix (without a leading or trailing `.`).
    Route(Box<str>),
    /// Link-local Multicast DNS scope (RFC 6762).
    Mdns,
}

impl CacheScope {
    /// Constructs a canonical split-DNS route scope from a domain suffix.
    ///
    /// Returns `None` if `domain` is not a valid DNS domain name under
    /// RFC 1035 §2.3.4 and RFC 4343 §3.
    pub fn route(domain: &str) -> Option<Self> {
        canonicalize_domain(domain).map(|canonical| Self::Route(canonical.into_boxed_str()))
    }

    /// Constructs the cache scope corresponding to a [`DomainRoute`].
    pub fn from_route(route: &DomainRoute) -> Self {
        Self::route(&route.domain).unwrap_or_else(|| {
            Self::Route(
                normalize_scope_label(&route.domain)
                    .to_ascii_lowercase()
                    .into_boxed_str(),
            )
        })
    }

    /// Returns the split-DNS domain suffix when this scope is [`Self::Route`].
    pub fn as_route(&self) -> Option<&str> {
        match self {
            Self::Global | Self::Mdns => None,
            Self::Route(domain) => Some(domain),
        }
    }
}

fn normalize_scope_label(domain: &str) -> &str {
    domain.strip_suffix('.').unwrap_or(domain)
}

impl PartialEq for CacheScope {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Global, Self::Global) | (Self::Mdns, Self::Mdns) => true,
            (Self::Route(a), Self::Route(b)) => {
                normalize_scope_label(a).eq_ignore_ascii_case(normalize_scope_label(b))
            }
            _ => false,
        }
    }
}

impl Eq for CacheScope {}

impl Hash for CacheScope {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Self::Global => state.write_u8(0),
            Self::Route(domain) => {
                state.write_u8(1);
                for &byte in normalize_scope_label(domain).as_bytes() {
                    state.write_u8(byte.to_ascii_lowercase());
                }
                state.write_u8(0);
            }
            Self::Mdns => state.write_u8(2),
        }
    }
}

/// Canonical DNS cache key isolating `(name, record_type, scope)`.
///
/// Domain names compare and hash ASCII case-insensitively per RFC 4343 §3 via
/// [`Name`], while [`CacheScope`] prevents split-DNS answers from colliding
/// with global answers.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CacheKey {
    name: Name,
    rtype: RecordType,
    scope: CacheScope,
}

impl CacheKey {
    /// Creates a canonical cache key for `(name, rtype, scope)`.
    pub fn new(name: Name, rtype: RecordType, scope: CacheScope) -> Self {
        let canonical_name = if name
            .labels()
            .any(|label| label.iter().any(u8::is_ascii_uppercase))
        {
            name.to_lowercase()
        } else {
            name
        };
        Self {
            name: canonical_name,
            rtype,
            scope,
        }
    }

    /// Creates a cache key in [`CacheScope::Global`].
    pub fn global(name: Name, rtype: RecordType) -> Self {
        Self::new(name, rtype, CacheScope::Global)
    }

    /// Returns the canonical queried domain name.
    pub fn name(&self) -> &Name {
        &self.name
    }

    /// Returns the queried DNS record type.
    pub fn rtype(&self) -> RecordType {
        self.rtype
    }

    /// Returns the cache isolation scope.
    pub fn scope(&self) -> &CacheScope {
        &self.scope
    }
}

/// Policy controlling [`DnsCache`] capacity, TTL bounds, and stale retention.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsCacheConfig {
    /// Maximum number of entries stored (`0` disables caching completely).
    pub max_entries: usize,
    /// Minimum TTL applied to positive entries (default `Duration::ZERO`, so
    /// RFC 1035/2181 `TTL == 0` records are not cached unless explicitly
    /// configured).
    pub min_positive_ttl: Duration,
    /// Maximum TTL applied to positive entries (default 24 hours; always capped
    /// at [`MAX_TTL`] seconds per RFC 2181 §8).
    pub max_positive_ttl: Duration,
    /// Maximum TTL applied to negative entries (default 300 seconds; always
    /// capped at [`MAX_TTL`] seconds per RFC 2181 §8).
    pub max_negative_ttl: Duration,
    /// RFC 8767 serve-stale retention window past `valid_until` (default
    /// `Duration::ZERO`, disabling stale retention).
    pub stale_grace: Duration,
}

impl Default for DnsCacheConfig {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_ENTRIES,
            min_positive_ttl: DEFAULT_MIN_POSITIVE_TTL,
            max_positive_ttl: DEFAULT_MAX_POSITIVE_TTL,
            max_negative_ttl: DEFAULT_MAX_NEGATIVE_TTL,
            stale_grace: DEFAULT_STALE_GRACE,
        }
    }
}

impl DnsCacheConfig {
    /// Overrides the maximum entry count (`0` disables caching).
    pub const fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries;
        self
    }

    /// Overrides the minimum positive TTL.
    pub const fn with_min_positive_ttl(mut self, min_positive_ttl: Duration) -> Self {
        self.min_positive_ttl = min_positive_ttl;
        self
    }

    /// Overrides the maximum positive TTL, clamped to [`MAX_DNS_TTL_DURATION`].
    pub fn with_max_positive_ttl(mut self, max_positive_ttl: Duration) -> Self {
        self.max_positive_ttl = max_positive_ttl.min(MAX_DNS_TTL_DURATION);
        self
    }

    /// Overrides the maximum negative TTL, clamped to [`MAX_DNS_TTL_DURATION`].
    pub fn with_max_negative_ttl(mut self, max_negative_ttl: Duration) -> Self {
        self.max_negative_ttl = max_negative_ttl.min(MAX_DNS_TTL_DURATION);
        self
    }

    /// Overrides the RFC 8767 serve-stale grace window past `valid_until`.
    pub const fn with_stale_grace(mut self, stale_grace: Duration) -> Self {
        self.stale_grace = stale_grace;
        self
    }

    /// Computes the effective positive TTL for `scope` given a raw minimum
    /// RRset TTL in seconds.
    ///
    /// For [`CacheScope::Mdns`], enforces RFC 6762 §6.7's 10-second upper
    /// bound and never overrides `TTL == 0` goodbye records via
    /// `min_positive_ttl`.
    pub fn effective_positive_ttl(&self, scope: &CacheScope, min_ttl_secs: u32) -> Duration {
        let ttl = effective_ttl(min_ttl_secs);
        if *scope == CacheScope::Mdns {
            let clamped = ttl.min(MAX_MDNS_CACHE_TTL_SECS);
            Duration::from_secs(u64::from(clamped)).min(self.max_positive_ttl)
        } else {
            Duration::from_secs(u64::from(ttl))
                .max(self.min_positive_ttl)
                .min(self.max_positive_ttl)
        }
    }

    /// Computes the effective positive TTL for `scope` given a raw minimum
    /// RRset TTL in seconds and an optional hard upper bound `chain_min_ttl`
    /// (for example a DNSSEC RRSIG remaining lifetime per RFC 4035 §5.3.3).
    ///
    /// `min_positive_ttl` never extends a positive entry past `chain_min_ttl`.
    pub fn effective_positive_ttl_capped(
        &self,
        scope: &CacheScope,
        min_ttl_secs: u32,
        chain_min_ttl: Option<u32>,
    ) -> Duration {
        let mut clamped = effective_ttl(min_ttl_secs);
        if let Some(bound) = chain_min_ttl {
            clamped = clamped.min(effective_ttl(bound));
        }
        let mut effective = self.effective_positive_ttl(scope, clamped);
        if let Some(bound) = chain_min_ttl {
            effective = effective.min(Duration::from_secs(u64::from(effective_ttl(bound))));
        }
        effective
    }

    /// Computes the effective negative TTL for `scope` given a raw RFC 2308
    /// `SOA` negative TTL in seconds and an optional hard upper bound
    /// `chain_min_ttl` (such as a DNSSEC RRSIG remaining lifetime per
    /// RFC 4035 §5.3.3).
    pub fn effective_negative_ttl_capped(
        &self,
        scope: &CacheScope,
        neg_ttl_secs: u32,
        chain_min_ttl: Option<u32>,
    ) -> Duration {
        let mut ttl_secs = neg_ttl_secs;
        if let Some(bound) = chain_min_ttl {
            ttl_secs = ttl_secs.min(effective_ttl(bound));
        }
        if *scope == CacheScope::Mdns {
            ttl_secs = ttl_secs.min(MAX_MDNS_CACHE_TTL_SECS);
        }
        Duration::from_secs(u64::from(ttl_secs)).min(self.max_negative_ttl)
    }

    fn normalized(mut self) -> Self {
        self.max_positive_ttl = self.max_positive_ttl.min(MAX_DNS_TTL_DURATION);
        self.max_negative_ttl = self.max_negative_ttl.min(MAX_DNS_TTL_DURATION);
        self
    }
}

/// Upstream response provenance metadata stored alongside cached DNS answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheEntryMeta {
    /// Upstream name server that supplied the response.
    pub responder: SocketAddr,
    /// Whether negative answers from `responder` are trusted to short-circuit
    /// failover and withdraw discovered endpoints.
    pub trust_negative_responses: bool,
    /// Whether this entry is DNSSEC-authenticated: derived from local
    /// cryptographic verification when `DnssecPolicy::Validate` is active
    /// (ignoring any upstream `AD` bit), or from the upstream `AD` bit when
    /// `trust_ad` is enabled without local DNSSEC validation.
    pub authenticated_data: bool,
}

/// Input payload for caching a validated positive RRset in [`DnsCache`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PositiveEntryInput {
    /// Validated resource records to store under the key (must be non-empty).
    pub records: Vec<Record>,
    /// Optional additional TTL cap in seconds (for example the minimum TTL
    /// across preceding CNAME hops in a resolution chain).
    pub chain_min_ttl: Option<u32>,
    /// Upstream response provenance metadata.
    pub meta: CacheEntryMeta,
}

/// Input payload for caching a negative DNS answer (`NXDOMAIN` or `NODATA`) in
/// [`DnsCache`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NegativeEntryInput<'a> {
    /// Negative answer classification (`NXDOMAIN` or `NODATA`).
    pub kind: NegativeKind,
    /// Terminal domain name to which the negative answer applies (the final
    /// CNAME target when CNAMEs were followed, otherwise the queried name).
    pub target_name: &'a Name,
    /// Authority-section SOA record backing negative TTL validation
    /// (RFC 2308 §§3, 5). When `None`, the answer is not cached and any stale
    /// prior entry for the key is removed.
    pub soa_record: Option<&'a Record>,
    /// Optional additional TTL cap in seconds (for example the minimum TTL
    /// across preceding CNAME hops in a resolution chain).
    pub chain_min_ttl: Option<u32>,
    /// Upstream response provenance metadata.
    pub meta: CacheEntryMeta,
}

/// All cached RR types tracked across CNAME / `NXDOMAIN` exclusivity checks.
const ALL_CACHED_RECORD_TYPES: [RecordType; 5] = [
    RecordType::A,
    RecordType::Aaaa,
    RecordType::Cname,
    RecordType::Svcb,
    RecordType::Https,
];

/// Non-`CNAME` cached RR types mutually exclusive with `CNAME` (RFC 1034 §3.6.2).
const NON_CNAME_RECORD_TYPES: [RecordType; 4] = [
    RecordType::A,
    RecordType::Aaaa,
    RecordType::Svcb,
    RecordType::Https,
];

const fn is_standard_cached_type(rtype: RecordType) -> bool {
    matches!(
        rtype,
        RecordType::A | RecordType::Aaaa | RecordType::Cname | RecordType::Svcb | RecordType::Https
    )
}

#[derive(Clone, Copy)]
enum OwnerScanScope {
    CnameOnly,
    AllNonCname,
    AllTypes,
}

fn is_fresh_trusted_nxdomain(entry: &CacheEntry, now: MonoTime) -> bool {
    matches!(
        entry,
        CacheEntry::Negative(neg)
            if neg.kind == NegativeKind::NxDomain
                && neg.trust_negative_responses
                && neg.is_fresh(now)
    )
}

fn cross_type_answer_conflict(
    target_rtype: RecordType,
    other_rtype: RecordType,
    existing: &CacheEntry,
    now: MonoTime,
    stale_grace: Duration,
    window: ConflictWindow,
) -> bool {
    if !existing.is_answer_rank() {
        return false;
    }

    // Cross-type trusted fresh NXDOMAIN applies to all record types at
    // `(name, scope)` (RFC 2308 §2.1).
    if is_fresh_trusted_nxdomain(existing, now) {
        return true;
    }

    // CNAME vs non-CNAME exclusivity (RFC 1034 §3.6.2, RFC 8767 §7).
    if target_rtype == RecordType::Cname {
        match existing {
            CacheEntry::Positive(_) => window.matches(existing, now, stale_grace),
            CacheEntry::Negative(neg) => neg.trust_negative_responses && neg.is_fresh(now),
        }
    } else if other_rtype == RecordType::Cname && matches!(existing, CacheEntry::Positive(_)) {
        window.matches(existing, now, stale_grace)
    } else {
        false
    }
}

/// RFC 2181 §5.4.1 trustworthiness rank of a cached positive DNS RRset.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum CacheRank {
    /// Derived from a DNS Answer section (highest trust; eligible for direct
    /// queries and always supersedes [`Self::Additional`]).
    #[default]
    Answer,
    /// Derived opportunistically from a DNS Additional section for a specific
    /// initiating query name (`referred_by`, canonical ASCII lowercase).
    ///
    /// Lower trust per RFC 2181 §5.4.1 / RFC 9460 §4.3: never overwrites or
    /// evicts retained Answer-rank or negative entries, never returned by
    /// [`DnsCache::lookup`], [`DnsCache::lookup_stale`], or [`DnsCache::peek`],
    /// and isolated to lookups originating from the same `referred_by` name.
    Additional {
        /// Canonical lowercase QNAME that initiated the lookup whose response
        /// carried this Additional-section record.
        referred_by: Name,
    },
}

/// Outcome of attempting to insert a positive or negative entry into
/// [`DnsCache`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheInsertOutcome {
    /// Entry was stored in the cache until `valid_until`.
    Cached {
        /// Exclusive monotonic expiration timestamp (`now < valid_until`).
        valid_until: MonoTime,
    },
    /// Caching is disabled (`max_entries == 0`).
    Disabled,
    /// Positive insert was rejected because the RRset was empty; callers must
    /// use [`DnsCache::insert_negative`] for negative answers.
    RejectedEmptyRrset,
    /// Additional-section insert was skipped because a retained higher-rank
    /// (`Answer` or `Negative`) entry already exists for the key (RFC 2181
    /// §5.4.1).
    RejectedLowerRank,
    /// Additional-section insert was skipped because the cache is at capacity
    /// with retained Answer-rank entries, which lower-rank Additional records
    /// may not evict.
    NotCachedCapacityFull,
    /// Computed effective TTL was zero, so the entry was not cached and any
    /// prior entry for the key was removed.
    NotCachedZeroTtl,
    /// Negative insert lacked a valid enclosing `IN`-class SOA record, so the
    /// entry was not cached and any prior entry for the key was removed.
    NotCachedInvalidSoa,
    /// Adding the computed TTL to `now` overflowed [`MonoTime`], so the entry
    /// was not cached and any prior entry for the key was removed.
    NotCachedClockOverflow,
}

impl CacheInsertOutcome {
    /// Returns `true` if the entry was inserted into the cache.
    pub const fn is_cached(self) -> bool {
        matches!(self, Self::Cached { .. })
    }

    /// Returns the exclusive expiration timestamp when the entry was cached.
    pub const fn valid_until(self) -> Option<MonoTime> {
        match self {
            Self::Cached { valid_until } => Some(valid_until),
            Self::Disabled
            | Self::RejectedEmptyRrset
            | Self::RejectedLowerRank
            | Self::NotCachedCapacityFull
            | Self::NotCachedZeroTtl
            | Self::NotCachedInvalidSoa
            | Self::NotCachedClockOverflow => None,
        }
    }
}

/// Classification of a cached negative DNS answer (RFC 2308 §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NegativeKind {
    /// Domain name does not exist (`RCODE=NXDOMAIN`, RFC 2308 §2.1).
    NxDomain,
    /// Domain name exists but has no records of the queried type
    /// (`RCODE=NOERROR` with no matching answer RRset, RFC 2308 §2.2).
    NoData,
}

/// Cached positive DNS RRset entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedPositive {
    /// Validated resource records normalized to a uniform clamped RRset TTL
    /// (RFC 2181 §5.2).
    pub records: Vec<Record>,
    /// Upstream name server that supplied this answer.
    pub responder: SocketAddr,
    /// Effective IPv6 interface `scope_id` for link-local `fe80::` answers
    /// returned over Multicast DNS (`0` when unscoped or non-mDNS).
    pub responder_scope_id: u32,
    /// Whether negative answers from `responder` are trusted.
    pub trust_negative_responses: bool,
    /// Whether this entry is DNSSEC-authenticated: derived from local
    /// cryptographic verification when `DnssecPolicy::Validate` is active
    /// (ignoring any upstream `AD` bit), or from the upstream `AD` bit when
    /// `trust_ad` is enabled without local DNSSEC validation.
    pub authenticated_data: bool,
    /// RFC 2181 §5.4.1 trustworthiness rank (`Answer` vs `Additional`).
    pub rank: CacheRank,
    /// Monotonic timestamp when this entry was cached.
    pub inserted_at: MonoTime,
    /// Exclusive monotonic expiration timestamp (fresh strictly while
    /// `now < valid_until`).
    pub valid_until: MonoTime,
}

impl CachedPositive {
    /// Returns `true` while `now` is strictly before [`Self::valid_until`].
    pub fn is_fresh(&self, now: MonoTime) -> bool {
        now < self.valid_until
    }

    /// Returns the remaining fresh lifetime at `now` (`Duration::ZERO` once
    /// expired).
    pub fn remaining_ttl(&self, now: MonoTime) -> Duration {
        self.valid_until.saturating_duration_since(now)
    }
}

/// Cached negative DNS entry (`NXDOMAIN` or `NODATA`, RFC 2308).
///
/// Negative entries are keyed per `(Name, RecordType, CacheScope)` rather than
/// collapsing `NXDOMAIN` across all record types so that exact `NXDOMAIN` /
/// `NODATA` and CNAME-chain discovery semantics remain preserved per query
/// type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedNegative {
    /// Whether the cached negative outcome is `NXDOMAIN` or `NODATA`.
    pub kind: NegativeKind,
    /// Owner name of the validated enclosing `IN`-class SOA record.
    pub soa_owner: Name,
    /// Upstream name server that supplied this negative response.
    pub responder: SocketAddr,
    /// Whether negative answers from `responder` are trusted (preserved so
    /// downstream lookup logic never promotes an untrusted negative response to
    /// trusted endpoint withdrawal).
    pub trust_negative_responses: bool,
    /// Whether this entry is DNSSEC-authenticated: derived from local
    /// cryptographic verification when `DnssecPolicy::Validate` is active
    /// (ignoring any upstream `AD` bit), or from the upstream `AD` bit when
    /// `trust_ad` is enabled without local DNSSEC validation.
    pub authenticated_data: bool,
    /// Monotonic timestamp when this entry was cached.
    pub inserted_at: MonoTime,
    /// Exclusive monotonic expiration timestamp (fresh strictly while
    /// `now < valid_until`).
    pub valid_until: MonoTime,
}

impl CachedNegative {
    /// Returns `true` while `now` is strictly before [`Self::valid_until`].
    pub fn is_fresh(&self, now: MonoTime) -> bool {
        now < self.valid_until
    }

    /// Returns the remaining fresh lifetime at `now` (`Duration::ZERO` once
    /// expired).
    pub fn remaining_ttl(&self, now: MonoTime) -> Duration {
        self.valid_until.saturating_duration_since(now)
    }
}

/// Positive or negative entry stored in [`DnsCache`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CacheEntry {
    /// Positive RRset answer.
    Positive(CachedPositive),
    /// Negative (`NXDOMAIN` or `NODATA`) answer.
    Negative(CachedNegative),
}

impl CacheEntry {
    /// Returns `true` while `now` is strictly before `valid_until`.
    pub fn is_fresh(&self, now: MonoTime) -> bool {
        now < self.valid_until()
    }

    /// Returns `true` when `now` lies within the half-open serve-stale window
    /// `[valid_until, valid_until + stale_grace)`.
    pub fn is_within_stale_grace(&self, now: MonoTime, stale_grace: Duration) -> bool {
        let valid_until = self.valid_until();
        now >= valid_until && now.saturating_duration_since(valid_until) < stale_grace
    }

    /// Returns `true` if this entry should still be retained in cache at `now`
    /// (fresh, or an Answer-rank / negative entry within `stale_grace`).
    ///
    /// Expired [`CacheRank::Additional`] entries are never eligible for
    /// RFC 8767 serve-stale and are evicted immediately upon expiry.
    pub fn is_retained(&self, now: MonoTime, stale_grace: Duration) -> bool {
        self.is_fresh(now)
            || (self.is_answer_rank() && self.is_within_stale_grace(now, stale_grace))
    }

    /// Returns `true` when this entry is an Answer-rank positive RRset or a
    /// negative Answer/Authority entry (excluding lower-rank Additional data).
    fn is_answer_rank(&self) -> bool {
        match self {
            Self::Positive(entry) => matches!(entry.rank, CacheRank::Answer),
            Self::Negative(_) => true,
        }
    }

    /// Returns `true` when this entry is visible to a lookup initiated for
    /// canonical lowercase `origin`: always `true` for Answer-rank and Negative
    /// entries, and `true` for [`CacheRank::Additional`] only when
    /// `referred_by == origin` (preventing cross-domain Additional poisoning).
    fn is_visible_to_origin(&self, origin: &Name) -> bool {
        match self {
            Self::Positive(entry) => match &entry.rank {
                CacheRank::Answer => true,
                CacheRank::Additional { referred_by } => referred_by == origin,
            },
            Self::Negative(_) => true,
        }
    }

    /// Returns the monotonic timestamp when this entry was cached.
    pub fn inserted_at(&self) -> MonoTime {
        match self {
            Self::Positive(entry) => entry.inserted_at,
            Self::Negative(entry) => entry.inserted_at,
        }
    }

    /// Returns the exclusive monotonic expiration timestamp (`now < valid_until`).
    pub fn valid_until(&self) -> MonoTime {
        match self {
            Self::Positive(entry) => entry.valid_until,
            Self::Negative(entry) => entry.valid_until,
        }
    }

    /// Returns the remaining fresh lifetime at `now` (`Duration::ZERO` once
    /// expired).
    pub fn remaining_ttl(&self, now: MonoTime) -> Duration {
        self.valid_until().saturating_duration_since(now)
    }

    /// Returns the upstream responder address that produced this entry.
    pub fn responder(&self) -> SocketAddr {
        match self {
            Self::Positive(entry) => entry.responder,
            Self::Negative(entry) => entry.responder,
        }
    }

    /// Returns whether the upstream responder's negative answers are trusted.
    pub fn trust_negative_responses(&self) -> bool {
        match self {
            Self::Positive(entry) => entry.trust_negative_responses,
            Self::Negative(entry) => entry.trust_negative_responses,
        }
    }

    /// Returns whether the upstream response carried the DNSSEC `AD` flag.
    pub fn authenticated_data(&self) -> bool {
        match self {
            Self::Positive(entry) => entry.authenticated_data,
            Self::Negative(entry) => entry.authenticated_data,
        }
    }
}

/// Selects the authoritative `IN`-class SOA record from `authorities` whose
/// owner encloses `target_name` with the smallest RFC 2308 negative TTL.
pub fn select_negative_soa<'a>(
    authorities: &'a [Record],
    target_name: &Name,
) -> Option<&'a Record> {
    authorities
        .iter()
        .filter(|record| record.class == DnsClass::In)
        .filter_map(|record| negative_ttl(record, target_name).map(|ttl| (ttl, record)))
        .min_by_key(|(ttl, _)| *ttl)
        .map(|(_, record)| record)
}

/// Cache key isolating learned DNSSEC zone trust entries by
/// `(scope, class, canonical_lowercase_zone)`.
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ZoneTrustCacheKey {
    scope: CacheScope,
    class: u16,
    zone: Name,
}

/// Cached DNSSEC zone trust entry stored in [`DnsCache`] on the monotonic
/// timeline so remaining TTL and signature lifetimes decrement accurately
/// across validations without ambient wall-clock reads.
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
#[derive(Clone, Debug, PartialEq, Eq)]
struct CachedZoneTrust {
    class: DnsClass,
    trust: ZoneTrust,
    inserted_at: MonoTime,
    verified_wall_at: UnixTime,
    valid_until: MonoTime,
}

/// Pure synchronous, deterministic, bounded LRU DNS cache supporting RFC 2181
/// positive RRsets, RFC 2308 negative caching, split-DNS scope isolation,
/// topology-generation invalidation, and RFC 8767 serve-stale fallback.
#[derive(Clone, Debug)]
pub struct DnsCache {
    config: DnsCacheConfig,
    generation: u64,
    lru: BoundedLru<CacheKey, CacheEntry>,
    /// Bounded LRU of verified DNSSEC zone keys and proven unsigned
    /// delegations, isolated per [`CacheScope`] and cleared on topology
    /// generation changes.
    #[cfg(any(
        feature = "dnssec",
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    zone_trust: BoundedLru<ZoneTrustCacheKey, CachedZoneTrust>,
    /// Exact count of currently stored [`CacheRank::Additional`] entries,
    /// enabling O(1) capacity checks and Answer-before-Additional eviction
    /// priority without scanning the LRU when no Additional entries exist.
    additional_entries: usize,
    /// Exact count of currently stored entries whose `rtype` is outside
    /// [`ALL_CACHED_RECORD_TYPES`] (such as `TXT`, `SRV`, or `MX`), allowing
    /// O(1) owner/CNAME invalidation in the common case while remaining exact
    /// when arbitrary record types are present.
    non_standard_entries: usize,
    /// Last monotonic timestamp at which [`Self::purge_expired`] completed a
    /// full sweep, turning repeated purges at the same timestamp into O(1).
    last_purge_at: Option<MonoTime>,
}

/// Freshness window used by [`DnsCache::check_answer_rank_conflict`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConflictWindow {
    /// Reject conflicts against fresh (`now < valid_until`) Answer-rank entries
    /// only (used when evaluating whether an incoming Additional RR can be
    /// accepted for the current transaction).
    FreshOnly,
    /// Reject conflicts against retained (fresh or stale-grace) Answer-rank and
    /// negative entries (used when deciding whether an Additional RR may write
    /// into a cache slot).
    RetainedSlots,
}

impl ConflictWindow {
    fn matches(self, existing: &CacheEntry, now: MonoTime, stale_grace: Duration) -> bool {
        match self {
            Self::RetainedSlots => existing.is_retained(now, stale_grace),
            Self::FreshOnly => existing.is_fresh(now),
        }
    }
}

impl Default for DnsCache {
    fn default() -> Self {
        Self::new(DnsCacheConfig::default())
    }
}

impl DnsCache {
    /// Creates an empty cache with the given `config` at topology generation
    /// `0`.
    pub fn new(config: DnsCacheConfig) -> Self {
        Self::with_generation(config, 0)
    }

    /// Creates an empty cache with the given `config` and initial topology
    /// `generation`.
    pub fn with_generation(config: DnsCacheConfig, generation: u64) -> Self {
        let normalized = config.normalized();
        Self {
            config: normalized,
            generation,
            lru: BoundedLru::new(normalized.max_entries),
            #[cfg(any(
                feature = "dnssec",
                feature = "__fuzz",
                all(test, not(target_arch = "wasm32"))
            ))]
            zone_trust: BoundedLru::new(if normalized.max_entries == 0 {
                0
            } else {
                DEFAULT_MAX_ZONE_TRUST_ENTRIES
            }),
            additional_entries: 0,
            non_standard_entries: 0,
            last_purge_at: None,
        }
    }

    /// Returns the normalized cache policy configuration.
    pub const fn config(&self) -> DnsCacheConfig {
        self.config
    }

    /// Returns the active topology generation tracked by this cache.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Synchronizes the cache to `generation`, clearing all entries whenever
    /// `generation` differs from the currently tracked generation (for example
    /// on VPN or network topology changes aligned with
    /// `CurrentSystemConfig::generation`).
    ///
    /// Returns `true` if the generation changed and the cache was cleared.
    pub fn sync_generation(&mut self, generation: u64) -> bool {
        if self.generation == generation {
            return false;
        }
        self.clear();
        self.generation = generation;
        true
    }

    /// Returns the current number of stored entries (including entries retained
    /// inside an active `stale_grace` window).
    pub fn len(&self) -> usize {
        self.lru.len()
    }

    /// Returns `true` if no entries are currently stored.
    pub fn is_empty(&self) -> bool {
        self.lru.is_empty()
    }

    /// Returns the number of currently stored [`CacheRank::Additional`] entries.
    #[cfg(test)]
    pub const fn additional_len(&self) -> usize {
        self.additional_entries
    }

    /// Removes all entries while preserving `config` and `generation`.
    pub fn clear(&mut self) {
        self.lru.clear();
        #[cfg(any(
            feature = "dnssec",
            feature = "__fuzz",
            all(test, not(target_arch = "wasm32"))
        ))]
        self.zone_trust.clear();
        self.additional_entries = 0;
        self.non_standard_entries = 0;
        self.last_purge_at = None;
    }

    /// Returns the number of cached DNSSEC zone trust entries.
    #[cfg(any(feature = "__fuzz", all(test, not(target_arch = "wasm32"))))]
    pub fn zone_trust_len(&self) -> usize {
        self.zone_trust.len()
    }

    /// Commit newly verified DNSSEC zone trust updates learned during a
    /// validation session under `scope` at monotonic timestamp `now`.
    ///
    /// Entries with zero remaining lifetime or under [`CacheScope::Mdns`] are
    /// never cached (evicting any prior entry for that key), and caching is
    /// skipped completely when `max_entries == 0`.
    #[cfg(any(
        feature = "dnssec",
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    pub fn insert_zone_trust(
        &mut self,
        scope: &CacheScope,
        updates: &[VerifiedZoneUpdate],
        now: MonoTime,
        wall_now: UnixTime,
    ) {
        if self.config.max_entries == 0 || *scope == CacheScope::Mdns {
            return;
        }
        for update in updates {
            let key = ZoneTrustCacheKey {
                scope: scope.clone(),
                class: update.class.to_u16(),
                zone: update.zone.to_lowercase(),
            };
            let (raw_secs, max_ttl) = match &update.trust {
                ZoneTrust::Secure(keys) => (
                    keys.ttl.min(keys.sig_remaining_secs),
                    self.config.max_positive_ttl,
                ),
                // RFC 2308 §5 / RFC 4035 §5.2: provably insecure delegations
                // rely on negative DS proofs and must respect `max_negative_ttl`
                // so newly signed domains are not pinned `Insecure` for 24h.
                ZoneTrust::Insecure { ttl, .. } => (*ttl, self.config.max_negative_ttl),
            };
            if raw_secs == 0 {
                let _ = self.zone_trust.remove(&key);
                continue;
            }
            let effective_dur = Duration::from_secs(u64::from(raw_secs)).min(max_ttl);
            let effective_secs = u32::try_from(effective_dur.as_secs()).unwrap_or(MAX_TTL);
            if effective_secs == 0 {
                let _ = self.zone_trust.remove(&key);
                continue;
            }
            let Some(valid_until) = now.checked_add(Duration::from_secs(u64::from(effective_secs)))
            else {
                let _ = self.zone_trust.remove(&key);
                continue;
            };
            // Clamp cached RRset TTL to `effective_secs` while preserving the
            // real cryptographic `sig_remaining_secs` (RFC 4035 §§5.3.1, 5.3.3)
            // so normal cache-TTL expiry never triggers spurious
            // `SignatureTimeInvalid` mid-validation while a sub-query is in flight.
            let clamped_trust = match &update.trust {
                ZoneTrust::Secure(keys) => ZoneTrust::Secure(ValidatedZoneKeys {
                    keys: Arc::clone(&keys.keys),
                    ttl: keys.ttl.min(effective_secs),
                    sig_remaining_secs: keys.sig_remaining_secs,
                }),
                ZoneTrust::Insecure { reason, ttl } => ZoneTrust::Insecure {
                    reason: *reason,
                    ttl: (*ttl).min(effective_secs),
                },
            };
            self.zone_trust.insert(
                key,
                CachedZoneTrust {
                    class: update.class,
                    trust: clamped_trust,
                    inserted_at: now,
                    verified_wall_at: wall_now,
                    valid_until,
                },
            );
        }
    }

    /// Build a point-in-time [`ZoneTrustSnapshot`] for `scope` at monotonic
    /// timestamp `now` and wall-clock timestamp `wall_now`, evicting expired
    /// entries (including entries expired across OS suspend / forward NTP jumps
    /// or invalidated by backward wall-clock steps), promoting `qname`'s
    /// ancestor chain up to `"."` to MRU, and decrementing elapsed seconds
    /// from each entry's remaining TTL and signature lifetime.
    #[cfg(any(
        feature = "dnssec",
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    pub fn zone_trust_snapshot(
        &mut self,
        scope: &CacheScope,
        qname: &Name,
        qclass: DnsClass,
        now: MonoTime,
        wall_now: UnixTime,
    ) -> ZoneTrustSnapshot {
        if self.config.max_entries == 0 || *scope == CacheScope::Mdns || self.zone_trust.is_empty()
        {
            return ZoneTrustSnapshot::empty();
        }
        self.zone_trust.retain(|_, entry| {
            if now >= entry.valid_until || wall_now < entry.verified_wall_at {
                return false;
            }
            let wall_elapsed = wall_elapsed_secs(wall_now, entry.verified_wall_at);
            let max_wall_secs = match &entry.trust {
                ZoneTrust::Secure(keys) => u64::from(keys.ttl.min(keys.sig_remaining_secs)),
                ZoneTrust::Insecure { ttl, .. } => u64::from(*ttl),
            };
            wall_elapsed < max_wall_secs
        });
        if self.zone_trust.is_empty() {
            return ZoneTrustSnapshot::empty();
        }
        // Touch ancestor zones from `qname` up to `"."` so root and hot TLD
        // trust entries stay near MRU instead of sitting at the LRU tail.
        let qclass_code = qclass.to_u16();
        let mut key = ZoneTrustCacheKey {
            scope: scope.clone(),
            class: qclass_code,
            zone: qname.to_lowercase(),
        };
        loop {
            if let Some(idx) = self.zone_trust.index_of(&key) {
                self.zone_trust.promote(idx);
            }
            match key.zone.parent() {
                Some(parent) => key.zone = parent,
                None => break,
            }
        }
        let mut snapshot = ZoneTrustSnapshot::empty();
        self.zone_trust.for_each(|key, entry| {
            if &key.scope != scope || key.class != qclass_code {
                return;
            }
            let mono_elapsed = now.saturating_duration_since(entry.inserted_at).as_secs();
            let wall_elapsed = wall_elapsed_secs(wall_now, entry.verified_wall_at);
            let elapsed_secs = u32::try_from(mono_elapsed.max(wall_elapsed)).unwrap_or(u32::MAX);
            let adjusted = match &entry.trust {
                ZoneTrust::Secure(keys) => {
                    let ttl = keys.ttl.saturating_sub(elapsed_secs);
                    let sig_remaining_secs = keys.sig_remaining_secs.saturating_sub(elapsed_secs);
                    if ttl == 0 || sig_remaining_secs == 0 {
                        return;
                    }
                    ZoneTrust::Secure(ValidatedZoneKeys {
                        keys: Arc::clone(&keys.keys),
                        ttl,
                        sig_remaining_secs,
                    })
                }
                ZoneTrust::Insecure { reason, ttl } => {
                    let remaining = ttl.saturating_sub(elapsed_secs);
                    if remaining == 0 {
                        return;
                    }
                    ZoneTrust::Insecure {
                        reason: *reason,
                        ttl: remaining,
                    }
                }
            };
            snapshot.insert_lowercase(key.zone.clone(), entry.class, adjusted);
        });
        snapshot
    }

    fn store_entry(&mut self, key: CacheKey, entry: CacheEntry) {
        if self
            .last_purge_at
            .is_some_and(|last| entry.valid_until() <= last)
        {
            self.last_purge_at = None;
        }
        let existed = if let Some(idx) = self.lru.index_of(&key) {
            if let Some(existing) = self.lru.get_by_index(idx)
                && !existing.is_answer_rank()
            {
                self.additional_entries = self.additional_entries.saturating_sub(1);
            }
            true
        } else {
            if self.lru.len() >= self.config.max_entries {
                // RFC 2181 §5.4.1 priority order: when at capacity, always evict a
                // lower-rank Additional entry before ever evicting an Answer-rank
                // or negative entry.
                if !self.remove_oldest_additional()
                    && let Some((evicted_key, evicted_entry)) = self.lru.pop_lru()
                {
                    self.account_removed(&evicted_key, &evicted_entry);
                }
            }
            false
        };
        let is_answer = entry.is_answer_rank();
        let is_non_standard = !is_standard_cached_type(key.rtype());
        if self.lru.insert(key, entry) {
            if !is_answer {
                self.additional_entries += 1;
            }
            if !existed && is_non_standard {
                self.non_standard_entries += 1;
            }
        }
    }

    fn account_removed(&mut self, key: &CacheKey, entry: &CacheEntry) {
        if !entry.is_answer_rank() {
            self.additional_entries = self.additional_entries.saturating_sub(1);
        }
        if !is_standard_cached_type(key.rtype()) {
            self.non_standard_entries = self.non_standard_entries.saturating_sub(1);
        }
    }

    fn remove_key(&mut self, key: &CacheKey) -> Option<CacheEntry> {
        let removed = self.lru.remove(key);
        if let Some(ref entry) = removed {
            self.account_removed(key, entry);
        }
        removed
    }

    fn remove_index(&mut self, idx: usize) -> Option<(CacheKey, CacheEntry)> {
        let removed = self.lru.remove_by_index(idx);
        if let Some((ref key, ref entry)) = removed {
            self.account_removed(key, entry);
        }
        removed
    }

    fn remove_oldest_additional(&mut self) -> bool {
        if self.additional_entries == 0 {
            return false;
        }
        let Some((key, entry)) = self
            .lru
            .remove_lru_matching(|_, entry| !entry.is_answer_rank())
        else {
            return false;
        };
        self.account_removed(&key, &entry);
        true
    }

    fn retain_entries(&mut self, mut keep: impl FnMut(&CacheKey, &CacheEntry) -> bool) -> usize {
        let mut removed_additional = 0usize;
        let mut removed_non_standard = 0usize;
        let removed = self.lru.retain(|key, entry| {
            let retain = keep(key, entry);
            if !retain {
                if !entry.is_answer_rank() {
                    removed_additional += 1;
                }
                if !is_standard_cached_type(key.rtype()) {
                    removed_non_standard += 1;
                }
            }
            retain
        });
        self.additional_entries = self.additional_entries.saturating_sub(removed_additional);
        self.non_standard_entries = self
            .non_standard_entries
            .saturating_sub(removed_non_standard);
        removed
    }

    fn invalidate_matching_for_owner(
        &mut self,
        name: &Name,
        scope: &CacheScope,
        scan: OwnerScanScope,
        mut matches_entry: impl FnMut(&CacheEntry) -> bool,
    ) {
        if self.non_standard_entries > 0 {
            match scan {
                OwnerScanScope::AllTypes => {
                    self.retain_entries(|key, entry| {
                        !(key.name() == name && key.scope() == scope && matches_entry(entry))
                    });
                    return;
                }
                OwnerScanScope::AllNonCname => {
                    self.retain_entries(|key, entry| {
                        !(key.name() == name
                            && key.scope() == scope
                            && key.rtype() != RecordType::Cname
                            && matches_entry(entry))
                    });
                    return;
                }
                OwnerScanScope::CnameOnly => {}
            }
        }
        let types: &[RecordType] = match scan {
            OwnerScanScope::CnameOnly => &[RecordType::Cname],
            OwnerScanScope::AllNonCname => &NON_CNAME_RECORD_TYPES,
            OwnerScanScope::AllTypes => &ALL_CACHED_RECORD_TYPES,
        };
        for &rtype in types {
            let key = CacheKey::new(name.clone(), rtype, scope.clone());
            if let Some(idx) = self.lru.index_of(&key)
                && let Some(existing) = self.lru.get_by_index(idx)
                && matches_entry(existing)
            {
                self.remove_index(idx);
            }
        }
    }

    /// Removes the entry for `key`, if present, returning `true` if an entry
    /// was evicted.
    pub fn invalidate(&mut self, key: &CacheKey) -> bool {
        self.remove_key(key).is_some()
    }

    /// Removes all non-`CNAME` cached entries (both positive and negative,
    /// across standard and arbitrary RR types) at `(name, scope)` (used when
    /// an Answer-rank `CNAME` supersedes prior data per RFC 1034 §3.6.2 and
    /// RFC 8767 §7).
    pub fn invalidate_non_cname_for_owner(&mut self, name: &Name, scope: &CacheScope) {
        self.invalidate_matching_for_owner(name, scope, OwnerScanScope::AllNonCname, |_| true);
    }

    /// Evicts all entries whose freshness and serve-stale grace window have
    /// elapsed at `now`, preserving the relative LRU order of remaining
    /// entries. Returns the number of evicted entries.
    pub fn purge_expired(&mut self, now: MonoTime) -> usize {
        if self.last_purge_at == Some(now) {
            return 0;
        }
        let stale_grace = self.config.stale_grace;
        let removed = self.retain_entries(|_, entry| entry.is_retained(now, stale_grace));
        #[cfg(any(
            feature = "dnssec",
            feature = "__fuzz",
            all(test, not(target_arch = "wasm32"))
        ))]
        {
            let _ = self.zone_trust.retain(|_, entry| now < entry.valid_until);
        }
        self.last_purge_at = Some(now);
        removed
    }

    /// Looks up a fresh (`now < valid_until`) Answer-rank entry for `key`.
    ///
    /// - Fresh Answer-rank (and negative) hits are promoted to MRU and
    ///   returned.
    /// - Lower-rank [`CacheRank::Additional`] entries are never returned here
    ///   (RFC 2181 §5.4.1 / RFC 9460 §4.3), preserving them intact while
    ///   retained for same-origin [`Self::lookup_for_origin`].
    /// - Expired entries (`now >= valid_until`) are never returned: if they lie
    ///   within `stale_grace`, they are retained without LRU promotion for
    ///   [`Self::lookup_stale`]; otherwise they are evicted immediately.
    pub fn lookup(&mut self, key: &CacheKey, now: MonoTime) -> Option<&CacheEntry> {
        let idx = self.lru.index_of(key)?;
        let entry = self.lru.get_by_index(idx)?;

        if !entry.is_answer_rank() {
            //= references/rfc/rfc9460.txt#section-4.3
            //# According to Section 5.4.1 of [RFC2181], "Unauthenticated RRs
            //# received and cached from ... the additional data section ... should
            //# not be cached in such a way that they would ever be returned as
            //# answers to a received query.  They may be returned as additional
            //# information where appropriate."
            if !entry.is_retained(now, self.config.stale_grace) {
                self.remove_index(idx);
            }
            return None;
        }

        //= references/rfc/rfc2308.txt#section-5
        //# This TTL decrements in a similar manner to a normal cached answer and
        //# upon reaching zero (0) indicates the cached negative answer MUST NOT
        //# be used again.
        if entry.is_fresh(now) {
            self.lru.promote(idx);
            return self.lru.get_by_index(idx);
        }

        if !entry.is_within_stale_grace(now, self.config.stale_grace) {
            self.remove_index(idx);
        }
        None
    }

    /// Looks up a fresh (`now < valid_until`) entry for `key` visible to
    /// canonical lowercase initiating query `origin`: accepts any fresh
    /// Answer-rank or Negative entry, plus a fresh [`CacheRank::Additional`]
    /// entry only if it was referred by `origin` (RFC 2181 §5.4.1, RFC 9460
    /// §§4.3, 5).
    pub fn lookup_for_origin(
        &mut self,
        key: &CacheKey,
        origin: &Name,
        now: MonoTime,
    ) -> Option<&CacheEntry> {
        let idx = self.lru.index_of(key)?;
        let entry = self.lru.get_by_index(idx)?;

        if !entry.is_fresh(now) {
            if !entry.is_retained(now, self.config.stale_grace) {
                self.remove_index(idx);
            }
            return None;
        }
        if !entry.is_visible_to_origin(origin) {
            return None;
        }

        self.lru.promote(idx);
        self.lru.get_by_index(idx)
    }

    /// Non-mutating lookup returning a fresh (`now < valid_until`) entry for
    /// `key` visible to canonical lowercase initiating query `origin` without
    /// altering LRU recency or evicting expired entries (used during atomic
    /// staged cached-Additional chain validation).
    pub fn peek_for_origin(
        &self,
        key: &CacheKey,
        origin: &Name,
        now: MonoTime,
    ) -> Option<&CacheEntry> {
        let idx = self.lru.index_of(key)?;
        let entry = self.lru.get_by_index(idx)?;
        (entry.is_fresh(now) && entry.is_visible_to_origin(origin)).then_some(entry)
    }

    /// Test-only helper returning any fresh entry regardless of origin so tests
    /// can assert complete absence of poisoned Additional entries.
    #[cfg(test)]
    pub fn lookup_any_fresh(&mut self, key: &CacheKey, now: MonoTime) -> Option<&CacheEntry> {
        let idx = self.lru.index_of(key)?;
        let entry = self.lru.get_by_index(idx)?;
        if entry.is_fresh(now) {
            self.lru.promote(idx);
            return self.lru.get_by_index(idx);
        }
        if !entry.is_retained(now, self.config.stale_grace) {
            self.remove_index(idx);
        }
        None
    }

    /// Looks up an expired Answer-rank entry inside the RFC 8767 serve-stale
    /// grace window `[valid_until, valid_until + stale_grace)` when
    /// `stale_grace > 0`.
    ///
    /// - Fresh entries (`now < valid_until`) return `None` without eviction
    ///   (callers should consult [`Self::lookup`] for fresh answers).
    /// - Lower-rank [`CacheRank::Additional`] entries are never served as stale
    ///   answers.
    /// - Expired entries inside `stale_grace` are promoted to MRU and returned.
    /// - Expired entries past `valid_until + stale_grace` (or any expired entry
    ///   when `stale_grace == Duration::ZERO`) are evicted immediately.
    pub fn lookup_stale(&mut self, key: &CacheKey, now: MonoTime) -> Option<&CacheEntry> {
        let idx = self.lru.index_of(key)?;
        let entry = self.lru.get_by_index(idx)?;
        if !entry.is_answer_rank() {
            if !entry.is_retained(now, self.config.stale_grace) {
                self.remove_index(idx);
            }
            return None;
        }
        if entry.is_fresh(now) {
            return None;
        }

        //= references/rfc/rfc8767.txt#section-4
        //# If the data is
        //# unable to be authoritatively refreshed when the TTL expires, the
        //# record MAY be used as though it is unexpired.
        if entry.is_within_stale_grace(now, self.config.stale_grace) {
            self.lru.promote(idx);
            return self.lru.get_by_index(idx);
        }

        self.remove_index(idx);
        None
    }

    /// Non-mutating lookup returning a fresh (`now < valid_until`) Answer-rank
    /// entry without altering LRU recency or evicting expired entries.
    pub fn peek(&self, key: &CacheKey, now: MonoTime) -> Option<&CacheEntry> {
        let idx = self.lru.index_of(key)?;
        let entry = self.lru.get_by_index(idx)?;
        (entry.is_answer_rank() && entry.is_fresh(now)).then_some(entry)
    }

    /// Inserts a validated positive RRset for `key` at `now`.
    ///
    /// Enforces:
    /// - Empty RRsets are rejected (`RejectedEmptyRrset`) without modifying
    ///   existing entries; negative answers must use [`Self::insert_negative`].
    /// - Uniform RRset TTL equal to the minimum effective TTL across all
    ///   records (RFC 2181 §5.2, §8) and optional `chain_min_ttl`, clamped by
    ///   `min_positive_ttl` and `max_positive_ttl` (capped at `MAX_TTL`).
    /// - `TTL == 0` (after `effective_ttl` and `min_positive_ttl`) is never
    ///   cached and removes any stale prior entry for `key`.
    /// - Whole-RRset replacement: existing cached data for `key` is replaced
    ///   rather than merged (RFC 2181 §5.4).
    pub fn insert_positive(
        &mut self,
        key: CacheKey,
        input: PositiveEntryInput,
        now: MonoTime,
    ) -> CacheInsertOutcome {
        let scope_id = socket_addr_scope_id(input.meta.responder);
        self.insert_positive_with_rank_and_scope(key, input, CacheRank::Answer, scope_id, now)
    }

    /// Inserts a validated positive RRset for `key` at `now` with an explicit
    /// IPv6 link-local interface `scope_id` (used for mDNS answers where an
    /// IPv4 or global-IPv6 responder answers with an `fe80::` `AAAA` record).
    pub fn insert_positive_with_scope(
        &mut self,
        key: CacheKey,
        input: PositiveEntryInput,
        responder_scope_id: u32,
        now: MonoTime,
    ) -> CacheInsertOutcome {
        self.insert_positive_with_rank_and_scope(
            key,
            input,
            CacheRank::Answer,
            responder_scope_id,
            now,
        )
    }

    /// Opportunistically inserts a validated Additional-section positive RRset
    /// (RFC 9460 §5) under [`CacheRank::Additional`] tagged with the canonical
    /// lowercase `referred_by` initiating query name.
    ///
    /// Enforces RFC 2181 §5.4.1 trustworthiness ordering and RFC 1034 §3.6.2
    /// CNAME exclusivity:
    /// - Never inherits DNSSEC `AD` from an outer response (RFC 4035 §3.2.3).
    /// - Never overwrites or removes a retained higher-rank (`Answer` or
    ///   `Negative`) entry for `key`.
    /// - Never violates CNAME exclusivity against retained Answer-rank entries
    ///   at the same `(name, scope)`.
    /// - Never evicts a retained Answer-rank entry when the cache is full.
    pub fn insert_additional_positive(
        &mut self,
        key: CacheKey,
        mut input: PositiveEntryInput,
        referred_by: &Name,
        now: MonoTime,
    ) -> CacheInsertOutcome {
        // RFC 4035 §3.2.3 / RFC 9460 §4.3: the outer AD bit only attests to
        // Answer and Authority sections; unvalidated Additional records must
        // never be marked DNSSEC-authenticated.
        input.meta.authenticated_data = false;
        let scope_id = socket_addr_scope_id(input.meta.responder);
        self.insert_positive_with_rank_and_scope(
            key,
            input,
            CacheRank::Additional {
                referred_by: referred_by.to_lowercase(),
            },
            scope_id,
            now,
        )
    }

    /// Evicts any lower-rank [`CacheRank::Additional`] entries stored for
    /// `(name, scope)` across all record types, leaving Answer-rank entries
    /// untouched.
    #[cfg(test)]
    pub fn invalidate_additional_for_owner(&mut self, name: &Name, scope: &CacheScope) {
        if self.additional_entries == 0 {
            return;
        }
        self.invalidate_matching_for_owner(name, scope, OwnerScanScope::AllTypes, |entry| {
            !entry.is_answer_rank()
        });
    }

    /// Returns `true` if `DnsCache` currently holds any **fresh** trusted
    /// Answer-rank `NXDOMAIN` entry at `(name, scope)` across any cached RR
    /// type (RFC 2308 §2.1).
    pub fn has_fresh_answer_rank_nxdomain_for_owner(
        &self,
        name: &Name,
        scope: &CacheScope,
        now: MonoTime,
    ) -> bool {
        if self.non_standard_entries > 0 {
            return self.lru.any(|key, existing| {
                key.name() == name
                    && key.scope() == scope
                    && is_fresh_trusted_nxdomain(existing, now)
            });
        }
        for check_type in ALL_CACHED_RECORD_TYPES {
            let check_key = CacheKey::new(name.clone(), check_type, scope.clone());
            if self.has_fresh_answer_rank_nxdomain(&check_key, now) {
                return true;
            }
        }
        false
    }

    /// Returns `true` if `DnsCache` currently holds a **fresh** Answer-rank
    /// entry that conflicts with accepting a lower-rank Additional-section
    /// record for `key` (RFC 2181 §5.4.1, RFC 1034 §3.6.2, RFC 2308 §2.1).
    pub fn has_fresh_answer_rank_conflict(&self, key: &CacheKey, now: MonoTime) -> bool {
        self.check_answer_rank_conflict(key, now, ConflictWindow::FreshOnly)
    }

    /// Returns `true` if `DnsCache` currently holds a **retained** (fresh or
    /// stale-grace) Answer-rank or negative entry that prevents caching a
    /// lower-rank Additional-section record for `key` (RFC 2181 §5.4.1,
    /// RFC 1034 §3.6.2, RFC 2308 §2.1, RFC 8767 §7).
    pub fn additional_conflicts_with_answer_rank(&self, key: &CacheKey, now: MonoTime) -> bool {
        self.check_answer_rank_conflict(key, now, ConflictWindow::RetainedSlots)
    }

    /// Checks same-key Answer-rank protection and cross-type conflicts across
    /// all cached RR types (fast-pathing over `ALL_CACHED_RECORD_TYPES` when
    /// `non_standard_entries == 0`) for `key`.
    fn check_answer_rank_conflict(
        &self,
        key: &CacheKey,
        now: MonoTime,
        window: ConflictWindow,
    ) -> bool {
        let stale_grace = self.config.stale_grace;

        // 1. Check the exact same key directly first so Answer-rank protection
        //    applies uniformly even to record types outside
        //    `ALL_CACHED_RECORD_TYPES` (such as `TXT` or `SRV`).
        if let Some(existing) = self
            .lru
            .index_of(key)
            .and_then(|i| self.lru.get_by_index(i))
            && existing.is_answer_rank()
        {
            let blocks = match window {
                ConflictWindow::RetainedSlots => existing.is_retained(now, stale_grace),
                ConflictWindow::FreshOnly => match existing {
                    CacheEntry::Positive(_) => existing.is_fresh(now),
                    CacheEntry::Negative(neg) => neg.trust_negative_responses && neg.is_fresh(now),
                },
            };
            if blocks {
                return true;
            }
        }

        // 2. Check cross-type NXDOMAIN and CNAME exclusivity across all cached
        //    query types at `(name, scope)` (scanning all entries when any
        //    non-standard RR type such as `TXT` or `SRV` is present).
        if self.non_standard_entries > 0 {
            return self.lru.any(|other_key, existing| {
                other_key.name() == key.name()
                    && other_key.scope() == key.scope()
                    && other_key.rtype() != key.rtype()
                    && cross_type_answer_conflict(
                        key.rtype(),
                        other_key.rtype(),
                        existing,
                        now,
                        stale_grace,
                        window,
                    )
            });
        }
        for check_type in ALL_CACHED_RECORD_TYPES {
            if check_type == key.rtype() {
                continue;
            }
            let probe = CacheKey::new(key.name().clone(), check_type, key.scope().clone());
            let Some(existing) = self
                .lru
                .index_of(&probe)
                .and_then(|i| self.lru.get_by_index(i))
            else {
                continue;
            };
            if cross_type_answer_conflict(
                key.rtype(),
                check_type,
                existing,
                now,
                stale_grace,
                window,
            ) {
                return true;
            }
        }
        false
    }

    fn has_fresh_answer_rank_nxdomain(&self, key: &CacheKey, now: MonoTime) -> bool {
        self.lru
            .index_of(key)
            .and_then(|idx| self.lru.get_by_index(idx))
            .is_some_and(|existing| is_fresh_trusted_nxdomain(existing, now))
    }

    /// Evicts all cached `NXDOMAIN` entries (across standard and arbitrary RR
    /// types) at `(name, scope)` when a trusted positive or `NODATA`
    /// (`RCODE=NOERROR`) response proves the owner name exists (RFC 2308
    /// §§2.1–2.2).
    pub fn invalidate_nxdomain_for_owner(&mut self, name: &Name, scope: &CacheScope) {
        self.invalidate_matching_for_owner(name, scope, OwnerScanScope::AllTypes, |entry| {
            matches!(
                entry,
                CacheEntry::Negative(neg) if neg.kind == NegativeKind::NxDomain
            )
        });
    }

    /// Evicts all entries contradicted by an authoritative trusted `NXDOMAIN`
    /// at `(name, scope)` — every positive entry (Answer-rank and
    /// Additional-rank) and every sibling `NODATA` entry across standard and
    /// arbitrary RR types — leaving only agreeing `NXDOMAIN` entries intact
    /// (RFC 2308 §§2.1–2.2).
    pub fn invalidate_for_nxdomain(&mut self, name: &Name, scope: &CacheScope) {
        self.invalidate_matching_for_owner(name, scope, OwnerScanScope::AllTypes, |entry| {
            matches!(
                entry,
                CacheEntry::Positive(_)
                    | CacheEntry::Negative(CachedNegative {
                        kind: NegativeKind::NoData,
                        ..
                    })
            )
        });
    }

    fn invalidate_positive_cname_conflicts(&mut self, key: &CacheKey) {
        let scan = if key.rtype() == RecordType::Cname {
            OwnerScanScope::AllNonCname
        } else {
            OwnerScanScope::CnameOnly
        };
        self.invalidate_matching_for_owner(key.name(), key.scope(), scan, |entry| {
            matches!(entry, CacheEntry::Positive(_))
        });
    }

    /// Enforces RFC 1034 §3.6.2 CNAME exclusivity and RFC 2308 §2.1 `NXDOMAIN`
    /// coherence for an Answer-rank positive RRset at `key`:
    /// - A `CNAME` Answer supersedes all non-`CNAME` entries (positive and
    ///   negative) at `(name, scope)`.
    /// - A non-`CNAME` Answer supersedes any cached `CNAME` (Answer-rank or
    ///   Additional-rank) and any cross-type `NXDOMAIN` at `(name, scope)`
    ///   while preserving sibling `NODATA` entries.
    fn invalidate_answer_positive_conflicts(&mut self, key: &CacheKey) {
        if key.rtype() == RecordType::Cname {
            self.invalidate_non_cname_for_owner(key.name(), key.scope());
        } else {
            self.invalidate_positive_cname_conflicts(key);
            self.invalidate_nxdomain_for_owner(key.name(), key.scope());
        }
    }

    fn invalidate_lower_rank_conflicts(&mut self, key: &CacheKey) {
        if self.additional_entries == 0 {
            return;
        }
        let scan = if key.rtype() == RecordType::Cname {
            OwnerScanScope::AllNonCname
        } else {
            OwnerScanScope::CnameOnly
        };
        self.invalidate_matching_for_owner(key.name(), key.scope(), scan, |entry| {
            !entry.is_answer_rank()
        });
    }

    /// Evicts any lower-rank [`CacheRank::Additional`] entry stored for `key`
    /// as well as conflicting lower-rank Additional entries (`CNAME` vs
    /// non-`CNAME`) at `(key.name(), key.scope())`, leaving all Answer-rank and
    /// negative entries untouched.
    pub fn evict_additional_for_key_and_conflicts(&mut self, key: &CacheKey) {
        if self.additional_entries == 0 {
            return;
        }
        if let Some(idx) = self.lru.index_of(key)
            && let Some(existing) = self.lru.get_by_index(idx)
            && !existing.is_answer_rank()
        {
            self.remove_index(idx);
        }
        self.invalidate_lower_rank_conflicts(key);
    }

    fn evict_on_non_cacheable_positive(&mut self, key: &CacheKey, rank: &CacheRank) {
        if matches!(rank, CacheRank::Answer) {
            self.remove_key(key);
            self.invalidate_answer_positive_conflicts(key);
        } else {
            self.evict_additional_for_key_and_conflicts(key);
        }
    }

    fn insert_positive_with_rank_and_scope(
        &mut self,
        key: CacheKey,
        mut input: PositiveEntryInput,
        rank: CacheRank,
        responder_scope_id: u32,
        now: MonoTime,
    ) -> CacheInsertOutcome {
        if input.records.is_empty() {
            return CacheInsertOutcome::RejectedEmptyRrset;
        }
        if self.config.max_entries == 0 {
            return CacheInsertOutcome::Disabled;
        }

        let is_answer = matches!(rank, CacheRank::Answer);
        if !is_answer && self.additional_conflicts_with_answer_rank(&key, now) {
            return CacheInsertOutcome::RejectedLowerRank;
        }

        //= references/rfc/rfc2181.txt#section-5.2
        //# Consequently the use of differing TTLs in an RRSet is hereby
        //# deprecated, the TTLs of all RRs in an RRSet must be the same.
        let mut min_ttl_secs = u32::MAX;
        for record in &input.records {
            //= references/rfc/rfc2181.txt#section-8
            //# Implementations should treat TTL values received with the most
            //# significant bit set as if the entire value received was zero.
            min_ttl_secs = min_ttl_secs.min(record.ttl());
        }
        //= references/rfc/rfc2181.txt#section-8
        //# Implementations are always free to place an upper bound on any TTL
        //# received, and treat any larger values as if they were that upper
        //# bound.  The TTL specifies a maximum time to live, not a mandatory
        //# time to live.
        let effective = self.config.effective_positive_ttl_capped(
            key.scope(),
            min_ttl_secs,
            input.chain_min_ttl,
        );

        //= references/rfc/rfc8767.txt#section-7
        //# The continuing prohibition against using data with a 0-second TTL
        //# beyond the current transaction explicitly extends to it being
        //# unusable even for stale fallback, as it is not to be cached at all.
        if effective.is_zero() {
            self.evict_on_non_cacheable_positive(&key, &rank);
            return CacheInsertOutcome::NotCachedZeroTtl;
        }

        let Some(valid_until) = now.checked_add(effective) else {
            self.evict_on_non_cacheable_positive(&key, &rank);
            return CacheInsertOutcome::NotCachedClockOverflow;
        };

        // Reclaim conflicting CNAME / non-CNAME and cross-type NXDOMAIN entries
        // at `(name, scope)` BEFORE checking capacity eviction so replacing a
        // conflict never spuriously evicts an unrelated LRU slot.
        // - Answer-rank inserts enforce RFC 1034 §3.6.2 mutual exclusivity and
        //   RFC 2308 §2.1 NXDOMAIN coherence across Answer-rank and
        //   Additional-rank entries.
        // - Additional-rank inserts only evict lower-rank Additional conflicts
        //   (Answer-rank conflicts were already rejected above).
        if is_answer {
            self.invalidate_answer_positive_conflicts(&key);
        } else {
            self.invalidate_lower_rank_conflicts(&key);
        }

        // Never let a lower-rank Additional insert evict a retained Answer-rank
        // entry from a full cache.
        if !is_answer
            && self.lru.index_of(&key).is_none()
            && self.lru.len() >= self.config.max_entries
        {
            self.purge_expired(now);
            if self.lru.len() >= self.config.max_entries && !self.remove_oldest_additional() {
                return CacheInsertOutcome::NotCachedCapacityFull;
            }
        }

        // Preserve exact sub-second `valid_until` while ensuring cached wire
        // records never report `TTL == 0` (RFC 8767 §7 invariant).
        let uniform_ttl = effective.as_secs().clamp(1, u64::from(MAX_TTL)) as u32;
        for record in &mut input.records {
            record.raw_ttl = uniform_ttl;
        }

        //= references/rfc/rfc2181.txt#section-5.4
        //# Servers must never merge RRs from a response with RRs in their cache
        //# to form an RRSet.
        let entry = CacheEntry::Positive(CachedPositive {
            records: input.records,
            responder: input.meta.responder,
            responder_scope_id,
            trust_negative_responses: input.meta.trust_negative_responses,
            authenticated_data: input.meta.authenticated_data,
            rank,
            inserted_at: now,
            valid_until,
        });
        self.store_entry(key, entry);
        CacheInsertOutcome::Cached { valid_until }
    }

    /// Inserts a negative (`NXDOMAIN` or `NODATA`) entry for `key` at `now`.
    ///
    /// Negative entries are keyed per `(Name, RecordType, CacheScope)` to
    /// preserve exact `NXDOMAIN` / `NODATA` and CNAME discovery semantics.
    ///
    /// Enforces RFC 2308 §§3, 5:
    /// - Requires an `IN`-class SOA record whose owner encloses
    ///   `input.target_name`.
    /// - Computes negative TTL via `dns::wire::negative_ttl(soa, target_name)`
    ///   (`min(soa.ttl, effective_ttl(soa.minimum))`), further bounded by
    ///   optional `chain_min_ttl` and clamped to `max_negative_ttl`.
    /// - If SOA validation fails or the computed TTL is zero, does not cache
    ///   and removes any stale prior entry for `key` (and, when trusted,
    ///   invalidates all positive and sibling `NODATA` entries at
    ///   `(name, scope)` on `NXDOMAIN`, or cross-type `NXDOMAIN` plus any
    ///   cached `CNAME` on non-`CNAME` `NODATA`).
    pub fn insert_negative(
        &mut self,
        key: CacheKey,
        input: NegativeEntryInput<'_>,
        now: MonoTime,
    ) -> CacheInsertOutcome {
        if self.config.max_entries == 0 {
            return CacheInsertOutcome::Disabled;
        }

        // RFC 2308 §§2.1-2.2 + RFC 2181 §5.4.1 + RFC 1034 §3.6.2:
        // - A trusted authoritative NXDOMAIN asserts the owner name does not
        //   exist for ANY RR type, superseding all positive entries
        //   (Answer-rank and Additional-rank) and sibling `NODATA` entries at
        //   `(name, scope)` even when no cacheable SOA is present.
        // - A trusted authoritative NODATA (`RCODE=NOERROR`) asserts the owner
        //   name exists, superseding any contradicted cross-type `NXDOMAIN` at
        //   `(name, scope)` (and, for non-CNAME types, any cached `CNAME`).
        if input.meta.trust_negative_responses {
            match input.kind {
                NegativeKind::NxDomain => {
                    self.invalidate_for_nxdomain(key.name(), key.scope());
                }
                NegativeKind::NoData => {
                    self.invalidate_nxdomain_for_owner(key.name(), key.scope());
                    if key.rtype() != RecordType::Cname {
                        self.invalidate_positive_cname_conflicts(&key);
                    }
                }
            }
        }

        //= references/rfc/rfc2308.txt#section-5
        //# Negative responses without SOA records SHOULD NOT be cached as there
        //# is no way to prevent the negative responses looping forever between a
        //# pair of servers even with a short TTL.
        let Some(soa_record) = input.soa_record else {
            self.remove_key(&key);
            return CacheInsertOutcome::NotCachedInvalidSoa;
        };
        if soa_record.class != DnsClass::In {
            self.remove_key(&key);
            return CacheInsertOutcome::NotCachedInvalidSoa;
        }

        //= references/rfc/rfc2308.txt#section-5
        //# This is done by
        //# including the SOA record from the zone in the authority section of
        //# the reply.
        //= references/rfc/rfc2308.txt#section-5
        //# When the authoritative server creates this record its TTL
        //# is taken from the minimum of the SOA.MINIMUM field and SOA's TTL.
        let Some(neg_ttl_secs) = negative_ttl(soa_record, input.target_name) else {
            self.remove_key(&key);
            return CacheInsertOutcome::NotCachedInvalidSoa;
        };

        let effective = self.config.effective_negative_ttl_capped(
            key.scope(),
            neg_ttl_secs,
            input.chain_min_ttl,
        );

        if effective.is_zero() {
            self.remove_key(&key);
            return CacheInsertOutcome::NotCachedZeroTtl;
        }

        let Some(valid_until) = now.checked_add(effective) else {
            self.remove_key(&key);
            return CacheInsertOutcome::NotCachedClockOverflow;
        };

        let entry = CacheEntry::Negative(CachedNegative {
            kind: input.kind,
            soa_owner: soa_record.name.clone(),
            responder: input.meta.responder,
            trust_negative_responses: input.meta.trust_negative_responses,
            authenticated_data: input.meta.authenticated_data,
            inserted_at: now,
            valid_until,
        });
        self.store_entry(key, entry);
        CacheInsertOutcome::Cached { valid_until }
    }

    /// Inserts an RFC 6762 §6.1 synthesized `NSEC`-proven `NODATA` entry strictly
    /// under [`CacheScope::Mdns`] (mDNS zones have no SOA record per RFC 6762 §12).
    ///
    /// Clamps TTL to `min(effective_ttl(nsec_ttl_secs), MAX_MDNS_CACHE_TTL_SECS)`
    /// and [`DnsCacheConfig::max_negative_ttl`], marks
    /// `trust_negative_responses = true` and `authenticated_data = false`, and
    /// evicts any contradicted positive `CNAME` entry at `(name, Mdns)`.
    pub fn insert_mdns_nsec_negative(
        &mut self,
        name: Name,
        rtype: RecordType,
        nsec_ttl_secs: u32,
        responder: SocketAddr,
        now: MonoTime,
    ) -> CacheInsertOutcome {
        if self.config.max_entries == 0 {
            return CacheInsertOutcome::Disabled;
        }
        let key = CacheKey::new(name.clone(), rtype, CacheScope::Mdns);
        self.invalidate_nxdomain_for_owner(&name, &CacheScope::Mdns);
        if rtype != RecordType::Cname {
            self.invalidate_positive_cname_conflicts(&key);
        }

        let clamped_secs = effective_ttl(nsec_ttl_secs).min(MAX_MDNS_CACHE_TTL_SECS);
        let effective =
            Duration::from_secs(u64::from(clamped_secs)).min(self.config.max_negative_ttl);
        if effective.is_zero() {
            self.remove_key(&key);
            return CacheInsertOutcome::NotCachedZeroTtl;
        }
        let Some(valid_until) = now.checked_add(effective) else {
            self.remove_key(&key);
            return CacheInsertOutcome::NotCachedClockOverflow;
        };

        let entry = CacheEntry::Negative(CachedNegative {
            kind: NegativeKind::NoData,
            soa_owner: name,
            responder,
            trust_negative_responses: true,
            authenticated_data: false,
            inserted_at: now,
            valid_until,
        });
        self.store_entry(key, entry);
        CacheInsertOutcome::Cached { valid_until }
    }
}

/// Thread-safe shared wrapper around [`DnsCache`] for native targets.
///
/// Synchronization remains private to this owner: lock guards never cross
/// module boundaries or `.await` points.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
pub struct SharedDnsCache {
    inner: parking_lot::Mutex<DnsCache>,
}

#[cfg(not(target_arch = "wasm32"))]
impl Default for SharedDnsCache {
    fn default() -> Self {
        Self::new(DnsCacheConfig::default())
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl SharedDnsCache {
    /// Creates a new shared DNS cache with `config` at topology generation `0`.
    pub fn new(config: DnsCacheConfig) -> Self {
        Self::with_generation(config, 0)
    }

    /// Creates a new shared DNS cache with `config` and initial topology
    /// `generation`.
    pub fn with_generation(config: DnsCacheConfig, generation: u64) -> Self {
        Self {
            inner: parking_lot::Mutex::new(DnsCache::with_generation(config, generation)),
        }
    }

    /// Executes a short synchronous closure against the underlying [`DnsCache`]
    /// without exposing the lock guard outside this owner.
    pub fn with_cache<R>(&self, f: impl FnOnce(&mut DnsCache) -> R) -> R {
        let mut guard = self.inner.lock();
        f(&mut guard)
    }

    /// Returns the normalized cache configuration.
    pub fn config(&self) -> DnsCacheConfig {
        self.inner.lock().config()
    }

    /// Returns the currently tracked topology generation.
    pub fn generation(&self) -> u64 {
        self.inner.lock().generation()
    }

    /// Synchronizes topology `generation`, clearing all entries if changed.
    pub fn sync_generation(&self, generation: u64) -> bool {
        self.inner.lock().sync_generation(generation)
    }

    /// Returns the current number of stored entries.
    pub fn len(&self) -> usize {
        self.inner.lock().len()
    }

    /// Returns `true` if the cache holds no entries.
    pub fn is_empty(&self) -> bool {
        self.inner.lock().is_empty()
    }

    /// Clears all entries while preserving `config` and `generation`.
    pub fn clear(&self) {
        self.inner.lock().clear();
    }

    /// Removes the entry for `key`, if present.
    pub fn invalidate(&self, key: &CacheKey) -> bool {
        self.inner.lock().invalidate(key)
    }

    /// Evicts all entries past freshness and `stale_grace` at `now`.
    pub fn purge_expired(&self, now: MonoTime) -> usize {
        self.inner.lock().purge_expired(now)
    }

    /// Looks up a fresh (`now < valid_until`) entry for `key`, returning an
    /// owned clone after releasing the internal lock.
    pub fn lookup(&self, key: &CacheKey, now: MonoTime) -> Option<CacheEntry> {
        self.inner.lock().lookup(key, now).cloned()
    }

    /// Looks up an expired entry inside the RFC 8767 serve-stale grace window,
    /// returning an owned clone after releasing the internal lock.
    pub fn lookup_stale(&self, key: &CacheKey, now: MonoTime) -> Option<CacheEntry> {
        self.inner.lock().lookup_stale(key, now).cloned()
    }

    /// Inserts a validated positive RRset for `key` at `now`.
    pub fn insert_positive(
        &self,
        key: CacheKey,
        input: PositiveEntryInput,
        now: MonoTime,
    ) -> CacheInsertOutcome {
        self.inner.lock().insert_positive(key, input, now)
    }

    /// Inserts a negative (`NXDOMAIN` or `NODATA`) entry for `key` at `now`.
    pub fn insert_negative(
        &self,
        key: CacheKey,
        input: NegativeEntryInput<'_>,
        now: MonoTime,
    ) -> CacheInsertOutcome {
        self.inner.lock().insert_negative(key, input, now)
    }
}

#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
fn wall_elapsed_secs(wall_now: UnixTime, verified_wall_at: UnixTime) -> u64 {
    u64::try_from(
        wall_now
            .seconds()
            .saturating_sub(verified_wall_at.seconds()),
    )
    .unwrap_or(u64::MAX)
}
