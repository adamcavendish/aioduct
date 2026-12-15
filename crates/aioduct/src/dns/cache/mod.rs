//! Pure synchronous, deterministic, zero-I/O DNS positive and negative cache.
//!
//! Strictly internal (`pub(crate)`), `#![forbid(unsafe_code)]`, and portable
//! across all targets including `wasm32-unknown-unknown`, `wasm32-wasip2`, and
//! `__internal-no-runtime`. All time-dependent operations accept an explicit
//! `now: Instant` and never invoke `Instant::now()` or spawn background tasks.

#![forbid(unsafe_code)]

mod lru;
#[cfg(test)]
mod tests;

use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use self::lru::BoundedLru;
use super::config::{DomainRoute, canonicalize_domain};
use super::wire::{DnsClass, MAX_TTL, Name, Record, RecordType, effective_ttl, negative_ttl};

/// Default maximum number of cached entries (`positive` + `negative`).
pub(crate) const DEFAULT_MAX_ENTRIES: usize = 1024;
/// Default minimum TTL applied to positive entries (`0s`, so RFC 1035/2181
/// `TTL == 0` records are not cached unless explicitly configured).
pub(crate) const DEFAULT_MIN_POSITIVE_TTL: Duration = Duration::ZERO;
/// Default maximum TTL applied to positive entries (24 hours).
pub(crate) const DEFAULT_MAX_POSITIVE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Default maximum TTL applied to negative entries (5 minutes).
pub(crate) const DEFAULT_MAX_NEGATIVE_TTL: Duration = Duration::from_secs(300);
/// Default RFC 8767 serve-stale grace window (`0s`, disabling stale retention).
pub(crate) const DEFAULT_STALE_GRACE: Duration = Duration::ZERO;
/// Upper bound on any DNS TTL permitted by RFC 2181 §8 (`2^31 - 1` seconds).
pub(crate) const MAX_DNS_TTL_DURATION: Duration = Duration::from_secs(MAX_TTL as u64);

/// Canonical scope isolating split-DNS domain routes from global answers.
#[derive(Clone, Debug)]
pub(crate) enum CacheScope {
    /// Default global upstream resolution scope.
    Global,
    /// Split-DNS domain route scope carrying the canonical lowercase domain
    /// suffix (without a leading or trailing `.`).
    Route(Box<str>),
}

impl CacheScope {
    /// Constructs a canonical split-DNS route scope from a domain suffix.
    ///
    /// Returns `None` if `domain` is not a valid DNS domain name under
    /// RFC 1035 §2.3.4 and RFC 4343 §3.
    pub(crate) fn route(domain: &str) -> Option<Self> {
        canonicalize_domain(domain).map(|canonical| Self::Route(canonical.into_boxed_str()))
    }

    /// Constructs the cache scope corresponding to a [`DomainRoute`].
    pub(crate) fn from_route(route: &DomainRoute) -> Self {
        Self::route(&route.domain).unwrap_or_else(|| {
            Self::Route(
                normalize_scope_label(&route.domain)
                    .to_ascii_lowercase()
                    .into_boxed_str(),
            )
        })
    }

    /// Returns the split-DNS domain suffix when this scope is [`Self::Route`].
    pub(crate) fn as_route(&self) -> Option<&str> {
        match self {
            Self::Global => None,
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
            (Self::Global, Self::Global) => true,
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
        }
    }
}

/// Canonical DNS cache key isolating `(name, record_type, scope)`.
///
/// Domain names compare and hash ASCII case-insensitively per RFC 4343 §3 via
/// [`Name`], while [`CacheScope`] prevents split-DNS answers from colliding
/// with global answers.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct CacheKey {
    name: Name,
    rtype: RecordType,
    scope: CacheScope,
}

impl CacheKey {
    /// Creates a canonical cache key for `(name, rtype, scope)`.
    pub(crate) fn new(name: Name, rtype: RecordType, scope: CacheScope) -> Self {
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
    pub(crate) fn global(name: Name, rtype: RecordType) -> Self {
        Self::new(name, rtype, CacheScope::Global)
    }

    /// Returns the canonical queried domain name.
    pub(crate) fn name(&self) -> &Name {
        &self.name
    }

    /// Returns the queried DNS record type.
    pub(crate) fn rtype(&self) -> RecordType {
        self.rtype
    }

    /// Returns the cache isolation scope.
    pub(crate) fn scope(&self) -> &CacheScope {
        &self.scope
    }
}

/// Policy controlling [`DnsCache`] capacity, TTL bounds, and stale retention.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DnsCacheConfig {
    /// Maximum number of entries stored (`0` disables caching completely).
    pub(crate) max_entries: usize,
    /// Minimum TTL applied to positive entries (default `Duration::ZERO`, so
    /// RFC 1035/2181 `TTL == 0` records are not cached unless explicitly
    /// configured).
    pub(crate) min_positive_ttl: Duration,
    /// Maximum TTL applied to positive entries (default 24 hours; always capped
    /// at [`MAX_TTL`] seconds per RFC 2181 §8).
    pub(crate) max_positive_ttl: Duration,
    /// Maximum TTL applied to negative entries (default 300 seconds; always
    /// capped at [`MAX_TTL`] seconds per RFC 2181 §8).
    pub(crate) max_negative_ttl: Duration,
    /// RFC 8767 serve-stale retention window past `valid_until` (default
    /// `Duration::ZERO`, disabling stale retention).
    pub(crate) stale_grace: Duration,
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
    pub(crate) const fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries;
        self
    }

    /// Overrides the minimum positive TTL.
    pub(crate) const fn with_min_positive_ttl(mut self, min_positive_ttl: Duration) -> Self {
        self.min_positive_ttl = min_positive_ttl;
        self
    }

    /// Overrides the maximum positive TTL, clamped to [`MAX_DNS_TTL_DURATION`].
    pub(crate) fn with_max_positive_ttl(mut self, max_positive_ttl: Duration) -> Self {
        self.max_positive_ttl = max_positive_ttl.min(MAX_DNS_TTL_DURATION);
        self
    }

    /// Overrides the maximum negative TTL, clamped to [`MAX_DNS_TTL_DURATION`].
    pub(crate) fn with_max_negative_ttl(mut self, max_negative_ttl: Duration) -> Self {
        self.max_negative_ttl = max_negative_ttl.min(MAX_DNS_TTL_DURATION);
        self
    }

    /// Overrides the RFC 8767 serve-stale grace window past `valid_until`.
    pub(crate) const fn with_stale_grace(mut self, stale_grace: Duration) -> Self {
        self.stale_grace = stale_grace;
        self
    }

    fn normalized(mut self) -> Self {
        self.max_positive_ttl = self.max_positive_ttl.min(MAX_DNS_TTL_DURATION);
        self.max_negative_ttl = self.max_negative_ttl.min(MAX_DNS_TTL_DURATION);
        self
    }
}

/// Upstream response provenance metadata stored alongside cached DNS answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CacheEntryMeta {
    /// Upstream name server that supplied the response.
    pub(crate) responder: SocketAddr,
    /// Whether negative answers from `responder` are trusted to short-circuit
    /// failover and withdraw discovered endpoints.
    pub(crate) trust_negative_responses: bool,
    /// Whether the upstream response carried the DNSSEC Authenticated Data
    /// (`AD`) bit.
    pub(crate) authenticated_data: bool,
}

/// Input payload for caching a validated positive RRset in [`DnsCache`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PositiveEntryInput {
    /// Validated resource records to store under the key (must be non-empty).
    pub(crate) records: Vec<Record>,
    /// Optional additional TTL cap in seconds (for example the minimum TTL
    /// across preceding CNAME hops in a resolution chain).
    pub(crate) chain_min_ttl: Option<u32>,
    /// Upstream response provenance metadata.
    pub(crate) meta: CacheEntryMeta,
}

/// Input payload for caching a negative DNS answer (`NXDOMAIN` or `NODATA`) in
/// [`DnsCache`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NegativeEntryInput<'a> {
    /// Negative answer classification (`NXDOMAIN` or `NODATA`).
    pub(crate) kind: NegativeKind,
    /// Terminal domain name to which the negative answer applies (the final
    /// CNAME target when CNAMEs were followed, otherwise the queried name).
    pub(crate) target_name: &'a Name,
    /// Authority-section SOA record backing negative TTL validation
    /// (RFC 2308 §§3, 5). When `None`, the answer is not cached and any stale
    /// prior entry for the key is removed.
    pub(crate) soa_record: Option<&'a Record>,
    /// Optional additional TTL cap in seconds (for example the minimum TTL
    /// across preceding CNAME hops in a resolution chain).
    pub(crate) chain_min_ttl: Option<u32>,
    /// Upstream response provenance metadata.
    pub(crate) meta: CacheEntryMeta,
}

/// Outcome of attempting to insert a positive or negative entry into
/// [`DnsCache`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CacheInsertOutcome {
    /// Entry was stored in the cache until `valid_until`.
    Cached {
        /// Exclusive monotonic expiration instant (`now < valid_until`).
        valid_until: Instant,
    },
    /// Caching is disabled (`max_entries == 0`).
    Disabled,
    /// Positive insert was rejected because the RRset was empty; callers must
    /// use [`DnsCache::insert_negative`] for negative answers.
    RejectedEmptyRrset,
    /// Computed effective TTL was zero, so the entry was not cached and any
    /// prior entry for the key was removed.
    NotCachedZeroTtl,
    /// Negative insert lacked a valid enclosing `IN`-class SOA record, so the
    /// entry was not cached and any prior entry for the key was removed.
    NotCachedInvalidSoa,
    /// Adding the computed TTL to `now` overflowed `Instant`, so the entry was
    /// not cached and any prior entry for the key was removed.
    NotCachedClockOverflow,
}

impl CacheInsertOutcome {
    /// Returns `true` if the entry was inserted into the cache.
    pub(crate) const fn is_cached(self) -> bool {
        matches!(self, Self::Cached { .. })
    }

    /// Returns the exclusive expiration instant when the entry was cached.
    pub(crate) const fn valid_until(self) -> Option<Instant> {
        match self {
            Self::Cached { valid_until } => Some(valid_until),
            Self::Disabled
            | Self::RejectedEmptyRrset
            | Self::NotCachedZeroTtl
            | Self::NotCachedInvalidSoa
            | Self::NotCachedClockOverflow => None,
        }
    }
}

/// Classification of a cached negative DNS answer (RFC 2308 §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum NegativeKind {
    /// Domain name does not exist (`RCODE=NXDOMAIN`, RFC 2308 §2.1).
    NxDomain,
    /// Domain name exists but has no records of the queried type
    /// (`RCODE=NOERROR` with no matching answer RRset, RFC 2308 §2.2).
    NoData,
}

/// Cached positive DNS RRset entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CachedPositive {
    /// Validated resource records normalized to a uniform clamped RRset TTL
    /// (RFC 2181 §5.2).
    pub(crate) records: Vec<Record>,
    /// Upstream name server that supplied this answer.
    pub(crate) responder: SocketAddr,
    /// Whether negative answers from `responder` are trusted.
    pub(crate) trust_negative_responses: bool,
    /// Whether the upstream response carried the DNSSEC Authenticated Data
    /// (`AD`) bit.
    pub(crate) authenticated_data: bool,
    /// Monotonic instant when this entry was cached.
    pub(crate) inserted_at: Instant,
    /// Exclusive monotonic expiration instant (fresh strictly while
    /// `now < valid_until`).
    pub(crate) valid_until: Instant,
}

impl CachedPositive {
    /// Returns `true` while `now` is strictly before [`Self::valid_until`].
    pub(crate) fn is_fresh(&self, now: Instant) -> bool {
        now < self.valid_until
    }

    /// Returns the remaining fresh lifetime at `now` (`Duration::ZERO` once
    /// expired).
    pub(crate) fn remaining_ttl(&self, now: Instant) -> Duration {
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
pub(crate) struct CachedNegative {
    /// Whether the cached negative outcome is `NXDOMAIN` or `NODATA`.
    pub(crate) kind: NegativeKind,
    /// Owner name of the validated enclosing `IN`-class SOA record.
    pub(crate) soa_owner: Name,
    /// Upstream name server that supplied this negative response.
    pub(crate) responder: SocketAddr,
    /// Whether negative answers from `responder` are trusted (preserved so
    /// downstream lookup logic never promotes an untrusted negative response to
    /// trusted endpoint withdrawal).
    pub(crate) trust_negative_responses: bool,
    /// Whether the upstream response carried the DNSSEC Authenticated Data
    /// (`AD`) bit.
    pub(crate) authenticated_data: bool,
    /// Monotonic instant when this entry was cached.
    pub(crate) inserted_at: Instant,
    /// Exclusive monotonic expiration instant (fresh strictly while
    /// `now < valid_until`).
    pub(crate) valid_until: Instant,
}

impl CachedNegative {
    /// Returns `true` while `now` is strictly before [`Self::valid_until`].
    pub(crate) fn is_fresh(&self, now: Instant) -> bool {
        now < self.valid_until
    }

    /// Returns the remaining fresh lifetime at `now` (`Duration::ZERO` once
    /// expired).
    pub(crate) fn remaining_ttl(&self, now: Instant) -> Duration {
        self.valid_until.saturating_duration_since(now)
    }
}

/// Positive or negative entry stored in [`DnsCache`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CacheEntry {
    /// Positive RRset answer.
    Positive(CachedPositive),
    /// Negative (`NXDOMAIN` or `NODATA`) answer.
    Negative(CachedNegative),
}

impl CacheEntry {
    /// Returns `true` while `now` is strictly before `valid_until`.
    pub(crate) fn is_fresh(&self, now: Instant) -> bool {
        now < self.valid_until()
    }

    /// Returns `true` when `now` lies within the half-open serve-stale window
    /// `[valid_until, valid_until + stale_grace)`.
    pub(crate) fn is_within_stale_grace(&self, now: Instant, stale_grace: Duration) -> bool {
        let valid_until = self.valid_until();
        now >= valid_until && now.saturating_duration_since(valid_until) < stale_grace
    }

    /// Returns `true` if this entry should still be retained in cache at `now`
    /// (either fresh or within `stale_grace`).
    pub(crate) fn is_retained(&self, now: Instant, stale_grace: Duration) -> bool {
        self.is_fresh(now) || self.is_within_stale_grace(now, stale_grace)
    }

    /// Returns the monotonic instant when this entry was cached.
    pub(crate) fn inserted_at(&self) -> Instant {
        match self {
            Self::Positive(entry) => entry.inserted_at,
            Self::Negative(entry) => entry.inserted_at,
        }
    }

    /// Returns the exclusive monotonic expiration instant (`now < valid_until`).
    pub(crate) fn valid_until(&self) -> Instant {
        match self {
            Self::Positive(entry) => entry.valid_until,
            Self::Negative(entry) => entry.valid_until,
        }
    }

    /// Returns the remaining fresh lifetime at `now` (`Duration::ZERO` once
    /// expired).
    pub(crate) fn remaining_ttl(&self, now: Instant) -> Duration {
        self.valid_until().saturating_duration_since(now)
    }

    /// Returns the upstream responder address that produced this entry.
    pub(crate) fn responder(&self) -> SocketAddr {
        match self {
            Self::Positive(entry) => entry.responder,
            Self::Negative(entry) => entry.responder,
        }
    }

    /// Returns whether the upstream responder's negative answers are trusted.
    pub(crate) fn trust_negative_responses(&self) -> bool {
        match self {
            Self::Positive(entry) => entry.trust_negative_responses,
            Self::Negative(entry) => entry.trust_negative_responses,
        }
    }

    /// Returns whether the upstream response carried the DNSSEC `AD` flag.
    pub(crate) fn authenticated_data(&self) -> bool {
        match self {
            Self::Positive(entry) => entry.authenticated_data,
            Self::Negative(entry) => entry.authenticated_data,
        }
    }
}

/// Selects the authoritative `IN`-class SOA record from `authorities` whose
/// owner encloses `target_name` with the smallest RFC 2308 negative TTL.
pub(crate) fn select_negative_soa<'a>(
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

/// Pure synchronous, deterministic, bounded LRU DNS cache supporting RFC 2181
/// positive RRsets, RFC 2308 negative caching, split-DNS scope isolation,
/// topology-generation invalidation, and RFC 8767 serve-stale fallback.
#[derive(Clone, Debug)]
pub(crate) struct DnsCache {
    config: DnsCacheConfig,
    generation: u64,
    lru: BoundedLru<CacheKey, CacheEntry>,
}

impl Default for DnsCache {
    fn default() -> Self {
        Self::new(DnsCacheConfig::default())
    }
}

impl DnsCache {
    /// Creates an empty cache with the given `config` at topology generation
    /// `0`.
    pub(crate) fn new(config: DnsCacheConfig) -> Self {
        Self::with_generation(config, 0)
    }

    /// Creates an empty cache with the given `config` and initial topology
    /// `generation`.
    pub(crate) fn with_generation(config: DnsCacheConfig, generation: u64) -> Self {
        let normalized = config.normalized();
        Self {
            config: normalized,
            generation,
            lru: BoundedLru::new(normalized.max_entries),
        }
    }

    /// Returns the normalized cache policy configuration.
    pub(crate) const fn config(&self) -> DnsCacheConfig {
        self.config
    }

    /// Returns the active topology generation tracked by this cache.
    pub(crate) const fn generation(&self) -> u64 {
        self.generation
    }

    /// Synchronizes the cache to `generation`, clearing all entries whenever
    /// `generation` differs from the currently tracked generation (for example
    /// on VPN or network topology changes aligned with
    /// `CurrentSystemConfig::generation`).
    ///
    /// Returns `true` if the generation changed and the cache was cleared.
    pub(crate) fn sync_generation(&mut self, generation: u64) -> bool {
        if self.generation == generation {
            return false;
        }
        self.clear();
        self.generation = generation;
        true
    }

    /// Returns the current number of stored entries (including entries retained
    /// inside an active `stale_grace` window).
    pub(crate) fn len(&self) -> usize {
        self.lru.len()
    }

    /// Returns `true` if no entries are currently stored.
    pub(crate) fn is_empty(&self) -> bool {
        self.lru.is_empty()
    }

    /// Removes all entries while preserving `config` and `generation`.
    pub(crate) fn clear(&mut self) {
        self.lru.clear();
    }

    /// Removes the entry for `key`, if present, returning `true` if an entry
    /// was evicted.
    pub(crate) fn invalidate(&mut self, key: &CacheKey) -> bool {
        self.lru.remove(key).is_some()
    }

    /// Evicts all entries whose freshness and serve-stale grace window have
    /// elapsed at `now`, preserving the relative LRU order of remaining
    /// entries. Returns the number of evicted entries.
    pub(crate) fn purge_expired(&mut self, now: Instant) -> usize {
        let stale_grace = self.config.stale_grace;
        self.lru
            .retain(|_, entry| entry.is_retained(now, stale_grace))
    }

    /// Looks up a fresh (`now < valid_until`) entry for `key`.
    ///
    /// - Fresh hits are promoted to MRU and returned.
    /// - Expired entries (`now >= valid_until`) are never returned: if they lie
    ///   within `stale_grace`, they are retained without LRU promotion for
    ///   [`Self::lookup_stale`]; otherwise they are evicted immediately.
    pub(crate) fn lookup(&mut self, key: &CacheKey, now: Instant) -> Option<&CacheEntry> {
        let idx = self.lru.index_of(key)?;
        let entry = self.lru.get_by_index(idx)?;

        //= references/rfc/rfc2308.txt#section-5
        //# This TTL decrements in a similar manner to a normal cached answer and
        //# upon reaching zero (0) indicates the cached negative answer MUST NOT
        //# be used again.
        if entry.is_fresh(now) {
            self.lru.promote(idx);
            return self.lru.get_by_index(idx);
        }

        if !entry.is_within_stale_grace(now, self.config.stale_grace) {
            self.lru.remove_by_index(idx);
        }
        None
    }

    /// Looks up an expired entry inside the RFC 8767 serve-stale grace window
    /// `[valid_until, valid_until + stale_grace)` when `stale_grace > 0`.
    ///
    /// - Fresh entries (`now < valid_until`) return `None` without eviction
    ///   (callers should consult [`Self::lookup`] for fresh answers).
    /// - Expired entries inside `stale_grace` are promoted to MRU and returned.
    /// - Expired entries past `valid_until + stale_grace` (or any expired entry
    ///   when `stale_grace == Duration::ZERO`) are evicted immediately.
    pub(crate) fn lookup_stale(&mut self, key: &CacheKey, now: Instant) -> Option<&CacheEntry> {
        let idx = self.lru.index_of(key)?;
        let entry = self.lru.get_by_index(idx)?;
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

        self.lru.remove_by_index(idx);
        None
    }

    /// Non-mutating lookup returning a fresh (`now < valid_until`) entry
    /// without altering LRU recency or evicting expired entries.
    pub(crate) fn peek(&self, key: &CacheKey, now: Instant) -> Option<&CacheEntry> {
        let idx = self.lru.index_of(key)?;
        let entry = self.lru.get_by_index(idx)?;
        entry.is_fresh(now).then_some(entry)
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
    pub(crate) fn insert_positive(
        &mut self,
        key: CacheKey,
        mut input: PositiveEntryInput,
        now: Instant,
    ) -> CacheInsertOutcome {
        if input.records.is_empty() {
            return CacheInsertOutcome::RejectedEmptyRrset;
        }
        if self.config.max_entries == 0 {
            return CacheInsertOutcome::Disabled;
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
        if let Some(bound) = input.chain_min_ttl {
            min_ttl_secs = min_ttl_secs.min(effective_ttl(bound));
        }

        //= references/rfc/rfc2181.txt#section-8
        //# Implementations are always free to place an upper bound on any TTL
        //# received, and treat any larger values as if they were that upper
        //# bound.  The TTL specifies a maximum time to live, not a mandatory
        //# time to live.
        let effective = Duration::from_secs(u64::from(min_ttl_secs))
            .max(self.config.min_positive_ttl)
            .min(self.config.max_positive_ttl);

        //= references/rfc/rfc8767.txt#section-7
        //# The continuing prohibition against using data with a 0-second TTL
        //# beyond the current transaction explicitly extends to it being
        //# unusable even for stale fallback, as it is not to be cached at all.
        if effective.is_zero() {
            self.lru.remove(&key);
            return CacheInsertOutcome::NotCachedZeroTtl;
        }

        let Some(valid_until) = now.checked_add(effective) else {
            self.lru.remove(&key);
            return CacheInsertOutcome::NotCachedClockOverflow;
        };

        let uniform_ttl = effective.as_secs().min(u64::from(MAX_TTL)) as u32;
        for record in &mut input.records {
            record.raw_ttl = uniform_ttl;
        }

        //= references/rfc/rfc2181.txt#section-5.4
        //# Servers must never merge RRs from a response with RRs in their cache
        //# to form an RRSet.
        let entry = CacheEntry::Positive(CachedPositive {
            records: input.records,
            responder: input.meta.responder,
            trust_negative_responses: input.meta.trust_negative_responses,
            authenticated_data: input.meta.authenticated_data,
            inserted_at: now,
            valid_until,
        });
        self.lru.insert(key, entry);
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
    ///   and removes any stale prior entry for `key`.
    pub(crate) fn insert_negative(
        &mut self,
        key: CacheKey,
        input: NegativeEntryInput<'_>,
        now: Instant,
    ) -> CacheInsertOutcome {
        if self.config.max_entries == 0 {
            return CacheInsertOutcome::Disabled;
        }

        //= references/rfc/rfc2308.txt#section-5
        //# Negative responses without SOA records SHOULD NOT be cached as there
        //# is no way to prevent the negative responses looping forever between a
        //# pair of servers even with a short TTL.
        let Some(soa_record) = input.soa_record else {
            self.lru.remove(&key);
            return CacheInsertOutcome::NotCachedInvalidSoa;
        };
        if soa_record.class != DnsClass::In {
            self.lru.remove(&key);
            return CacheInsertOutcome::NotCachedInvalidSoa;
        }

        //= references/rfc/rfc2308.txt#section-5
        //# This is done by
        //# including the SOA record from the zone in the authority section of
        //# the reply.
        //= references/rfc/rfc2308.txt#section-5
        //# When the authoritative server creates this record its TTL
        //# is taken from the minimum of the SOA.MINIMUM field and SOA's TTL.
        let Some(mut neg_ttl_secs) = negative_ttl(soa_record, input.target_name) else {
            self.lru.remove(&key);
            return CacheInsertOutcome::NotCachedInvalidSoa;
        };
        if let Some(bound) = input.chain_min_ttl {
            neg_ttl_secs = neg_ttl_secs.min(effective_ttl(bound));
        }

        let effective =
            Duration::from_secs(u64::from(neg_ttl_secs)).min(self.config.max_negative_ttl);

        if effective.is_zero() {
            self.lru.remove(&key);
            return CacheInsertOutcome::NotCachedZeroTtl;
        }

        let Some(valid_until) = now.checked_add(effective) else {
            self.lru.remove(&key);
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
        self.lru.insert(key, entry);
        CacheInsertOutcome::Cached { valid_until }
    }
}

/// Thread-safe shared wrapper around [`DnsCache`] for native targets.
///
/// Synchronization remains private to this owner: lock guards never cross
/// module boundaries or `.await` points.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug)]
pub(crate) struct SharedDnsCache {
    inner: std::sync::Arc<parking_lot::Mutex<DnsCache>>,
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
    pub(crate) fn new(config: DnsCacheConfig) -> Self {
        Self::with_generation(config, 0)
    }

    /// Creates a new shared DNS cache with `config` and initial topology
    /// `generation`.
    pub(crate) fn with_generation(config: DnsCacheConfig, generation: u64) -> Self {
        Self {
            inner: std::sync::Arc::new(parking_lot::Mutex::new(DnsCache::with_generation(
                config, generation,
            ))),
        }
    }

    /// Executes a short synchronous closure against the underlying [`DnsCache`]
    /// without exposing the lock guard outside this owner.
    pub(crate) fn with_cache<R>(&self, f: impl FnOnce(&mut DnsCache) -> R) -> R {
        let mut guard = self.inner.lock();
        f(&mut guard)
    }

    /// Returns the normalized cache configuration.
    pub(crate) fn config(&self) -> DnsCacheConfig {
        self.inner.lock().config()
    }

    /// Returns the currently tracked topology generation.
    pub(crate) fn generation(&self) -> u64 {
        self.inner.lock().generation()
    }

    /// Synchronizes topology `generation`, clearing all entries if changed.
    pub(crate) fn sync_generation(&self, generation: u64) -> bool {
        self.inner.lock().sync_generation(generation)
    }

    /// Returns the current number of stored entries.
    pub(crate) fn len(&self) -> usize {
        self.inner.lock().len()
    }

    /// Returns `true` if the cache holds no entries.
    pub(crate) fn is_empty(&self) -> bool {
        self.inner.lock().is_empty()
    }

    /// Clears all entries while preserving `config` and `generation`.
    pub(crate) fn clear(&self) {
        self.inner.lock().clear();
    }

    /// Removes the entry for `key`, if present.
    pub(crate) fn invalidate(&self, key: &CacheKey) -> bool {
        self.inner.lock().invalidate(key)
    }

    /// Evicts all entries past freshness and `stale_grace` at `now`.
    pub(crate) fn purge_expired(&self, now: Instant) -> usize {
        self.inner.lock().purge_expired(now)
    }

    /// Looks up a fresh (`now < valid_until`) entry for `key`, returning an
    /// owned clone after releasing the internal lock.
    pub(crate) fn lookup(&self, key: &CacheKey, now: Instant) -> Option<CacheEntry> {
        self.inner.lock().lookup(key, now).cloned()
    }

    /// Looks up an expired entry inside the RFC 8767 serve-stale grace window,
    /// returning an owned clone after releasing the internal lock.
    pub(crate) fn lookup_stale(&self, key: &CacheKey, now: Instant) -> Option<CacheEntry> {
        self.inner.lock().lookup_stale(key, now).cloned()
    }

    /// Inserts a validated positive RRset for `key` at `now`.
    pub(crate) fn insert_positive(
        &self,
        key: CacheKey,
        input: PositiveEntryInput,
        now: Instant,
    ) -> CacheInsertOutcome {
        self.inner.lock().insert_positive(key, input, now)
    }

    /// Inserts a negative (`NXDOMAIN` or `NODATA`) entry for `key` at `now`.
    pub(crate) fn insert_negative(
        &self,
        key: CacheKey,
        input: NegativeEntryInput<'_>,
        now: Instant,
    ) -> CacheInsertOutcome {
        self.inner.lock().insert_negative(key, input, now)
    }
}
