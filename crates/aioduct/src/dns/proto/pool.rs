//! Pure Sans-IO DNS connection-pool bucket containers and per-exchange retry,
//! eviction, and fallback policies.
//!
//! Runtime-free, socket-free, lock-free, `async`-free, and
//! `#![forbid(unsafe_code)]`. All time flows through explicit [`MonoTime`]
//! arguments and every mutating operation returns evicted, discarded, replaced,
//! or cleared handles by value so callers drop or retire them strictly outside
//! any lock or borrow guard.
//!
//! Covers:
//! - [`MuxPoolBucket`]: RFC 7766 §6.2.2 / RFC 7858 §3.4 / RFC 9250 §4.2 /
//!   RFC 8484 over RFC 9114 single-flight dial coalescing, multiplexed handle
//!   checkout, and 3-tier LRU bucket eviction for TCP, DoT, DoQ, and DoH3.
//! - [`DohPoolBucket`]: RFC 8484 §5.2 HTTP/2 multiplexed handle + HTTP/1.1
//!   LIFO idle queue + single-flight dial coalescing (including bypass after
//!   observing an HTTP/1.1 peer) with 3-tier LRU bucket eviction.
//! - [`IdlePoolBucket`]: LIFO keep-alive idle queues with monotonic idle-TTL
//!   expiration, per-key caps, and LRU bucket eviction for custom
//!   `RuntimeCompletion` runtimes.
//! - Attempt policies: [`FramedAttemptPolicy`], [`QuicAttemptPolicy`],
//!   [`DohAttemptPolicy`], and [`InlineKeepAliveAttemptPolicy`].

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::time::Duration;

use super::framed::is_retryable_framed_close;
use super::pool_conn::is_idle_fresh;
use super::{ConnReuse, H2ConnAction, RetryDisposition};
use crate::core::time::MonoTime;
use crate::dns::DnsError;

/// Internal tuning bounds for DNS connection pools.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DnsPoolConfig {
    /// Idle timeout for plain DNS-over-TCP connections (RFC 7766 §6.2.3).
    pub(crate) tcp_idle_timeout: Duration,
    /// Idle timeout for encrypted DoT / DoH / DoQ / DoH3 connections
    /// (RFC 7858 §3.4 / RFC 8484 §5.2 / RFC 9250 §4.4).
    pub(crate) encrypted_idle_timeout: Duration,
    /// Maximum concurrent pipelined or multiplexed in-flight queries per
    /// TCP, DoT, DoH, DoQ, or DoH3 connection.
    pub(crate) max_in_flight_per_conn: usize,
    /// Maximum idle non-multiplexed connections cached per server key.
    pub(crate) max_idle_per_key: usize,
    /// Maximum distinct server keys cached per runtime bucket.
    pub(crate) max_server_buckets: usize,
}

impl Default for DnsPoolConfig {
    fn default() -> Self {
        Self::default_config()
    }
}

impl DnsPoolConfig {
    pub(crate) const fn default_config() -> Self {
        Self {
            tcp_idle_timeout: Duration::from_secs(10),
            encrypted_idle_timeout: Duration::from_secs(30),
            max_in_flight_per_conn: 64,
            max_idle_per_key: 4,
            max_server_buckets: 64,
        }
    }

    pub(crate) const fn idle_limits(self) -> IdlePoolLimits {
        IdlePoolLimits {
            max_idle_per_key: self.max_idle_per_key,
            max_buckets: self.max_server_buckets,
        }
    }
}

/// Capacity bounds for idle keep-alive queues (`max_idle_per_key` connections
/// per server key across up to `max_buckets.max(1)` server keys).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IdlePoolLimits {
    pub(crate) max_idle_per_key: usize,
    pub(crate) max_buckets: usize,
}

/// Whether a DoH checkout should coalesce onto an in-flight dial or start a
/// fresh dial immediately (after observing an HTTP/1.1 peer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DialWaitPolicy {
    WaitForInFlightDial,
    BypassInFlightDial,
}

/// Whether a DoH checkout may reuse an idle HTTP/1.1 keep-alive connection or
/// must bypass idle H1 sockets to dial fresh on retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IdleH1Policy {
    AllowIdle,
    DialFresh,
}

/// Checkout policy inputs for [`DohPoolBucket::acquire`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DohAcquirePolicy {
    pub(crate) dial_wait: DialWaitPolicy,
    pub(crate) idle_h1: IdleH1Policy,
}

/// Caller-provided liveness, stream-permit, and dial-slot hooks for
/// [`DohPoolBucket::acquire`].
pub(crate) struct DohAcquireHooks<FUsable, FPermit, FH1, FDial> {
    pub(crate) is_h2_usable: FUsable,
    pub(crate) try_acquire_h2: FPermit,
    pub(crate) is_h1_fresh: FH1,
    pub(crate) make_dial: FDial,
}

/// Observed usability of a multiplexed pooled connection immediately after a
/// query attempt failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConnUsability {
    Usable,
    Unusable,
}

/// Whether a failed DNS exchange attempt should retry once on a fresh
/// connection or surface the error immediately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RetryAction {
    Retry,
    Fail,
}

/// Whether a multiplexed pooled connection should remain cached or be evicted
/// after a failed exchange attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConnEviction {
    Keep,
    Evict,
}

/// Pool eviction and retry action after a failed multiplexed pooled exchange
/// attempt (DoQ, DoH3, or HTTP/2 DoH).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PooledFailureAction {
    pub(crate) eviction: ConnEviction,
    pub(crate) retry: RetryAction,
}

/// Internal LRU-timestamped bucket entry contract shared by
/// [`MuxPoolBucket`], [`DohPoolBucket`], and [`IdlePoolBucket`].
trait LruEntry: Default {
    fn last_touched(&self) -> u64;
    fn set_last_touched(&mut self, touch: u64);
}

/// Allocate the next strictly increasing LRU touch sequence number.
///
/// If `*touch_seq` reaches `u64::MAX`, renumbers all existing entries in place
/// in ascending `last_touched` order (`1..=len`) without cloning or rehashing
/// keys so LRU eviction never suffers wraparound inversion.
fn next_touch_with_renormalize<K, V: LruEntry>(
    touch_seq: &mut u64,
    entries: &mut HashMap<K, V>,
) -> u64 {
    if let Some(next) = touch_seq.checked_add(1) {
        *touch_seq = next;
        return next;
    }
    let mut ranked: Vec<&mut V> = entries.values_mut().collect();
    ranked.sort_by_key(|entry| entry.last_touched());
    let mut next: u64 = 0;
    for entry in ranked {
        next = next.saturating_add(1);
        entry.set_last_touched(next);
    }
    next = next.saturating_add(1);
    *touch_seq = next;
    next
}

/// Select the victim key for 3-tier LRU eviction when inserting a new key into
/// a full bucket (`entries.len() >= max_buckets.max(1)`):
/// 1. Oldest entry with no active dial and no usable cached connection.
/// 2. Oldest entry with no active dial.
/// 3. Oldest entry overall.
fn select_three_tier_eviction_key<K, V>(
    entries: &HashMap<K, V>,
    has_dial: impl Fn(&V) -> bool,
    mut has_usable_conn: impl FnMut(&V) -> bool,
) -> Option<K>
where
    K: Clone,
    V: LruEntry,
{
    let mut tier1: Option<(&K, u64)> = None;
    let mut tier2: Option<(&K, u64)> = None;
    let mut tier3: Option<(&K, u64)> = None;

    for (key, entry) in entries {
        let touch = entry.last_touched();
        if tier3.is_none_or(|(_, best)| touch < best) {
            tier3 = Some((key, touch));
        }
        if !has_dial(entry) {
            if tier2.is_none_or(|(_, best)| touch < best) {
                tier2 = Some((key, touch));
            }
            if tier1.is_none_or(|(_, best)| touch < best) && !has_usable_conn(entry) {
                tier1 = Some((key, touch));
            }
        }
    }

    tier1.or(tier2).or(tier3).map(|(key, _)| key.clone())
}

/// Look up `key` without cloning on cache hits, or insert a default entry on
/// misses, stamp `last_touched = touch`, and run `f`.
fn with_touched_map_entry<K, V, R>(
    entries: &mut HashMap<K, V>,
    key: &K,
    touch: u64,
    f: impl FnOnce(&mut V) -> R,
) -> R
where
    K: Eq + Hash + Clone,
    V: LruEntry,
{
    if let Some(entry) = entries.get_mut(key) {
        entry.set_last_touched(touch);
        f(entry)
    } else {
        let entry = entries.entry(key.clone()).or_default();
        entry.set_last_touched(touch);
        f(entry)
    }
}

/// Remove and return an optional slot inside `entries[key]` when `predicate`
/// matches.
fn take_slot_if<K, V, T>(
    entries: &mut HashMap<K, V>,
    key: &K,
    slot_mut: impl FnOnce(&mut V) -> &mut Option<T>,
    predicate: impl FnOnce(&T) -> bool,
) -> Option<T>
where
    K: Eq + Hash,
{
    let entry = entries.get_mut(key)?;
    let slot = slot_mut(entry);
    slot.take_if(|val| predicate(val))
}

// ── Multiplexed single-flight pool bucket (TCP/DoT, DoQ, DoH3) ───────────────

struct MuxEntry<H, D> {
    conn: Option<H>,
    dial: Option<D>,
    last_touched: u64,
}

impl<H, D> Default for MuxEntry<H, D> {
    fn default() -> Self {
        Self {
            conn: None,
            dial: None,
            last_touched: 0,
        }
    }
}

impl<H, D> LruEntry for MuxEntry<H, D> {
    fn last_touched(&self) -> u64 {
        self.last_touched
    }

    fn set_last_touched(&mut self, touch: u64) {
        self.last_touched = touch;
    }
}

/// Entry evicted from [`MuxPoolBucket`] due to LRU capacity pressure.
///
/// Returned by value so callers retire or drop the connection handle and dial
/// slot strictly outside any bucket lock or borrow guard.
#[must_use = "drop or retire evicted handles outside the bucket lock"]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct EvictedMuxEntry<H, D> {
    pub(crate) conn: Option<H>,
    pub(crate) dial: Option<D>,
}

/// Decision produced by [`MuxPoolBucket::acquire`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MuxAcquireDecision<H, D> {
    /// Reuse an existing usable multiplexed connection handle.
    UseHandle(H),
    /// Coalesce onto an in-flight dial already led by another caller.
    WaitDial(D),
    /// Lead a fresh dial using the newly installed single-flight dial slot.
    LeadDial(D),
}

/// Full outcome of [`MuxPoolBucket::acquire`], separating the caller decision
/// from any unusable/expired connection handle or evicted bucket entry to
/// retire/drop out of lock.
#[must_use = "drop or retire returned handles outside the bucket lock"]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct MuxAcquireOutcome<H, D> {
    pub(crate) decision: MuxAcquireDecision<H, D>,
    pub(crate) evicted_conn: Option<H>,
    pub(crate) evicted_entry: Option<EvictedMuxEntry<H, D>>,
}

/// Outcome of [`MuxPoolBucket::install`], returning any replaced connection
/// handle and LRU-evicted bucket entry to retire/drop out of lock.
#[must_use = "drop or retire returned handles outside the bucket lock"]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct MuxInstallOutcome<H, D> {
    pub(crate) replaced_conn: Option<H>,
    pub(crate) evicted_entry: Option<EvictedMuxEntry<H, D>>,
}

/// Pure single-flight multiplexed connection bucket keyed by `K`.
///
/// Enforces bounded distinct server keys (`max_buckets.max(1)`) with uniform
/// 3-tier LRU eviction:
/// 1. Oldest entry with no active dial and no usable connection.
/// 2. Oldest entry with no active dial.
/// 3. Oldest entry overall.
///
/// Callers are expected to pass a consistent `max_buckets` cap for a given
/// bucket instance; each insertion evicts at most one entry when at capacity.
pub(crate) struct MuxPoolBucket<K, H, D> {
    entries: HashMap<K, MuxEntry<H, D>>,
    touch_seq: u64,
}

impl<K, H, D> Default for MuxPoolBucket<K, H, D> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, H, D> MuxPoolBucket<K, H, D> {
    pub(crate) fn new() -> Self {
        Self {
            entries: HashMap::new(),
            touch_seq: 0,
        }
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

impl<K, H, D> MuxPoolBucket<K, H, D>
where
    K: Eq + Hash + Clone,
    H: Clone,
    D: Clone,
{
    fn ensure_capacity(
        &mut self,
        key: &K,
        max_buckets: usize,
        is_usable: &mut impl FnMut(&H) -> bool,
    ) -> Option<EvictedMuxEntry<H, D>> {
        if self.entries.contains_key(key) || self.entries.len() < max_buckets.max(1) {
            return None;
        }
        let evict_key = select_three_tier_eviction_key(
            &self.entries,
            |entry| entry.dial.is_some(),
            |entry| entry.conn.as_ref().is_some_and(&mut *is_usable),
        )?;
        let removed = self.entries.remove(&evict_key)?;
        Some(EvictedMuxEntry {
            conn: removed.conn,
            dial: removed.dial,
        })
    }

    /// Check out a usable multiplexed handle, coalesce onto an in-flight dial,
    /// or install a new dial slot to lead the dial for `key`.
    pub(crate) fn acquire(
        &mut self,
        key: &K,
        max_buckets: usize,
        mut is_usable: impl FnMut(&H) -> bool,
        make_dial: impl FnOnce() -> D,
    ) -> MuxAcquireOutcome<H, D> {
        let evicted_entry = self.ensure_capacity(key, max_buckets, &mut is_usable);
        let touch = next_touch_with_renormalize(&mut self.touch_seq, &mut self.entries);
        with_touched_map_entry(&mut self.entries, key, touch, |entry| {
            let mut evicted_conn = None;
            //= references/rfc/rfc9250.txt#section-4.4
            //# When a client prepares to send a new DNS
            //# query to the server, it SHOULD check whether the idle time is
            //# sufficiently lower than the idle timer.  If it is, the client SHOULD
            //# send the DNS query over the existing connection.  If not, the client
            //# SHOULD establish a new connection and send the query over that
            //# connection.
            if let Some(handle) = &entry.conn {
                if is_usable(handle) {
                    return MuxAcquireOutcome {
                        decision: MuxAcquireDecision::UseHandle(handle.clone()),
                        evicted_conn: None,
                        evicted_entry,
                    };
                }
                evicted_conn = entry.conn.take();
            }
            if let Some(dial) = &entry.dial {
                return MuxAcquireOutcome {
                    decision: MuxAcquireDecision::WaitDial(dial.clone()),
                    evicted_conn,
                    evicted_entry,
                };
            }
            //= references/rfc/rfc7766.txt#section-6.2.2
            //# To mitigate the risk of unintentional server overload, DNS clients
            //# MUST take care to minimize the number of concurrent TCP connections
            //# made to any individual server.  It is RECOMMENDED that for any given
            //# client/server interaction there SHOULD be no more than one connection
            //# for regular queries, one for zone transfers, and one for each
            //# protocol that is being used on top of TCP (for example, if the
            //# resolver was using TLS).
            let slot = make_dial();
            entry.dial = Some(slot.clone());
            MuxAcquireOutcome {
                decision: MuxAcquireDecision::LeadDial(slot),
                evicted_conn,
                evicted_entry,
            }
        })
    }

    /// Install a freshly dialed multiplexed handle for `key`, returning any
    /// replaced handle and any LRU-evicted entry.
    pub(crate) fn install(
        &mut self,
        key: &K,
        handle: H,
        max_buckets: usize,
        mut is_usable: impl FnMut(&H) -> bool,
    ) -> MuxInstallOutcome<H, D> {
        let evicted_entry = self.ensure_capacity(key, max_buckets, &mut is_usable);
        let touch = next_touch_with_renormalize(&mut self.touch_seq, &mut self.entries);
        let replaced_conn = with_touched_map_entry(&mut self.entries, key, touch, |entry| {
            entry.conn.replace(handle)
        });
        MuxInstallOutcome {
            replaced_conn,
            evicted_entry,
        }
    }

    /// Remove and return the pooled handle for `key` if `predicate` matches it
    /// (typically comparing connection IDs to prevent evicting a newer handle).
    #[must_use = "drop or retire returned handle outside the bucket lock"]
    pub(crate) fn evict_conn_if(
        &mut self,
        key: &K,
        predicate: impl FnOnce(&H) -> bool,
    ) -> Option<H> {
        take_slot_if(&mut self.entries, key, |entry| &mut entry.conn, predicate)
    }

    /// Remove and return the in-flight dial slot for `key` if `predicate`
    /// matches it (typically comparing dial-slot IDs).
    #[must_use = "drop returned dial slot outside the bucket lock"]
    pub(crate) fn clear_dial_if(
        &mut self,
        key: &K,
        predicate: impl FnOnce(&D) -> bool,
    ) -> Option<D> {
        take_slot_if(&mut self.entries, key, |entry| &mut entry.dial, predicate)
    }

    /// Remove and return every pooled entry for out-of-lock retirement/drop
    /// (for example on system DNS topology generation rotation).
    #[must_use = "drop or retire drained entries outside the bucket lock"]
    pub(crate) fn drain_all(&mut self) -> Vec<EvictedMuxEntry<H, D>> {
        self.touch_seq = 0;
        self.entries
            .drain()
            .map(|(_, entry)| EvictedMuxEntry {
                conn: entry.conn,
                dial: entry.dial,
            })
            .collect()
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn contains_key(&self, key: &K) -> bool {
        self.entries.contains_key(key)
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn has_conn(&self, key: &K) -> bool {
        self.entries.get(key).is_some_and(|e| e.conn.is_some())
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn has_dial(&self, key: &K) -> bool {
        self.entries.get(key).is_some_and(|e| e.dial.is_some())
    }
}

// ── DoH hybrid pool bucket (H2 mux + H1 LIFO idle + single-flight dial) ──────

struct DohEntry<H2, H1, D> {
    h2: Option<H2>,
    h1_idle: VecDeque<H1>,
    dial: Option<D>,
    last_touched: u64,
}

impl<H2, H1, D> Default for DohEntry<H2, H1, D> {
    fn default() -> Self {
        Self {
            h2: None,
            h1_idle: VecDeque::new(),
            dial: None,
            last_touched: 0,
        }
    }
}

impl<H2, H1, D> LruEntry for DohEntry<H2, H1, D> {
    fn last_touched(&self) -> u64 {
        self.last_touched
    }

    fn set_last_touched(&mut self, touch: u64) {
        self.last_touched = touch;
    }
}

/// Entry evicted from [`DohPoolBucket`] due to LRU capacity pressure.
#[must_use = "drop evicted handles outside the bucket lock"]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct EvictedDohEntry<H2, H1, D> {
    pub(crate) h2: Option<H2>,
    pub(crate) h1_idle: Vec<H1>,
    pub(crate) dial: Option<D>,
}

/// Decision produced by [`DohPoolBucket::acquire`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DohAcquireDecision<H2, G, H1, D> {
    /// Reuse the pooled HTTP/2 connection together with its caller-produced
    /// stream permit/guard `G`.
    UseH2 { handle: H2, permit: G },
    /// Reuse a fresh idle HTTP/1.1 keep-alive connection.
    UseIdleH1(H1),
    /// Coalesce onto an in-flight dial already led by another caller.
    WaitDial(D),
    /// Lead a fresh dial using the newly created dial slot.
    LeadDial(D),
}

/// Full outcome of [`DohPoolBucket::acquire`], returning expired H1 sockets,
/// an unusable H2 handle, and any LRU-evicted entry to drop out of lock.
#[must_use = "drop returned handles outside the bucket lock"]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DohAcquireOutcome<H2, G, H1, D> {
    pub(crate) decision: DohAcquireDecision<H2, G, H1, D>,
    pub(crate) discarded_h1: Vec<H1>,
    pub(crate) evicted_h2: Option<H2>,
    pub(crate) evicted_entry: Option<EvictedDohEntry<H2, H1, D>>,
}

/// Outcome of [`DohPoolBucket::park_idle_h1`].
#[must_use = "drop evicted handles outside the bucket lock"]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DohParkH1Outcome<H2, H1, D> {
    pub(crate) evicted_h1: Vec<H1>,
    pub(crate) evicted_entry: Option<EvictedDohEntry<H2, H1, D>>,
}

/// Outcome of [`DohPoolBucket::install_h2`].
#[must_use = "drop replaced or evicted handles outside the bucket lock"]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DohInstallH2Outcome<H2, H1, D> {
    pub(crate) replaced_h2: Option<H2>,
    pub(crate) evicted_entry: Option<EvictedDohEntry<H2, H1, D>>,
}

/// Pure RFC 8484 §5.2 DoH pool bucket combining an HTTP/2 multiplexed handle,
/// a LIFO HTTP/1.1 keep-alive queue, and single-flight dial coalescing with
/// 3-tier LRU eviction:
/// 1. Oldest entry with no active dial, no usable H2 handle, and no fresh idle
///    H1 sockets.
/// 2. Oldest entry with no active dial.
/// 3. Oldest entry overall.
///
/// Callers are expected to pass a consistent `max_buckets` cap for a given
/// bucket instance; each insertion evicts at most one entry when at capacity.
pub(crate) struct DohPoolBucket<K, H2, H1, D> {
    entries: HashMap<K, DohEntry<H2, H1, D>>,
    touch_seq: u64,
}

impl<K, H2, H1, D> Default for DohPoolBucket<K, H2, H1, D> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, H2, H1, D> DohPoolBucket<K, H2, H1, D> {
    pub(crate) fn new() -> Self {
        Self {
            entries: HashMap::new(),
            touch_seq: 0,
        }
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

impl<K, H2, H1, D> DohPoolBucket<K, H2, H1, D>
where
    K: Eq + Hash + Clone,
    H2: Clone,
    D: Clone,
{
    fn ensure_capacity(
        &mut self,
        key: &K,
        max_buckets: usize,
        is_h2_usable: &mut impl FnMut(&H2) -> bool,
        is_h1_fresh: &mut impl FnMut(&H1) -> bool,
    ) -> Option<EvictedDohEntry<H2, H1, D>> {
        if self.entries.contains_key(key) || self.entries.len() < max_buckets.max(1) {
            return None;
        }
        let evict_key = select_three_tier_eviction_key(
            &self.entries,
            |entry| entry.dial.is_some(),
            |entry| {
                entry.h2.as_ref().is_some_and(&mut *is_h2_usable)
                    || entry.h1_idle.iter().any(&mut *is_h1_fresh)
            },
        )?;
        let removed = self.entries.remove(&evict_key)?;
        Some(EvictedDohEntry {
            h2: removed.h2,
            h1_idle: removed.h1_idle.into_iter().collect(),
            dial: removed.dial,
        })
    }

    /// Check out an HTTP/2 stream permit, a fresh idle HTTP/1.1 connection, a
    /// coalesced in-flight dial, or a new dial slot for `key`.
    ///
    /// - If `entry.h2` is usable but `try_acquire_h2` returns `None` (at
    ///   `max_in_flight_per_conn`), `entry.h2` remains pooled and checkout falls
    ///   through to idle H1 or a fresh dial.
    /// - If `policy.dial_wait == BypassInFlightDial` while `entry.dial` is
    ///   already present, the bypassing caller receives a detached `LeadDial`
    ///   slot without overwriting `entry.dial`.
    pub(crate) fn acquire<G, FUsable, FPermit, FH1, FDial>(
        &mut self,
        key: &K,
        max_buckets: usize,
        policy: DohAcquirePolicy,
        mut hooks: DohAcquireHooks<FUsable, FPermit, FH1, FDial>,
    ) -> DohAcquireOutcome<H2, G, H1, D>
    where
        FUsable: FnMut(&H2) -> bool,
        FPermit: FnOnce(&H2) -> Option<G>,
        FH1: FnMut(&H1) -> bool,
        FDial: FnOnce() -> D,
    {
        let evicted_entry = self.ensure_capacity(
            key,
            max_buckets,
            &mut hooks.is_h2_usable,
            &mut hooks.is_h1_fresh,
        );
        let touch = next_touch_with_renormalize(&mut self.touch_seq, &mut self.entries);
        with_touched_map_entry(&mut self.entries, key, touch, |entry| {
            let mut evicted_h2 = None;
            let mut discarded_h1 = Vec::new();
            //= references/rfc/rfc8484.txt#section-5.2
            //# HTTP/2 [RFC7540] is the minimum RECOMMENDED version of HTTP for use
            //# with DoH.
            if let Some(h2) = &entry.h2 {
                if !(hooks.is_h2_usable)(h2) {
                    evicted_h2 = entry.h2.take();
                } else if let Some(permit) = (hooks.try_acquire_h2)(h2) {
                    return DohAcquireOutcome {
                        decision: DohAcquireDecision::UseH2 {
                            handle: h2.clone(),
                            permit,
                        },
                        discarded_h1,
                        evicted_h2: None,
                        evicted_entry,
                    };
                }
            }
            if policy.idle_h1 == IdleH1Policy::AllowIdle {
                while let Some(h1) = entry.h1_idle.pop_back() {
                    if (hooks.is_h1_fresh)(&h1) {
                        return DohAcquireOutcome {
                            decision: DohAcquireDecision::UseIdleH1(h1),
                            discarded_h1,
                            evicted_h2,
                            evicted_entry,
                        };
                    }
                    discarded_h1.push(h1);
                }
            }
            if policy.dial_wait == DialWaitPolicy::WaitForInFlightDial
                && let Some(dial) = &entry.dial
            {
                return DohAcquireOutcome {
                    decision: DohAcquireDecision::WaitDial(dial.clone()),
                    discarded_h1,
                    evicted_h2,
                    evicted_entry,
                };
            }
            let slot = (hooks.make_dial)();
            if entry.dial.is_none() {
                entry.dial = Some(slot.clone());
            }
            DohAcquireOutcome {
                decision: DohAcquireDecision::LeadDial(slot),
                discarded_h1,
                evicted_h2,
                evicted_entry,
            }
        })
    }

    /// Return a reusable HTTP/1.1 keep-alive connection to `key`'s LIFO queue,
    /// enforcing `limits.max_idle_per_key` (trimming oldest from front) and
    /// `limits.max_buckets`.
    pub(crate) fn park_idle_h1(
        &mut self,
        key: &K,
        h1: H1,
        limits: IdlePoolLimits,
        mut is_h2_usable: impl FnMut(&H2) -> bool,
        mut is_h1_fresh: impl FnMut(&H1) -> bool,
    ) -> DohParkH1Outcome<H2, H1, D> {
        if limits.max_idle_per_key == 0 {
            return DohParkH1Outcome {
                evicted_h1: vec![h1],
                evicted_entry: None,
            };
        }
        let evicted_entry =
            self.ensure_capacity(key, limits.max_buckets, &mut is_h2_usable, &mut is_h1_fresh);
        let touch = next_touch_with_renormalize(&mut self.touch_seq, &mut self.entries);
        let evicted_h1 = with_touched_map_entry(&mut self.entries, key, touch, |entry| {
            let mut evicted_h1 = Vec::new();
            while entry.h1_idle.len() >= limits.max_idle_per_key {
                if let Some(old) = entry.h1_idle.pop_front() {
                    evicted_h1.push(old);
                }
            }
            entry.h1_idle.push_back(h1);
            evicted_h1
        });
        DohParkH1Outcome {
            evicted_h1,
            evicted_entry,
        }
    }

    /// Install a freshly handshaken HTTP/2 handle for `key`.
    pub(crate) fn install_h2(
        &mut self,
        key: &K,
        h2: H2,
        max_buckets: usize,
        mut is_h2_usable: impl FnMut(&H2) -> bool,
        mut is_h1_fresh: impl FnMut(&H1) -> bool,
    ) -> DohInstallH2Outcome<H2, H1, D> {
        let evicted_entry =
            self.ensure_capacity(key, max_buckets, &mut is_h2_usable, &mut is_h1_fresh);
        let touch = next_touch_with_renormalize(&mut self.touch_seq, &mut self.entries);
        let replaced_h2 =
            with_touched_map_entry(&mut self.entries, key, touch, |entry| entry.h2.replace(h2));
        DohInstallH2Outcome {
            replaced_h2,
            evicted_entry,
        }
    }

    /// Remove and return the pooled HTTP/2 handle for `key` if `predicate`
    /// matches it.
    #[must_use = "drop returned handle outside the bucket lock"]
    pub(crate) fn evict_h2_if(
        &mut self,
        key: &K,
        predicate: impl FnOnce(&H2) -> bool,
    ) -> Option<H2> {
        take_slot_if(&mut self.entries, key, |entry| &mut entry.h2, predicate)
    }

    /// Remove and return the in-flight dial slot for `key` if `predicate`
    /// matches it.
    #[must_use = "drop returned dial slot outside the bucket lock"]
    pub(crate) fn clear_dial_if(
        &mut self,
        key: &K,
        predicate: impl FnOnce(&D) -> bool,
    ) -> Option<D> {
        take_slot_if(&mut self.entries, key, |entry| &mut entry.dial, predicate)
    }

    /// Remove and return every pooled DoH entry for out-of-lock drop (for
    /// example on system DNS topology generation rotation).
    #[must_use = "drop drained entries outside the bucket lock"]
    pub(crate) fn drain_all(&mut self) -> Vec<EvictedDohEntry<H2, H1, D>> {
        self.touch_seq = 0;
        self.entries
            .drain()
            .map(|(_, entry)| EvictedDohEntry {
                h2: entry.h2,
                h1_idle: entry.h1_idle.into_iter().collect(),
                dial: entry.dial,
            })
            .collect()
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn contains_key(&self, key: &K) -> bool {
        self.entries.contains_key(key)
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn has_h2(&self, key: &K) -> bool {
        self.entries.get(key).is_some_and(|e| e.h2.is_some())
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn h1_idle_len(&self, key: &K) -> usize {
        self.entries.get(key).map_or(0, |e| e.h1_idle.len())
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn has_dial(&self, key: &K) -> bool {
        self.entries.get(key).is_some_and(|e| e.dial.is_some())
    }
}

// ── Inline LIFO idle keep-alive bucket (custom RuntimeCompletion runtimes) ───

struct IdleEntry<C> {
    conns: VecDeque<(C, MonoTime)>,
    last_touched: u64,
}

impl<C> Default for IdleEntry<C> {
    fn default() -> Self {
        Self {
            conns: VecDeque::new(),
            last_touched: 0,
        }
    }
}

impl<C> LruEntry for IdleEntry<C> {
    fn last_touched(&self) -> u64 {
        self.last_touched
    }

    fn set_last_touched(&mut self, touch: u64) {
        self.last_touched = touch;
    }
}

/// Outcome of [`IdlePoolBucket::pop_fresh`] or [`IdlePoolBucket::pop_usable`].
#[must_use = "drop discarded connections outside the bucket lock"]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct IdlePopOutcome<C> {
    pub(crate) conn: Option<C>,
    pub(crate) discarded: Vec<C>,
}

/// Pure LIFO idle keep-alive pool keyed by `K` with monotonic idle-TTL
/// expiration, per-key caps, and LRU bucket eviction.
///
/// Callers are expected to pass a consistent `max_buckets` cap for a given
/// bucket instance; each insertion evicts at most one bucket when at capacity.
pub(crate) struct IdlePoolBucket<K, C> {
    entries: HashMap<K, IdleEntry<C>>,
    touch_seq: u64,
}

impl<K, C> Default for IdlePoolBucket<K, C> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, C> IdlePoolBucket<K, C> {
    pub(crate) fn new() -> Self {
        Self {
            entries: HashMap::new(),
            touch_seq: 0,
        }
    }

    /// Remove and return every parked idle connection across all server keys
    /// for out-of-lock drop (for example on system DNS topology generation
    /// rotation).
    #[must_use = "drop drained connections outside the bucket lock"]
    pub(crate) fn drain_all(&mut self) -> Vec<C> {
        self.touch_seq = 0;
        let mut drained = Vec::new();
        for (_, entry) in self.entries.drain() {
            drained.extend(entry.conns.into_iter().map(|(conn, _)| conn));
        }
        drained
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

impl<K, C> IdlePoolBucket<K, C>
where
    K: Eq + Hash + Clone,
{
    /// Pop the most recently parked idle connection for `key` that satisfies
    /// `is_usable(conn, last_used)`. Removes `key` once its queue becomes
    /// empty and returns all rejected/expired connections to drop out of lock.
    pub(crate) fn pop_usable(
        &mut self,
        key: &K,
        mut is_usable: impl FnMut(&C, MonoTime) -> bool,
    ) -> IdlePopOutcome<C> {
        let mut discarded = Vec::new();
        let Some(entry) = self.entries.get_mut(key) else {
            return IdlePopOutcome {
                conn: None,
                discarded,
            };
        };
        let mut found = None;
        while let Some((conn, last_used)) = entry.conns.pop_back() {
            if is_usable(&conn, last_used) {
                found = Some(conn);
                break;
            }
            discarded.push(conn);
        }
        if entry.conns.is_empty() {
            self.entries.remove(key);
        }
        IdlePopOutcome {
            conn: found,
            discarded,
        }
    }

    /// Pop the most recently parked idle connection for `key` whose age on
    /// [`MonoTime`] is strictly less than `idle_timeout`.
    pub(crate) fn pop_fresh(
        &mut self,
        key: &K,
        now: MonoTime,
        idle_timeout: Duration,
    ) -> IdlePopOutcome<C> {
        //= references/rfc/rfc7766.txt#section-6.2.3
        //# To mitigate the risk of unintentional server overload, DNS clients
        //# MUST take care to minimise the idle time of established DNS-over-TCP
        //# sessions made to any individual server.  DNS clients SHOULD close the
        //# TCP connection of an idle session, unless an idle timeout has been
        //# established using some other signalling mechanism, for example,
        //# [edns-tcp-keepalive].
        self.pop_usable(key, |_, last_used| {
            is_idle_fresh(last_used, now, idle_timeout)
        })
    }

    /// Park an idle connection under `key` at timestamp `now`, enforcing
    /// `limits.max_idle_per_key` (oldest trimmed from front) and
    /// `limits.max_buckets.max(1)` (oldest bucket evicted by LRU). Returns all
    /// evicted connections (or `vec![conn]` immediately when
    /// `limits.max_idle_per_key == 0`).
    #[must_use = "drop evicted connections outside the bucket lock"]
    pub(crate) fn push(
        &mut self,
        key: K,
        conn: C,
        now: MonoTime,
        limits: IdlePoolLimits,
    ) -> Vec<C> {
        if limits.max_idle_per_key == 0 {
            return vec![conn];
        }
        let mut evicted = Vec::new();
        if !self.entries.contains_key(&key)
            && self.entries.len() >= limits.max_buckets.max(1)
            && let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_touched)
                .map(|(k, _)| k.clone())
            && let Some(mut evicted_entry) = self.entries.remove(&oldest_key)
        {
            evicted.extend(evicted_entry.conns.drain(..).map(|(c, _)| c));
        }
        let touch = next_touch_with_renormalize(&mut self.touch_seq, &mut self.entries);
        let entry = self.entries.entry(key).or_default();
        entry.last_touched = touch;
        while entry.conns.len() >= limits.max_idle_per_key {
            if let Some((old, _)) = entry.conns.pop_front() {
                evicted.push(old);
            }
        }
        entry.conns.push_back((conn, now));
        evicted
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn contains_key(&self, key: &K) -> bool {
        self.entries.contains_key(key)
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn idle_len(&self, key: &K) -> usize {
        self.entries.get(key).map_or(0, |e| e.conns.len())
    }
}

// ── Per-exchange retry, eviction, and fallback policies ──────────────────────

/// Action to take after a failed pooled TCP/DoT exchange attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FramedFailureAction {
    /// Retry once more through the connection pool on a fresh connection.
    RetryPooled,
    /// Run a single dedicated unpooled exchange so concurrent callers against
    /// legacy close-after-one servers never starve each other.
    FallbackUnpooled,
    /// Surface the error without further retries.
    Fail,
}

/// Pure per-exchange retry/fallback state machine for pooled TCP and DoT
/// queries (RFC 7766 §6.2.4, RFC 7858 §3.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FramedAttemptPolicy {
    retries: u8,
}

impl FramedAttemptPolicy {
    pub(crate) const fn new() -> Self {
        Self { retries: 0 }
    }

    /// Record a pooled send failure (the caller always evicts the failed
    /// handle) and decide whether to retry pooled, fall back to a dedicated
    /// unpooled exchange, or fail.
    pub(crate) fn on_failure(&mut self, retry: RetryDisposition) -> FramedFailureAction {
        //= references/rfc/rfc7766.txt#section-6.2.4
        //# DNS clients SHOULD retry unanswered queries if the connection closes
        //# before receiving all outstanding responses.
        //= references/rfc/rfc7858.txt#section-3.4
        //# As with current DNS over TCP, clients
        //# MUST handle abrupt closes and be prepared to reestablish connections
        //# and/or retry queries.
        if retry != RetryDisposition::Retryable {
            return FramedFailureAction::Fail;
        }
        match self.retries {
            0 => {
                self.retries = 1;
                FramedFailureAction::RetryPooled
            }
            1 => {
                self.retries = 2;
                FramedFailureAction::FallbackUnpooled
            }
            _ => FramedFailureAction::Fail,
        }
    }
}

/// Pure per-exchange retry and eviction policy for pooled DoQ (RFC 9250) and
/// DoH3 (RFC 8484 over RFC 9114) queries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct QuicAttemptPolicy {
    retried: bool,
}

impl QuicAttemptPolicy {
    pub(crate) const fn new() -> Self {
        Self { retried: false }
    }

    /// Decide eviction and retry after a pooled DoQ send failure.
    ///
    /// A first retryable failure always evicts the failing connection so the
    /// retry dials fresh; otherwise the connection is evicted only when it is
    /// no longer usable.
    pub(crate) fn on_doq_failure(
        &mut self,
        retry: RetryDisposition,
        usability: ConnUsability,
    ) -> PooledFailureAction {
        if retry == RetryDisposition::Retryable && !self.retried {
            self.retried = true;
            PooledFailureAction {
                eviction: ConnEviction::Evict,
                retry: RetryAction::Retry,
            }
        } else {
            PooledFailureAction {
                eviction: if usability == ConnUsability::Unusable {
                    ConnEviction::Evict
                } else {
                    ConnEviction::Keep
                },
                retry: RetryAction::Fail,
            }
        }
    }

    /// Decide eviction and retry after a pooled DoH3 send failure.
    ///
    /// Preserves a healthy HTTP/3 connection across a retryable single-stream
    /// rejection (for example RFC 9114 §4.1.1 / §8.1 `H3_REQUEST_REJECTED`),
    /// evicting only when the connection is no longer usable.
    pub(crate) fn on_doh3_failure(
        &mut self,
        retry: RetryDisposition,
        usability: ConnUsability,
    ) -> PooledFailureAction {
        let should_retry = retry == RetryDisposition::Retryable && !self.retried;
        if should_retry {
            self.retried = true;
        }
        PooledFailureAction {
            eviction: if usability == ConnUsability::Unusable {
                ConnEviction::Evict
            } else {
                ConnEviction::Keep
            },
            retry: if should_retry {
                RetryAction::Retry
            } else {
                RetryAction::Fail
            },
        }
    }
}

/// Pure per-exchange checkout, HTTP/1.1 dial-bypass, and retry state machine
/// for pooled RFC 8484 DoH queries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DohAttemptPolicy {
    retried: bool,
    dial_wait: DialWaitPolicy,
}

impl Default for DohAttemptPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl DohAttemptPolicy {
    pub(crate) const fn new() -> Self {
        Self {
            retried: false,
            dial_wait: DialWaitPolicy::WaitForInFlightDial,
        }
    }

    /// Checkout policies (`dial_wait`, `idle_h1`) for the current attempt.
    pub(crate) const fn acquire_policy(&self) -> DohAcquirePolicy {
        DohAcquirePolicy {
            dial_wait: self.dial_wait,
            idle_h1: if self.retried {
                IdleH1Policy::DialFresh
            } else {
                IdleH1Policy::AllowIdle
            },
        }
    }

    /// Record that a coalesced in-flight dial negotiated HTTP/1.1 so subsequent
    /// checkouts bypass single-flight waiting and open an independent socket.
    pub(crate) fn on_dial_negotiated_http1(&mut self) {
        self.dial_wait = DialWaitPolicy::BypassInFlightDial;
    }

    /// Decide H2 eviction and retry after a pooled HTTP/2 request failure.
    pub(crate) fn on_h2_failure(
        &mut self,
        retry: RetryDisposition,
        h2_conn: H2ConnAction,
    ) -> PooledFailureAction {
        //= references/rfc/rfc9113.txt#section-8.7
        //# The REFUSED_STREAM error code can be included in a RST_STREAM
        //# frame to indicate that the stream is being closed prior to any
        //# processing having occurred.  Any request that was sent on the
        //# reset stream can be safely retried.
        let eviction = match h2_conn {
            H2ConnAction::Keep => ConnEviction::Keep,
            H2ConnAction::Evict => ConnEviction::Evict,
        };
        let should_retry = retry == RetryDisposition::Retryable && !self.retried;
        if should_retry {
            self.retried = true;
            self.dial_wait = DialWaitPolicy::WaitForInFlightDial;
        }
        PooledFailureAction {
            eviction,
            retry: if should_retry {
                RetryAction::Retry
            } else {
                RetryAction::Fail
            },
        }
    }

    /// Decide whether a failed reused HTTP/1.1 keep-alive exchange should retry
    /// once on a freshly dialed connection.
    pub(crate) fn on_reused_h1_failure(&mut self, retry: RetryDisposition) -> RetryAction {
        if retry == RetryDisposition::Retryable && !self.retried {
            self.retried = true;
            RetryAction::Retry
        } else {
            RetryAction::Fail
        }
    }
}

/// Pure per-exchange retry policy for zero-background-task inline keep-alive
/// exchanges (`AsyncIoTransport<R>` TCP, DoT, and DoH).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct InlineKeepAliveAttemptPolicy {
    retried: bool,
}

impl InlineKeepAliveAttemptPolicy {
    pub(crate) const fn new() -> Self {
        Self { retried: false }
    }

    /// Returns `true` when the current attempt may check out an idle cached
    /// connection rather than dialing fresh.
    pub(crate) const fn should_try_idle(&self) -> bool {
        !self.retried
    }

    /// Decide whether a failed inline TCP/DoT exchange should retry once on a
    /// fresh connection.
    pub(crate) fn on_framed_failure(&mut self, reuse: ConnReuse, err: &DnsError) -> RetryAction {
        if reuse == ConnReuse::Reused && is_retryable_framed_close(err) && !self.retried {
            self.retried = true;
            RetryAction::Retry
        } else {
            RetryAction::Fail
        }
    }

    /// Decide whether a failed inline DoH (H2 or H1) exchange should retry
    /// once on a fresh connection.
    pub(crate) fn on_doh_failure(&mut self, retry: RetryDisposition) -> RetryAction {
        if retry == RetryDisposition::Retryable && !self.retried {
            self.retried = true;
            RetryAction::Retry
        } else {
            RetryAction::Fail
        }
    }
}

// ── Shadow-oracle fuzz harness ───────────────────────────────────────────────

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
#[allow(missing_docs)]
pub(crate) mod fuzz_harness {
    use std::collections::{HashMap, HashSet, VecDeque};
    use std::io::ErrorKind;
    use std::time::Duration;

    use super::{
        ConnEviction, ConnReuse, ConnUsability, DialWaitPolicy, DohAcquireDecision,
        DohAcquireHooks, DohAcquirePolicy, DohAttemptPolicy, DohPoolBucket, EvictedDohEntry,
        EvictedMuxEntry, FramedAttemptPolicy, FramedFailureAction, H2ConnAction, IdleH1Policy,
        IdlePoolBucket, IdlePoolLimits, InlineKeepAliveAttemptPolicy, MuxAcquireDecision,
        MuxPoolBucket, QuicAttemptPolicy, RetryAction, RetryDisposition,
    };
    use crate::core::time::MonoTime;
    use crate::dns::{DnsError, DnsFramingKind};

    /// Independent ordered-list LRU reference model: index 0 is oldest and
    /// `entries.len() - 1` is most recently touched. Uses zero sequence
    /// counters so it independently verifies `next_touch_with_renormalize`.
    fn oracle_touch_to_back<E>(
        entries: &mut Vec<E>,
        matches_key: impl Fn(&E) -> bool,
        make_entry: impl FnOnce() -> E,
    ) -> usize {
        if let Some(pos) = entries.iter().position(matches_key) {
            let item = entries.remove(pos);
            entries.push(item);
        } else {
            entries.push(make_entry());
        }
        entries.len() - 1
    }

    /// Independent ordered-list 3-tier victim selection: since `entries` is
    /// already sorted oldest-first, the first element matching Tier 1 wins,
    /// else the first matching Tier 2, else index 0 (Tier 3).
    fn oracle_three_tier_idx<E>(
        entries: &[E],
        has_dial: impl Fn(&E) -> bool,
        mut has_usable_conn: impl FnMut(&E) -> bool,
    ) -> Option<usize> {
        if entries.is_empty() {
            return None;
        }
        let mut tier1 = None;
        let mut tier2 = None;
        for (idx, entry) in entries.iter().enumerate() {
            if !has_dial(entry) {
                if tier2.is_none() {
                    tier2 = Some(idx);
                }
                if tier1.is_none() && !has_usable_conn(entry) {
                    tier1 = Some(idx);
                    break;
                }
            }
        }
        tier1.or(tier2).or(Some(0))
    }

    fn rewind_mono(now: MonoTime, delta: Duration) -> MonoTime {
        now.checked_sub(delta).unwrap_or(MonoTime::MIN)
    }

    fn oracle_take_slot_if<E>(
        oracle: &mut [E],
        matches_key: impl Fn(&E) -> bool,
        slot_mut: impl Fn(&mut E) -> &mut Option<u64>,
        match_current: bool,
    ) -> (u64, Option<u64>) {
        let target = if match_current {
            oracle
                .iter_mut()
                .find(|e| matches_key(e))
                .and_then(|e| *slot_mut(e))
                .unwrap_or(u64::MAX)
        } else {
            u64::MAX
        };
        let expected = oracle
            .iter_mut()
            .find(|e| matches_key(e))
            .and_then(|e| slot_mut(e).take_if(|id| *id == target));
        (target, expected)
    }

    fn record_accounted(
        accounted: &mut HashSet<u64>,
        id: u64,
        context: &str,
    ) -> Result<(), String> {
        if !accounted.insert(id) {
            return Err(format!("{context}: duplicate handle {id}"));
        }
        Ok(())
    }

    fn assert_drained_eq(
        label: &str,
        mut drained: Vec<u64>,
        mut expected: Vec<u64>,
    ) -> Result<(), String> {
        drained.sort_unstable();
        expected.sort_unstable();
        if drained != expected {
            return Err(format!(
                "{label} mismatch: drained={drained:?} oracle={expected:?}"
            ));
        }
        Ok(())
    }

    fn assert_conserved(label: &str, accounted: &HashSet<u64>, next_id: u64) -> Result<(), String> {
        let total = usize::try_from(next_id - 1).unwrap_or(usize::MAX);
        if accounted.len() != total {
            return Err(format!(
                "{label} conservation failed: accounted={} total={total}",
                accounted.len(),
            ));
        }
        Ok(())
    }

    fn retry_disp(retryable: bool) -> RetryDisposition {
        if retryable {
            RetryDisposition::Retryable
        } else {
            RetryDisposition::Terminal
        }
    }

    fn conn_usability(still_usable: bool) -> ConnUsability {
        if still_usable {
            ConnUsability::Usable
        } else {
            ConnUsability::Unusable
        }
    }

    fn record_mux_evicted_entry(
        accounted_conns: &mut HashSet<u64>,
        accounted_dials: &mut HashSet<u64>,
        evicted_entry: Option<&EvictedMuxEntry<u64, u64>>,
        context: &str,
    ) -> Result<(), String> {
        if let Some(evicted) = evicted_entry {
            if let Some(cid) = evicted.conn {
                record_accounted(accounted_conns, cid, context)?;
            }
            if let Some(did) = evicted.dial {
                record_accounted(accounted_dials, did, context)?;
            }
        }
        Ok(())
    }

    #[derive(Clone, Copy, Debug)]
    pub enum FuzzMuxPoolOp {
        Acquire { key: u8 },
        Install { key: u8, usable: bool },
        SetConnUsable { conn_idx: u8, usable: bool },
        EvictConn { key: u8, match_current: bool },
        ClearDial { key: u8, match_current: bool },
        SaturateTouchSeq,
    }

    struct OracleMuxEntry {
        key: u8,
        conn: Option<u64>,
        dial: Option<u64>,
    }

    fn oracle_mux_evict(
        entries: &mut Vec<OracleMuxEntry>,
        key: u8,
        max_buckets: usize,
        usable_map: &HashMap<u64, bool>,
    ) -> Option<EvictedMuxEntry<u64, u64>> {
        if entries.iter().any(|e| e.key == key) || entries.len() < max_buckets.max(1) {
            return None;
        }
        let idx = oracle_three_tier_idx(
            entries,
            |e| e.dial.is_some(),
            |e| {
                e.conn
                    .is_some_and(|id| usable_map.get(&id).copied().unwrap_or(false))
            },
        )?;
        let removed = entries.remove(idx);
        Some(EvictedMuxEntry {
            conn: removed.conn,
            dial: removed.dial,
        })
    }

    pub fn run_mux_pool_bucket_sequence(
        max_buckets: usize,
        ops: &[FuzzMuxPoolOp],
    ) -> Result<(), String> {
        let cap = max_buckets.min(6);
        let effective_cap = cap.max(1);
        let mut bucket = MuxPoolBucket::<u8, u64, u64>::new();
        let mut oracle: Vec<OracleMuxEntry> = Vec::new();
        let mut usable_map: HashMap<u64, bool> = HashMap::new();
        let mut all_conns: Vec<u64> = Vec::new();
        let mut next_conn_id: u64 = 1;
        let mut next_dial_id: u64 = 1;
        let mut accounted_conns: HashSet<u64> = HashSet::new();
        let mut accounted_dials: HashSet<u64> = HashSet::new();

        for (step, &op) in ops.iter().take(64).enumerate() {
            match op {
                FuzzMuxPoolOp::Acquire { key } => {
                    let k = key % 6;
                    let dial_for_actual = next_dial_id;
                    let mut dial_created = false;
                    let actual = bucket.acquire(
                        &k,
                        cap,
                        |id| usable_map.get(id).copied().unwrap_or(false),
                        || {
                            dial_created = true;
                            dial_for_actual
                        },
                    );
                    if let Some(cid) = actual.evicted_conn {
                        record_accounted(&mut accounted_conns, cid, "mux acquire evicted_conn")?;
                    }
                    record_mux_evicted_entry(
                        &mut accounted_conns,
                        &mut accounted_dials,
                        actual.evicted_entry.as_ref(),
                        "mux acquire evicted_entry",
                    )?;

                    let expected_evicted = oracle_mux_evict(&mut oracle, k, cap, &usable_map);
                    let pos = oracle_touch_to_back(
                        &mut oracle,
                        |e| e.key == k,
                        || OracleMuxEntry {
                            key: k,
                            conn: None,
                            dial: None,
                        },
                    );
                    let mut expected_evicted_conn = None;
                    let expected_decision = if let Some(cid) = oracle[pos].conn {
                        if usable_map.get(&cid).copied().unwrap_or(false) {
                            MuxAcquireDecision::UseHandle(cid)
                        } else {
                            expected_evicted_conn = oracle[pos].conn.take();
                            if let Some(did) = oracle[pos].dial {
                                MuxAcquireDecision::WaitDial(did)
                            } else {
                                oracle[pos].dial = Some(dial_for_actual);
                                MuxAcquireDecision::LeadDial(dial_for_actual)
                            }
                        }
                    } else if let Some(did) = oracle[pos].dial {
                        MuxAcquireDecision::WaitDial(did)
                    } else {
                        oracle[pos].dial = Some(dial_for_actual);
                        MuxAcquireDecision::LeadDial(dial_for_actual)
                    };

                    let expect_dial_created =
                        matches!(expected_decision, MuxAcquireDecision::LeadDial(_));
                    if dial_created != expect_dial_created {
                        return Err(format!(
                            "mux step {step} make_dial laziness mismatch: created={dial_created} expected={expect_dial_created}"
                        ));
                    }
                    if dial_created {
                        next_dial_id = next_dial_id.saturating_add(1);
                    }

                    if actual.decision != expected_decision
                        || actual.evicted_conn != expected_evicted_conn
                        || actual.evicted_entry != expected_evicted
                    {
                        return Err(format!(
                            "mux step {step} acquire mismatch: actual={actual:?} expected=({expected_decision:?}, {expected_evicted_conn:?}, {expected_evicted:?})"
                        ));
                    }
                }
                FuzzMuxPoolOp::Install { key, usable } => {
                    let k = key % 6;
                    let cid = next_conn_id;
                    next_conn_id = next_conn_id.saturating_add(1);
                    usable_map.insert(cid, usable);
                    all_conns.push(cid);

                    let actual = bucket.install(&k, cid, cap, |id| {
                        usable_map.get(id).copied().unwrap_or(false)
                    });
                    if let Some(old_cid) = actual.replaced_conn {
                        record_accounted(
                            &mut accounted_conns,
                            old_cid,
                            "mux install replaced_conn",
                        )?;
                    }
                    record_mux_evicted_entry(
                        &mut accounted_conns,
                        &mut accounted_dials,
                        actual.evicted_entry.as_ref(),
                        "mux install evicted_entry",
                    )?;

                    let expected_evicted = oracle_mux_evict(&mut oracle, k, cap, &usable_map);
                    let pos = oracle_touch_to_back(
                        &mut oracle,
                        |e| e.key == k,
                        || OracleMuxEntry {
                            key: k,
                            conn: None,
                            dial: None,
                        },
                    );
                    let expected_replaced = oracle[pos].conn.replace(cid);

                    if actual.replaced_conn != expected_replaced
                        || actual.evicted_entry != expected_evicted
                    {
                        return Err(format!(
                            "mux step {step} install mismatch: actual={actual:?} expected=({expected_replaced:?}, {expected_evicted:?})"
                        ));
                    }
                }
                FuzzMuxPoolOp::SetConnUsable { conn_idx, usable } => {
                    if !all_conns.is_empty() {
                        let cid = all_conns[usize::from(conn_idx) % all_conns.len()];
                        usable_map.insert(cid, usable);
                    }
                }
                FuzzMuxPoolOp::EvictConn { key, match_current } => {
                    let k = key % 6;
                    let (target, expected) = oracle_take_slot_if(
                        &mut oracle,
                        |e| e.key == k,
                        |e| &mut e.conn,
                        match_current,
                    );
                    let actual = bucket.evict_conn_if(&k, |id| *id == target);
                    if let Some(cid) = actual {
                        record_accounted(&mut accounted_conns, cid, "mux evict_conn")?;
                    }
                    if actual != expected {
                        return Err(format!(
                            "mux step {step} evict_conn mismatch: actual={actual:?} expected={expected:?}"
                        ));
                    }
                }
                FuzzMuxPoolOp::ClearDial { key, match_current } => {
                    let k = key % 6;
                    let (target, expected) = oracle_take_slot_if(
                        &mut oracle,
                        |e| e.key == k,
                        |e| &mut e.dial,
                        match_current,
                    );
                    let actual = bucket.clear_dial_if(&k, |id| *id == target);
                    if let Some(did) = actual {
                        record_accounted(&mut accounted_dials, did, "mux clear_dial")?;
                    }
                    if actual != expected {
                        return Err(format!(
                            "mux step {step} clear_dial mismatch: actual={actual:?} expected={expected:?}"
                        ));
                    }
                }
                FuzzMuxPoolOp::SaturateTouchSeq => {
                    bucket.touch_seq = u64::MAX;
                }
            }

            if bucket.len() > effective_cap || bucket.len() != oracle.len() {
                return Err(format!(
                    "mux step {step} len invariant failed: bucket={} oracle={} cap={effective_cap}",
                    bucket.len(),
                    oracle.len()
                ));
            }
            for e in &oracle {
                if !bucket.contains_key(&e.key)
                    || bucket.has_conn(&e.key) != e.conn.is_some()
                    || bucket.has_dial(&e.key) != e.dial.is_some()
                {
                    return Err(format!("mux step {step} state drift on key {}", e.key));
                }
            }
        }

        // Drain the real `bucket` directly to prove exact conn and dial handle
        // conservation and resident ID equality against `oracle`.
        let mut drained_conns: Vec<u64> = Vec::new();
        let mut drained_dials: Vec<u64> = Vec::new();
        for k in 0..6u8 {
            if let Some(cid) = bucket.evict_conn_if(&k, |_| true) {
                record_accounted(&mut accounted_conns, cid, "mux final drain conn")?;
                drained_conns.push(cid);
            }
            if let Some(did) = bucket.clear_dial_if(&k, |_| true) {
                record_accounted(&mut accounted_dials, did, "mux final drain dial")?;
                drained_dials.push(did);
            }
        }
        let oracle_conns: Vec<u64> = oracle.iter().filter_map(|e| e.conn).collect();
        let oracle_dials: Vec<u64> = oracle.iter().filter_map(|e| e.dial).collect();
        assert_drained_eq("mux final drain conn", drained_conns, oracle_conns)?;
        assert_drained_eq("mux final drain dial", drained_dials, oracle_dials)?;
        assert_conserved("mux conn", &accounted_conns, next_conn_id)?;
        assert_conserved("mux dial", &accounted_dials, next_dial_id)?;
        Ok(())
    }

    #[derive(Clone, Copy, Debug)]
    pub enum FuzzDohPoolOp {
        Acquire {
            key: u8,
            bypass_dial: bool,
            dial_fresh_h1: bool,
            h2_has_capacity: bool,
        },
        InstallH2 {
            key: u8,
            usable: bool,
        },
        SetH2Usable {
            conn_idx: u8,
            usable: bool,
        },
        ParkIdleH1 {
            key: u8,
        },
        EvictH2 {
            key: u8,
            match_current: bool,
        },
        ClearDial {
            key: u8,
            match_current: bool,
        },
        AdvanceTime {
            ms: u64,
        },
        RewindTime {
            ms: u64,
        },
        SaturateClock,
        SaturateTouchSeq,
    }

    struct OracleDohEntry {
        key: u8,
        h2: Option<u64>,
        h1_idle: VecDeque<(u64, MonoTime)>,
        dial: Option<u64>,
    }

    fn is_within_idle_timeout(parked_at: MonoTime, now: MonoTime, timeout: Duration) -> bool {
        now.checked_duration_since(parked_at)
            .is_some_and(|age| age < timeout)
    }

    fn oracle_doh_evict(
        entries: &mut Vec<OracleDohEntry>,
        key: u8,
        max_buckets: usize,
        usable_map: &HashMap<u64, bool>,
        now: MonoTime,
        timeout: Duration,
    ) -> Option<EvictedDohEntry<u64, (u64, MonoTime), u64>> {
        if entries.iter().any(|e| e.key == key) || entries.len() < max_buckets.max(1) {
            return None;
        }
        let idx = oracle_three_tier_idx(
            entries,
            |e| e.dial.is_some(),
            |e| {
                e.h2.is_some_and(|id| usable_map.get(&id).copied().unwrap_or(false))
                    || e.h1_idle
                        .iter()
                        .any(|&(_, ts)| is_within_idle_timeout(ts, now, timeout))
            },
        )?;
        let removed = entries.remove(idx);
        Some(EvictedDohEntry {
            h2: removed.h2,
            h1_idle: removed.h1_idle.into_iter().collect(),
            dial: removed.dial,
        })
    }

    fn record_doh_evicted_entry(
        accounted_h2: &mut HashSet<u64>,
        accounted_h1: &mut HashSet<u64>,
        accounted_dials: &mut HashSet<u64>,
        evicted_entry: Option<&EvictedDohEntry<u64, (u64, MonoTime), u64>>,
        context: &str,
    ) -> Result<(), String> {
        if let Some(evicted) = evicted_entry {
            if let Some(hid) = evicted.h2 {
                record_accounted(accounted_h2, hid, context)?;
            }
            for &(id, _) in &evicted.h1_idle {
                record_accounted(accounted_h1, id, context)?;
            }
            if let Some(did) = evicted.dial {
                record_accounted(accounted_dials, did, context)?;
            }
        }
        Ok(())
    }

    pub fn run_doh_pool_bucket_sequence(
        max_buckets: usize,
        max_idle_per_key: usize,
        idle_timeout_ms: u64,
        ops: &[FuzzDohPoolOp],
    ) -> Result<(), String> {
        let cap = max_buckets.min(5);
        let effective_cap = cap.max(1);
        let idle_cap = max_idle_per_key.min(4);
        let limits = IdlePoolLimits {
            max_idle_per_key: idle_cap,
            max_buckets: cap,
        };
        let timeout = Duration::from_millis(idle_timeout_ms.min(60_000));
        let mut now = MonoTime::ZERO;

        let mut bucket = DohPoolBucket::<u8, u64, (u64, MonoTime), u64>::new();
        let mut oracle: Vec<OracleDohEntry> = Vec::new();
        let mut usable_map: HashMap<u64, bool> = HashMap::new();
        let mut all_h2: Vec<u64> = Vec::new();
        let mut next_h2_id: u64 = 1;
        let mut next_h1_id: u64 = 1;
        let mut next_dial_id: u64 = 1;
        let mut accounted_h2: HashSet<u64> = HashSet::new();
        let mut accounted_h1: HashSet<u64> = HashSet::new();
        let mut accounted_dials: HashSet<u64> = HashSet::new();

        for (step, &op) in ops.iter().take(64).enumerate() {
            match op {
                FuzzDohPoolOp::Acquire {
                    key,
                    bypass_dial,
                    dial_fresh_h1,
                    h2_has_capacity,
                } => {
                    let k = key % 5;
                    let dial_wait = if bypass_dial {
                        DialWaitPolicy::BypassInFlightDial
                    } else {
                        DialWaitPolicy::WaitForInFlightDial
                    };
                    let idle_h1 = if dial_fresh_h1 {
                        IdleH1Policy::DialFresh
                    } else {
                        IdleH1Policy::AllowIdle
                    };
                    let policy = DohAcquirePolicy { dial_wait, idle_h1 };
                    let dial_for_actual = next_dial_id;
                    let mut permit_attempted = false;
                    let mut dial_created = false;
                    let actual = bucket.acquire(
                        &k,
                        cap,
                        policy,
                        DohAcquireHooks {
                            is_h2_usable: |id: &u64| usable_map.get(id).copied().unwrap_or(false),
                            try_acquire_h2: |id: &u64| {
                                permit_attempted = true;
                                h2_has_capacity.then_some(*id)
                            },
                            is_h1_fresh: |(_, parked_at): &(u64, MonoTime)| {
                                is_within_idle_timeout(*parked_at, now, timeout)
                            },
                            make_dial: || {
                                dial_created = true;
                                dial_for_actual
                            },
                        },
                    );

                    if let Some(hid) = actual.evicted_h2 {
                        record_accounted(&mut accounted_h2, hid, "doh acquire evicted_h2")?;
                    }
                    if let DohAcquireDecision::UseIdleH1((id, _)) = actual.decision {
                        record_accounted(&mut accounted_h1, id, "doh acquire UseIdleH1")?;
                    }
                    for &(id, _) in &actual.discarded_h1 {
                        record_accounted(&mut accounted_h1, id, "doh acquire discarded_h1")?;
                    }
                    record_doh_evicted_entry(
                        &mut accounted_h2,
                        &mut accounted_h1,
                        &mut accounted_dials,
                        actual.evicted_entry.as_ref(),
                        "doh acquire evicted_entry",
                    )?;

                    let expected_evicted =
                        oracle_doh_evict(&mut oracle, k, cap, &usable_map, now, timeout);
                    let pos = oracle_touch_to_back(
                        &mut oracle,
                        |e| e.key == k,
                        || OracleDohEntry {
                            key: k,
                            h2: None,
                            h1_idle: VecDeque::new(),
                            dial: None,
                        },
                    );

                    let expect_permit_attempted = oracle[pos]
                        .h2
                        .is_some_and(|hid| usable_map.get(&hid).copied().unwrap_or(false));
                    let dial_slot_was_occupied = oracle[pos].dial.is_some();

                    let mut expected_evicted_h2 = None;
                    let mut expected_discarded_h1 = Vec::new();
                    let expected_decision = 'decide: {
                        if let Some(hid) = oracle[pos].h2 {
                            if !usable_map.get(&hid).copied().unwrap_or(false) {
                                expected_evicted_h2 = oracle[pos].h2.take();
                            } else if h2_has_capacity {
                                break 'decide DohAcquireDecision::UseH2 {
                                    handle: hid,
                                    permit: hid,
                                };
                            }
                        }
                        if idle_h1 == IdleH1Policy::AllowIdle {
                            while let Some(h1) = oracle[pos].h1_idle.pop_back() {
                                if is_within_idle_timeout(h1.1, now, timeout) {
                                    break 'decide DohAcquireDecision::UseIdleH1(h1);
                                }
                                expected_discarded_h1.push(h1);
                            }
                        }
                        if dial_wait == DialWaitPolicy::WaitForInFlightDial
                            && let Some(did) = oracle[pos].dial
                        {
                            break 'decide DohAcquireDecision::WaitDial(did);
                        }
                        if oracle[pos].dial.is_none() {
                            oracle[pos].dial = Some(dial_for_actual);
                        }
                        DohAcquireDecision::LeadDial(dial_for_actual)
                    };

                    if permit_attempted != expect_permit_attempted {
                        return Err(format!(
                            "doh step {step} try_acquire_h2 laziness mismatch: attempted={permit_attempted} expected={expect_permit_attempted}"
                        ));
                    }
                    let expect_dial_created =
                        matches!(expected_decision, DohAcquireDecision::LeadDial(_));
                    if dial_created != expect_dial_created {
                        return Err(format!(
                            "doh step {step} make_dial laziness mismatch: created={dial_created} expected={expect_dial_created}"
                        ));
                    }
                    if dial_created {
                        if dial_slot_was_occupied {
                            record_accounted(
                                &mut accounted_dials,
                                dial_for_actual,
                                "doh acquire detached bypass dial",
                            )?;
                        }
                        next_dial_id = next_dial_id.saturating_add(1);
                    }

                    if actual.decision != expected_decision
                        || actual.discarded_h1 != expected_discarded_h1
                        || actual.evicted_h2 != expected_evicted_h2
                        || actual.evicted_entry != expected_evicted
                    {
                        return Err(format!(
                            "doh step {step} acquire mismatch: actual={actual:?} expected=({expected_decision:?}, {expected_discarded_h1:?}, {expected_evicted_h2:?}, {expected_evicted:?})"
                        ));
                    }
                }
                FuzzDohPoolOp::InstallH2 { key, usable } => {
                    let k = key % 5;
                    let hid = next_h2_id;
                    next_h2_id = next_h2_id.saturating_add(1);
                    usable_map.insert(hid, usable);
                    all_h2.push(hid);

                    let actual = bucket.install_h2(
                        &k,
                        hid,
                        cap,
                        |id| usable_map.get(id).copied().unwrap_or(false),
                        |(_, parked_at)| is_within_idle_timeout(*parked_at, now, timeout),
                    );
                    if let Some(old_hid) = actual.replaced_h2 {
                        record_accounted(&mut accounted_h2, old_hid, "doh install_h2 replaced_h2")?;
                    }
                    record_doh_evicted_entry(
                        &mut accounted_h2,
                        &mut accounted_h1,
                        &mut accounted_dials,
                        actual.evicted_entry.as_ref(),
                        "doh install_h2 evicted_entry",
                    )?;

                    let expected_evicted =
                        oracle_doh_evict(&mut oracle, k, cap, &usable_map, now, timeout);
                    let pos = oracle_touch_to_back(
                        &mut oracle,
                        |e| e.key == k,
                        || OracleDohEntry {
                            key: k,
                            h2: None,
                            h1_idle: VecDeque::new(),
                            dial: None,
                        },
                    );
                    let expected_replaced = oracle[pos].h2.replace(hid);

                    if actual.replaced_h2 != expected_replaced
                        || actual.evicted_entry != expected_evicted
                    {
                        return Err(format!("doh step {step} install_h2 mismatch"));
                    }
                }
                FuzzDohPoolOp::SetH2Usable { conn_idx, usable } => {
                    if !all_h2.is_empty() {
                        let hid = all_h2[usize::from(conn_idx) % all_h2.len()];
                        usable_map.insert(hid, usable);
                    }
                }
                FuzzDohPoolOp::ParkIdleH1 { key } => {
                    let k = key % 5;
                    let h1 = (next_h1_id, now);
                    next_h1_id = next_h1_id.saturating_add(1);

                    let actual = bucket.park_idle_h1(
                        &k,
                        h1,
                        limits,
                        |id| usable_map.get(id).copied().unwrap_or(false),
                        |(_, parked_at)| is_within_idle_timeout(*parked_at, now, timeout),
                    );
                    for &(id, _) in &actual.evicted_h1 {
                        record_accounted(&mut accounted_h1, id, "doh park evicted_h1")?;
                    }
                    record_doh_evicted_entry(
                        &mut accounted_h2,
                        &mut accounted_h1,
                        &mut accounted_dials,
                        actual.evicted_entry.as_ref(),
                        "doh park evicted_entry",
                    )?;

                    let (expected_evicted_h1, expected_evicted_entry) = if idle_cap == 0 {
                        (vec![h1], None)
                    } else {
                        let evicted_entry =
                            oracle_doh_evict(&mut oracle, k, cap, &usable_map, now, timeout);
                        let pos = oracle_touch_to_back(
                            &mut oracle,
                            |e| e.key == k,
                            || OracleDohEntry {
                                key: k,
                                h2: None,
                                h1_idle: VecDeque::new(),
                                dial: None,
                            },
                        );
                        let mut evicted_h1 = Vec::new();
                        while oracle[pos].h1_idle.len() >= idle_cap {
                            if let Some(old) = oracle[pos].h1_idle.pop_front() {
                                evicted_h1.push(old);
                            }
                        }
                        oracle[pos].h1_idle.push_back(h1);
                        (evicted_h1, evicted_entry)
                    };

                    if actual.evicted_h1 != expected_evicted_h1
                        || actual.evicted_entry != expected_evicted_entry
                    {
                        return Err(format!("doh step {step} park_idle_h1 mismatch"));
                    }
                }
                FuzzDohPoolOp::EvictH2 { key, match_current } => {
                    let k = key % 5;
                    let (target, expected) = oracle_take_slot_if(
                        &mut oracle,
                        |e| e.key == k,
                        |e| &mut e.h2,
                        match_current,
                    );
                    let actual = bucket.evict_h2_if(&k, |id| *id == target);
                    if let Some(hid) = actual {
                        record_accounted(&mut accounted_h2, hid, "doh evict_h2")?;
                    }
                    if actual != expected {
                        return Err(format!("doh step {step} evict_h2 mismatch"));
                    }
                }
                FuzzDohPoolOp::ClearDial { key, match_current } => {
                    let k = key % 5;
                    let (target, expected) = oracle_take_slot_if(
                        &mut oracle,
                        |e| e.key == k,
                        |e| &mut e.dial,
                        match_current,
                    );
                    let actual = bucket.clear_dial_if(&k, |id| *id == target);
                    if let Some(did) = actual {
                        record_accounted(&mut accounted_dials, did, "doh clear_dial")?;
                    }
                    if actual != expected {
                        return Err(format!("doh step {step} clear_dial mismatch"));
                    }
                }
                FuzzDohPoolOp::AdvanceTime { ms } => {
                    now = now.saturating_add(Duration::from_millis(ms.min(120_000)));
                }
                FuzzDohPoolOp::RewindTime { ms } => {
                    now = rewind_mono(now, Duration::from_millis(ms.min(120_000)));
                }
                FuzzDohPoolOp::SaturateClock => {
                    now = MonoTime::MAX;
                }
                FuzzDohPoolOp::SaturateTouchSeq => {
                    bucket.touch_seq = u64::MAX;
                }
            }

            if bucket.len() > effective_cap || bucket.len() != oracle.len() {
                return Err(format!("doh step {step} len mismatch"));
            }
            for e in &oracle {
                if !bucket.contains_key(&e.key)
                    || bucket.has_h2(&e.key) != e.h2.is_some()
                    || bucket.has_dial(&e.key) != e.dial.is_some()
                    || bucket.h1_idle_len(&e.key) != e.h1_idle.len()
                    || bucket.h1_idle_len(&e.key) > idle_cap
                {
                    return Err(format!("doh step {step} state drift on key {}", e.key));
                }
            }
        }

        // Drain the real `bucket` directly to prove exact H2, dial, and H1
        // handle conservation and resident ID equality against `oracle`.
        let mut drained_h2: Vec<u64> = Vec::new();
        let mut drained_dials: Vec<u64> = Vec::new();
        let mut drained_h1: Vec<u64> = Vec::new();
        for k in 0..5u8 {
            if let Some(hid) = bucket.evict_h2_if(&k, |_| true) {
                record_accounted(&mut accounted_h2, hid, "doh final drain h2")?;
                drained_h2.push(hid);
            }
            if let Some(did) = bucket.clear_dial_if(&k, |_| true) {
                record_accounted(&mut accounted_dials, did, "doh final drain dial")?;
                drained_dials.push(did);
            }
            if !bucket.contains_key(&k) {
                continue;
            }
            let drain = bucket.acquire(
                &k,
                effective_cap,
                DohAcquirePolicy {
                    dial_wait: DialWaitPolicy::WaitForInFlightDial,
                    idle_h1: IdleH1Policy::AllowIdle,
                },
                DohAcquireHooks {
                    is_h2_usable: |_: &u64| false,
                    try_acquire_h2: |_: &u64| None::<u64>,
                    is_h1_fresh: |_: &(u64, MonoTime)| false,
                    make_dial: || 0,
                },
            );
            if drain.evicted_h2.is_some() || drain.evicted_entry.is_some() {
                return Err("doh final drain unexpectedly evicted resident state".to_owned());
            }
            for &(hid, _) in &drain.discarded_h1 {
                record_accounted(&mut accounted_h1, hid, "doh final drain h1")?;
                drained_h1.push(hid);
            }
        }
        let oracle_resident_h2: Vec<u64> = oracle.iter().filter_map(|e| e.h2).collect();
        let oracle_resident_dials: Vec<u64> = oracle.iter().filter_map(|e| e.dial).collect();
        let oracle_resident_h1: Vec<u64> = oracle
            .iter()
            .flat_map(|e| e.h1_idle.iter().map(|&(hid, _)| hid))
            .collect();
        assert_drained_eq("doh final drain H2", drained_h2, oracle_resident_h2)?;
        assert_drained_eq("doh final drain dial", drained_dials, oracle_resident_dials)?;
        assert_drained_eq("doh final drain H1", drained_h1, oracle_resident_h1)?;
        assert_conserved("doh H2 handle", &accounted_h2, next_h2_id)?;
        assert_conserved("doh dial handle", &accounted_dials, next_dial_id)?;
        assert_conserved("doh H1 handle", &accounted_h1, next_h1_id)?;
        Ok(())
    }

    #[derive(Clone, Copy, Debug)]
    pub enum FuzzIdlePoolOp {
        Push { key: u8 },
        PopFresh { key: u8 },
        PopUsable { key: u8, reject_even: bool },
        AdvanceTime { ms: u64 },
        RewindTime { ms: u64 },
        SaturateClock,
        SaturateTouchSeq,
    }

    struct OracleIdleEntry {
        key: u8,
        conns: VecDeque<(u64, MonoTime)>,
    }

    fn oracle_idle_pop(
        oracle: &mut Vec<OracleIdleEntry>,
        key: u8,
        mut pred: impl FnMut(&u64, MonoTime) -> bool,
    ) -> (Option<u64>, Vec<u64>) {
        let mut discarded = Vec::new();
        let mut conn = None;
        if let Some(pos) = oracle.iter().position(|e| e.key == key) {
            while let Some((cid, last_used)) = oracle[pos].conns.pop_back() {
                if pred(&cid, last_used) {
                    conn = Some(cid);
                    break;
                }
                discarded.push(cid);
            }
            if oracle[pos].conns.is_empty() {
                oracle.remove(pos);
            }
        }
        (conn, discarded)
    }

    pub fn run_idle_pool_bucket_sequence(
        max_buckets: usize,
        max_idle_per_key: usize,
        idle_timeout_ms: u64,
        ops: &[FuzzIdlePoolOp],
    ) -> Result<(), String> {
        let cap = max_buckets.min(5);
        let effective_cap = cap.max(1);
        let idle_cap = max_idle_per_key.min(4);
        let limits = IdlePoolLimits {
            max_idle_per_key: idle_cap,
            max_buckets: cap,
        };
        let timeout = Duration::from_millis(idle_timeout_ms.min(60_000));
        let mut now = MonoTime::ZERO;

        let mut bucket = IdlePoolBucket::<u8, u64>::new();
        let mut oracle: Vec<OracleIdleEntry> = Vec::new();
        let mut next_conn_id: u64 = 1;
        let mut accounted: HashSet<u64> = HashSet::new();

        for (step, &op) in ops.iter().take(64).enumerate() {
            match op {
                FuzzIdlePoolOp::Push { key } => {
                    let k = key % 6;
                    let cid = next_conn_id;
                    next_conn_id = next_conn_id.saturating_add(1);

                    let actual_evicted = bucket.push(k, cid, now, limits);
                    for &id in &actual_evicted {
                        record_accounted(&mut accounted, id, "idle push evicted")?;
                    }

                    let expected_evicted = if idle_cap == 0 {
                        vec![cid]
                    } else {
                        let mut evicted = Vec::new();
                        if !oracle.iter().any(|e| e.key == k) && oracle.len() >= effective_cap {
                            let removed = oracle.remove(0);
                            evicted.extend(removed.conns.into_iter().map(|(c, _)| c));
                        }
                        let pos = oracle_touch_to_back(
                            &mut oracle,
                            |e| e.key == k,
                            || OracleIdleEntry {
                                key: k,
                                conns: VecDeque::new(),
                            },
                        );
                        while oracle[pos].conns.len() >= idle_cap {
                            if let Some((old, _)) = oracle[pos].conns.pop_front() {
                                evicted.push(old);
                            }
                        }
                        oracle[pos].conns.push_back((cid, now));
                        evicted
                    };

                    if actual_evicted != expected_evicted {
                        return Err(format!(
                            "idle step {step} push evicted mismatch: actual={actual_evicted:?} expected={expected_evicted:?}"
                        ));
                    }
                }
                FuzzIdlePoolOp::PopFresh { key } => {
                    let k = key % 6;
                    let actual = bucket.pop_fresh(&k, now, timeout);
                    if let Some(id) = actual.conn {
                        record_accounted(&mut accounted, id, "idle pop_fresh")?;
                    }
                    for &id in &actual.discarded {
                        record_accounted(&mut accounted, id, "idle pop_fresh discarded")?;
                    }
                    let (expected_conn, expected_discarded) =
                        oracle_idle_pop(&mut oracle, k, |_, last_used| {
                            is_within_idle_timeout(last_used, now, timeout)
                        });
                    if actual.conn != expected_conn || actual.discarded != expected_discarded {
                        return Err(format!("idle step {step} pop_fresh mismatch"));
                    }
                }
                FuzzIdlePoolOp::PopUsable { key, reject_even } => {
                    let k = key % 6;
                    let pred = |cid: &u64, last_used: MonoTime| {
                        is_within_idle_timeout(last_used, now, timeout)
                            && (!reject_even || (*cid % 2 == 1))
                    };
                    let actual = bucket.pop_usable(&k, pred);
                    if let Some(id) = actual.conn {
                        record_accounted(&mut accounted, id, "idle pop_usable")?;
                    }
                    for &id in &actual.discarded {
                        record_accounted(&mut accounted, id, "idle pop_usable discarded")?;
                    }
                    let (expected_conn, expected_discarded) = oracle_idle_pop(&mut oracle, k, pred);
                    if actual.conn != expected_conn || actual.discarded != expected_discarded {
                        return Err(format!("idle step {step} pop_usable mismatch"));
                    }
                }
                FuzzIdlePoolOp::AdvanceTime { ms } => {
                    now = now.saturating_add(Duration::from_millis(ms.min(120_000)));
                }
                FuzzIdlePoolOp::RewindTime { ms } => {
                    now = rewind_mono(now, Duration::from_millis(ms.min(120_000)));
                }
                FuzzIdlePoolOp::SaturateClock => {
                    now = MonoTime::MAX;
                }
                FuzzIdlePoolOp::SaturateTouchSeq => {
                    bucket.touch_seq = u64::MAX;
                }
            }

            if bucket.len() > effective_cap || bucket.len() != oracle.len() {
                return Err(format!("idle step {step} len mismatch"));
            }
            for e in &oracle {
                if !bucket.contains_key(&e.key)
                    || bucket.idle_len(&e.key) != e.conns.len()
                    || bucket.idle_len(&e.key) > idle_cap
                {
                    return Err(format!("idle step {step} state drift on key {}", e.key));
                }
            }
        }

        // Drain the real `bucket` directly to prove exact handle conservation.
        let mut drained: Vec<u64> = Vec::new();
        for k in 0..6u8 {
            let outcome = bucket.pop_usable(&k, |_, _| false);
            for &cid in &outcome.discarded {
                record_accounted(&mut accounted, cid, "idle final drain")?;
                drained.push(cid);
            }
        }
        if bucket.len() != 0 {
            return Err(format!(
                "idle bucket non-empty after drain: {}",
                bucket.len()
            ));
        }
        let oracle_resident: Vec<u64> = oracle
            .iter()
            .flat_map(|e| e.conns.iter().map(|&(cid, _)| cid))
            .collect();
        assert_drained_eq("idle final drain", drained, oracle_resident)?;
        assert_conserved("idle handle", &accounted, next_conn_id)?;
        Ok(())
    }

    #[derive(Clone, Copy, Debug)]
    pub enum FuzzPolicyOp {
        FramedFailure { retryable: bool },
        DoqFailure { retryable: bool, still_usable: bool },
        Doh3Failure { retryable: bool, still_usable: bool },
        DohNegotiatedHttp1,
        DohH2Failure { retryable: bool, evict: bool },
        DohReusedH1Failure { retryable: bool },
        InlineFramedFailure { reused: bool, error_kind: u8 },
        InlineDohFailure { retryable: bool },
    }

    fn verify_doh_policy(
        step: usize,
        doh: &DohAttemptPolicy,
        expected_dial_wait: DialWaitPolicy,
        doh_retries: u8,
    ) -> Result<(), String> {
        let expected_pol = DohAcquirePolicy {
            dial_wait: expected_dial_wait,
            idle_h1: if doh_retries > 0 {
                IdleH1Policy::DialFresh
            } else {
                IdleH1Policy::AllowIdle
            },
        };
        if doh.acquire_policy() != expected_pol {
            return Err(format!(
                "step {step}: DoH policy mismatch: actual={:?} expected={expected_pol:?}",
                doh.acquire_policy()
            ));
        }
        Ok(())
    }

    pub fn check_attempt_policies(ops: &[FuzzPolicyOp]) -> Result<(), String> {
        let mut framed = FramedAttemptPolicy::new();
        let mut framed_pooled_retries = 0u8;
        let mut framed_unpooled_fallbacks = 0u8;

        let mut doq = QuicAttemptPolicy::new();
        let mut doq_retries = 0u8;

        let mut doh3 = QuicAttemptPolicy::new();
        let mut doh3_retries = 0u8;

        let mut doh = DohAttemptPolicy::new();
        let mut doh_retries = 0u8;
        let mut expected_doh_dial_wait = DialWaitPolicy::WaitForInFlightDial;

        let mut inline_framed = InlineKeepAliveAttemptPolicy::new();
        let mut inline_framed_retries = 0u8;

        let mut inline_doh = InlineKeepAliveAttemptPolicy::new();
        let mut inline_doh_retries = 0u8;

        for (step, &op) in ops.iter().take(64).enumerate() {
            match op {
                FuzzPolicyOp::FramedFailure { retryable } => {
                    match framed.on_failure(retry_disp(retryable)) {
                        FramedFailureAction::RetryPooled => {
                            if !retryable || framed_pooled_retries != 0 {
                                return Err(format!("step {step}: invalid Framed RetryPooled"));
                            }
                            framed_pooled_retries += 1;
                        }
                        FramedFailureAction::FallbackUnpooled => {
                            if !retryable
                                || framed_pooled_retries != 1
                                || framed_unpooled_fallbacks != 0
                            {
                                return Err(format!(
                                    "step {step}: invalid Framed FallbackUnpooled"
                                ));
                            }
                            framed_unpooled_fallbacks += 1;
                        }
                        FramedFailureAction::Fail => {
                            if retryable && framed_pooled_retries + framed_unpooled_fallbacks < 2 {
                                return Err(format!("step {step}: unexpected Framed Fail"));
                            }
                        }
                    }
                }
                FuzzPolicyOp::DoqFailure {
                    retryable,
                    still_usable,
                } => {
                    let action =
                        doq.on_doq_failure(retry_disp(retryable), conn_usability(still_usable));
                    let expect_retry = if retryable && doq_retries == 0 {
                        RetryAction::Retry
                    } else {
                        RetryAction::Fail
                    };
                    let expect_eviction = if expect_retry == RetryAction::Retry || !still_usable {
                        ConnEviction::Evict
                    } else {
                        ConnEviction::Keep
                    };
                    if action.retry != expect_retry || action.eviction != expect_eviction {
                        return Err(format!("step {step}: DoQ policy mismatch {action:?}"));
                    }
                    if action.retry == RetryAction::Retry {
                        doq_retries += 1;
                    }
                }
                FuzzPolicyOp::Doh3Failure {
                    retryable,
                    still_usable,
                } => {
                    let action =
                        doh3.on_doh3_failure(retry_disp(retryable), conn_usability(still_usable));
                    let expect_retry = if retryable && doh3_retries == 0 {
                        RetryAction::Retry
                    } else {
                        RetryAction::Fail
                    };
                    let expect_eviction = if still_usable {
                        ConnEviction::Keep
                    } else {
                        ConnEviction::Evict
                    };
                    if action.retry != expect_retry || action.eviction != expect_eviction {
                        return Err(format!("step {step}: DoH3 policy mismatch {action:?}"));
                    }
                    if action.retry == RetryAction::Retry {
                        doh3_retries += 1;
                    }
                }
                FuzzPolicyOp::DohNegotiatedHttp1 => {
                    doh.on_dial_negotiated_http1();
                    expected_doh_dial_wait = DialWaitPolicy::BypassInFlightDial;
                    verify_doh_policy(step, &doh, expected_doh_dial_wait, doh_retries)?;
                }
                FuzzPolicyOp::DohH2Failure { retryable, evict } => {
                    let conn = if evict {
                        H2ConnAction::Evict
                    } else {
                        H2ConnAction::Keep
                    };
                    let action = doh.on_h2_failure(retry_disp(retryable), conn);
                    let expect_retry = if retryable && doh_retries == 0 {
                        RetryAction::Retry
                    } else {
                        RetryAction::Fail
                    };
                    let expect_eviction = if evict {
                        ConnEviction::Evict
                    } else {
                        ConnEviction::Keep
                    };
                    if action.eviction != expect_eviction || action.retry != expect_retry {
                        return Err(format!("step {step}: DoH H2 failure mismatch {action:?}"));
                    }
                    if action.retry == RetryAction::Retry {
                        doh_retries += 1;
                        expected_doh_dial_wait = DialWaitPolicy::WaitForInFlightDial;
                    }
                    verify_doh_policy(step, &doh, expected_doh_dial_wait, doh_retries)?;
                }
                FuzzPolicyOp::DohReusedH1Failure { retryable } => {
                    let action = doh.on_reused_h1_failure(retry_disp(retryable));
                    let expect_action = if retryable && doh_retries == 0 {
                        RetryAction::Retry
                    } else {
                        RetryAction::Fail
                    };
                    if action != expect_action {
                        return Err(format!("step {step}: DoH H1 failure mismatch"));
                    }
                    if action == RetryAction::Retry {
                        doh_retries += 1;
                    }
                    verify_doh_policy(step, &doh, expected_doh_dial_wait, doh_retries)?;
                }
                FuzzPolicyOp::InlineFramedFailure { reused, error_kind } => {
                    let reuse = if reused {
                        ConnReuse::Reused
                    } else {
                        ConnReuse::Fresh
                    };
                    let (err, retryable_err) = match error_kind % 5 {
                        0 => (DnsError::UnexpectedEof, true),
                        1 => (
                            DnsError::Io {
                                kind: ErrorKind::ConnectionReset,
                                os_code: None,
                                message: "rst".to_owned(),
                            },
                            true,
                        ),
                        2 => (
                            DnsError::Io {
                                kind: ErrorKind::BrokenPipe,
                                os_code: None,
                                message: "pipe".to_owned(),
                            },
                            true,
                        ),
                        3 => (
                            DnsError::Io {
                                kind: ErrorKind::TimedOut,
                                os_code: None,
                                message: "timeout".to_owned(),
                            },
                            false,
                        ),
                        _ => (DnsError::Framing(DnsFramingKind::ZeroLengthFrame), false),
                    };
                    let action = inline_framed.on_framed_failure(reuse, &err);
                    let expect_action = if reused && retryable_err && inline_framed_retries == 0 {
                        RetryAction::Retry
                    } else {
                        RetryAction::Fail
                    };
                    if action != expect_action {
                        return Err(format!("step {step}: inline framed policy mismatch"));
                    }
                    if action == RetryAction::Retry {
                        inline_framed_retries += 1;
                    }
                    if inline_framed.should_try_idle() != (inline_framed_retries == 0) {
                        return Err(format!("step {step}: inline framed should_try_idle drift"));
                    }
                }
                FuzzPolicyOp::InlineDohFailure { retryable } => {
                    let action = inline_doh.on_doh_failure(retry_disp(retryable));
                    let expect_action = if retryable && inline_doh_retries == 0 {
                        RetryAction::Retry
                    } else {
                        RetryAction::Fail
                    };
                    if action != expect_action {
                        return Err(format!("step {step}: inline DoH policy mismatch"));
                    }
                    if action == RetryAction::Retry {
                        inline_doh_retries += 1;
                    }
                    if inline_doh.should_try_idle() != (inline_doh_retries == 0) {
                        return Err(format!("step {step}: inline DoH should_try_idle drift"));
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::io::ErrorKind;
    use std::rc::Rc;

    use super::*;
    use crate::dns::DnsFramingKind;

    #[test]
    fn default_config_matches_rfc_aligned_bounds() {
        let cfg = DnsPoolConfig::default();
        assert_eq!(cfg, DnsPoolConfig::default_config());
        assert_eq!(cfg.tcp_idle_timeout, Duration::from_secs(10));
        assert_eq!(cfg.encrypted_idle_timeout, Duration::from_secs(30));
        assert_eq!(cfg.max_in_flight_per_conn, 64);
        assert_eq!(cfg.max_idle_per_key, 4);
        assert_eq!(cfg.max_server_buckets, 64);
        assert_eq!(
            cfg.idle_limits(),
            IdlePoolLimits {
                max_idle_per_key: 4,
                max_buckets: 64,
            }
        );
    }

    //= references/rfc/rfc7766.txt#section-6.2.2
    //= type=test
    //# To mitigate the risk of unintentional server overload, DNS clients
    //# MUST take care to minimize the number of concurrent TCP connections
    //# made to any individual server.  It is RECOMMENDED that for any given
    //# client/server interaction there SHOULD be no more than one connection
    //# for regular queries, one for zone transfers, and one for each
    //# protocol that is being used on top of TCP (for example, if the
    //# resolver was using TLS).
    //= references/rfc/rfc9250.txt#section-4.4
    //= type=test
    //# When a client prepares to send a new DNS
    //# query to the server, it SHOULD check whether the idle time is
    //# sufficiently lower than the idle timer.  If it is, the client SHOULD
    //# send the DNS query over the existing connection.  If not, the client
    //# SHOULD establish a new connection and send the query over that
    //# connection.
    #[test]
    fn mux_pool_bucket_coalesces_dials_reuses_handles_and_evicts_by_three_tiers() {
        let mut bucket = MuxPoolBucket::<u8, u64, u64>::default();
        let mut next_dial = 10u64;

        // Missing-key eviction / clear are safe no-ops.
        assert_eq!(bucket.evict_conn_if(&99, |_| true), None);
        assert_eq!(bucket.clear_dial_if(&99, |_| true), None);

        // 1. Single-flight dial coalescing: first caller leads, second waits.
        let out1 = bucket.acquire(
            &1,
            3,
            |_| true,
            || {
                next_dial += 1;
                next_dial
            },
        );
        assert_eq!(out1.decision, MuxAcquireDecision::LeadDial(11));
        assert_eq!(out1.evicted_conn, None);
        assert_eq!(out1.evicted_entry, None);
        assert!(bucket.has_dial(&1));

        let out2 = bucket.acquire(
            &1,
            3,
            |_| true,
            || {
                next_dial += 1;
                next_dial
            },
        );
        assert_eq!(out2.decision, MuxAcquireDecision::WaitDial(11));
        assert_eq!(
            next_dial, 11,
            "waiting caller must not allocate a dial slot"
        );

        // 2. Install handle, clear dial (mismatch ignored, match cleared), then reuse.
        let inst = bucket.install(&1, 100, 3, |_| true);
        assert_eq!(inst.replaced_conn, None);
        assert_eq!(inst.evicted_entry, None);
        assert_eq!(bucket.clear_dial_if(&1, |d| *d == 999), None);
        assert_eq!(bucket.clear_dial_if(&1, |d| *d == 11), Some(11));
        assert!(!bucket.has_dial(&1));
        assert!(bucket.has_conn(&1));

        let reuse = bucket.acquire(&1, 3, |_| true, || unreachable!());
        assert_eq!(reuse.decision, MuxAcquireDecision::UseHandle(100));

        // 3. Unusable handle is returned as `evicted_conn` and transitions to `LeadDial`;
        //    if an active dial already exists alongside an unusable conn, transitions to
        //    `WaitDial` while still returning `evicted_conn` out of lock.
        let stale = bucket.acquire(&1, 3, |_| false, || 12);
        assert_eq!(stale.decision, MuxAcquireDecision::LeadDial(12));
        assert_eq!(stale.evicted_conn, Some(100));
        let _ = bucket.install(&1, 101, 3, |_| true);
        let stale_wait = bucket.acquire(&1, 3, |_| false, || unreachable!());
        assert_eq!(stale_wait.decision, MuxAcquireDecision::WaitDial(12));
        assert_eq!(stale_wait.evicted_conn, Some(101));
        assert_eq!(bucket.clear_dial_if(&1, |d| *d == 12), Some(12));

        // 4. 3-tier LRU eviction (cap = 2):
        //    - Key 1 is Tier 1 (no dial, no conn), touched earliest.
        //    - Key 2 has an active dial (Tier 3), touched second.
        //    - Inserting Key 3 must evict Key 1 (Tier 1), preserving Key 2's dial.
        let _ = bucket.acquire(&2, 2, |_| true, || 21);
        let inst3 = bucket.install(&3, 300, 2, |_| true);
        assert_eq!(
            inst3.evicted_entry,
            Some(EvictedMuxEntry {
                conn: None,
                dial: None,
            })
        );
        assert!(!bucket.contains_key(&1));
        assert!(bucket.contains_key(&2));
        assert!(bucket.contains_key(&3));

        //    - Tier 1 with an UNUSABLE conn: Key 4 (newer, unusable handle 400)
        //      is classified as Tier 1 and evicted ahead of Key 3 (older, usable 300, Tier 2).
        let mut dead_tier1 = MuxPoolBucket::<u8, u64, u64>::new();
        let _ = dead_tier1.install(&3, 300, 2, |id| *id != 400);
        let _ = dead_tier1.install(&4, 400, 2, |id| *id != 400);
        let dead_ev = dead_tier1.install(&5, 500, 2, |id| *id != 400);
        assert_eq!(
            dead_ev.evicted_entry,
            Some(EvictedMuxEntry {
                conn: Some(400),
                dial: None,
            })
        );
        assert!(dead_tier1.contains_key(&3));
        assert!(!dead_tier1.contains_key(&4));
        assert!(dead_tier1.contains_key(&5));

        //    - Now Key 2 has an active dial (Tier 3, older) and Key 3 has a usable conn
        //      with no dial (Tier 2, newer). Inserting Key 4 must prefer Tier 2 (Key 3)
        //      over evicting Key 2's active in-flight dial!
        let inst4 = bucket.install(&4, 400, 2, |_| true);
        assert_eq!(
            inst4.evicted_entry,
            Some(EvictedMuxEntry {
                conn: Some(300),
                dial: None,
            })
        );
        assert!(bucket.contains_key(&2));
        assert!(!bucket.contains_key(&3));
        assert!(bucket.contains_key(&4));

        //    - Replace Key 4's handle -> returns old handle out of lock.
        let repl = bucket.install(&4, 401, 2, |_| true);
        assert_eq!(repl.replaced_conn, Some(400));
        assert_eq!(repl.evicted_entry, None);
        assert_eq!(bucket.evict_conn_if(&4, |id| *id == 400), None);
        assert_eq!(bucket.evict_conn_if(&4, |id| *id == 401), Some(401));

        //    - Tier 3 fallback when every bucket has an active dial.
        let _ = bucket.acquire(&4, 2, |_| true, || 41); // Key 2 (older) & Key 4 (newer) both dialing
        let out5 = bucket.acquire(&5, 2, |_| true, || 51);
        assert_eq!(
            out5.evicted_entry,
            Some(EvictedMuxEntry {
                conn: None,
                dial: Some(21),
            })
        );
        assert_eq!(bucket.len(), 2);
        assert!(!bucket.contains_key(&2));
    }

    //= references/rfc/rfc8484.txt#section-5.2
    //= type=test
    //# HTTP/2 [RFC7540] is the minimum RECOMMENDED version of HTTP for use
    //# with DoH.
    #[test]
    fn doh_pool_bucket_handles_h2_capacity_fallthrough_h1_lifo_bypass_and_three_tier_lru() {
        let mut bucket = DohPoolBucket::<u8, u64, (u64, MonoTime), u64>::default();
        let t0 = MonoTime::ZERO;
        let ttl = Duration::from_secs(30);
        let lim2 = IdlePoolLimits {
            max_idle_per_key: 2,
            max_buckets: 2,
        };

        // Missing-key eviction / clear are safe no-ops.
        assert_eq!(bucket.evict_h2_if(&99, |_| true), None);
        assert_eq!(bucket.clear_dial_if(&99, |_| true), None);

        // 1. Install usable H2 handle; permit succeeds -> UseH2.
        let inst = bucket.install_h2(&1, 100, 2, |_| true, |_| true);
        assert_eq!(inst.replaced_h2, None);
        assert_eq!(inst.evicted_entry, None);
        assert!(bucket.has_h2(&1));

        let pol_default = DohAcquirePolicy {
            dial_wait: DialWaitPolicy::WaitForInFlightDial,
            idle_h1: IdleH1Policy::AllowIdle,
        };
        let use_h2 = bucket.acquire(
            &1,
            2,
            pol_default,
            DohAcquireHooks {
                is_h2_usable: |_: &u64| true,
                try_acquire_h2: |h: &u64| Some(*h + 1),
                is_h1_fresh: |_: &(u64, MonoTime)| true,
                make_dial: || unreachable!(),
            },
        );
        assert_eq!(
            use_h2.decision,
            DohAcquireDecision::UseH2 {
                handle: 100,
                permit: 101,
            }
        );
        assert_eq!(use_h2.evicted_entry, None);

        // 2. H2 usable but at max_in_flight (`try_acquire_h2` -> None) falls
        //    through to LIFO H1 idle without evicting H2, discarding expired H1s.
        let p1 = bucket.park_idle_h1(&1, (1, t0), lim2, |_| true, |_| true);
        assert!(p1.evicted_h1.is_empty());
        assert_eq!(p1.evicted_entry, None);
        let _ = bucket.park_idle_h1(
            &1,
            (2, t0.plus(Duration::from_secs(20))),
            lim2,
            |_| true,
            |_| true,
        );
        // Pushing 3rd evicts oldest (1) from front.
        let trim = bucket.park_idle_h1(
            &1,
            (3, t0.plus(Duration::from_secs(1))),
            lim2,
            |_| true,
            |_| true,
        );
        assert_eq!(trim.evicted_h1, vec![(1, t0)]);
        assert_eq!(trim.evicted_entry, None);
        assert_eq!(bucket.h1_idle_len(&1), 2);

        // At t0 + 35s: LIFO pops (3, t0+1s) -> expired (age 34s >= 30s), then
        // pops (2, t0+20s) -> fresh (age 15s < 30s).
        let now = t0.plus(Duration::from_secs(35));
        let fallthrough = bucket.acquire(
            &1,
            2,
            pol_default,
            DohAcquireHooks {
                is_h2_usable: |_: &u64| true,
                try_acquire_h2: |_: &u64| None::<u64>,
                is_h1_fresh: |(_, ts): &(u64, MonoTime)| {
                    now.checked_duration_since(*ts).is_some_and(|a| a < ttl)
                },
                make_dial: || unreachable!(),
            },
        );
        assert_eq!(
            fallthrough.decision,
            DohAcquireDecision::UseIdleH1((2, t0.plus(Duration::from_secs(20))))
        );
        assert_eq!(
            fallthrough.discarded_h1,
            vec![(3, t0.plus(Duration::from_secs(1)))]
        );
        assert!(bucket.has_h2(&1), "saturated usable H2 must remain pooled");

        // 3. Unusable H2 is evicted; DialFresh skips idle H1; WaitDial coalesces;
        //    BypassInFlightDial leaves existing dial intact, and installs dial when empty.
        let _ = bucket.park_idle_h1(&1, (4, now), lim2, |_| true, |_| true);
        let lead = bucket.acquire(
            &1,
            2,
            DohAcquirePolicy {
                dial_wait: DialWaitPolicy::WaitForInFlightDial,
                idle_h1: IdleH1Policy::DialFresh,
            },
            DohAcquireHooks {
                is_h2_usable: |_: &u64| false,
                try_acquire_h2: |_: &u64| Some(0u64),
                is_h1_fresh: |_: &(u64, MonoTime)| true,
                make_dial: || 50,
            },
        );
        assert_eq!(lead.decision, DohAcquireDecision::LeadDial(50));
        assert_eq!(lead.evicted_h2, Some(100));
        assert!(bucket.has_dial(&1));
        assert_eq!(bucket.h1_idle_len(&1), 1);

        let wait = bucket.acquire(
            &1,
            2,
            DohAcquirePolicy {
                dial_wait: DialWaitPolicy::WaitForInFlightDial,
                idle_h1: IdleH1Policy::DialFresh,
            },
            DohAcquireHooks {
                is_h2_usable: |_: &u64| false,
                try_acquire_h2: |_: &u64| Some(0u64),
                is_h1_fresh: |_: &(u64, MonoTime)| true,
                make_dial: || unreachable!(),
            },
        );
        assert_eq!(wait.decision, DohAcquireDecision::WaitDial(50));

        let bypass = bucket.acquire(
            &1,
            2,
            DohAcquirePolicy {
                dial_wait: DialWaitPolicy::BypassInFlightDial,
                idle_h1: IdleH1Policy::DialFresh,
            },
            DohAcquireHooks {
                is_h2_usable: |_: &u64| false,
                try_acquire_h2: |_: &u64| Some(0u64),
                is_h1_fresh: |_: &(u64, MonoTime)| true,
                make_dial: || 51,
            },
        );
        assert_eq!(bypass.decision, DohAcquireDecision::LeadDial(51));
        assert_eq!(
            bucket.clear_dial_if(&1, |d| *d == 51),
            None,
            "bypassing dial must not overwrite the primary in-flight dial slot"
        );
        assert!(bucket.has_dial(&1));
        assert_eq!(bucket.clear_dial_if(&1, |d| *d == 50), Some(50));
        assert!(!bucket.has_dial(&1));

        // BypassInFlightDial when `entry.dial` is `None` still installs the slot.
        let bypass_empty = bucket.acquire(
            &1,
            2,
            DohAcquirePolicy {
                dial_wait: DialWaitPolicy::BypassInFlightDial,
                idle_h1: IdleH1Policy::DialFresh,
            },
            DohAcquireHooks {
                is_h2_usable: |_: &u64| false,
                try_acquire_h2: |_: &u64| Some(0u64),
                is_h1_fresh: |_: &(u64, MonoTime)| true,
                make_dial: || 52,
            },
        );
        assert_eq!(bypass_empty.decision, DohAcquireDecision::LeadDial(52));
        assert_eq!(bucket.clear_dial_if(&1, |d| *d == 52), Some(52));

        // 4. max_idle_per_key == 0 immediately returns parked H1 without creating a bucket.
        let zero = bucket.park_idle_h1(
            &9,
            (99, now),
            IdlePoolLimits {
                max_idle_per_key: 0,
                max_buckets: 2,
            },
            |_| true,
            |_| true,
        );
        assert_eq!(zero.evicted_h1, vec![(99, now)]);
        assert_eq!(zero.evicted_entry, None);
        assert!(!bucket.contains_key(&9));

        // 5. 3-tier LRU eviction (cap = 2):
        //    - Tier 1 protects live H1 keep-alive bucket (Key 1) and evicts empty
        //      dead bucket (Key 2) first.
        let _ = bucket.install_h2(&2, 200, 2, |_| true, |_| true);
        assert_eq!(bucket.evict_h2_if(&2, |id| *id == 999), None);
        assert_eq!(bucket.evict_h2_if(&2, |id| *id == 200), Some(200));
        let inst3 = bucket.install_h2(&3, 300, 2, |_| true, |_| true);
        assert_eq!(
            inst3.evicted_entry,
            Some(EvictedDohEntry {
                h2: None,
                h1_idle: vec![],
                dial: None,
            })
        );
        assert!(bucket.contains_key(&1));
        assert!(!bucket.contains_key(&2));
        assert!(bucket.contains_key(&3));
        assert_eq!(bucket.len(), 2);

        //    - Tier 1 expired-H1 regression check: Key 3 has live H2 (older),
        //      while Key 1 has ONLY an expired H1 socket (`now` advanced past ttl).
        //      Acquiring Key 6 must classify Key 1 as Tier 1 and preserve live H2 Key 3!
        let later = now.plus(ttl);
        let acq_evict = bucket.acquire(
            &6,
            2,
            pol_default,
            DohAcquireHooks {
                is_h2_usable: |_: &u64| true,
                try_acquire_h2: |_: &u64| Some(0u64),
                is_h1_fresh: |(_, ts): &(u64, MonoTime)| {
                    later.checked_duration_since(*ts).is_some_and(|a| a < ttl)
                },
                make_dial: || 61,
            },
        );
        assert_eq!(acq_evict.decision, DohAcquireDecision::LeadDial(61));
        assert_eq!(
            acq_evict.evicted_entry,
            Some(EvictedDohEntry {
                h2: None,
                h1_idle: vec![(4, now)],
                dial: None,
            })
        );
        assert!(!bucket.contains_key(&1));
        assert!(bucket.contains_key(&3));
        assert!(bucket.contains_key(&6));

        //    - Tier 2: Key 6 has an active dial (Tier 3, older after touching Key 3);
        //      Key 3 has live H2 and no dial (Tier 2, newer) + replaced_h2 verified.
        //      Parking H1 for Key 7 must evict Key 3 (Tier 2) via `park_idle_h1`!
        let repl3 = bucket.install_h2(&3, 301, 2, |_| true, |_| true);
        assert_eq!(repl3.replaced_h2, Some(300));
        assert_eq!(repl3.evicted_entry, None);
        let park_evict = bucket.park_idle_h1(&7, (7, later), lim2, |_| true, |_| true);
        assert!(park_evict.evicted_h1.is_empty());
        assert_eq!(
            park_evict.evicted_entry,
            Some(EvictedDohEntry {
                h2: Some(301),
                h1_idle: vec![],
                dial: None,
            })
        );
        assert!(bucket.contains_key(&6));
        assert!(!bucket.contains_key(&3));
        assert!(bucket.contains_key(&7));

        //    - Tier 3: when every resident bucket has an active dial, evict the oldest
        //      dial bucket (Key 6) and return its dial.
        let dial7 = bucket.acquire(
            &7,
            2,
            DohAcquirePolicy {
                dial_wait: DialWaitPolicy::WaitForInFlightDial,
                idle_h1: IdleH1Policy::DialFresh,
            },
            DohAcquireHooks {
                is_h2_usable: |_: &u64| true,
                try_acquire_h2: |_: &u64| None::<u64>,
                is_h1_fresh: |_: &(u64, MonoTime)| true,
                make_dial: || 70,
            },
        );
        assert_eq!(dial7.decision, DohAcquireDecision::LeadDial(70));
        let inst8 = bucket.install_h2(&8, 800, 2, |_| true, |_| true);
        assert_eq!(
            inst8.evicted_entry,
            Some(EvictedDohEntry {
                h2: None,
                h1_idle: vec![],
                dial: Some(61),
            })
        );
        assert!(!bucket.contains_key(&6));
        assert!(bucket.contains_key(&7));
        assert!(bucket.contains_key(&8));
        assert_eq!(bucket.len(), 2);

        //    - max_idle_per_key == 0 while ALREADY AT capacity must still return
        //      immediately without evicting any resident bucket.
        let zero_at_cap = bucket.park_idle_h1(
            &10,
            (100, later),
            IdlePoolLimits {
                max_idle_per_key: 0,
                max_buckets: 2,
            },
            |_| true,
            |_| true,
        );
        assert_eq!(zero_at_cap.evicted_h1, vec![(100, later)]);
        assert_eq!(zero_at_cap.evicted_entry, None);
        assert_eq!(bucket.len(), 2);
        assert!(bucket.contains_key(&7) && bucket.contains_key(&8));
    }

    //= references/rfc/rfc7766.txt#section-6.2.3
    //= type=test
    //# To mitigate the risk of unintentional server overload, DNS clients
    //# MUST take care to minimise the idle time of established DNS-over-TCP
    //# sessions made to any individual server.  DNS clients SHOULD close the
    //# TCP connection of an idle session, unless an idle timeout has been
    //# established using some other signalling mechanism, for example,
    //# [edns-tcp-keepalive].
    #[test]
    fn idle_pool_bucket_enforces_lifo_ttl_usable_predicate_lru_and_backward_clock() {
        let mut bucket = IdlePoolBucket::<u8, &'static str>::default();
        let t0 = MonoTime::ZERO;
        let ttl = Duration::from_secs(10);
        let lim = IdlePoolLimits {
            max_idle_per_key: 2,
            max_buckets: 2,
        };

        // LIFO + front trimming + LRU bucket eviction.
        assert!(bucket.push(1, "a", t0, lim).is_empty());
        assert!(bucket.push(1, "b", t0, lim).is_empty());
        assert_eq!(bucket.idle_len(&1), 2);
        assert_eq!(bucket.push(1, "c", t0, lim), vec!["a"]);
        assert_eq!(bucket.idle_len(&1), 2);
        assert!(bucket.push(2, "d", t0, lim).is_empty());
        assert_eq!(bucket.push(3, "e", t0, lim), vec!["b", "c"]);
        assert_eq!(bucket.len(), 2);
        assert!(!bucket.contains_key(&1));
        assert_eq!(bucket.idle_len(&1), 0);

        // max_idle_per_key == 0 rejects immediately without touching buckets.
        assert_eq!(
            bucket.push(
                4,
                "z",
                t0,
                IdlePoolLimits {
                    max_idle_per_key: 0,
                    max_buckets: 2,
                }
            ),
            vec!["z"]
        );
        assert!(!bucket.contains_key(&4));

        // Exact non-zero TTL boundary: `ttl - 1ns` succeeds and removes empty key.
        let just_before_ttl = bucket.pop_fresh(&2, t0.plus(ttl - Duration::from_nanos(1)), ttl);
        assert_eq!(
            just_before_ttl,
            IdlePopOutcome {
                conn: Some("d"),
                discarded: vec![],
            }
        );
        assert!(!bucket.contains_key(&2));
        assert_eq!(bucket.len(), 1);

        // Exact non-zero TTL boundary: `age == ttl` fails closed and removes empty key.
        let exact_ttl = bucket.pop_fresh(&3, t0.plus(ttl), ttl);
        assert_eq!(
            exact_ttl,
            IdlePopOutcome {
                conn: None,
                discarded: vec!["e"],
            }
        );
        assert!(!bucket.contains_key(&3));
        assert_eq!(bucket.len(), 0);

        // Zero idle timeout expires immediately even at `now == last_used`.
        assert!(bucket.push(8, "zero_ttl", t0, lim).is_empty());
        let zero_ttl = bucket.pop_fresh(&8, t0, Duration::ZERO);
        assert_eq!(
            zero_ttl,
            IdlePopOutcome {
                conn: None,
                discarded: vec!["zero_ttl"],
            }
        );
        assert!(!bucket.contains_key(&8));

        // Backward clock (`now < last_used`) with non-zero TTL fails closed.
        assert!(
            bucket
                .push(5, "future", t0.plus(Duration::from_secs(5)), lim)
                .is_empty()
        );
        let backward = bucket.pop_fresh(&5, t0, ttl);
        assert_eq!(
            backward,
            IdlePopOutcome {
                conn: None,
                discarded: vec!["future"],
            }
        );
        assert!(!bucket.contains_key(&5));

        // `pop_usable` skips unusable LIFO entries into `discarded`, returns first
        // usable handle, and removes the key once drained.
        let lim3 = IdlePoolLimits {
            max_idle_per_key: 3,
            max_buckets: 2,
        };
        assert!(bucket.push(6, "good", t0, lim3).is_empty());
        assert!(bucket.push(6, "bad2", t0, lim3).is_empty());
        assert!(bucket.push(6, "bad1", t0, lim3).is_empty());
        let usable = bucket.pop_usable(&6, |conn, _| *conn == "good");
        assert_eq!(
            usable,
            IdlePopOutcome {
                conn: Some("good"),
                discarded: vec!["bad1", "bad2"],
            }
        );
        assert!(!bucket.contains_key(&6));

        // MonoTime::MAX and MonoTime::MIN boundaries never panic.
        assert!(bucket.push(7, "max", t0, lim).is_empty());
        let max_pop = bucket.pop_fresh(&7, MonoTime::MAX, ttl);
        assert_eq!(max_pop.conn, None);
        assert_eq!(max_pop.discarded, vec!["max"]);

        assert!(bucket.push(7, "min_same", MonoTime::MIN, lim).is_empty());
        assert_eq!(
            bucket.pop_fresh(&7, MonoTime::MIN, ttl),
            IdlePopOutcome {
                conn: Some("min_same"),
                discarded: vec![],
            }
        );
        assert!(bucket.push(7, "min_to_max", MonoTime::MIN, lim).is_empty());
        assert_eq!(
            bucket.pop_fresh(&7, MonoTime::MAX, ttl),
            IdlePopOutcome {
                conn: None,
                discarded: vec!["min_to_max"],
            }
        );
        assert!(bucket.push(7, "zero_to_min", t0, lim).is_empty());
        assert_eq!(
            bucket.pop_fresh(&7, MonoTime::MIN, ttl),
            IdlePopOutcome {
                conn: None,
                discarded: vec!["zero_to_min"],
            }
        );
    }

    #[test]
    fn max_buckets_zero_clamps_to_one_across_all_three_bucket_types() {
        let t0 = MonoTime::ZERO;

        let mut mux = MuxPoolBucket::<u8, u64, u64>::new();
        let _ = mux.install(&1, 10, 0, |_| true);
        let mux_ev = mux.install(&2, 20, 0, |_| true);
        assert_eq!(
            mux_ev.evicted_entry,
            Some(EvictedMuxEntry {
                conn: Some(10),
                dial: None,
            })
        );
        assert_eq!(mux.len(), 1);
        assert!(mux.contains_key(&2));

        let mut doh = DohPoolBucket::<u8, u64, u64, u64>::new();
        let _ = doh.install_h2(&1, 10, 0, |_| true, |_| true);
        let doh_ev = doh.install_h2(&2, 20, 0, |_| true, |_| true);
        assert_eq!(
            doh_ev.evicted_entry,
            Some(EvictedDohEntry {
                h2: Some(10),
                h1_idle: vec![],
                dial: None,
            })
        );
        assert_eq!(doh.len(), 1);
        assert!(doh.contains_key(&2));

        let mut idle = IdlePoolBucket::<u8, u64>::new();
        let lim0 = IdlePoolLimits {
            max_idle_per_key: 2,
            max_buckets: 0,
        };
        assert!(idle.push(1, 10, t0, lim0).is_empty());
        assert_eq!(idle.push(2, 20, t0, lim0), vec![10]);
        assert_eq!(idle.len(), 1);
        assert!(idle.contains_key(&2));
    }

    #[test]
    fn touch_seq_renormalization_at_u64_max_preserves_post_wrap_lru_order() {
        let t0 = MonoTime::ZERO;
        let lim = IdlePoolLimits {
            max_idle_per_key: 2,
            max_buckets: 2,
        };

        // 1. MuxPoolBucket:
        //    Start at `touch_seq = u64::MAX - 1` so inserting Key 2 literally
        //    stamps `last_touched = u64::MAX`, then touching older Key 1 triggers
        //    in-place renormalization with a `u64::MAX`-stamped entry so Key 1
        //    becomes strictly newer than Key 2. Inserting Key 3 must evict Key 2,
        //    and inserting Key 4 must evict Key 1 (proving no wrap to 0).
        let mut mux = MuxPoolBucket::<u8, u64, u64>::new();
        let _ = mux.install(&1, 10, 2, |_| true);
        mux.touch_seq = u64::MAX - 1;
        let _ = mux.install(&2, 20, 2, |_| true);
        let _ = mux.acquire(&1, 2, |_| true, || unreachable!());
        let ev3 = mux.install(&3, 30, 2, |_| true);
        assert_eq!(
            ev3.evicted_entry,
            Some(EvictedMuxEntry {
                conn: Some(20),
                dial: None,
            })
        );
        let ev4 = mux.install(&4, 40, 2, |_| true);
        assert_eq!(
            ev4.evicted_entry,
            Some(EvictedMuxEntry {
                conn: Some(10),
                dial: None,
            })
        );
        assert!(mux.contains_key(&3) && mux.contains_key(&4));

        // 2. DohPoolBucket: same `u64::MAX - 1` -> `u64::MAX` -> renormalize proof.
        let mut doh = DohPoolBucket::<u8, u64, u64, u64>::new();
        let _ = doh.install_h2(&1, 10, 2, |_| true, |_| true);
        doh.touch_seq = u64::MAX - 1;
        let _ = doh.install_h2(&2, 20, 2, |_| true, |_| true);
        let _ = doh.install_h2(&1, 11, 2, |_| true, |_| true);
        let ev3 = doh.install_h2(&3, 30, 2, |_| true, |_| true);
        assert_eq!(
            ev3.evicted_entry,
            Some(EvictedDohEntry {
                h2: Some(20),
                h1_idle: vec![],
                dial: None,
            })
        );
        let ev4 = doh.install_h2(&4, 40, 2, |_| true, |_| true);
        assert_eq!(
            ev4.evicted_entry,
            Some(EvictedDohEntry {
                h2: Some(11),
                h1_idle: vec![],
                dial: None,
            })
        );
        assert!(doh.contains_key(&3) && doh.contains_key(&4));

        // 3. IdlePoolBucket: same `u64::MAX - 1` -> `u64::MAX` -> renormalize proof.
        let mut idle = IdlePoolBucket::<u8, &'static str>::new();
        assert!(idle.push(10, "old1", t0, lim).is_empty());
        idle.touch_seq = u64::MAX - 1;
        assert!(idle.push(20, "old2", t0, lim).is_empty());
        assert!(idle.push(10, "refreshed1", t0, lim).is_empty());
        assert_eq!(idle.push(30, "new3", t0, lim), vec!["old2"]);
        assert_eq!(idle.push(40, "new4", t0, lim), vec!["old1", "refreshed1"]);
        assert!(idle.contains_key(&30) && idle.contains_key(&40));
    }

    #[test]
    fn mutating_bucket_ops_never_drop_handles_inside_bucket_calls() {
        #[derive(Clone)]
        struct DropProbe {
            id: u64,
            in_call: Rc<Cell<bool>>,
            drops_in_call: Rc<Cell<usize>>,
        }

        impl Drop for DropProbe {
            fn drop(&mut self) {
                if self.in_call.get() {
                    self.drops_in_call.set(self.drops_in_call.get() + 1);
                }
            }
        }

        let in_call = Rc::new(Cell::new(false));
        let drops_in_call = Rc::new(Cell::new(0));
        let probe = |id| DropProbe {
            id,
            in_call: Rc::clone(&in_call),
            drops_in_call: Rc::clone(&drops_in_call),
        };
        let call_guarded = |f: &mut dyn FnMut()| {
            in_call.set(true);
            f();
            in_call.set(false);
        };

        // 1. MuxPoolBucket: install, replace, acquire-evict, LRU evict, evict_conn_if, clear_dial_if.
        let mut mux = MuxPoolBucket::<u8, DropProbe, DropProbe>::new();
        let mut m1 = None;
        call_guarded(&mut || m1 = Some(mux.install(&1, probe(1), 1, |_| true)));
        drop(m1);
        let mut m2 = None;
        call_guarded(&mut || m2 = Some(mux.install(&1, probe(2), 1, |_| true)));
        drop(m2);
        let mut m3 = None;
        call_guarded(&mut || m3 = Some(mux.acquire(&1, 1, |_| false, || probe(10))));
        drop(m3);
        let mut m4 = None;
        call_guarded(&mut || m4 = Some(mux.install(&2, probe(3), 1, |_| true)));
        drop(m4);
        let mut m5 = None;
        call_guarded(&mut || m5 = Some(mux.evict_conn_if(&2, |p| p.id == 3)));
        drop(m5);
        let mut m6 = None;
        call_guarded(&mut || m6 = Some(mux.acquire(&2, 1, |_| true, || probe(11))));
        drop(m6);
        let mut m7 = None;
        call_guarded(&mut || m7 = Some(mux.clear_dial_if(&2, |p| p.id == 11)));
        drop(m7);

        // 2. DohPoolBucket: install_h2, replace, park_idle_h1 trim + LRU evict, acquire discard + dial.
        let mut doh = DohPoolBucket::<u8, DropProbe, DropProbe, DropProbe>::new();
        let lim1 = IdlePoolLimits {
            max_idle_per_key: 1,
            max_buckets: 1,
        };
        let mut d1 = None;
        call_guarded(&mut || d1 = Some(doh.install_h2(&1, probe(20), 1, |_| true, |_| true)));
        drop(d1);
        let mut d2 = None;
        call_guarded(&mut || d2 = Some(doh.install_h2(&1, probe(21), 1, |_| true, |_| true)));
        drop(d2);
        let mut d3 = None;
        call_guarded(&mut || d3 = Some(doh.park_idle_h1(&1, probe(22), lim1, |_| true, |_| true)));
        drop(d3);
        let mut d4 = None;
        call_guarded(&mut || d4 = Some(doh.park_idle_h1(&1, probe(23), lim1, |_| true, |_| true)));
        drop(d4);
        let mut d5 = None;
        call_guarded(&mut || {
            d5 = Some(doh.acquire(
                &1,
                1,
                DohAcquirePolicy {
                    dial_wait: DialWaitPolicy::WaitForInFlightDial,
                    idle_h1: IdleH1Policy::AllowIdle,
                },
                DohAcquireHooks {
                    is_h2_usable: |_: &DropProbe| false,
                    try_acquire_h2: |_: &DropProbe| None::<u8>,
                    is_h1_fresh: |_: &DropProbe| false,
                    make_dial: || probe(24),
                },
            ));
        });
        drop(d5);
        let mut d6 = None;
        call_guarded(&mut || d6 = Some(doh.install_h2(&2, probe(25), 1, |_| true, |_| true)));
        drop(d6);
        let mut d7 = None;
        call_guarded(&mut || d7 = Some(doh.evict_h2_if(&2, |p| p.id == 25)));
        drop(d7);
        let mut d8 = None;
        call_guarded(&mut || {
            d8 = Some(doh.acquire(
                &2,
                1,
                DohAcquirePolicy {
                    dial_wait: DialWaitPolicy::WaitForInFlightDial,
                    idle_h1: IdleH1Policy::DialFresh,
                },
                DohAcquireHooks {
                    is_h2_usable: |_: &DropProbe| false,
                    try_acquire_h2: |_: &DropProbe| None::<u8>,
                    is_h1_fresh: |_: &DropProbe| false,
                    make_dial: || probe(26),
                },
            ));
        });
        drop(d8);
        let mut d9 = None;
        call_guarded(&mut || d9 = Some(doh.clear_dial_if(&2, |p| p.id == 26)));
        drop(d9);

        // 3. IdlePoolBucket: push trim, LRU evict, pop_fresh discard.
        let mut idle = IdlePoolBucket::<u8, DropProbe>::new();
        let t0 = MonoTime::ZERO;
        let mut i1 = None;
        call_guarded(&mut || i1 = Some(idle.push(1, probe(30), t0, lim1)));
        drop(i1);
        let mut i2 = None;
        call_guarded(&mut || i2 = Some(idle.push(1, probe(31), t0, lim1)));
        drop(i2);
        let mut i3 = None;
        call_guarded(&mut || i3 = Some(idle.push(2, probe(32), t0, lim1)));
        drop(i3);
        let mut i4 = None;
        call_guarded(&mut || {
            i4 = Some(idle.pop_fresh(&2, t0.plus(Duration::from_secs(10)), Duration::from_secs(5)));
        });
        drop(i4);

        assert_eq!(
            drops_in_call.get(),
            0,
            "every evicted, discarded, replaced, or cleared handle must drop strictly outside bucket calls"
        );
    }

    //= references/rfc/rfc7766.txt#section-6.2.4
    //= type=test
    //# DNS clients SHOULD retry unanswered queries if the connection closes
    //# before receiving all outstanding responses.
    //= references/rfc/rfc7858.txt#section-3.4
    //= type=test
    //# As with current DNS over TCP, clients
    //# MUST handle abrupt closes and be prepared to reestablish connections
    //# and/or retry queries.
    //= references/rfc/rfc9113.txt#section-8.7
    //= type=test
    //# The REFUSED_STREAM error code can be included in a RST_STREAM
    //# frame to indicate that the stream is being closed prior to any
    //# processing having occurred.  Any request that was sent on the
    //# reset stream can be safely retried.
    #[test]
    fn attempt_policies_enforce_exact_retry_eviction_and_fallback_transitions() {
        // 1. FramedAttemptPolicy: RetryPooled -> FallbackUnpooled -> Fail; Terminal -> Fail.
        let mut framed = FramedAttemptPolicy::new();
        assert_eq!(
            framed.on_failure(RetryDisposition::Terminal),
            FramedFailureAction::Fail
        );
        assert_eq!(
            framed.on_failure(RetryDisposition::Retryable),
            FramedFailureAction::RetryPooled
        );
        assert_eq!(
            framed.on_failure(RetryDisposition::Retryable),
            FramedFailureAction::FallbackUnpooled
        );
        assert_eq!(
            framed.on_failure(RetryDisposition::Retryable),
            FramedFailureAction::Fail
        );

        // 2. QuicAttemptPolicy: DoQ evicts on first Retryable even when Usable;
        //    DoH3 preserves healthy connection when Usable.
        let mut doq = QuicAttemptPolicy::new();
        assert_eq!(
            doq.on_doq_failure(RetryDisposition::Retryable, ConnUsability::Usable),
            PooledFailureAction {
                eviction: ConnEviction::Evict,
                retry: RetryAction::Retry,
            }
        );
        assert_eq!(
            doq.on_doq_failure(RetryDisposition::Retryable, ConnUsability::Usable),
            PooledFailureAction {
                eviction: ConnEviction::Keep,
                retry: RetryAction::Fail,
            }
        );
        assert_eq!(
            doq.on_doq_failure(RetryDisposition::Terminal, ConnUsability::Unusable),
            PooledFailureAction {
                eviction: ConnEviction::Evict,
                retry: RetryAction::Fail,
            }
        );

        let mut doh3 = QuicAttemptPolicy::new();
        assert_eq!(
            doh3.on_doh3_failure(RetryDisposition::Retryable, ConnUsability::Usable),
            PooledFailureAction {
                eviction: ConnEviction::Keep,
                retry: RetryAction::Retry,
            }
        );
        assert_eq!(
            doh3.on_doh3_failure(RetryDisposition::Retryable, ConnUsability::Unusable),
            PooledFailureAction {
                eviction: ConnEviction::Evict,
                retry: RetryAction::Fail,
            }
        );

        // 3. DohAttemptPolicy: bypass after HTTP/1.1, reset dial_wait after H2 retry,
        //    preserve healthy H2 on REFUSED_STREAM (`H2ConnAction::Keep`),
        //    preserve dial_wait after reused H1 retry, and switch to DialFresh on retry.
        let mut doh_keep = DohAttemptPolicy::new();
        assert_eq!(
            doh_keep.on_h2_failure(RetryDisposition::Retryable, H2ConnAction::Keep),
            PooledFailureAction {
                eviction: ConnEviction::Keep,
                retry: RetryAction::Retry,
            }
        );

        let mut doh = DohAttemptPolicy::default();
        assert_eq!(
            doh.acquire_policy(),
            DohAcquirePolicy {
                dial_wait: DialWaitPolicy::WaitForInFlightDial,
                idle_h1: IdleH1Policy::AllowIdle,
            }
        );
        doh.on_dial_negotiated_http1();
        assert_eq!(
            doh.acquire_policy().dial_wait,
            DialWaitPolicy::BypassInFlightDial
        );
        assert_eq!(
            doh.on_h2_failure(RetryDisposition::Retryable, H2ConnAction::Evict),
            PooledFailureAction {
                eviction: ConnEviction::Evict,
                retry: RetryAction::Retry,
            }
        );
        assert_eq!(
            doh.acquire_policy(),
            DohAcquirePolicy {
                dial_wait: DialWaitPolicy::WaitForInFlightDial,
                idle_h1: IdleH1Policy::DialFresh,
            }
        );
        assert_eq!(
            doh.on_h2_failure(RetryDisposition::Retryable, H2ConnAction::Keep),
            PooledFailureAction {
                eviction: ConnEviction::Keep,
                retry: RetryAction::Fail,
            }
        );

        let mut doh_h1 = DohAttemptPolicy::new();
        doh_h1.on_dial_negotiated_http1();
        assert_eq!(
            doh_h1.on_reused_h1_failure(RetryDisposition::Terminal),
            RetryAction::Fail
        );
        assert_eq!(
            doh_h1.acquire_policy(),
            DohAcquirePolicy {
                dial_wait: DialWaitPolicy::BypassInFlightDial,
                idle_h1: IdleH1Policy::AllowIdle,
            }
        );
        assert_eq!(
            doh_h1.on_reused_h1_failure(RetryDisposition::Retryable),
            RetryAction::Retry
        );
        assert_eq!(
            doh_h1.acquire_policy(),
            DohAcquirePolicy {
                dial_wait: DialWaitPolicy::BypassInFlightDial,
                idle_h1: IdleH1Policy::DialFresh,
            }
        );
        assert_eq!(
            doh_h1.on_reused_h1_failure(RetryDisposition::Retryable),
            RetryAction::Fail
        );

        // 4. InlineKeepAliveAttemptPolicy: framed requires Reused + retryable close;
        //    DoH follows RetryDisposition once.
        let mut inline_f = InlineKeepAliveAttemptPolicy::default();
        assert!(inline_f.should_try_idle());
        assert_eq!(
            inline_f.on_framed_failure(ConnReuse::Fresh, &DnsError::UnexpectedEof),
            RetryAction::Fail
        );
        assert_eq!(
            inline_f.on_framed_failure(
                ConnReuse::Reused,
                &DnsError::Framing(DnsFramingKind::ZeroLengthFrame)
            ),
            RetryAction::Fail
        );
        assert_eq!(
            inline_f.on_framed_failure(
                ConnReuse::Reused,
                &DnsError::Io {
                    kind: ErrorKind::ConnectionReset,
                    os_code: None,
                    message: "reset".to_owned(),
                }
            ),
            RetryAction::Retry
        );
        assert!(!inline_f.should_try_idle());
        assert_eq!(
            inline_f.on_framed_failure(ConnReuse::Reused, &DnsError::UnexpectedEof),
            RetryAction::Fail
        );

        let mut inline_d = InlineKeepAliveAttemptPolicy::new();
        assert!(inline_d.should_try_idle());
        assert_eq!(
            inline_d.on_doh_failure(RetryDisposition::Terminal),
            RetryAction::Fail
        );
        assert_eq!(
            inline_d.on_doh_failure(RetryDisposition::Retryable),
            RetryAction::Retry
        );
        assert!(!inline_d.should_try_idle());
        assert_eq!(
            inline_d.on_doh_failure(RetryDisposition::Retryable),
            RetryAction::Fail
        );
    }

    #[test]
    fn pool_buckets_drain_all_evicts_every_entry_and_resets_cleanly() {
        let t0 = MonoTime::ZERO;

        // 1. MuxPoolBucket::drain_all
        let mut mux: MuxPoolBucket<u8, u32, u64> = MuxPoolBucket::new();
        let _ = mux.acquire(&1, 4, |_| true, || 100u64);
        let _ = mux.install(&1, 10u32, 4, |_| true);
        let _ = mux.acquire(&2, 4, |_| true, || 200u64);
        assert_eq!(mux.len(), 2);
        let drained_mux = mux.drain_all();
        assert_eq!(drained_mux.len(), 2);
        assert_eq!(mux.len(), 0);
        assert!(
            drained_mux
                .iter()
                .any(|e| e.conn == Some(10) && e.dial == Some(100))
        );
        assert!(
            drained_mux
                .iter()
                .any(|e| e.conn.is_none() && e.dial == Some(200))
        );
        // Bucket remains usable after draining.
        let post = mux.acquire(&1, 4, |_| true, || 300u64);
        assert_eq!(post.decision, MuxAcquireDecision::LeadDial(300));

        // 2. DohPoolBucket::drain_all
        let mut doh: DohPoolBucket<u8, u32, u16, u64> = DohPoolBucket::new();
        let _ = doh.install_h2(&1, 11u32, 4, |_| true, |_| true);
        let _ = doh.park_idle_h1(
            &2,
            22u16,
            IdlePoolLimits {
                max_idle_per_key: 2,
                max_buckets: 4,
            },
            |_| true,
            |_| true,
        );
        assert_eq!(doh.len(), 2);
        let drained_doh = doh.drain_all();
        assert_eq!(drained_doh.len(), 2);
        assert_eq!(doh.len(), 0);
        assert!(drained_doh.iter().any(|e| e.h2 == Some(11)));
        assert!(drained_doh.iter().any(|e| e.h1_idle == vec![22]));

        // 3. IdlePoolBucket::drain_all
        let mut idle: IdlePoolBucket<u8, u32> = IdlePoolBucket::new();
        let limits = IdlePoolLimits {
            max_idle_per_key: 2,
            max_buckets: 4,
        };
        assert!(idle.push(1, 101, t0, limits).is_empty());
        assert!(idle.push(1, 102, t0, limits).is_empty());
        assert!(idle.push(2, 201, t0, limits).is_empty());
        assert_eq!(idle.len(), 2);
        let mut drained_idle = idle.drain_all();
        drained_idle.sort_unstable();
        assert_eq!(drained_idle, vec![101, 102, 201]);
        assert_eq!(idle.len(), 0);
        assert!(
            idle.pop_fresh(&1, t0, Duration::from_secs(10))
                .conn
                .is_none()
        );
    }
}
