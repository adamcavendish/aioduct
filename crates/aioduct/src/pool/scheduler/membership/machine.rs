//! Synchronous membership view, publication, admission, and endpoint selection
//! for one direct origin. The scheduler supplies monotonic time, deterministic
//! rank seed, transport availability snapshots, and per-member load readings,
//! and applies the returned outcomes outside the admission lock.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::mem;
use std::net::SocketAddr;

use super::isolation::{Eligibility, Failure, FailureOutcome, IsolationMachine, RecoveryOutcome};
use super::observation::ObservedMember;
use crate::AddressFamily;
use crate::core::entropy::SplitMix64;
use crate::core::time::MonoTime;
use crate::endpoint_discovery::membership::Member;
use crate::observer::{EndpointEventKind, EndpointIdentity, TransportKind};
use crate::pool::ProtocolHint;
use crate::pool::scheduler::{AcquireRejection, PhysicalId, WaiterId};

/// DNS source families can change while the same transport stays eligible.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(in crate::pool) struct PoolMember {
    pub(in crate::pool::scheduler) address: SocketAddr,
    pub(in crate::pool::scheduler) generation: u64,
}

impl PoolMember {
    #[cfg(test)]
    pub(in crate::pool) fn for_test(address: SocketAddr, generation: u64) -> Self {
        Self {
            address,
            generation,
        }
    }

    pub(super) fn compatible(self, family: AddressFamily) -> bool {
        match family {
            AddressFamily::Ipv4Only => self.address.is_ipv4(),
            AddressFamily::Ipv6Only => self.address.is_ipv6(),
            AddressFamily::Any | AddressFamily::PreferIpv4 | AddressFamily::PreferIpv6 => true,
        }
    }

    pub(super) fn is_fallback(self, family: AddressFamily) -> bool {
        match family {
            AddressFamily::PreferIpv4 => self.address.is_ipv6(),
            AddressFamily::PreferIpv6 => self.address.is_ipv4(),
            AddressFamily::Any | AddressFamily::Ipv4Only | AddressFamily::Ipv6Only => false,
        }
    }
}

impl From<PoolMember> for EndpointIdentity {
    fn from(member: PoolMember) -> Self {
        Self {
            address: member.address,
            generation: member.generation,
        }
    }
}

impl From<PoolMember> for SocketAddr {
    fn from(member: PoolMember) -> Self {
        member.address
    }
}

impl From<&Member> for PoolMember {
    fn from(member: &Member) -> Self {
        Self {
            address: member.address,
            generation: member.generation,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::pool::scheduler) enum DialOutcome {
    Cancelled,
    Failed,
}

/// Per-acquisition attempt history across member generations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct DialHistory {
    outcomes: BTreeMap<PoolMember, DialOutcome>,
    last_handoff: Option<MonoTime>,
}

impl DialHistory {
    pub(super) fn allows(&self, member: PoolMember) -> bool {
        self.outcomes.get(&member) != Some(&DialOutcome::Failed)
    }

    pub(super) fn last_handoff(&self) -> Option<MonoTime> {
        self.last_handoff
    }

    pub(super) fn setup_failed(&mut self, member: PoolMember, handoff: MonoTime) {
        self.outcomes.insert(member, DialOutcome::Failed);
        self.last_handoff = Some(handoff);
    }

    // If the second dial is interrupted by a stale cutoff, renewing the
    // same generation must not grant a third invocation.
    pub(super) fn consume_redial(&mut self, member: PoolMember) {
        if self.outcomes.get(&member) == Some(&DialOutcome::Cancelled) {
            self.record(member, DialOutcome::Failed);
        }
    }

    // Only a cancelled loser gets a second dial. Any second outcome
    // exhausts that generation for this acquisition.
    pub(super) fn record(&mut self, member: PoolMember, outcome: DialOutcome) {
        self.outcomes
            .entry(member)
            .and_modify(|attempt| *attempt = DialOutcome::Failed)
            .or_insert(outcome);
    }
}

/// Scratch availability populated by the scheduler from idle and multiplexed
/// buckets immediately before endpoint selection or backup ordering.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct MemberAvailability {
    pub(super) warm: bool,
    pub(super) full: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PublishedMember {
    pub(super) member: PoolMember,
    pub(super) until: Option<MonoTime>,
    pub(super) fresh_until: Option<MonoTime>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct PublishOutcome {
    pub(super) changed: bool,
    pub(super) empty: bool,
    pub(super) withdrawn: bool,
    pub(super) shortened: bool,
    pub(super) added: bool,
    pub(super) events: Vec<EndpointEventKind>,
    preserved_valid: BTreeSet<PoolMember>,
}

impl PublishOutcome {
    /// Whether a parked waiter targeting `member` must be woken to re-evaluate
    /// its admission window or discover newly usable members.
    pub(super) fn should_wake_waiter(
        &self,
        member: PoolMember,
        balanced: bool,
        assigned: bool,
    ) -> bool {
        (self.added && balanced && !assigned) || !self.preserved_valid.contains(&member)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WaiterRecheck {
    Keep,
    Retarget(PoolMember),
    Drop,
}

/// Borrowed filter and soft recovery preferences for one acquisition.
#[derive(Clone, Copy)]
pub(super) struct SelectionFilter<'a> {
    pub(super) family: AddressFamily,
    pub(super) tried: Option<&'a DialHistory>,
    pub(super) recovery_peers: &'a [(PoolMember, TransportKind)],
}

impl SelectionFilter<'_> {
    pub(super) fn allows(self, member: PoolMember) -> bool {
        member.compatible(self.family) && self.tried.is_none_or(|history| history.allows(member))
    }

    pub(super) fn is_recovery_peer(self, transport: TransportKind, member: PoolMember) -> bool {
        self.recovery_peers.contains(&(member, transport))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SelectionMode {
    Fresh,
    Reuse,
    Warm { exclude: Option<PoolMember> },
}

impl SelectionMode {
    fn is_warm_only(self) -> bool {
        matches!(self, Self::Warm { .. })
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct SelectionContext {
    pub(super) transport: TransportKind,
    pub(super) mode: SelectionMode,
    pub(super) has_physical_capacity: bool,
    pub(super) allow_tcp_h2: bool,
    pub(super) h2_limit: usize,
    pub(super) idle_limit: usize,
    pub(super) queued: bool,
    pub(super) now: MonoTime,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct DialOrderContext {
    pub(super) transport: TransportKind,
    pub(super) first: PoolMember,
    pub(super) allow_tcp_h2: bool,
    pub(super) h2_limit: usize,
    pub(super) now: MonoTime,
}

/// A blocked member cannot use a newly freed physical slot.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Admission {
    Ready,
    AtCapacity,
    Blocked,
}

/// Lexicographic priority key for least-outstanding-request endpoint selection.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct CandidateScore {
    // Only compare peers which can serve this ticket. A live stream on a
    // previous peer beats a blocked alternative.
    admission: Admission,
    recovery_peer: bool,
    dial_after_reuse: bool,
    fallback: bool,
    load: usize,
    prefer_warm_at_zero_load: bool,
    wrapped_cursor: bool,
    rank: u64,
}

struct MemberEntry<Load> {
    member: PoolMember,
    until: Option<MonoTime>,
    // Only tickets already waiting when this generation negotiated H1
    // can follow that result, even if they were targeting another member.
    h1_followers: Option<(ProtocolHint, WaiterId)>,
    rank: u64,
    available: MemberAvailability,
    health: IsolationMachine,
    observed: Option<ObservedMember>,
    // The driver allocates one load counter per member generation on first admission.
    load: Option<Load>,
}

impl<Load> MemberEntry<Load> {
    fn valid(&self, now: MonoTime) -> bool {
        permit_valid(self.until, now)
    }

    fn eligibility(&self, transport: TransportKind, now: MonoTime) -> Eligibility {
        self.health.eligibility(transport, now)
    }
}

fn permit_valid(until: Option<MonoTime>, now: MonoTime) -> bool {
    until.is_none_or(|end| now < end)
}

fn permit_shortens(current: Option<MonoTime>, previous: Option<MonoTime>) -> bool {
    current.is_some_and(|end| previous.is_none_or(|old| end < old))
}

/// Deterministic per-client staggering rank derived from the pool seed,
/// member socket address, and generation.
fn member_rank(seed: u64, member: PoolMember) -> u64 {
    let (tag, hi, lo) = match member.address {
        SocketAddr::V4(addr) => (
            4u64,
            u64::from(u32::from(*addr.ip())),
            u64::from(addr.port()),
        ),
        SocketAddr::V6(addr) => {
            let octets = addr.ip().octets();
            let hi = u64::from_be_bytes([
                octets[0], octets[1], octets[2], octets[3], octets[4], octets[5], octets[6],
                octets[7],
            ]);
            let lo = u64::from_be_bytes([
                octets[8], octets[9], octets[10], octets[11], octets[12], octets[13], octets[14],
                octets[15],
            ]);
            (6u64 ^ (u64::from(addr.port()) << 8), hi, lo)
        }
    };
    let mut rng = SplitMix64::new(seed ^ member.generation);
    rng = SplitMix64::new(rng.next_u64() ^ tag);
    rng = SplitMix64::new(rng.next_u64() ^ hi);
    rng = SplitMix64::new(rng.next_u64() ^ lo);
    rng.next_u64()
}

/// Pure membership, admission, and endpoint selection machine for one origin.
pub(super) struct MembershipMachine<Load = ()> {
    members: Vec<MemberEntry<Load>>,
    index: BTreeMap<PoolMember, usize>,
    after: Option<u64>,
    rank_seed: u64,
}

impl<Load> MembershipMachine<Load> {
    pub(super) fn new(rank_seed: u64) -> Self {
        Self {
            members: Vec::new(),
            index: BTreeMap::new(),
            after: None,
            rank_seed,
        }
    }

    fn entry(&self, member: PoolMember) -> Option<&MemberEntry<Load>> {
        let &pos = self.index.get(&member)?;
        self.members.get(pos)
    }

    fn entry_mut(&mut self, member: PoolMember) -> Option<&mut MemberEntry<Load>> {
        let &pos = self.index.get(&member)?;
        self.members.get_mut(pos)
    }

    pub(super) fn contains(&self, member: PoolMember) -> bool {
        self.index.contains_key(&member)
    }

    pub(super) fn load_mut(&mut self, member: PoolMember) -> Option<&mut Option<Load>> {
        Some(&mut self.entry_mut(member)?.load)
    }

    pub(super) fn reset_availability(&mut self) {
        for entry in &mut self.members {
            entry.available = MemberAvailability::default();
        }
    }

    pub(super) fn availability_mut(
        &mut self,
        member: PoolMember,
    ) -> Option<&mut MemberAvailability> {
        Some(&mut self.entry_mut(member)?.available)
    }

    pub(super) fn advance(&mut self, member: PoolMember) {
        if let Some(entry) = self.entry(member) {
            self.after = Some(entry.rank);
        }
    }

    pub(super) fn record_h1(
        &mut self,
        member: PoolMember,
        protocol: ProtocolHint,
        next_id: WaiterId,
    ) {
        if let Some(entry) = self.entry_mut(member) {
            entry.h1_followers = Some((protocol, next_id));
        }
    }

    pub(super) fn h1_peer(
        &self,
        transport: TransportKind,
        member: PoolMember,
        protocol: ProtocolHint,
        ticket: WaiterId,
    ) -> Option<SocketAddr> {
        if transport == TransportKind::Quic {
            return None;
        }
        let (stored, end) = self.entry(member)?.h1_followers?;
        (stored == protocol && ticket < end).then_some(member.address)
    }

    pub(super) fn claimed(
        &mut self,
        member: PoolMember,
        claimed_at: MonoTime,
    ) -> Option<EndpointEventKind> {
        self.entry_mut(member)?.observed.as_mut()?.claim(claimed_at)
    }

    pub(super) fn eligibility(
        &self,
        transport: TransportKind,
        member: PoolMember,
        now: MonoTime,
    ) -> Eligibility {
        self.entry(member).map_or(Eligibility::Cooling, |entry| {
            entry.eligibility(transport, now)
        })
    }

    fn valid_entry(
        &self,
        member: PoolMember,
        now: MonoTime,
    ) -> Result<&MemberEntry<Load>, AcquireRejection> {
        let entry = self.entry(member).ok_or(AcquireRejection::Withdrawn)?;
        if !entry.valid(now) {
            return Err(AcquireRejection::Stale);
        }
        Ok(entry)
    }

    pub(super) fn setup_window(
        &self,
        transport: TransportKind,
        member: PoolMember,
        now: MonoTime,
        owner: Option<PhysicalId>,
    ) -> Result<Option<MonoTime>, AcquireRejection> {
        let entry = self.valid_entry(member, now)?;
        if entry.eligibility(transport, now).allows_setup(owner) {
            Ok(entry.until)
        } else {
            Err(AcquireRejection::Isolated)
        }
    }

    pub(super) fn claim_window(
        &self,
        transport: TransportKind,
        member: PoolMember,
        now: MonoTime,
    ) -> Result<Option<MonoTime>, AcquireRejection> {
        self.setup_window(transport, member, now, None)
    }

    // Recovering members admit a waiting ticket but no competing setup or
    // stream claim. Due members require a fresh physical reservation.
    pub(super) fn admission_window(
        &self,
        transport: TransportKind,
        member: PoolMember,
        now: MonoTime,
    ) -> Result<Option<MonoTime>, AcquireRejection> {
        let entry = self.valid_entry(member, now)?;
        if entry.eligibility(transport, now) == Eligibility::Cooling {
            return Err(AcquireRejection::Isolated);
        }
        Ok(entry.until)
    }

    pub(super) fn start_recovery(
        &mut self,
        transport: TransportKind,
        member: PoolMember,
        id: PhysicalId,
        now: MonoTime,
    ) -> bool {
        self.entry_mut(member)
            .is_some_and(|entry| entry.health.start_recovery(transport, id, now))
    }

    pub(super) fn finish_recovery(
        &mut self,
        transport: TransportKind,
        member: PoolMember,
        id: PhysicalId,
        winner: Option<PoolMember>,
    ) -> RecoveryOutcome {
        let Some(entry) = self.entry_mut(member) else {
            return RecoveryOutcome::Ignored;
        };
        entry
            .health
            .finish_recovery(transport, id, winner == Some(member))
    }

    pub(super) fn connected(&mut self, transport: TransportKind, member: PoolMember) {
        if let Some(entry) = self.entry_mut(member) {
            entry.health.connected(transport);
        }
    }

    pub(super) fn failed(
        &mut self,
        transport: TransportKind,
        member: PoolMember,
        cause: Failure,
        owner: Option<PhysicalId>,
        now: MonoTime,
    ) -> FailureOutcome {
        let Some(entry) = self.entry_mut(member) else {
            return FailureOutcome::NoAction;
        };
        if !entry.valid(now) {
            return FailureOutcome::NoAction;
        }
        entry.health.failed(transport, cause, owner, now)
    }

    // A withdrawn QUIC dial must free its own slot for a due recovery,
    // even though a due member cannot join a race as a backup.
    pub(super) fn can_redial(&self, transport: TransportKind, now: MonoTime) -> bool {
        self.members.iter().any(|entry| {
            entry.valid(now)
                && matches!(
                    entry.eligibility(transport, now),
                    Eligibility::Ready | Eligibility::Due(_)
                )
        })
    }

    pub(super) fn first_eligible(
        &self,
        transport: TransportKind,
        now: MonoTime,
    ) -> Option<PoolMember> {
        self.members
            .iter()
            .find(|entry| {
                entry.valid(now) && entry.eligibility(transport, now) == Eligibility::Ready
            })
            .map(|entry| entry.member)
    }

    pub(super) fn is_fallback_dial(
        &self,
        transport: TransportKind,
        member: PoolMember,
        filter: SelectionFilter<'_>,
        now: MonoTime,
    ) -> bool {
        let family = filter.family;
        member.is_fallback(family)
            && self.members.iter().any(|entry| {
                filter.allows(entry.member)
                    && !entry.member.is_fallback(family)
                    && entry.valid(now)
                    && entry.eligibility(transport, now) == Eligibility::Ready
            })
    }

    pub(super) fn unavailable(
        &self,
        transport: TransportKind,
        family: AddressFamily,
        tried: Option<&DialHistory>,
        now: MonoTime,
    ) -> AcquireRejection {
        let mut unavailable = AcquireRejection::Stale;
        for entry in &self.members {
            if !entry.valid(now) {
                continue;
            }
            if !entry.member.compatible(family) {
                if unavailable == AcquireRejection::Stale {
                    unavailable = AcquireRejection::IncompatibleFamily;
                }
                continue;
            }
            // Only a usable generation skipped by this acquisition can
            // restore its previous error. A real cooldown takes precedence
            // when no such generation remains in the current DNS view.
            if tried.is_some_and(|history| !history.allows(entry.member))
                && matches!(
                    entry.eligibility(transport, now),
                    Eligibility::Ready | Eligibility::Due(_)
                )
            {
                return AcquireRejection::Exhausted;
            }
            unavailable = AcquireRejection::Isolated;
        }
        unavailable
    }

    pub(super) fn recheck_waiter(
        &self,
        transport: TransportKind,
        member: PoolMember,
        assigned_id: Option<PhysicalId>,
        filter: Option<SelectionFilter<'_>>,
        now: MonoTime,
    ) -> WaiterRecheck {
        let valid = match assigned_id {
            Some(id) => self.setup_window(transport, member, now, Some(id)),
            None => self.admission_window(transport, member, now),
        };
        if valid.is_ok() {
            return WaiterRecheck::Keep;
        }
        self.members
            .iter()
            .find(|entry| {
                filter.is_none_or(|f| f.allows(entry.member))
                    && entry.valid(now)
                    && entry.eligibility(transport, now) != Eligibility::Cooling
            })
            .map_or(WaiterRecheck::Drop, |entry| {
                WaiterRecheck::Retarget(entry.member)
            })
    }

    /// Reconcile a newly published view against the current view.
    ///
    /// Preserves passive isolation, H1 follower scope, tie-break rank, rotation
    /// cursor, and driver load attachments for surviving generations.
    pub(super) fn publish(
        &mut self,
        incoming: impl IntoIterator<Item = PublishedMember>,
        observed: bool,
        now: MonoTime,
    ) -> PublishOutcome {
        let mut next = Vec::new();
        let mut next_index = BTreeMap::new();
        for item in incoming {
            if let Some(&existing_pos) = next_index.get(&item.member) {
                next[existing_pos] = item;
            } else {
                next_index.insert(item.member, next.len());
                next.push(item);
            }
        }

        if self.members.is_empty() && next.is_empty() {
            return PublishOutcome {
                empty: true,
                ..PublishOutcome::default()
            };
        }

        // Compute observer transitions in deterministic publication order:
        // removals in previous order, then additions and recoveries in new order.
        let mut events = Vec::new();
        let mut next_observed = if observed {
            let had_observed = self.members.iter().any(|entry| entry.observed.is_some());
            if had_observed {
                for old in &self.members {
                    if old.observed.is_some() && !next_index.contains_key(&old.member) {
                        events.push(EndpointEventKind::MemberRemoved(old.member.into()));
                    }
                }
            }
            let mut list = Vec::with_capacity(next.len());
            for item in &next {
                let obs = item.fresh_until.map(|due| {
                    let mut current = ObservedMember::new(item.member, due);
                    let prior = self
                        .entry(item.member)
                        .and_then(|entry| entry.observed.as_ref());
                    if let Some(change) = current.renew(prior, now) {
                        events.push(change);
                    }
                    current
                });
                list.push(obs);
            }
            Some(list)
        } else {
            None
        };

        let unchanged = !self.members.is_empty()
            && self.members.len() == next.len()
            && self
                .members
                .iter()
                .zip(&next)
                .all(|(old, new)| old.member == new.member && old.until == new.until);

        if unchanged {
            // A renewal can restore freshness even when max_stale is
            // unlimited and no admission window changes.
            if let Some(observed_list) = next_observed {
                for (entry, obs) in self.members.iter_mut().zip(observed_list) {
                    entry.observed = obs;
                }
            }
            return PublishOutcome {
                changed: false,
                empty: false,
                withdrawn: false,
                shortened: false,
                added: false,
                events,
                preserved_valid: BTreeSet::new(),
            };
        }

        if next.is_empty() {
            self.members.clear();
            self.index.clear();
            self.after = None;
            return PublishOutcome {
                changed: true,
                empty: true,
                withdrawn: true,
                shortened: false,
                added: false,
                events,
                preserved_valid: BTreeSet::new(),
            };
        }

        let mut withdrawn = false;
        let mut shortened = false;
        let mut preserved_valid = BTreeSet::new();
        for old in &self.members {
            let Some(&new_pos) = next_index.get(&old.member) else {
                withdrawn = true;
                continue;
            };
            let did_shorten = permit_shortens(next[new_pos].until, old.until);
            shortened |= did_shorten;
            if old.valid(now) && !did_shorten {
                preserved_valid.insert(old.member);
            }
        }

        let added = next.iter().any(|item| {
            permit_valid(item.until, now) && !self.entry(item.member).is_some_and(|e| e.valid(now))
        });

        let mut old_entries: Vec<Option<MemberEntry<Load>>> =
            self.members.drain(..).map(Some).collect();
        let old_index = mem::take(&mut self.index);
        let mut obs_iter = next_observed.take().map(IntoIterator::into_iter);

        let mut rebuilt = Vec::with_capacity(next.len());
        for item in next {
            let obs = obs_iter.as_mut().and_then(Iterator::next).flatten();
            let entry = if let Some(&old_pos) = old_index.get(&item.member)
                && let Some(old) = old_entries[old_pos].take()
            {
                MemberEntry {
                    member: item.member,
                    until: item.until,
                    h1_followers: old.h1_followers,
                    rank: old.rank,
                    available: MemberAvailability::default(),
                    health: old.health,
                    observed: obs,
                    load: old.load,
                }
            } else {
                MemberEntry {
                    member: item.member,
                    until: item.until,
                    h1_followers: None,
                    rank: member_rank(self.rank_seed, item.member),
                    available: MemberAvailability::default(),
                    health: IsolationMachine::default(),
                    observed: obs,
                    load: None,
                }
            };
            rebuilt.push(entry);
        }

        self.members = rebuilt;
        self.index = next_index;

        PublishOutcome {
            changed: true,
            empty: false,
            withdrawn,
            shortened,
            added,
            events,
            preserved_valid,
        }
    }

    /// Order the claimed member first, followed by eligible backup generations.
    pub(super) fn dial_order(
        &self,
        ctx: DialOrderContext,
        filter: Option<SelectionFilter<'_>>,
        mut include_backup: impl FnMut(PoolMember) -> bool,
        mut is_negotiating: impl FnMut(PoolMember) -> bool,
    ) -> (Vec<PoolMember>, bool) {
        let mut backups = Vec::new();
        let mut warm = false;
        for (position, entry) in self.members.iter().enumerate() {
            let member = entry.member;
            if member.address == ctx.first.address
                || !entry.valid(ctx.now)
                || entry.eligibility(ctx.transport, ctx.now) != Eligibility::Ready
                || filter.is_some_and(|f| !f.allows(member))
                || !include_backup(member)
            {
                continue;
            }
            if entry.available.warm {
                warm = true;
                // QUIC can outlive a warm sender's credit or admission.
                // Keep its generation for a fresh dial once the gate opens.
                // TCP handles warm fallback separately on its SYN timer.
                if ctx.transport == TransportKind::Tcp {
                    continue;
                }
            }
            if ctx.allow_tcp_h2 && (entry.available.full >= ctx.h2_limit || is_negotiating(member))
            {
                continue;
            }
            let recovery_peer = filter.is_some_and(|f| f.is_recovery_peer(ctx.transport, member));
            backups.push((recovery_peer, entry.available.warm, position, member));
        }
        // QUIC keeps warm senders as backups in case they lose credit.
        // Prefer an untried peer even if it was warm at snapshot time.
        backups.sort_unstable_by_key(|&(recovery_peer, is_warm, position, _)| {
            (recovery_peer, is_warm, position)
        });
        let mut order = Vec::with_capacity(1 + backups.len());
        order.push(ctx.first);
        order.extend(backups.into_iter().map(|(_, _, _, member)| member));
        (order, warm)
    }

    /// Score each eligible member once using the availability snapshot already
    /// written onto this view, returning the winning member or the reason none
    /// is available.
    pub(super) fn select_member(
        &self,
        ctx: SelectionContext,
        filter: SelectionFilter<'_>,
        in_scope: impl Fn(PoolMember) -> bool,
        outstanding: impl Fn(&Load) -> usize,
        mut is_negotiating: impl FnMut(PoolMember) -> bool,
    ) -> Result<PoolMember, AcquireRejection> {
        let warm_only = ctx.mode.is_warm_only();
        let mut warm_count = 0usize;
        let mut has_preferred = false;
        let mut recovering = None;
        let mut due: Option<((MonoTime, usize), PoolMember)> = None;

        for (position, entry) in self.members.iter().enumerate() {
            if !filter.allows(entry.member) || !entry.valid(ctx.now) {
                continue;
            }
            match entry.eligibility(ctx.transport, ctx.now) {
                Eligibility::Ready => {
                    warm_count += usize::from(entry.available.warm);
                    has_preferred |= !entry.member.is_fallback(filter.family);
                }
                Eligibility::Due(until) if !warm_only => {
                    let order = (until, position);
                    if due.is_none_or(|(best, _)| order < best) {
                        due = Some((order, entry.member));
                    }
                }
                Eligibility::Recovering(_) => recovering = Some(entry.member),
                Eligibility::Cooling | Eligibility::Due(_) => {}
            }
        }

        if warm_only && warm_count == 0 {
            return Err(AcquireRejection::Http2Busy);
        }

        // Only one expired member competes for a recovery slot at a time.
        // Followers should take the newly published sender before probing
        // another member. New arrivals still rotate through due members.
        let probe = due
            .filter(|_| recovering.is_none() && (!ctx.queued || warm_count == 0))
            .map(|(_, member)| member);
        let prefer_warm = ctx.idle_limit != 0 && warm_count >= ctx.idle_limit;

        let mut best: Option<(CandidateScore, PoolMember)> = None;

        for entry in &self.members {
            let member = entry.member;
            if !filter.allows(member) || !entry.valid(ctx.now) {
                continue;
            }
            let ready = entry.eligibility(ctx.transport, ctx.now) == Eligibility::Ready;
            if !ready && Some(member) != probe {
                continue;
            }
            if let SelectionMode::Warm { exclude } = ctx.mode
                && (!entry.available.warm || exclude == Some(member) || !in_scope(member))
            {
                continue;
            }

            let warm = Some(member) != probe && entry.available.warm;
            let fallback = member.is_fallback(filter.family);
            // A full H3 connection can be replaced without an H2
            // expansion slot. It still competes for route capacity.
            let blocked = ctx.allow_tcp_h2
                && !warm
                && ((Some(member) != probe && entry.available.full >= ctx.h2_limit)
                    || is_negotiating(member));
            let admission = if blocked {
                Admission::Blocked
            } else if !warm && !ctx.has_physical_capacity {
                Admission::AtCapacity
            } else {
                Admission::Ready
            };
            // Among equally preferred peers, expansions and family
            // fallbacks yield to existing credit before comparing load.
            let dial_after_reuse = !warm
                && warm_count != 0
                && (entry.available.full > 0 || (fallback && has_preferred));
            let load = entry.load.as_ref().map_or(0, &outstanding);
            let score = CandidateScore {
                admission,
                recovery_peer: filter.is_recovery_peer(ctx.transport, member),
                dial_after_reuse,
                fallback,
                load,
                prefer_warm_at_zero_load: prefer_warm && !warm && load == 0,
                wrapped_cursor: self.after.is_some_and(|last| entry.rank <= last),
                rank: entry.rank,
            };
            if best.is_none_or(|(current, _)| score < current) {
                best = Some((score, member));
            }
        }

        best.map(|(_, member)| member)
            .or(recovering.filter(|_| !warm_only))
            .ok_or_else(|| self.unavailable(ctx.transport, filter.family, filter.tried, ctx.now))
    }
}

#[cfg(test)]
mod tests;
