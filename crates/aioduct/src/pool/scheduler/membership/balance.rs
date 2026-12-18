//! Least outstanding requests for a single direct origin. Selection,
//! reservation and cursor advancement all run under the scheduler lock.

use std::collections::{HashMap, HashSet};
use std::hash::BuildHasher;

use super::{Balance, Eligibility, Permit, PoolMember, PoolMembership, View};
use crate::AddressFamily;
use crate::core::time::MonoTime;
use crate::pool::h2_exchange::ExchangeUnavailable;
use crate::pool::scheduler::cache::recycle_queue;
use crate::pool::scheduler::{
    AcquireRejection, Assignment, CacheReturn, CapacityKey, Effects, HttpUse, Limits, MemberLoad,
    NativeAdmission, Phase, PhysicalId, PhysicalRecord, RequestLoad, State, WaiterId,
};
use crate::pool::{IdleConnection, PoolKey};

/// A reserved expansion can only be displaced by an immediately usable sender.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::pool::scheduler) enum Candidates<'a> {
    Fresh,
    All,
    Http1Fallback(&'a PoolKey),
    Warm {
        auto_h1: Option<&'a PoolKey>,
        exclude: Option<PoolMember>,
        within: Option<&'a HashSet<PoolMember>>,
    },
}

impl<'a> Candidates<'a> {
    pub(in crate::pool::scheduler) fn for_request(
        reuse: bool,
        auto_h1: Option<&'a PoolKey>,
    ) -> Self {
        if reuse {
            auto_h1.map_or(Self::All, Self::Http1Fallback)
        } else {
            Self::Fresh
        }
    }
}

/// A blocked member cannot use a newly freed physical slot.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Admission {
    Ready,
    AtCapacity,
    Blocked,
}

#[derive(Default)]
struct Availability {
    warm: bool,
    full: usize,
}

#[derive(Default)]
pub(super) struct Slot {
    // The first admission allocates one counter per member generation.
    load: Option<MemberLoad>,
    rank: u64,
    available: Availability,
}

impl View {
    pub(super) fn unavailable(
        &self,
        key: &PoolKey,
        balance: &Balance,
        now: MonoTime,
    ) -> AcquireRejection {
        let mut unavailable = AcquireRejection::Stale;
        for (&member, permit) in &self.permits {
            if !permit.valid(now) {
                continue;
            }
            if !member.compatible(balance.family) {
                if unavailable == AcquireRejection::Stale {
                    unavailable = AcquireRejection::IncompatibleFamily;
                }
                continue;
            }
            // Only a usable generation skipped by this acquisition can
            // restore its previous error. A real cooldown takes precedence
            // when no such generation remains in the current DNS view.
            if !balance.tried.allows(member)
                && matches!(
                    permit.eligibility(key, now),
                    Eligibility::Ready | Eligibility::Due(_)
                )
            {
                return AcquireRejection::Exhausted;
            }
            unavailable = AcquireRejection::Isolated;
        }
        unavailable
    }

    pub(super) fn renew(
        mut permits: HashMap<PoolMember, Permit>,
        previous: Option<&Self>,
        seed: &impl BuildHasher,
    ) -> Self {
        // The pool's randomized hash seed staggers clients. DNS reorderings
        // and renewals preserve the tie order, cursor and live counters.
        for (member, permit) in &mut permits {
            if let Some(old) = previous.and_then(|view| view.permits.get(member)) {
                permit.health = old.health;
                permit.h1_followers = old.h1_followers;
                permit.slot.load = old.slot.load.clone();
                permit.slot.rank = old.slot.rank;
            } else {
                permit.slot.rank = seed.hash_one(member);
            }
        }
        Self {
            permits,
            observation: None,
            after: previous.and_then(|view| view.after),
        }
    }

    fn available(&mut self, member: Option<PoolMember>) -> Option<&mut Availability> {
        Some(&mut self.permits.get_mut(&member?)?.slot.available)
    }
}

impl PoolMember {
    pub(super) fn compatible(self, family: AddressFamily) -> bool {
        match family {
            AddressFamily::Ipv4Only => self.address.is_ipv4(),
            AddressFamily::Ipv6Only => self.address.is_ipv6(),
            AddressFamily::Any | AddressFamily::PreferIpv4 | AddressFamily::PreferIpv6 => true,
        }
    }

    fn is_fallback(self, family: AddressFamily) -> bool {
        match family {
            AddressFamily::PreferIpv4 => self.address.is_ipv6(),
            AddressFamily::PreferIpv6 => self.address.is_ipv4(),
            AddressFamily::Any | AddressFamily::Ipv4Only | AddressFamily::Ipv6Only => false,
        }
    }
}

impl PoolMembership {
    pub(in crate::pool::scheduler) fn is_fallback_dial(
        &self,
        key: &PoolKey,
        member: PoolMember,
        balance: &Balance,
        now: MonoTime,
    ) -> bool {
        let family = balance.family;
        member.is_fallback(family)
            && self.view(key).is_some_and(|view| {
                view.permits.iter().any(|(other, permit)| {
                    balance.allows(*other)
                        && !other.is_fallback(family)
                        && permit.valid(now)
                        && permit.eligibility(key, now) == Eligibility::Ready
                })
            })
    }

    pub(in crate::pool::scheduler) fn charge(
        &mut self,
        key: &PoolKey,
        member: PoolMember,
    ) -> Option<RequestLoad> {
        let view = self.by_origin.get_mut(&key.origin)?;
        let slot = &mut view.permits.get_mut(&member)?.slot;
        let load = slot.load.get_or_insert_with(Default::default);
        load.add(1);
        Some(RequestLoad(load.clone()))
    }

    pub(in crate::pool::scheduler) fn advance(
        &mut self,
        key: &PoolKey,
        balance: Option<&Balance>,
        member: Option<PoolMember>,
    ) {
        if balance.is_some()
            && let Some(member) = member
            && let Some(view) = self.by_origin.get_mut(&key.origin)
            && let Some(permit) = view.permits.get(&member)
        {
            view.after = Some(permit.slot.rank);
        }
    }
}

enum CachedH1 {
    Ready(PhysicalId, PoolMember),
    Expired(PhysicalId),
}

fn cached_h1<T>(
    entry: &IdleConnection<T>,
    native: &NativeAdmission<T>,
    physical: &HashMap<PhysicalId, PhysicalRecord<T>>,
    limits: &Limits,
    now: MonoTime,
) -> Option<CachedH1> {
    let id = (native.h1_id)(&entry.connection)?;
    let record = physical.get(&id)?;
    let member = record.member?;
    if record.phase != Phase::Attached {
        return None;
    }
    if limits.expired(record.created, entry.idle_since, now) {
        return Some(CachedH1::Expired(id));
    }
    (native.ready)(&entry.connection).then_some(CachedH1::Ready(id, member))
}

impl<T> State<T> {
    /// A balanced ticket can change members on any capacity notification.
    /// Move the exclusive sender into the normal revocable handoff, preserving
    /// its age if the recipient cancels before claim.
    pub(in crate::pool::scheduler) fn try_cached_h1(
        &mut self,
        owner: Option<&PoolKey>,
        member: Option<PoolMember>,
        now: MonoTime,
        effects: &mut Effects<T>,
    ) -> Option<Assignment<T>> {
        let key = owner?;
        let member = member?;
        let mut queue = self.cached.get_mut(key)?;
        let mut selected = None;
        for index in (0..queue.len()).rev() {
            let native = self.native.as_ref()?;
            let entry = queue.get(index)?;
            match cached_h1(entry, native, &self.physical, &self.limits, now) {
                Some(CachedH1::Expired(id)) => {
                    // Preserve age for expiry accounting after unlock. Pending
                    // disposal already covers one waiter's demand for a slot.
                    let entry = queue.remove(index)?;
                    effects.push_cache(CacheReturn {
                        put: native.put,
                        value: entry.connection,
                        key: key.clone(),
                        since: entry.idle_since,
                    });
                    self.reclaim_spare(id);
                    queue = self.cached.get_mut(key)?;
                }
                Some(CachedH1::Ready(id, owner)) if owner == member => {
                    selected = Some((id, queue.remove(index)?));
                    break;
                }
                _ => {}
            }
        }
        if queue.is_empty()
            && let Some(queue) = self.cached.remove(key)
        {
            recycle_queue(queue, &mut self.recycled_queue);
        }
        let (id, entry) = selected?;
        let record = self.physical.get_mut(&id)?;
        record.idle_since = entry.idle_since;
        record.value = Some(entry.connection);
        record.load = self.members.charge(key, member);
        record.phase = Phase::Assigned;
        Some(Assignment::Reuse(id))
    }

    /// The already claimed member leads. Snapshot generations, not just socket
    /// addresses. Eligibility is checked again when each physical slot opens.
    ///
    /// # Panics
    ///
    /// Each candidate must still belong to the view being sorted under the lock.
    pub(in crate::pool::scheduler) fn dial_order(
        &mut self,
        key: &PoolKey,
        first: PoolMember,
        candidates: Candidates<'_>,
        balance: Option<&Balance>,
        mut include_backup: impl FnMut(PoolMember) -> bool,
    ) -> (Vec<PoolMember>, bool) {
        let now = self.now();
        let mut order = vec![first];
        let reuse = candidates != Candidates::Fresh;
        if self.mark_available(key, candidates, None, now).is_err() {
            return (order, false);
        }
        let Some(view) = self.members.view(key) else {
            return (order, false);
        };
        let mut warm = false;
        let mut scope = (CapacityKey::from(key), None);
        for (&member, permit) in &view.permits {
            if member.address == first.address
                || !permit.valid(now)
                || permit.eligibility(key, now) != Eligibility::Ready
                || balance.is_some_and(|b| !b.allows(member))
                || !include_backup(member)
            {
                continue;
            }
            let available = &permit.slot.available;
            if available.warm {
                warm = true;
                // QUIC can outlive a warm sender's credit or admission.
                // Keep its generation for a fresh dial once the gate opens.
                // TCP handles warm fallback separately on its SYN timer.
                if key.h3_endpoint.is_none() {
                    continue;
                }
            }
            scope.1 = Some(member);
            if reuse
                && key.allows_tcp_h2()
                && (available.full >= self.h2_limit.get() || self.negotiating.contains_key(&scope))
            {
                continue;
            }
            order.push(member);
        }
        // QUIC keeps warm senders as backups in case they lose credit.
        // Prefer an untried peer even if it was warm at snapshot time.
        order[1..].sort_unstable_by_key(|member| {
            let permit = &view.permits[member];
            (
                balance.is_some_and(|b| b.recovery_peers.contains(key, *member)),
                permit.slot.available.warm,
                permit.position,
            )
        });
        (order, warm)
    }

    fn mark_available(
        &mut self,
        key: &PoolKey,
        candidates: Candidates<'_>,
        ticket: Option<WaiterId>,
        now: MonoTime,
    ) -> Result<(), AcquireRejection> {
        let reuse = candidates != Candidates::Fresh;
        let native = self.native.as_ref().ok_or(AcquireRejection::Closed)?;
        let view = self
            .members
            .by_origin
            .get_mut(&key.origin)
            .ok_or(AcquireRejection::Withdrawn)?;
        for permit in view.permits.values_mut() {
            permit.slot.available = Availability::default();
        }
        if reuse && let Some(owner) = key.h1_reuse_key().as_deref() {
            for id in self.idle.get(owner).into_iter().flatten() {
                let record = &self.physical[id];
                if let Some(slot) = view.available(record.member)
                    && !record.expired(&self.limits, Some(native), now)
                {
                    slot.warm = true;
                }
            }
            // An H3 version retry may borrow a cached H1 from Auto. A
            // multiplexed sender under that same key cannot satisfy it.
            let auto = match candidates {
                Candidates::Http1Fallback(auto)
                | Candidates::Warm {
                    auto_h1: Some(auto),
                    ..
                } => self.cached.get(auto),
                _ => None,
            };
            for entry in self.cached.get(owner).into_iter().chain(auto).flatten() {
                if let Some(CachedH1::Ready(_, member)) =
                    cached_h1(entry, native, &self.physical, &self.limits, now)
                    && let Some(slot) = view.available(Some(member))
                {
                    slot.warm = true;
                }
            }
        }
        if reuse && key.allows_multiplex() && !self.cached.is_empty() {
            // Reuse one owned lookup key for all compatible protocol hints.
            let mut owner = key.clone();
            for protocol in key.stream_hints() {
                owner.protocol = protocol;
                for entry in self.cached.get(&owner).into_iter().flatten() {
                    let Some(record) = entry.stream_id.and_then(|id| self.physical.get(&id)) else {
                        continue;
                    };
                    if record.phase == Phase::Attached
                        && let Some(slot) = view.available(record.member)
                        && let HttpUse::Multiplex(budget) = &record.http
                        && (native.ready)(&entry.connection)
                    {
                        match budget.availability(ticket) {
                            Ok(()) => slot.warm = true,
                            Err(ExchangeUnavailable::Full) => slot.full += 1,
                            Err(ExchangeUnavailable::Ineligible) => {}
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Mark only the compatible buckets of this origin, then score each
    /// eligible member once. The scratch space is reused across arrivals.
    ///
    /// # Panics
    ///
    /// Each ID in the idle queue must reference a registered physical connection.
    pub(in crate::pool::scheduler) fn select_member(
        &mut self,
        key: &PoolKey,
        capacity: &CapacityKey,
        balance: &Balance,
        candidates: Candidates<'_>,
        ticket: Option<WaiterId>,
        now: MonoTime,
    ) -> Result<PoolMember, AcquireRejection> {
        let reuse = candidates != Candidates::Fresh;
        let family = balance.family;
        let free = self.has_physical_capacity(capacity);
        self.mark_available(key, candidates, ticket, now)?;
        let h2 = reuse && key.allows_tcp_h2();
        let view = self.members.view(key).ok_or(AcquireRejection::Withdrawn)?;
        let warm_only = matches!(candidates, Candidates::Warm { .. });
        let valid = view
            .permits
            .iter()
            .filter(|(member, permit)| balance.allows(**member) && permit.valid(now));
        let mut warm_count = 0;
        let mut has_preferred = false;
        let mut recovering = None;
        let mut due = None;
        for (&member, permit) in valid.clone() {
            match permit.eligibility(key, now) {
                Eligibility::Ready => {
                    warm_count += usize::from(permit.slot.available.warm);
                    has_preferred |= !member.is_fallback(family);
                }
                Eligibility::Due(until) if !warm_only => {
                    let order = (until, permit.position);
                    if due.is_none_or(|(best, _)| order < best) {
                        due = Some((order, member));
                    }
                }
                Eligibility::Recovering(_) => recovering = Some(member),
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
            .filter(|_| recovering.is_none() && (ticket.is_none() || warm_count == 0))
            .map(|(_, member)| member);
        let eligible = valid.filter_map(|(&member, permit)| {
            let ready = permit.eligibility(key, now) == Eligibility::Ready;
            (ready || Some(member) == probe).then_some((member, &permit.slot))
        });
        let prefer_warm = self.limits.idle != 0 && warm_count >= self.limits.idle;
        // Only a real assignment advances the cursor. When all resources are
        // busy, keep a valid member for the ticket's expiry timer and rescore
        // the entire view on the next wake, including other negotiations.
        let mut negotiation =
            (h2 && !warm_only && !self.negotiating.is_empty()).then(|| (capacity.clone(), None));
        eligible
            .filter(|(member, slot)| match candidates {
                Candidates::Warm {
                    exclude, within, ..
                } => {
                    slot.available.warm
                        && exclude != Some(*member)
                        && within.is_none_or(|allowed| allowed.contains(member))
                }
                _ => true,
            })
            .min_by_key(|(member, slot)| {
                let warm = Some(*member) != probe && slot.available.warm;
                let fallback = member.is_fallback(family);
                // A full H3 connection can be replaced without an H2
                // expansion slot. It still competes for route capacity.
                let blocked = h2
                    && !warm
                    && ((Some(*member) != probe && slot.available.full >= self.h2_limit.get())
                        || negotiation.as_mut().is_some_and(|key| {
                            key.1 = Some(*member);
                            self.negotiating.contains_key(key)
                        }));
                let admission = if blocked {
                    Admission::Blocked
                } else if !warm && !free {
                    Admission::AtCapacity
                } else {
                    Admission::Ready
                };
                // Among equally preferred peers, expansions and family
                // fallbacks yield to existing credit before comparing load.
                let dial_after_reuse = !warm
                    && warm_count != 0
                    && (slot.available.full > 0 || (fallback && has_preferred));
                let load = slot.load.as_ref().map_or(0, MemberLoad::outstanding);
                (
                    // Only compare peers which can serve this ticket. A live
                    // stream on a previous peer beats a blocked alternative.
                    admission,
                    balance.recovery_peers.contains(key, *member),
                    dial_after_reuse,
                    fallback,
                    load,
                    prefer_warm && !warm && load == 0,
                    view.after.is_some_and(|last| slot.rank <= last),
                    slot.rank,
                )
            })
            .map(|(member, _)| member)
            .or(recovering.filter(|_| !warm_only))
            .ok_or_else(|| view.unavailable(key, balance, now))
    }
}
