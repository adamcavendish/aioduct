//! Least outstanding requests for a single direct origin. Selection,
//! reservation and cursor advancement all run under the scheduler lock.

use std::collections::{HashMap, HashSet};

use super::machine::{DialOrderContext, SelectionContext, SelectionMode};
use super::{Balance, PoolMember, PoolMembership};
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

    fn selection_mode(self) -> SelectionMode {
        match self {
            Self::Fresh => SelectionMode::Fresh,
            Self::All | Self::Http1Fallback(_) => SelectionMode::Reuse,
            Self::Warm { exclude, .. } => SelectionMode::Warm { exclude },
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
        self.view(key).is_some_and(|view| {
            view.machine
                .is_fallback_dial(key.transport(), member, balance.as_filter(), now)
        })
    }

    pub(in crate::pool::scheduler) fn charge(
        &mut self,
        key: &PoolKey,
        member: PoolMember,
    ) -> Option<RequestLoad> {
        let view = self.by_origin.get_mut(&key.origin)?;
        let load = view
            .machine
            .load_mut(member)?
            .get_or_insert_with(Default::default);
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
        {
            view.machine.advance(member);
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
    pub(in crate::pool::scheduler) fn dial_order(
        &mut self,
        key: &PoolKey,
        first: PoolMember,
        candidates: Candidates<'_>,
        balance: Option<&Balance>,
        include_backup: impl FnMut(PoolMember) -> bool,
    ) -> (Vec<PoolMember>, bool) {
        let now = self.now();
        let reuse = candidates != Candidates::Fresh;
        if self.mark_available(key, candidates, None, now).is_err() {
            return (vec![first], false);
        }
        let Some(view) = self.members.view(key) else {
            return (vec![first], false);
        };
        let allow_tcp_h2 = reuse && key.allows_tcp_h2();
        let mut scope =
            (allow_tcp_h2 && !self.negotiating.is_empty()).then(|| (CapacityKey::from(key), None));
        let ctx = DialOrderContext {
            transport: key.transport(),
            first,
            allow_tcp_h2,
            h2_limit: self.h2_limit.get(),
            now,
        };
        view.machine.dial_order(
            ctx,
            balance.map(Balance::as_filter),
            include_backup,
            |member| {
                scope.as_mut().is_some_and(|scope| {
                    scope.1 = Some(member);
                    self.negotiating.contains_key(scope)
                })
            },
        )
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
            .view_mut(key)
            .ok_or(AcquireRejection::Withdrawn)?;
        view.machine.reset_availability();
        if reuse && let Some(owner) = key.h1_reuse_key().as_deref() {
            for id in self.idle.get(owner).into_iter().flatten() {
                let record = &self.physical[id];
                if let Some(member) = record.member
                    && let Some(slot) = view.machine.availability_mut(member)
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
                    && let Some(slot) = view.machine.availability_mut(member)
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
                        && let Some(member) = record.member
                        && let Some(slot) = view.machine.availability_mut(member)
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
        let has_physical_capacity = self.has_physical_capacity(capacity);
        self.mark_available(key, candidates, ticket, now)?;
        let allow_tcp_h2 = reuse && key.allows_tcp_h2();
        let mode = candidates.selection_mode();
        let within = match candidates {
            Candidates::Warm { within, .. } => within,
            _ => None,
        };
        let view = self.members.view(key).ok_or(AcquireRejection::Withdrawn)?;
        let mut negotiation = (allow_tcp_h2
            && !matches!(mode, SelectionMode::Warm { .. })
            && !self.negotiating.is_empty())
        .then(|| (capacity.clone(), None));
        let ctx = SelectionContext {
            transport: key.transport(),
            mode,
            has_physical_capacity,
            allow_tcp_h2,
            h2_limit: self.h2_limit.get(),
            idle_limit: self.limits.idle,
            queued: ticket.is_some(),
            now,
        };
        view.machine.select_member(
            ctx,
            balance.as_filter(),
            |member| within.is_none_or(|allowed| allowed.contains(&member)),
            MemberLoad::outstanding,
            |member| {
                negotiation.as_mut().is_some_and(|scope| {
                    scope.1 = Some(member);
                    self.negotiating.contains_key(scope)
                })
            },
        )
    }
}
