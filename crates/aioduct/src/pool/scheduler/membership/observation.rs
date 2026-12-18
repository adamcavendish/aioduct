//! Member transitions use the publication and claim times supplied by the pool.

#![forbid(unsafe_code)]

use super::PoolMember;
use crate::core::time::MonoTime;
use crate::observer::EndpointEventKind;

pub(super) struct ObservedMember {
    pub(super) member: PoolMember,
    freshness: Freshness,
}

enum Freshness {
    FreshUntil(MonoTime),
    ServingStale,
}

impl ObservedMember {
    pub(super) fn new(member: PoolMember, due: MonoTime) -> Self {
        Self {
            member,
            freshness: Freshness::FreshUntil(due),
        }
    }

    pub(super) fn renew(
        &mut self,
        previous: Option<&Self>,
        now: MonoTime,
    ) -> Option<EndpointEventKind> {
        let Some(previous) = previous else {
            return Some(EndpointEventKind::MemberAdded(self.member.into()));
        };
        if matches!(previous.freshness, Freshness::ServingStale) {
            if matches!(self.freshness, Freshness::FreshUntil(end) if now < end) {
                return Some(EndpointEventKind::FreshAgain(self.member.into()));
            }
            self.freshness = Freshness::ServingStale;
        }
        None
    }

    // Only a successful claim can enter stale use. Its admission check
    // already established that the hard cutoff has not been reached.
    pub(super) fn claim(&mut self, claimed_at: MonoTime) -> Option<EndpointEventKind> {
        if let Freshness::FreshUntil(end) = self.freshness
            && claimed_at >= end
        {
            self.freshness = Freshness::ServingStale;
            return Some(EndpointEventKind::StaleStarted(self.member.into()));
        }
        None
    }
}
