//! Refresh attempts can move a retry deadline, never a confirmation's expiry.

use std::hash::{BuildHasher, Hasher, RandomState};
use std::time::{Duration, Instant};

use super::{Confirmation, Member, Membership, RoundResult};
use crate::EndpointFamilies::{Both, Ipv4, Ipv6};
use crate::{ClientSideLoadBalancingConfig, EndpointFamilies};

impl Confirmation {
    fn due(self, config: &ClientSideLoadBalancingConfig) -> Option<Instant> {
        self.valid_until
            .or_else(|| self.received_at.checked_add(config.refresh_interval))
    }
}

impl Membership {
    pub(crate) fn confirmed_empty(&self) -> bool {
        self.view.pinned(self.policy)
    }

    pub(crate) fn eligible<'a>(
        &'a self,
        now: Instant,
        config: &ClientSideLoadBalancingConfig,
    ) -> impl Iterator<Item = &'a Member> + use<'a> {
        self.admissions(config)
            .filter_map(move |(member, end)| end.is_none_or(|end| now < end).then_some(member))
    }

    /// Include retained members even when they have aged out. Passing a stale
    /// cutoff blocks new claims without changing the address's generation.
    pub(crate) fn admissions<'a>(
        &'a self,
        config: &ClientSideLoadBalancingConfig,
    ) -> impl Iterator<Item = (&'a Member, Option<Instant>)> + use<'a> {
        self.deadlines(config, config.max_stale)
    }

    /// The soft expiry is independent of the optional hard admission cutoff.
    pub(crate) fn freshness(
        &self,
        config: &ClientSideLoadBalancingConfig,
    ) -> impl Iterator<Item = Option<Instant>> + '_ {
        self.deadlines(config, Some(Duration::ZERO))
            .map(|(_, end)| end)
    }

    fn deadlines<'a>(
        &'a self,
        config: &ClientSideLoadBalancingConfig,
        grace: Option<Duration>,
    ) -> impl Iterator<Item = (&'a Member, Option<Instant>)> + use<'a> {
        let cutoff =
            |answer: Confirmation| grace.and_then(|max| answer.due(config)?.checked_add(max));
        let v4 = self.view.ipv4.map(cutoff);
        let v6 = self.view.ipv6.map(cutoff);
        self.members().iter().filter_map(move |member| {
            // A mapped AAAA and an A can independently confirm the same
            // address. Either source suffices, including an unbounded one.
            let end = match (
                v4.filter(|_| member.sources.overlaps(Ipv4)),
                v6.filter(|_| member.sources.overlaps(Ipv6)),
            ) {
                (Some(a), Some(b)) => a.zip(b).map(|(a, b)| a.max(b)),
                (Some(end), None) | (None, Some(end)) => end,
                (None, None) => return None,
            };
            Some((member, end))
        })
    }
}

#[derive(Default)]
struct Retry {
    failures: u32,
    next: Option<Instant>,
}

impl Retry {
    fn update(&mut self, family: EndpointFamilies, result: &RoundResult, now: Instant) {
        if result.retry.is_some_and(|retry| retry.contains(family)) {
            // Keep the first retry jittered even with the default one-second
            // minimum. Subsequent ceilings double up to 30 seconds.
            let ceiling_ms = (2000_u64 << self.failures.min(4)).min(30_000);
            let random = RandomState::new().build_hasher().finish();
            self.next = now.checked_add(Duration::from_millis(
                ceiling_ms / 2 + random % (ceiling_ms / 2),
            ));
            self.failures = self.failures.saturating_add(1);
        } else if result.requested.contains(family) {
            *self = Self::default();
        }
    }
}

#[derive(Default)]
pub(crate) struct Schedule {
    pub(crate) last_start: Option<Instant>,
    ipv4: Retry,
    ipv6: Retry,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NextRefresh {
    Start(EndpointFamilies),
    Sleep(Duration),
    // A user-supplied duration can exceed the platform clock's range.
    Never,
}

impl Schedule {
    pub(crate) fn finish(&mut self, result: &RoundResult, now: Instant) {
        self.ipv4.update(Ipv4, result, now);
        self.ipv6.update(Ipv6, result, now);
        // Conflicting NXDOMAIN evidence needs a single retry covering the
        // whole scope. Independent jitter must not split it into two rounds.
        if result.retry == Some(Both) {
            let next = self.ipv4.next.max(self.ipv6.next);
            self.ipv4.next = next;
            self.ipv6.next = next;
        }
    }

    pub(crate) fn next(
        &self,
        table: &Membership,
        config: &ClientSideLoadBalancingConfig,
        now: Instant,
    ) -> NextRefresh {
        let minimum = self.last_start.map_or(Duration::ZERO, |start| {
            config
                .min_refresh_interval
                .saturating_sub(now.saturating_duration_since(start))
        });
        let target = table
            .view
            .eligible_families(table.policy)
            .unwrap_or(table.policy);
        let delay = |family, confirmation: Option<Confirmation>, retry: &Retry| {
            if !target.contains(family) {
                return None;
            }
            let due = match (retry.next, confirmation) {
                (Some(at), _) => at,
                (None, Some(answer)) => answer.due(config)?,
                (None, None) => now,
            };
            Some(minimum.max(due.saturating_duration_since(now)))
        };
        let v4 = delay(Ipv4, table.view.ipv4, &self.ipv4);
        let v6 = delay(Ipv6, table.view.ipv6, &self.ipv6);
        match (v4, v6) {
            (Some(Duration::ZERO), Some(Duration::ZERO)) => NextRefresh::Start(Both),
            (Some(Duration::ZERO), _) => NextRefresh::Start(Ipv4),
            (_, Some(Duration::ZERO)) => NextRefresh::Start(Ipv6),
            (Some(a), Some(b)) => NextRefresh::Sleep(a.min(b)),
            (Some(delay), None) | (None, Some(delay)) => NextRefresh::Sleep(delay),
            (None, None) => NextRefresh::Never,
        }
    }
}
