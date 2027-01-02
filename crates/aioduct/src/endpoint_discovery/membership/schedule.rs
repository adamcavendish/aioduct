//! Refresh attempts can move a retry deadline, never a confirmation's expiry.

#![forbid(unsafe_code)]
#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

use std::time::Duration;

use super::{Confirmation, Member, Membership, RoundResult};
use crate::EndpointFamilies::{Both, Ipv4, Ipv6};
use crate::core::time::MonoTime;
use crate::{ClientSideLoadBalancingConfig, EndpointFamilies};

impl Confirmation {
    fn due(self, config: &ClientSideLoadBalancingConfig) -> MonoTime {
        self.valid_until
            .unwrap_or_else(|| self.received_at.saturating_add(config.refresh_interval))
    }
}

impl Membership {
    pub fn confirmed_empty(&self) -> bool {
        self.view.pinned(self.policy)
    }

    pub fn eligible<'a>(
        &'a self,
        now: MonoTime,
        config: &ClientSideLoadBalancingConfig,
    ) -> impl Iterator<Item = &'a Member> + use<'a> {
        self.admissions(config)
            .filter_map(move |(member, end)| end.is_none_or(|end| now < end).then_some(member))
    }

    /// Include retained members even when they have aged out. Passing a stale
    /// cutoff blocks new claims without changing the address's generation.
    pub fn admissions<'a>(
        &'a self,
        config: &ClientSideLoadBalancingConfig,
    ) -> impl Iterator<Item = (&'a Member, Option<MonoTime>)> + use<'a> {
        let grace = config.max_stale;
        self.freshness(config)
            .map(move |(member, due)| (member, grace.map(|max| due.saturating_add(max))))
    }

    /// Every published member has a soft expiry, even without an admission cutoff.
    pub fn freshness<'a>(
        &'a self,
        config: &ClientSideLoadBalancingConfig,
    ) -> impl Iterator<Item = (&'a Member, MonoTime)> + use<'a> {
        let v4 = self.view.ipv4.map(|answer| answer.due(config));
        let v6 = self.view.ipv6.map(|answer| answer.due(config));
        self.members().iter().filter_map(move |member| {
            // An A record and a mapped AAAA can confirm the same address.
            let due = v4
                .filter(|_| member.sources.overlaps(Ipv4))
                .max(v6.filter(|_| member.sources.overlaps(Ipv6)))?;
            Some((member, due))
        })
    }
}

#[derive(Default)]
struct Retry {
    failures: u32,
    next: Option<MonoTime>,
}

impl Retry {
    fn update(
        &mut self,
        family: EndpointFamilies,
        result: &RoundResult,
        now: MonoTime,
        mut next_u64: impl FnMut() -> u64,
    ) {
        if result.retry.is_some_and(|retry| retry.contains(family)) {
            // Keep the first retry jittered even with the default one-second
            // minimum. Subsequent ceilings double up to 30 seconds.
            let ceiling_ms = (2000_u64 << self.failures.min(4)).min(30_000);
            let random = next_u64();
            self.next = Some(now.saturating_add(Duration::from_millis(
                ceiling_ms / 2 + random % (ceiling_ms / 2),
            )));
            self.failures = self.failures.saturating_add(1);
        } else if result.requested.contains(family) {
            *self = Self::default();
        }
    }
}

#[derive(Default)]
pub(crate) struct Schedule {
    pub(crate) last_start: Option<MonoTime>,
    ipv4: Retry,
    ipv6: Retry,
}

#[derive(Debug, PartialEq, Eq)]
pub enum NextRefresh {
    Start(EndpointFamilies),
    Sleep(Duration),
}

impl Schedule {
    pub(crate) fn finish(
        &mut self,
        result: &RoundResult,
        now: MonoTime,
        mut next_u64: impl FnMut() -> u64,
    ) {
        self.ipv4.update(Ipv4, result, now, &mut next_u64);
        self.ipv6.update(Ipv6, result, now, &mut next_u64);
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
        now: MonoTime,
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
        let delay = |confirmation: Option<Confirmation>, retry: &Retry| {
            let due = match (retry.next, confirmation) {
                (Some(at), _) => at,
                (None, Some(answer)) => answer.due(config),
                (None, None) => now,
            };
            minimum.max(due.saturating_duration_since(now))
        };
        match target {
            Ipv4 => match delay(table.view.ipv4, &self.ipv4) {
                Duration::ZERO => NextRefresh::Start(Ipv4),
                wait => NextRefresh::Sleep(wait),
            },
            Ipv6 => match delay(table.view.ipv6, &self.ipv6) {
                Duration::ZERO => NextRefresh::Start(Ipv6),
                wait => NextRefresh::Sleep(wait),
            },
            Both => match (
                delay(table.view.ipv4, &self.ipv4),
                delay(table.view.ipv6, &self.ipv6),
            ) {
                (Duration::ZERO, Duration::ZERO) => NextRefresh::Start(Both),
                (Duration::ZERO, _) => NextRefresh::Start(Ipv4),
                (_, Duration::ZERO) => NextRefresh::Start(Ipv6),
                (a, b) => NextRefresh::Sleep(a.min(b)),
            },
        }
    }
}
