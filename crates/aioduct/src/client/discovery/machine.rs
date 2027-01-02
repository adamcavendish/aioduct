//! Synchronous policy for one origin. The driver supplies time, session identity
//! and pool activity, and binds the returned decisions to its own resources.

#![forbid(unsafe_code)]
#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

use std::mem;
use std::net::IpAddr;
use std::time::Duration;

use http::Uri;

use crate::core::entropy::SplitMix64;
use crate::core::time::MonoTime;
use crate::endpoint_discovery::membership::{
    Membership, NextRefresh, Publication, RefreshFailures, RefreshStep, RoundId, Schedule,
};
use crate::observer::EndpointEventKind;
use crate::{
    AddressFamily, AioductError, ClientSideLoadBalancingConfig, EndpointAnswer,
    EndpointDiscoveryErrorKind, EndpointFamilies, EndpointSelection, NoEndpointsReason,
};

// Request deadlines bound individual waits, never the shared lookup.
pub const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

pub struct DiscoveryOriginMachine<SessionId> {
    table: Membership,
    config: ClientSideLoadBalancingConfig,
    family: AddressFamily,
    schedule: Schedule,
    jitter: SplitMix64,
    failures: Option<RefreshFailures>,
    active: usize,
    drivers: Vec<DriverSession<SessionId>>,
    // A periodic refresh uses the latest direct route. Forget its path and
    // query once the last driver stops.
    uri: Option<Uri>,
    waiting: Option<PendingBatch>,
}

struct DriverSession<Id> {
    id: Id,
    first: bool,
}

struct PendingBatch {
    uri: Uri,
    // Only a round that can still refresh the missing members may fail us.
    round: Option<RoundId>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Admission {
    Ready(Outcome),
    Lead,
    Follow,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DriverStep {
    Start(LookupPlan),
    Join,
    Sleep(Option<MonoTime>),
    Stop,
}

#[derive(Debug, PartialEq, Eq)]
pub struct LookupPlan {
    pub id: RoundId,
    pub end: Option<MonoTime>,
    pub family: AddressFamily,
    pub selection: EndpointSelection,
}

pub struct Update {
    pub changes: [Option<EndpointEventKind>; 2],
    pub completion: Option<Outcome>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Updated,
    Unavailable(NoEndpointsReason),
    Failed(Option<AioductError>),
}

impl Outcome {
    // Format a shared failure only once, after releasing the origin lock.
    pub fn into_result(self) -> Result<(), AioductError> {
        match self {
            Self::Updated => Ok(()),
            Self::Unavailable(reason) => Err(AioductError::NoAvailableEndpoints { reason }),
            Self::Failed(Some(error)) => match error.unwrap_context() {
                cause @ (AioductError::Unsupported(_)
                | AioductError::NoAvailableEndpoints { .. }) => Err(cause.clone()),
                cause => Err(AioductError::EndpointDiscovery {
                    kind: EndpointDiscoveryErrorKind::classify(cause),
                    message: cause.to_string(),
                }),
            },
            Self::Failed(None) => Err(AioductError::EndpointDiscovery {
                kind: EndpointDiscoveryErrorKind::Transient,
                message: "resolver returned no complete endpoint answer".into(),
            }),
        }
    }
}

impl<SessionId: Eq> DiscoveryOriginMachine<SessionId> {
    pub fn new(
        config: ClientSideLoadBalancingConfig,
        family: AddressFamily,
        local: Option<IpAddr>,
        jitter_seed: u64,
        observed: bool,
    ) -> Result<Self, AioductError> {
        Ok(Self {
            table: Membership::new(family, local)?,
            config,
            family,
            schedule: Schedule::default(),
            jitter: SplitMix64::new(jitter_seed),
            failures: observed.then(RefreshFailures::default),
            active: 0,
            drivers: Vec::new(),
            uri: None,
            waiting: None,
        })
    }

    pub fn table(&self) -> &Membership {
        &self.table
    }

    pub fn config(&self) -> &ClientSideLoadBalancingConfig {
        &self.config
    }

    pub fn active(&self) -> usize {
        self.active
    }

    pub fn next_refresh(&self, now: MonoTime) -> NextRefresh {
        self.schedule.next(&self.table, &self.config, now)
    }

    // Count each activity exactly once, even when it must rejoin discovery
    // after a delayed wake. Each executor session needs at most one driver.
    pub fn enter(&mut self, session: SessionId) -> bool {
        self.active += 1;
        if self.drivers.iter().any(|driver| driver.id == session) {
            return false;
        }
        self.drivers.push(DriverSession {
            id: session,
            first: true,
        });
        true
    }

    pub fn admit(&mut self, uri: &Uri, now: MonoTime) -> Admission {
        self.uri = Some(uri.clone());
        if let Some(current) = self.current(now) {
            // A blocking executor stops on return. Join a due pinned recheck
            // so repeated calls cannot keep returning an empty view forever.
            let recheck = self.table.confirmed_empty()
                && if self.table.active_round().is_some() {
                    self.table.refreshing_members().is_some()
                } else {
                    matches!(self.next_refresh(now), NextRefresh::Start(_))
                };
            if !recheck {
                return Admission::Ready(current);
            }
        }
        if self.waiting.is_some() {
            return Admission::Follow;
        }
        self.waiting = Some(PendingBatch {
            uri: uri.clone(),
            round: self.table.refreshing_members(),
        });
        Admission::Lead
    }

    fn current(&self, now: MonoTime) -> Option<Outcome> {
        if self.table.confirmed_empty() {
            Some(Outcome::Unavailable(NoEndpointsReason::ConfirmedEmpty))
        } else if self.table.eligible(now, &self.config).next().is_some() {
            Some(Outcome::Updated)
        } else {
            None
        }
    }

    pub fn leave(&mut self) -> bool {
        self.active -= 1;
        if self.active != 0 {
            return false;
        }
        // Keep the shared lookup but release the abandoned batch. The next
        // caller must not pay a follower's waiter charge.
        self.waiting = None;
        true
    }

    pub fn next(&mut self, session: SessionId, now: MonoTime, cached: bool) -> DriverStep {
        let Some(driver) = self.drivers.iter_mut().find(|driver| driver.id == session) else {
            return DriverStep::Stop;
        };
        let first = mem::take(&mut driver.first);
        if self.table.active_round().is_some() {
            return DriverStep::Join;
        }
        let next = self.next_refresh(now);
        // Even a short warm request can trigger one due refresh on resume.
        if self.active == 0 && !cached && !(first && matches!(next, NextRefresh::Start(_))) {
            return DriverStep::Stop;
        }
        let families = match next {
            NextRefresh::Start(families) => families,
            NextRefresh::Sleep(delay) => return DriverStep::Sleep(now.checked_add(delay)),
        };
        let end = now.checked_add(LOOKUP_TIMEOUT);
        self.schedule.last_start = Some(now);
        let id = self.table.begin(families, end);
        if let Some(batch) = &mut self.waiting {
            batch.round = self.table.refreshing_members();
        }
        DriverStep::Start(LookupPlan {
            id,
            end,
            family: match families {
                EndpointFamilies::Ipv4 => AddressFamily::Ipv4Only,
                EndpointFamilies::Ipv6 => AddressFamily::Ipv6Only,
                EndpointFamilies::Both => self.family,
            },
            selection: self.table.selection(),
        })
    }

    pub fn lookup_uri(&self, id: RoundId) -> Option<&Uri> {
        if self.table.active_round() != Some(id) {
            return None;
        }
        self.waiting
            .as_ref()
            .map(|batch| &batch.uri)
            .or(self.uri.as_ref())
    }

    pub fn observe(
        &mut self,
        id: RoundId,
        now: MonoTime,
        item: Result<EndpointAnswer, AioductError>,
    ) -> Option<Update> {
        if self.table.observe(id, now, item) != Publication::Published {
            return None;
        }
        let completion = self.waiting.as_ref().and_then(|_| self.current(now));
        if completion.is_some() {
            self.waiting = None;
        }
        Some(Update {
            changes: self.changes(id, RefreshStep::Published),
            completion,
        })
    }

    pub fn finish(
        &mut self,
        id: RoundId,
        now: MonoTime,
        error: Option<AioductError>,
    ) -> Option<Update> {
        if self.table.active_round() != Some(id) {
            return None;
        }
        let timed_out = matches!(error, Some(AioductError::Timeout));
        if let Some(error) = error {
            self.table.observe(id, now, Err(error));
        }
        // Inspect family evidence before finish folds it into one failure.
        let changes = self.changes(id, RefreshStep::Finished { timed_out });
        let result = self.table.finish(id)?;
        self.schedule
            .finish(&result, now, || self.jitter.next_u64());
        let completion = self.waiting.as_ref().and_then(|batch| {
            if matches!(
                result.failure.as_ref().map(AioductError::unwrap_context),
                Some(AioductError::Unsupported(_))
            ) {
                return Some(Outcome::Failed(result.failure));
            }
            if let Some(current) = self.current(now) {
                return Some(current);
            }
            // An early answer expired while the other family was pending.
            // Keep the batch for a round covering the expired family.
            if batch.round != Some(id) {
                return None;
            }
            Some(if self.table.members().is_empty() {
                Outcome::Failed(result.failure)
            } else {
                Outcome::Unavailable(NoEndpointsReason::MaxStaleExceeded)
            })
        });
        if completion.is_some() {
            self.waiting = None;
        }
        Some(Update {
            changes,
            completion,
        })
    }

    fn changes(&mut self, id: RoundId, step: RefreshStep) -> [Option<EndpointEventKind>; 2] {
        self.failures.as_mut().map_or([None, None], |failures| {
            failures.update(&self.table, id, step)
        })
    }

    // A parked blocking session may resume on another driver. Only losing
    // the last driver abandons unconfirmed evidence and pending callers.
    pub fn unregister(&mut self, session: SessionId) -> bool {
        self.drivers.retain(|driver| driver.id != session);
        if !self.drivers.is_empty() {
            return false;
        }
        self.reset();
        true
    }

    // Only the last engine owner can close the origin. No caller can enter
    // afterwards, but parked drivers and activity guards can still outlive it.
    pub fn close(&mut self) {
        self.drivers.clear();
        self.reset();
    }

    #[cfg(feature = "__fuzz")]
    pub fn is_waiting(&self) -> bool {
        self.waiting.is_some()
    }

    #[cfg(feature = "__fuzz")]
    pub fn driver_count(&self) -> usize {
        self.drivers.len()
    }

    fn reset(&mut self) {
        self.table.cancel_round();
        self.waiting = None;
        self.uri = None;
    }
}

#[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
impl<SessionId> DiscoveryOriginMachine<SessionId> {
    pub(super) fn has_drivers(&self) -> bool {
        !self.drivers.is_empty()
    }

    // Seed historical evidence without a live resolver or a lookup deadline.
    pub(super) fn seed_round(&mut self, families: EndpointFamilies, start: MonoTime) -> RoundId {
        self.schedule.last_start = Some(start);
        self.table.begin(families, None)
    }

    pub(super) fn reset_schedule(&mut self) {
        self.schedule = Schedule::default();
    }
}

#[cfg(test)]
mod tests;
