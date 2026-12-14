use std::io;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use futures_util::future::{AbortHandle, BoxFuture, Shared, abortable};
use futures_util::{FutureExt, StreamExt};

use super::{Batch, Origin, Outcome, PoolOrigin, State, check_direct, discovery_route};
use crate::endpoint_discovery::membership::{NextRefresh, Publication, RoundId};
use crate::runtime::RuntimeCompletion;
use crate::runtime::executor::{Session, yield_once};
use crate::timeout::race_deadline;
use crate::{
    AddressFamily, AioductError, EndpointAnswers, EndpointDiscoveryErrorKind, EndpointFamilies,
    EndpointQuery, EndpointSelection, NoEndpointsReason,
};

// The logical lookup belongs to the origin. Request and connection clocks
// bound individual waits, never the shared resolver or its other callers.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct Driver {
    origin: Arc<Origin>,
    key: PoolOrigin,
    session: Session,
    stopped: bool,
}

// Only the resolver stream moves between executors. Each session drives its
// own timer to the same absolute deadline, even if the first session parks.
#[derive(Clone)]
pub(super) struct Lookup {
    end: Instant,
    work: Shared<BoxFuture<'static, ()>>,
    cancel: AbortHandle,
}

impl Lookup {
    fn start(origin: &Arc<Origin>, state: &mut State, families: EndpointFamilies) -> Self {
        let start = Instant::now();
        let end = start + LOOKUP_TIMEOUT;
        state.schedule.last_start = Some(start);
        let id = state.table.begin(families, Some(end));
        if let Some(batch) = &mut state.waiting {
            batch.round = state.table.refreshing_members();
        }
        let selection = state.table.selection();
        let origin = Arc::downgrade(origin);
        let (resolve, cancel) =
            abortable(Self::resolve(origin.clone(), id, families, selection, end));
        let work = async move {
            let result = resolve.await.unwrap_or(Err(AioductError::Timeout));
            if let Some(origin) = origin.upgrade() {
                origin.finish(
                    id,
                    result
                        .err()
                        .or_else(|| (Instant::now() >= end).then_some(AioductError::Timeout)),
                );
            }
        }
        .boxed()
        .shared();
        Self { end, work, cancel }
    }

    pub(super) fn shutdown(self) {
        // A parked session can hold a clone even after the last client
        // closes. Poll the aborted future once to release its stream.
        self.cancel.abort();
        let _ = self.work.now_or_never();
    }

    async fn drive<R: RuntimeCompletion>(mut self) {
        let timer = R::sleep(self.end.saturating_duration_since(Instant::now()));
        if race_deadline(&mut self.work, timer).await.is_none() {
            self.cancel.abort();
            // Drop the stream and finish this round exactly once, even when
            // other sessions still hold handles to the shared future.
            self.work.await;
        }
    }

    async fn resolve(
        origin: Weak<Origin>,
        id: RoundId,
        families: EndpointFamilies,
        selection: EndpointSelection,
        end: Instant,
    ) -> Result<(), AioductError> {
        let Some(mut answers) = origin
            .upgrade()
            .map(|owner| owner.resolve(families, selection, end))
            .transpose()?
        else {
            return Ok(());
        };
        while let Some(item) = answers.next().await {
            let Some(origin) = origin.upgrade() else {
                break;
            };
            let mut state = origin.state.lock();
            if state.closed {
                break;
            }
            let now = Instant::now();
            let publication = state.table.observe(id, now, item);
            if now >= end {
                break;
            }
            if publication == Publication::Published
                && let Some(outcome) = state.current(&origin.config, now)
                && let Some(batch) = state.waiting.take()
            {
                drop(state);
                batch.complete(outcome);
            }
        }
        Ok(())
    }
}

impl Driver {
    pub(super) fn new(origin: Arc<Origin>, key: PoolOrigin, session: Session) -> Self {
        Self {
            origin,
            key,
            session,
            stopped: false,
        }
    }

    pub(super) async fn run<R: RuntimeCompletion>(
        mut self,
        cached: impl Fn(&PoolOrigin, Instant) -> bool,
    ) {
        let shutdown = self.origin.shutdown.listen();
        race_deadline(shutdown, self.drive::<R>(cached)).await;
    }

    async fn drive<R: RuntimeCompletion>(&mut self, cached: impl Fn(&PoolOrigin, Instant) -> bool) {
        let mut first = true;
        loop {
            let idle = self.origin.idle.listen();
            let inactive = self.origin.state.lock().active == 0;
            let pause = inactive && !cached(&self.key, Instant::now());
            let (lookup, next) = {
                let mut state = self.origin.state.lock();
                if state.closed {
                    return;
                }
                let next = state
                    .schedule
                    .next(&state.table, &self.origin.config, Instant::now());
                // Even a short warm request can trigger a due refresh on resume.
                if pause
                    && state.active == 0
                    && state.lookup.is_none()
                    && !(first && matches!(next, NextRefresh::Start(_)))
                {
                    let pending = state.unregister(self.session);
                    self.stopped = true;
                    drop(state);
                    drop(pending);
                    return;
                }
                if state.lookup.is_none()
                    && let NextRefresh::Start(families) = next
                {
                    state.lookup = Some(Lookup::start(&self.origin, &mut state, families));
                }
                (state.lookup.clone(), next)
            };
            first = false;
            if let Some(lookup) = lookup {
                lookup.drive::<R>().await;
                // A ready resolver with zero TTL must not monopolize the executor.
                yield_once().await;
            } else if let NextRefresh::Sleep(delay) = next {
                race_deadline(R::sleep(delay), idle).await;
            } else {
                idle.await;
            }
        }
    }
}

impl Origin {
    fn resolve(
        &self,
        families: EndpointFamilies,
        selection: EndpointSelection,
        end: Instant,
    ) -> Result<EndpointAnswers, AioductError> {
        // Recheck the requesting URI at launch. Paths on the same origin can
        // have different proxy rules. A proxy chain never passes admission.
        let uri = {
            let state = self.state.lock();
            if state.closed {
                return Err(io::Error::other("resolver closed").into());
            }
            state
                .waiting
                .as_ref()
                .map(|batch| &batch.uri)
                .or(state.uri.as_ref())
                .cloned()
                .ok_or_else(|| io::Error::other("no active discovery route"))?
        };
        let route = discovery_route(&uri, None, self.proxy.as_ref())?;
        check_direct(&route)?;
        let destination = route.destination();
        if Instant::now() >= end {
            return Err(AioductError::Timeout);
        }
        let resolver = self
            .resolver
            .upgrade()
            .ok_or_else(|| io::Error::other("resolver closed"))?;
        Ok(resolver.resolve_endpoints(EndpointQuery {
            host: destination.authority().host().to_ascii_lowercase(),
            port: destination.effective_port(),
            address_family: match families {
                EndpointFamilies::Ipv4 => AddressFamily::Ipv4Only,
                EndpointFamilies::Ipv6 => AddressFamily::Ipv6Only,
                EndpointFamilies::Both => self.family,
            },
            selection,
            deadline: Some(end),
        }))
    }

    pub(super) fn finish(&self, id: RoundId, error: Option<AioductError>) {
        let mut state = self.state.lock();
        if state.closed {
            return;
        }
        if let Some(error) = error {
            state.table.observe(id, Instant::now(), Err(error));
        }
        let Some(result) = state.table.finish(id) else {
            return;
        };
        state.lookup = None;
        let now = Instant::now();
        state.schedule.finish(&result, now);
        let Some(batch) = &state.waiting else {
            return;
        };
        let current = state.current(&self.config, now);
        let failure = result
            .failure
            .as_ref()
            .map(|error| error.inner().unwrap_or(error));
        if batch.round != Some(id)
            && current.is_none()
            && !matches!(failure, Some(AioductError::Unsupported(_)))
        {
            // An earlier answer expired during this round. Keep the batch and
            // its tickets for a round that can refresh the expired family.
            return;
        }
        let waiting = state.waiting.take();
        let stale = !state.table.members().is_empty();
        drop(state);
        if let Some(batch) = waiting {
            let outcome = match (current, failure) {
                (_, Some(AioductError::Unsupported(reason))) => Outcome::Rejected(reason.clone()),
                (Some(outcome), _) => outcome,
                (None, _) if stale => Outcome::Unavailable(NoEndpointsReason::MaxStaleExceeded),
                (None, Some(AioductError::NoAvailableEndpoints { reason })) => {
                    Outcome::Unavailable(*reason)
                }
                (None, Some(error)) => Outcome::Failed {
                    kind: EndpointDiscoveryErrorKind::classify(error),
                    message: error.to_string(),
                },
                (None, None) => Outcome::Failed {
                    kind: EndpointDiscoveryErrorKind::Transient,
                    message: "resolver returned no complete endpoint answer".into(),
                },
            };
            batch.complete(outcome);
        }
    }
}

impl Batch {
    fn complete(self, outcome: Outcome) {
        let _ = self.send.send(outcome);
    }
}

impl State {
    // A runtime can discard a task at any poll. Release its stream and
    // notify waiters outside the lock if no other session can drive it.
    fn unregister(&mut self, session: Session) -> (Option<Batch>, Option<Lookup>) {
        self.drivers.retain(|driver| *driver != session);
        if self.drivers.is_empty() {
            self.uri = None;
            (self.waiting.take(), self.lookup.take())
        } else {
            (None, None)
        }
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        if !self.stopped {
            let pending = self.origin.state.lock().unregister(self.session);
            drop(pending);
        }
    }
}
