use std::io;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use futures_util::future::{AbortHandle, AbortRegistration, Abortable, Shared};
use futures_util::{FutureExt, StreamExt};

use super::{
    AnswerStream, Batch, Origin, Outcome, PoolOrigin, State, check_direct, discovery_route,
};
use crate::endpoint_discovery::membership::{NextRefresh, Publication, RefreshStep, RoundId};
use crate::observer::{EndpointEventKind, EndpointEvents, EndpointNotification};
use crate::runtime::RuntimeCompletion;
use crate::runtime::executor::{Session, yield_once};
use crate::runtime::time::SleepUntil;
use crate::timeout::race_deadline;
use crate::{
    AddressFamily, AioductError, EndpointDiscoveryErrorKind, EndpointFamilies, EndpointQuery,
    EndpointSelection, NoEndpointsReason,
};

// The logical lookup belongs to the origin. Request and connection clocks
// bound individual waits, never the shared resolver or its other callers.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct Driver<B, S: AnswerStream> {
    origin: Arc<Origin<B, S>>,
    session: Session,
    stopped: bool,
}

// The shared work retains the engine's actual body type and endpoint stream.
// A local pool never crosses executors. Send clients can drive a lookup from
// any session.
pub(super) struct Lookup<B, S: AnswerStream> {
    end: Instant,
    work: Shared<Resolution<B, S>>,
    cancel: AbortHandle,
}

impl<B, S: AnswerStream> Clone for Lookup<B, S> {
    fn clone(&self) -> Self {
        Self {
            end: self.end,
            work: self.work.clone(),
            cancel: self.cancel.clone(),
        }
    }
}

struct Resolution<B, S: AnswerStream> {
    origin: Weak<Origin<B, S>>,
    id: RoundId,
    end: Instant,
    start: Option<(EndpointFamilies, EndpointSelection, AbortRegistration)>,
    answers: Option<Abortable<S>>,
}

impl<B, S: AnswerStream> Lookup<B, S> {
    fn start(
        origin: &Arc<Origin<B, S>>,
        state: &mut State<B, S>,
        families: EndpointFamilies,
    ) -> Self {
        let start = (origin.now)();
        let end = start + LOOKUP_TIMEOUT;
        state.schedule.last_start = Some(start);
        let id = state.table.begin(families, Some(end));
        if let Some(batch) = &mut state.waiting {
            batch.round = state.table.refreshing_members();
        }
        let (cancel, registration) = AbortHandle::new_pair();
        let work = Resolution {
            origin: Arc::downgrade(origin),
            id,
            end,
            start: Some((families, state.table.selection(), registration)),
            answers: None,
        }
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
        let timer = SleepUntil::<R>::new(self.end);
        if race_deadline(&mut self.work, timer).await.is_none() {
            self.cancel.abort();
            self.work.await;
        }
    }
}

impl<B, S: AnswerStream> Future for Resolution<B, S> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let Some(origin) = this.origin.upgrade() else {
            return Poll::Ready(());
        };
        if let Some((families, selection, registration)) = this.start.take() {
            match origin.resolve(families, selection, this.end) {
                Ok(stream) => this.answers = Some(Abortable::new(stream, registration)),
                Err(error) => {
                    origin.finish(this.id, Some(error));
                    return Poll::Ready(());
                }
            }
        }
        let answers = this
            .answers
            .as_mut()
            .unwrap_or_else(|| unreachable!("initialized above"));
        while let Some(item) = ready!(answers.poll_next_unpin(cx)) {
            let mut state = origin.state.lock();
            if state.closed {
                return Poll::Ready(());
            }
            let now = (origin.now)();
            if now >= this.end {
                break;
            }
            if state.table.observe(this.id, now, item) != Publication::Published {
                continue;
            }
            // Publish every confirmed view, including empty views and updates
            // with no waiting batch. A warm caller cannot observe it earlier.
            let notifications =
                state.refresh_events(origin.publisher.events(), this.id, RefreshStep::Published);
            let publication = origin.publisher.publish_view(&state.table, &origin.config);
            let waiting = state
                .current(&origin.config, now)
                .and_then(|outcome| state.waiting.take().map(|batch| (batch, outcome)));
            drop(state);
            for event in notifications {
                event.deliver();
            }
            publication.run();
            if let Some((batch, outcome)) = waiting {
                batch.complete(outcome);
            }
        }
        // The runtime timer can fire independently of the platform clock.
        let timed_out = answers.is_aborted() || (origin.now)() >= this.end;
        origin.finish(this.id, timed_out.then_some(AioductError::Timeout));
        Poll::Ready(())
    }
}

impl<B, S: AnswerStream> Driver<B, S> {
    pub(super) fn new(origin: Arc<Origin<B, S>>, session: Session) -> Self {
        Self {
            origin,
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
            let pause = inactive && !cached(self.origin.publisher.origin(), (self.origin.now)());
            let (lookup, next) = {
                let mut state = self.origin.state.lock();
                if state.closed {
                    return;
                }
                let next =
                    state
                        .schedule
                        .next(&state.table, &self.origin.config, (self.origin.now)());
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

impl<B, S: AnswerStream> Origin<B, S> {
    fn resolve(
        &self,
        families: EndpointFamilies,
        selection: EndpointSelection,
        end: Instant,
    ) -> Result<S, AioductError> {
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
        if (self.now)() >= end {
            return Err(AioductError::Timeout);
        }
        let resolver = self
            .resolver
            .upgrade()
            .ok_or_else(|| io::Error::other("resolver closed"))?;
        Ok((self.drive)(resolver.resolve_endpoints(EndpointQuery {
            host: destination.authority().host().to_ascii_lowercase(),
            port: destination.effective_port(),
            address_family: match families {
                EndpointFamilies::Ipv4 => AddressFamily::Ipv4Only,
                EndpointFamilies::Ipv6 => AddressFamily::Ipv6Only,
                EndpointFamilies::Both => self.family,
            },
            selection,
            deadline: Some(end),
        })))
    }

    pub(super) fn finish(&self, id: RoundId, error: Option<AioductError>) {
        let mut state = self.state.lock();
        if state.closed {
            return;
        }
        let timed_out = matches!(error, Some(AioductError::Timeout));
        if let Some(error) = error {
            state.table.observe(id, (self.now)(), Err(error));
        }
        let notifications = state.refresh_events(
            self.publisher.events(),
            id,
            RefreshStep::Finished { timed_out },
        );
        let Some(result) = state.table.finish(id) else {
            return;
        };
        state.lookup = None;
        let now = (self.now)();
        state.schedule.finish(&result, now);
        let current = state
            .waiting
            .as_ref()
            .and_then(|_| state.current(&self.config, now));
        let failure = result
            .failure
            .as_ref()
            .map(|error| error.inner().unwrap_or(error));
        // An earlier answer can expire during this round. Keep that batch
        // for a lookup covering the expired family, but still report events.
        let waiting = state.waiting.take_if(|batch| {
            batch.round == Some(id)
                || current.is_some()
                || matches!(failure, Some(AioductError::Unsupported(_)))
        });
        let stale = !state.table.members().is_empty();
        drop(state);
        for event in notifications {
            event.deliver();
        }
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

impl<B, S: AnswerStream> State<B, S> {
    // Confirmation can unblock callers before the other family completes.
    // Wait for the final scope selection before declaring a failure.
    fn refresh_events(
        &mut self,
        events: Option<&Arc<EndpointEvents>>,
        id: RoundId,
        step: RefreshStep,
    ) -> Vec<EndpointNotification> {
        let mut notifications = Vec::new();
        let Some(events) = events else {
            return notifications;
        };
        for (failure, family) in self
            .failures
            .iter_mut()
            .zip([EndpointFamilies::Ipv4, EndpointFamilies::Ipv6])
        {
            let Some(result) = self.table.refresh_result(id, family, step) else {
                continue;
            };
            let next = result.err();
            if *failure != next {
                *failure = next;
                notifications.push(events.record(match next {
                    Some(error) => EndpointEventKind::RefreshFailed { family, error },
                    None => EndpointEventKind::RefreshRecovered { family },
                }));
            }
        }
        notifications
    }

    // A runtime can discard a task at any poll. Release its stream and
    // notify waiters outside the lock if no other session can drive it.
    fn unregister(&mut self, session: Session) -> (Option<Batch>, Option<Lookup<B, S>>) {
        self.drivers.retain(|driver| *driver != session);
        if self.drivers.is_empty() {
            self.uri = None;
            (self.waiting.take(), self.lookup.take())
        } else {
            (None, None)
        }
    }
}

impl<B, S: AnswerStream> Drop for Driver<B, S> {
    fn drop(&mut self) {
        if !self.stopped {
            let pending = self.origin.state.lock().unregister(self.session);
            drop(pending);
        }
    }
}
