use std::io;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, ready};

use futures_util::future::{AbortHandle, AbortRegistration, Abortable, Shared};
use futures_util::{FutureExt, StreamExt};

use super::machine::{DriverStep, LOOKUP_TIMEOUT, LookupPlan, Outcome, Update};
use super::{AnswerStream, Batch, Origin, PoolOrigin, State, check_direct, discovery_route};
use crate::clock::MonoClock;
use crate::core::time::MonoTime;
use crate::endpoint_discovery::membership::RoundId;
use crate::observer::EndpointNotification;
use crate::runtime::RuntimeCompletion;
use crate::runtime::executor::{Session, yield_once};
use crate::runtime::time::RaceDeadline;
use crate::timeout::race_deadline;
use crate::{AddressFamily, AioductError, EndpointQuery, EndpointSelection};

pub(crate) struct Driver<B, S: AnswerStream> {
    origin: Arc<Origin<B, S>>,
    session: Session,
    stopped: bool,
}

// The shared work retains the engine's actual body type and endpoint stream.
// A local pool never crosses executors. Send clients can drive a lookup from
// any session.
pub(super) struct Lookup<B, S: AnswerStream> {
    clock: MonoClock,
    end: Option<MonoTime>,
    work: Shared<Resolution<B, S>>,
    cancel: AbortHandle,
}

impl<B, S: AnswerStream> Clone for Lookup<B, S> {
    fn clone(&self) -> Self {
        Self {
            clock: self.clock,
            end: self.end,
            work: self.work.clone(),
            cancel: self.cancel.clone(),
        }
    }
}

struct Resolution<B, S: AnswerStream> {
    origin: Weak<Origin<B, S>>,
    clock: MonoClock,
    id: RoundId,
    end: Option<MonoTime>,
    start: Option<(AddressFamily, EndpointSelection, AbortRegistration)>,
    answers: Option<Abortable<S>>,
}

impl<B, S: AnswerStream> Lookup<B, S> {
    fn start(origin: &Arc<Origin<B, S>>, clock: MonoClock, plan: LookupPlan) -> Self {
        let (cancel, registration) = AbortHandle::new_pair();
        let work = Resolution {
            origin: Arc::downgrade(origin),
            clock,
            id: plan.id,
            end: plan.end,
            start: Some((plan.family, plan.selection, registration)),
            answers: None,
        }
        .shared();
        Self {
            clock,
            end: plan.end,
            work,
            cancel,
        }
    }

    pub(super) fn shutdown(self) {
        // A parked session can hold a clone even after the last client
        // closes. Poll the aborted future once to release its stream.
        self.cancel.abort();
        let _ = self.work.now_or_never();
    }

    async fn drive<R: RuntimeCompletion>(mut self) {
        let Some(end) = self.end else {
            self.work.await;
            return;
        };
        if RaceDeadline::<R, _>::new(self.clock, end, &mut self.work)
            .await
            .is_some()
        {
            return;
        }
        self.cancel.abort();
        self.work.await;
    }
}

impl<B, S: AnswerStream> Future for Resolution<B, S> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let Some(origin) = this.origin.upgrade() else {
            return Poll::Ready(());
        };
        if let Some((family, selection, registration)) = this.start.take() {
            match origin.resolve(this.id, family, selection, this.clock, this.end) {
                Ok(stream) => this.answers = Some(Abortable::new(stream, registration)),
                Err(error) => {
                    origin.finish(this.id, this.clock, Some(error));
                    return Poll::Ready(());
                }
            }
        }
        let Some(answers) = this.answers.as_mut() else {
            return Poll::Ready(());
        };
        loop {
            if this.end.is_some_and(|end| this.clock.now() >= end) {
                break;
            }
            let Some(item) = ready!(answers.poll_next_unpin(cx)) else {
                break;
            };
            let mut state = origin.state.lock();
            let now = this.clock.now();
            if this.end.is_some_and(|end| now >= end) {
                break;
            }
            let Some(update) = state.machine.observe(this.id, now, item) else {
                continue;
            };
            // Serialize every confirmed view with admission. Record refresh
            // changes first so they precede the resulting membership events.
            let effects = state.effects(&origin, update);
            let machine = &state.machine;
            let publication = origin
                .publisher
                .publish_view(machine.table(), machine.config());
            drop(state);
            effects.run(|| publication.run());
        }
        // The runtime timer can fire independently of the platform clock.
        let timed_out = answers.is_aborted() || this.end.is_some_and(|end| this.clock.now() >= end);
        origin.finish(
            this.id,
            this.clock,
            timed_out.then_some(AioductError::Timeout),
        );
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
        cached: impl Fn(&PoolOrigin, MonoTime) -> bool,
    ) {
        let shutdown = self.origin.shutdown.listen();
        race_deadline(shutdown, self.drive::<R>(cached)).await;
    }

    async fn drive<R: RuntimeCompletion>(
        &mut self,
        cached: impl Fn(&PoolOrigin, MonoTime) -> bool,
    ) {
        enum Work<B, S: AnswerStream> {
            Lookup(Lookup<B, S>),
            Sleep(Option<MonoTime>),
        }

        let clock = self.origin.clock.clock_for_runtime::<R>();
        loop {
            let idle = self.origin.idle.listen();
            // Consult the pool outside the origin lock. A racing last leave
            // wakes the listener above, and next rechecks activity under lock.
            let active = self.origin.state.lock().machine.active() != 0;
            let keep_alive = active || cached(self.origin.publisher.origin(), clock.now());
            let work = {
                let mut state = self.origin.state.lock();
                match state.machine.next(self.session, clock.now(), keep_alive) {
                    DriverStep::Stop => {
                        let pending = state.unregister(self.session);
                        self.stopped = true;
                        drop(state);
                        drop(pending);
                        return;
                    }
                    DriverStep::Start(plan) => {
                        let lookup = Lookup::start(&self.origin, clock, plan);
                        state.lookup = Some(lookup.clone());
                        Work::Lookup(lookup)
                    }
                    DriverStep::Join => {
                        // Start installs the shared future under this same lock.
                        let Some(lookup) = &state.lookup else {
                            unreachable!("active discovery round without a lookup")
                        };
                        Work::Lookup(lookup.clone())
                    }
                    DriverStep::Sleep(wake_at) => Work::Sleep(wake_at),
                }
            };
            match work {
                Work::Lookup(lookup) => {
                    lookup.drive::<R>().await;
                    // A ready resolver with zero TTL must not monopolize the executor.
                    yield_once().await;
                }
                Work::Sleep(Some(wake_at)) => {
                    race_deadline(clock.sleep_until::<R>(wake_at), idle).await;
                }
                Work::Sleep(None) => {
                    idle.await;
                }
            }
        }
    }
}

impl<B, S: AnswerStream> Origin<B, S> {
    fn resolve(
        &self,
        id: RoundId,
        address_family: AddressFamily,
        selection: EndpointSelection,
        clock: MonoClock,
        end: Option<MonoTime>,
    ) -> Result<S, AioductError> {
        // Recheck the requesting URI at launch. Paths on the same origin can
        // have different proxy rules. A proxy chain never passes admission.
        let uri = self
            .state
            .lock()
            .machine
            .lookup_uri(id)
            .cloned()
            .ok_or_else(|| io::Error::other("no active discovery route"))?;
        let route = discovery_route(&uri, None, self.proxy.as_ref())?;
        check_direct(&route)?;
        let destination = route.destination();
        let timeout = match end {
            Some(end) => {
                let now = clock.now();
                if now >= end {
                    return Err(AioductError::Timeout);
                }
                end.saturating_duration_since(now)
            }
            None => LOOKUP_TIMEOUT,
        };
        let resolver = self
            .resolver
            .upgrade()
            .ok_or_else(|| io::Error::other("resolver closed"))?;
        Ok((self.drive)(resolver.resolve_endpoints(EndpointQuery {
            host: destination.authority().host().to_ascii_lowercase(),
            port: destination.effective_port(),
            address_family,
            selection,
            timeout: Some(timeout),
        })))
    }

    pub(super) fn finish(&self, id: RoundId, clock: MonoClock, error: Option<AioductError>) {
        let mut state = self.state.lock();
        let Some(update) = state.machine.finish(id, clock.now(), error) else {
            return;
        };
        let lookup = state.lookup.take();
        let effects = state.effects(self, update);
        drop(state);
        drop(lookup);
        effects.run(|| {});
    }
}

struct Effects {
    notifications: [Option<EndpointNotification>; 2],
    waiting: Option<(Batch, Outcome)>,
}

impl Effects {
    fn run(self, publish: impl FnOnce()) {
        for event in self.notifications.into_iter().flatten() {
            event.deliver();
        }
        publish();
        if let Some((batch, outcome)) = self.waiting {
            let _ = batch.send.send(outcome.into_result());
        }
    }
}

impl<B, S: AnswerStream> State<B, S> {
    fn effects(&mut self, origin: &Origin<B, S>, update: Update) -> Effects {
        let notifications = update
            .changes
            .map(|change| Some(origin.publisher.events()?.record(change?)));
        let waiting = update
            .completion
            .and_then(|outcome| self.waiting.take().map(|batch| (batch, outcome)));
        Effects {
            notifications,
            waiting,
        }
    }

    // A runtime can discard a task at any poll. Release its stream and
    // notify waiters outside the lock if no other session can drive it.
    fn unregister(&mut self, session: Session) -> (Option<Batch>, Option<Lookup<B, S>>) {
        if self.machine.unregister(session) {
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
