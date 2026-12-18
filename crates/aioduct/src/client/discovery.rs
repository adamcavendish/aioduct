//! Per-client discovery. A request holds an activity guard, never the task that
//! drives its lookup. The last engine closes all drivers, including idle timers.

mod driver;

use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::Instant;

use event_listener::Event;
use futures_channel::oneshot;
use futures_core::Stream;
use futures_util::{FutureExt, future::Shared};
use http::Uri;
use parking_lot::Mutex;

use self::driver::{Driver, Lookup};
use super::resolve::check_direct;
use super::{DispatchDeadline, HttpEngineCore, HttpEngineLocal, HttpEngineSend};
use crate::body::{BoxBodyLocal, BoxBodySend};
#[cfg(any(test, all(feature = "http3", feature = "rustls")))]
use crate::endpoint_discovery::membership::Member;
use crate::endpoint_discovery::membership::{Membership, NextRefresh, RoundId, Schedule};
use crate::observer::{EndpointEvents, EndpointSink, Observer};
use crate::pool::{MemberPublisher, PoolKey, PoolOrigin, ProtocolHint};
use crate::proxy::{ProxyChain, ProxyDispatchRoute, ProxySettings};
use crate::runtime::executor::Session;
use crate::runtime::time::SleepUntil;
use crate::runtime::{
    EndpointAnswer, EndpointAnswers, EndpointPlan, LocalEndpointAnswers, Resolve,
    RuntimeCompletion, RuntimeLocal, RuntimePoll,
};
use crate::timeout::race_deadline;
use crate::{
    AddressFamily, AioductError, ClientSideLoadBalancingConfig, EndpointDiscoveryErrorKind,
    NoEndpointsReason,
};

pub(crate) trait AnswerStream:
    Stream<Item = Result<EndpointAnswer, AioductError>> + Unpin
{
}

impl<S> AnswerStream for S where S: Stream<Item = Result<EndpointAnswer, AioductError>> + Unpin {}

pub(super) struct Discovery<B, S: AnswerStream> {
    now: fn() -> Instant,
    config: ClientSideLoadBalancingConfig,
    drive: fn(EndpointPlan) -> S,
    observer: Option<Weak<dyn EndpointSink>>,
    origins: Mutex<HashMap<PoolOrigin, Arc<Origin<B, S>>>>,
}

impl<B, S: AnswerStream> Discovery<B, S> {
    pub(super) fn new<R: RuntimeCompletion>(
        config: ClientSideLoadBalancingConfig,
        observer: &Arc<impl Observer>,
        drive: fn(EndpointPlan) -> S,
    ) -> Self {
        Self {
            now: R::now,
            config,
            drive,
            observer: EndpointEvents::subscribe(observer),
            origins: Mutex::default(),
        }
    }

    fn origin(
        &self,
        key: &PoolOrigin,
        core: &HttpEngineCore<B>,
    ) -> Result<Arc<Origin<B, S>>, AioductError> {
        let mut origins = self.origins.lock();
        if let Some(origin) = origins.get(key) {
            return Ok(origin.clone());
        }
        let origin = Arc::new(Origin {
            now: self.now,
            publisher: core
                .pool
                .member_publisher(key)
                .observe(self.observer.as_ref()),
            config: self.config.clone(),
            family: core.address_family,
            proxy: core.proxy.clone(),
            resolver: Arc::downgrade(core.resolver.as_ref().ok_or_else(|| {
                AioductError::Unsupported("endpoint discovery requires a resolver".into())
            })?),
            drive: self.drive,
            state: Mutex::new(State {
                table: Membership::new(core.address_family, core.local_address)?,
                schedule: Schedule::default(),
                failures: [None; 2],
                active: 0,
                drivers: Vec::new(),
                lookup: None,
                uri: None,
                closed: false,
                waiting: None,
            }),
            idle: Event::new(),
            shutdown: Event::new(),
        });
        origins.insert(key.clone(), origin.clone());
        Ok(origin)
    }
}

impl<B, S: AnswerStream> Drop for Discovery<B, S> {
    fn drop(&mut self) {
        for origin in self.origins.get_mut().values() {
            let lookup = {
                let mut state = origin.state.lock();
                state.closed = true;
                state.lookup.take()
            };
            if let Some(lookup) = lookup {
                lookup.shutdown();
            }
            origin.shutdown.notify(usize::MAX);
        }
    }
}

struct Origin<B, S: AnswerStream> {
    now: fn() -> Instant,
    publisher: MemberPublisher<B>,
    config: ClientSideLoadBalancingConfig,
    family: AddressFamily,
    proxy: Option<ProxySettings>,
    resolver: Weak<dyn Resolve>,
    drive: fn(EndpointPlan) -> S,
    state: Mutex<State<B, S>>,
    idle: Event,
    shutdown: Event,
}

struct State<B, S: AnswerStream> {
    table: Membership,
    schedule: Schedule,
    failures: [Option<EndpointDiscoveryErrorKind>; 2],
    active: usize,
    drivers: Vec<Session>,
    lookup: Option<Lookup<B, S>>,
    // The most recent direct destination for periodic refresh. Clear it on
    // idle so the membership table does not retain a request path or query.
    uri: Option<Uri>,
    closed: bool,
    waiting: Option<Batch>,
}

// Only callers without a usable view need a completion. A late poll must
// observe the outcome of the joined round even if a later one has finished.
struct Batch {
    uri: Uri,
    round: Option<RoundId>,
    send: oneshot::Sender<Outcome>,
    receive: Shared<oneshot::Receiver<Outcome>>,
}

enum Admission {
    Ready(Outcome),
    Wait {
        receive: Shared<oneshot::Receiver<Outcome>>,
        follower: bool,
    },
}

#[derive(Clone)]
enum Outcome {
    Updated,
    Rejected(String),
    Unavailable(NoEndpointsReason),
    Failed {
        kind: EndpointDiscoveryErrorKind,
        message: String,
    },
}

impl<B, S: AnswerStream> State<B, S> {
    fn admit(
        &mut self,
        uri: &Uri,
        config: &ClientSideLoadBalancingConfig,
        now: Instant,
    ) -> Admission {
        self.uri = Some(uri.clone());
        // A blocking session stops on return. Join a due pinned recheck so
        // repeated requests cannot keep returning an empty view forever.
        if let Some(current) = self.current(config, now) {
            let recheck = self.table.confirmed_empty()
                && if self.lookup.is_some() {
                    self.table.refreshing_members().is_some()
                } else {
                    matches!(
                        self.schedule.next(&self.table, config, now),
                        NextRefresh::Start(_)
                    )
                };
            if !recheck {
                return Admission::Ready(current);
            }
        }
        let follower = self.waiting.is_some();
        let batch = self.waiting.get_or_insert_with(|| {
            let (send, receive) = oneshot::channel();
            Batch {
                uri: uri.clone(),
                round: self.table.refreshing_members(),
                send,
                receive: receive.shared(),
            }
        });
        Admission::Wait {
            receive: batch.receive.clone(),
            follower,
        }
    }

    fn current(&self, config: &ClientSideLoadBalancingConfig, now: Instant) -> Option<Outcome> {
        if self.table.confirmed_empty() {
            Some(Outcome::Unavailable(NoEndpointsReason::ConfirmedEmpty))
        } else if self.table.eligible(now, config).next().is_some() {
            Some(Outcome::Updated)
        } else {
            None
        }
    }
}

pub(crate) struct Activity<B, S: AnswerStream>(Arc<Origin<B, S>>);

impl<B, S: AnswerStream> Activity<B, S> {
    // Admission must recheck freshness and generation under the publication
    // lock. Do not carry a snapshot across a wait for physical capacity.
    #[cfg(any(test, all(feature = "http3", feature = "rustls")))]
    pub(super) fn with_members<T>(
        &self,
        select: impl FnOnce(&mut dyn Iterator<Item = &Member>) -> T,
    ) -> T {
        let state = self.0.state.lock();
        select(&mut state.table.eligible((self.0.now)(), &self.0.config))
    }
}

impl<B, S: AnswerStream> Drop for Activity<B, S> {
    fn drop(&mut self) {
        let mut state = self.0.state.lock();
        state.active -= 1;
        if state.active == 0 {
            // A parked driver can retain the lookup, but the next caller
            // must not pay for following a batch with no remaining callers.
            let waiting = state.waiting.take();
            drop(state);
            drop(waiting);
            self.0.idle.notify(usize::MAX);
        }
    }
}

fn discovery_route(
    uri: &Uri,
    chain: Option<&ProxyChain>,
    settings: Option<&ProxySettings>,
) -> Result<ProxyDispatchRoute, AioductError> {
    ProxyDispatchRoute::resolve(uri, chain, settings, ProtocolHint::Auto, None)
}

impl<B: 'static> HttpEngineCore<B> {
    async fn discover<R: RuntimeCompletion, S: AnswerStream + 'static>(
        &self,
        discovery: Option<&Discovery<B, S>>,
        uri: &Uri,
        deadline: DispatchDeadline,
        spawn: impl FnOnce(Driver<B, S>),
    ) -> Result<Option<Activity<B, S>>, AioductError> {
        deadline.check()?;
        let Some(discovery) = discovery else {
            return Ok(None);
        };
        let route = discovery_route(uri, self.proxy_chain.as_ref(), self.proxy.as_ref())?;
        let destination = route.destination();
        if !self.load_balancing_applies(destination.authority()) {
            return Ok(None);
        }
        check_direct(&route)?;
        let key = PoolKey::new(
            destination.scheme().clone(),
            destination.authority().clone(),
        );
        let origin = discovery.origin(&key.origin, self)?;
        let session = Session::current();
        let (start, mut admission) = {
            let mut state = origin.state.lock();
            deadline.check()?;
            let start = !state.drivers.contains(&session);
            if start {
                state.drivers.push(session);
            }
            state.active += 1;
            (start, state.admit(uri, &origin.config, (origin.now)()))
        };
        let activity = Activity(origin);
        if start {
            spawn(Driver::new(activity.0.clone(), session));
        }
        let outcome = loop {
            match admission {
                Admission::Ready(outcome) => break outcome,
                Admission::Wait { receive, follower } => {
                    // Charging the FIFO can run user wakers. Only deferred publication
                    // may enter the pool while holding the membership lock.
                    let charge = follower
                        .then(|| self.pool.wait_for_discovery(key.clone(), deadline.end))
                        .transpose()?;
                    let result = if let Some(end) = deadline.end {
                        race_deadline(receive, SleepUntil::<R>::new(end))
                            .await
                            .ok_or_else(|| deadline.timeout_error())?
                    } else {
                        receive.await
                    };
                    drop(charge);
                    deadline.check()?;
                    let outcome =
                        result.map_err(|_| std::io::Error::other("discovery task stopped"))?;
                    if !matches!(outcome, Outcome::Updated) {
                        break outcome;
                    }
                    // An answer may expire before a parked caller resumes. Rejoin
                    // discovery under the original deadline and waiter budget.
                    admission =
                        activity
                            .0
                            .state
                            .lock()
                            .admit(uri, &activity.0.config, (activity.0.now)());
                }
            }
        };
        match outcome {
            Outcome::Updated => Ok(Some(activity)),
            Outcome::Rejected(reason) => Err(AioductError::Unsupported(reason)),
            Outcome::Unavailable(reason) => Err(AioductError::NoAvailableEndpoints { reason }),
            Outcome::Failed { kind, message } => {
                Err(AioductError::EndpointDiscovery { kind, message })
            }
        }
    }
}

impl<R: RuntimePoll, C, O> HttpEngineSend<R, C, O> {
    pub(crate) async fn discover(
        &self,
        uri: &Uri,
        deadline: DispatchDeadline,
    ) -> Result<Option<Activity<BoxBodySend, EndpointAnswers>>, AioductError> {
        self.core
            .discover::<R, _>(self.discovery.as_deref(), uri, deadline, |driver| {
                R::spawn_send(driver.run::<R>(self.core.pool.discovery_activity()));
            })
            .await
    }
}

impl<R: RuntimeLocal, C, O> HttpEngineLocal<R, C, O> {
    pub(crate) async fn discover(
        &self,
        uri: &Uri,
        deadline: DispatchDeadline,
    ) -> Result<Option<Activity<BoxBodyLocal, LocalEndpointAnswers>>, AioductError> {
        self.core
            .discover::<R, _>(self.discovery.as_deref(), uri, deadline, |driver| {
                R::spawn_local(driver.run::<R>(self.core.pool.discovery_activity()));
            })
            .await
    }
}

#[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
mod tests;
