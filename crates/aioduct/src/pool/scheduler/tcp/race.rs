//! Race the generations captured at balanced admission. Extra attempts share
//! the route cap, but each owns its own negotiation and disposal receipts.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::pin::pin;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use futures_util::future::{Either, select};

use super::{DialCandidates, DialProtocol};
use crate::AioductError;
use crate::client::ConnectionDeadline;
use crate::happy_eyeballs::{self, Attempt, AttemptStart, HAPPY_EYEBALLS_DELAY, PendingTcp};
use crate::observer::{ConnectAttemptObserver, TransportKind};
use crate::pool::scheduler::{
    AcquireError, Acquired, Assignment, Candidate, Candidates, CapacityKey, DialObservation,
    Effects, IoDisposal, PhysicalId, State, TcpMember,
};
use crate::pool::{ActiveReservation, PoolKey, PooledConnection};
use crate::runtime::RuntimeCompletion;
use crate::runtime::transport::DialTicket;
use crate::timeout::race_deadline;

pub(crate) enum BalancedDial<B, S> {
    Connected(S, Candidate<PooledConnection<B>>, SocketAddr),
    Reuse(Box<PooledConnection<B>>),
    Reroute,
}

fn retryable(error: &io::Error) -> bool {
    #[cfg(feature = "rustls")]
    {
        // io::Error::source skips its immediate payload. Inspect that payload
        // explicitly at each level, including errors wrapped by middleware.
        let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(error);
        while let Some(err) = cause {
            // Box and Arc forward source() past the wrapped error.
            if err.is::<rustls::Error>()
                || err.is::<Box<rustls::Error>>()
                || err.is::<Arc<rustls::Error>>()
            {
                return false;
            }
            let io = err
                .downcast_ref::<io::Error>()
                .or_else(|| err.downcast_ref::<Box<io::Error>>().map(Box::as_ref))
                .or_else(|| err.downcast_ref::<Arc<io::Error>>().map(Arc::as_ref));
            cause = match io {
                Some(io) => io.get_ref().map(|inner| inner as &dyn std::error::Error),
                None => err.source(),
            };
        }
    }
    crate::error::is_retryable_endpoint_io_kind(error.kind())
}

struct Change {
    listener: event_listener::EventListener,
    until: Option<Instant>,
}

impl Change {
    fn listen<T>(state: &mut State<T>, key: &PoolKey, until: Option<Instant>) -> Self {
        let listener = state
            .dial_capacity
            .entry(CapacityKey::from(key))
            .or_default()
            .listen();
        Self { listener, until }
    }

    async fn wait<R: RuntimeCompletion>(self) {
        if let Some(until) = self.until {
            let timer = R::sleep(until.saturating_duration_since(Instant::now()));
            let _ = race_deadline(self.listener, timer).await;
        } else {
            self.listener.await;
        }
    }
}

impl<T> DialCandidates<T> {
    /// Reuse the normal admission decision, including the per-member H2
    /// expansion limit. A sender may have become warm during the stagger.
    ///
    /// # Panics
    ///
    /// Assignment can reject a candidate only for physical or stream capacity.
    async fn admit<R: RuntimeCompletion>(
        &self,
        member: TcpMember,
    ) -> io::Result<Option<Acquired<T>>> {
        if self.member == Some(member) {
            if self.dial_protocol == DialProtocol::Http1Only {
                // An h2c redial has no initial reservation. Reserve a fresh
                // H1 slot for the same generation under the original deadline.
                return match self.reserve::<R>().await {
                    Ok(slot) => Ok(Some(Acquired::Dial(slot))),
                    Err(err) if err.kind() == io::ErrorKind::AddrNotAvailable => Ok(None),
                    Err(err) => Err(err),
                };
            }
            return Ok(self.first.lock().take().map(Acquired::Dial));
        }
        let reuse = self.reuse_family.is_some();
        let capacity = CapacityKey::from(&self.key);
        loop {
            let mut effects = Effects::default();
            let result = {
                let mut state = self.pool.lock_state();
                if state.closed {
                    return Err(io::Error::other("connection pool is closed"));
                }
                let now = Instant::now();
                let Ok(until) = state.members.claim_window(&self.key, member, now) else {
                    return Ok(None);
                };
                if state.waiting.contains_key(&capacity) {
                    effects.insert_changed(capacity.clone());
                    state.schedule(now, &mut effects);
                }
                // A single pending admission must not hide another member's
                // newly returned sender behind the route's physical cap.
                if let Some(sender) =
                    self.claim_warm(&mut state, &capacity, self.member, &mut effects)
                {
                    Ok(Some(sender))
                } else {
                    let assignment = if reuse
                        && self.key.allows_multiplex()
                        && state.awaits_reuse(&self.key, Some(member))
                    {
                        Err(AcquireError::Http2Busy)
                    } else {
                        state.assign(&self.key, Some(member), now, &mut effects, reuse, None)
                    };
                    match assignment {
                        Ok(assignment) => {
                            Ok(self.claim_current(&mut state, member, assignment, &mut effects))
                        }
                        Err(AcquireError::Capacity) => {
                            Err(Change::listen(&mut state, &self.key, until))
                        }
                        Err(AcquireError::Http2Busy) => Ok(None),
                        Err(_) => {
                            unreachable!("assignment only checks physical and stream capacity")
                        }
                    }
                }
            };
            effects.run();
            match result {
                Ok(resource) => return Ok(resource),
                Err(change) => change.wait::<R>().await,
            }
        }
    }

    /// Membership changes and shortened cutoffs wake a dial even if its
    /// middleware or connector has not returned. Renewal can extend the timer.
    async fn withdrawn<R: RuntimeCompletion>(&self, member: TcpMember) {
        loop {
            let change = {
                let mut state = self.pool.lock_state();
                let Ok(until) = state
                    .members
                    .claim_window(&self.key, member, Instant::now())
                else {
                    return;
                };
                if state.closed {
                    return;
                }
                Change::listen(&mut state, &self.key, until)
            };
            change.wait::<R>().await;
        }
    }

    /// A withdrawn dial may still occupy the last physical slot while its
    /// supervisor disposes of the socket. Wait only for our own candidate,
    /// never for capacity held by another request. Re-entry must still pass
    /// through the normal FIFO. The caller owns the acquisition deadline.
    pub(crate) async fn release_withdrawn(&self, id: PhysicalId) {
        loop {
            let listener = {
                let mut state = self.pool.lock_state();
                let Some(record) = state.physical.get(&id) else {
                    return;
                };
                if state.closed
                    || record.io == IoDisposal::Unconfirmed
                    || state.limits.connections == 0
                    || state
                        .counts
                        .get(&record.capacity)
                        .is_none_or(|usage| usage.total < state.limits.connections)
                {
                    return;
                }
                let capacity = record.capacity.clone();
                state.dial_capacity.entry(capacity).or_default().listen()
            };
            listener.await;
        }
    }

    pub(crate) fn member_generation(&self) -> Option<u64> {
        self.member.map(|member| member.generation)
    }

    /// The TCP race is over, but setup still belongs to the selected generation.
    /// A stalled TLS or h2c handshake must wake on withdrawal or stale expiry.
    pub(crate) async fn while_current<R: RuntimeCompletion, F: Future>(
        &self,
        setup: F,
    ) -> Option<F::Output> {
        let Some(member) = self.member else {
            return Some(setup.await);
        };
        // If both wake together, stop before polling a withdrawn transport.
        // Once setup reports an error, preserve it (including TLS failures).
        // A success is still subject to the atomic first claim in attach().
        match select(pin!(self.withdrawn::<R>(member)), pin!(setup)).await {
            Either::Left(_) => None,
            Either::Right((result, _)) => Some(result),
        }
    }

    pub(crate) fn member_withdrawn(&self) -> bool {
        self.member.is_some_and(|member| !self.current(member))
    }

    fn current(&self, member: TcpMember) -> bool {
        let state = self.pool.lock_state();
        !state.closed
            && state
                .members
                .claim_window(&self.key, member, Instant::now())
                .is_ok()
    }

    fn withdrawn_outcome<S>(&self) -> Attempt<S> {
        let state = self.pool.lock_state();
        if state.closed {
            Attempt::Fatal(io::Error::other("connection pool is closed").into())
        } else if state
            .members
            .first_eligible(&self.key, Instant::now())
            .is_none()
        {
            Attempt::Reroute
        } else {
            Attempt::SkipMember
        }
    }

    fn claim_current(
        &self,
        state: &mut State<T>,
        member: TcpMember,
        assignment: Assignment<T>,
        effects: &mut Effects<T>,
    ) -> Option<Acquired<T>> {
        let now = Instant::now();
        if state.members.claim_window(&self.key, member, now).is_err() {
            state.return_assignment(assignment, effects);
            state.schedule(now, effects);
            return None;
        }
        state
            .members
            .advance(&self.key, self.reuse_family, Some(member));
        Some(state.claim(&Arc::downgrade(&self.pool.0), assignment, None))
    }

    fn claim_warm(
        &self,
        state: &mut State<T>,
        capacity: &CapacityKey,
        exclude: Option<TcpMember>,
        effects: &mut Effects<T>,
    ) -> Option<Acquired<T>> {
        let family = self.reuse_family?;
        if state.closed {
            return None;
        }
        let now = Instant::now();
        let member = state
            .select_member(
                &self.key,
                capacity,
                family,
                Candidates::Warm { exclude },
                None,
                now,
            )
            .ok()?;
        if self.key.allows_multiplex() && state.awaits_reuse(&self.key, Some(member)) {
            return None;
        }
        let assignment = state
            .try_reuse(&self.key, Some(member), now, effects, None)
            .ok()?;
        self.claim_current(state, member, assignment, effects)
    }

    fn warm(&self, exclude: TcpMember) -> Option<Acquired<T>> {
        self.reuse_family?;
        let capacity = CapacityKey::from(&self.key);
        let mut effects = Effects::default();
        let result = {
            let mut state = self.pool.lock_state();
            if state.waiting.contains_key(&capacity) {
                effects.insert_changed(capacity.clone());
                state.schedule(Instant::now(), &mut effects);
            }
            self.claim_warm(&mut state, &capacity, Some(exclude), &mut effects)
        };
        effects.run();
        result
    }
}

/// A negotiation belongs to one candidate until it wins. Releasing it is
/// independent of the physical charge, which survives until actual disposal.
struct Running<'a, T, Report: Fn(SocketAddr, u64, io::ErrorKind)> {
    dials: &'a DialCandidates<T>,
    member: TcpMember,
    negotiation: Option<PhysicalId>,
    tcp: Option<PendingTcp>,
    won: &'a OnceLock<Instant>,
    report: &'a Report,
}

impl<T, Report: Fn(SocketAddr, u64, io::ErrorKind)> Drop for Running<'_, T, Report> {
    fn drop(&mut self) {
        if let Some(at) = self.won.get()
            && let Some(tcp) = &self.tcp
            && tcp.stalled_at(*at)
            && self.dials.current(self.member)
        {
            (self.report)(
                self.member.address,
                self.member.generation,
                io::ErrorKind::TimedOut,
            );
        }
        if let Some(id) = self.negotiation {
            self.dials
                .pool
                .finish_negotiation(&self.dials.key, id, Some(self.member), None);
        }
    }
}

enum Winner<T, S> {
    Fresh(S, Candidate<T>, Option<PhysicalId>),
    Warm(Acquired<T>),
}

impl<B> DialCandidates<PooledConnection<B>> {
    /// Limit the fallback clock to the actual TCP connect. If the warm sender
    /// has lost credit, keep waiting for the only viable socket.
    async fn connect_or_reuse<R: RuntimeCompletion, S>(
        &self,
        member: TcpMember,
        fallback: Option<(futures_channel::oneshot::Receiver<Instant>, &PendingTcp)>,
        connect: impl Future<Output = S>,
    ) -> ControlFlow<Acquired<PooledConnection<B>>, S> {
        let mut connect = pin!(connect);
        if let Some((started, tcp)) = fallback {
            let delay = async {
                if let Ok(at) = started.await {
                    R::sleep(HAPPY_EYEBALLS_DELAY.saturating_sub(at.elapsed())).await;
                }
            };
            match race_deadline(connect.as_mut(), delay).await {
                Some(result) => return ControlFlow::Continue(result),
                None => {
                    if tcp.stalled_at(Instant::now())
                        && let Some(sender) = self.warm(member)
                    {
                        return ControlFlow::Break(sender);
                    }
                }
            }
        }
        ControlFlow::Continue(connect.await)
    }

    /// Finish at TCP handoff. TLS and protocol negotiation continue under
    /// the caller's original connection deadline and the winner's generation.
    pub(crate) async fn race<R: RuntimeCompletion, S, Dial: Future<Output = io::Result<S>>>(
        &mut self,
        active: &mut ActiveReservation<B>,
        deadline: ConnectionDeadline,
        observer: Option<&impl ConnectAttemptObserver>,
        spawn: impl Fn(DialObservation<PooledConnection<B>>),
        connect: impl Fn(SocketAddr, DialTicket) -> Dial,
        report: impl Fn(SocketAddr, u64, io::ErrorKind),
    ) -> Result<BalancedDial<B, S>, AioductError> {
        let Some(first) = self.member else {
            return Ok(BalancedDial::Reroute);
        };
        let (order, fallback) = if self.dial_protocol == DialProtocol::Http1Only {
            (vec![first], false)
        } else {
            self.pool
                .lock_state()
                .dial_order(&self.key, first, self.reuse_family.is_some())
        };
        // A singleton without a warm alternative needs no shared clock.
        let track = fallback || order.len() > 1;
        // An H1 redial leaves the original h2c negotiation on the active
        // request until establishment succeeds or the request drops.
        let negotiate =
            self.dial_protocol != DialProtocol::Http1Only && active.negotiation.take().is_some();
        let won = OnceLock::new();
        let dials = &*self;
        let dial = |resource, member: TcpMember, index, mut started: AttemptStart| {
            let (won, spawn, connect, report) = (&won, &spawn, &connect, &report);
            let Acquired::Dial(reservation) = resource else {
                let _ = won.set(Instant::now());
                return ControlFlow::Break(Winner::Warm(resource));
            };
            ControlFlow::Continue(async move {
                let solo = fallback && member == first;
                let fallback_start = solo.then(|| started.fallback_clock());
                let id = reservation.id;
                let (candidate, ticket, observe) = match reservation.begin() {
                    Ok(parts) => parts,
                    Err(AcquireError::Withdrawn | AcquireError::Stale) => {
                        return dials.withdrawn_outcome();
                    }
                    Err(_) => {
                        return Attempt::Fatal(
                            io::Error::other("connection pool is closed").into(),
                        );
                    }
                };
                let mut running = Running {
                    dials,
                    member,
                    negotiation: negotiate.then_some(id),
                    tcp: track.then(|| started.track_tcp()),
                    won,
                    report,
                };
                spawn(observe);
                if !dials.current(member) {
                    drop(ticket);
                    drop(candidate);
                    dials.release_withdrawn(id).await;
                    return dials.withdrawn_outcome();
                }
                let addr = member.address;
                let tcp =
                    happy_eyeballs::observed(observer, TransportKind::Tcp, addr, index, async {
                        connect(addr, ticket.with_start(started))
                            .await
                            .map_err(AioductError::Io)
                    });
                let attempt = dials.connect_or_reuse::<R, _>(
                    member,
                    fallback_start.zip(running.tcp.as_ref()),
                    tcp,
                );
                // A warm sender has already been claimed under the scheduler
                // lock. A later withdrawal of the cold member is irrelevant.
                let result = race_deadline(attempt, dials.withdrawn::<R>(member))
                    .await
                    .filter(|result| result.is_break() || dials.current(member));
                let winner = match result {
                    Some(ControlFlow::Break(sender)) => {
                        if dials.current(member) {
                            report(addr, member.generation, io::ErrorKind::TimedOut);
                        }
                        Winner::Warm(sender)
                    }
                    None => {
                        drop(candidate);
                        dials.release_withdrawn(id).await;
                        return dials.withdrawn_outcome();
                    }
                    Some(ControlFlow::Continue(Ok(stream))) => {
                        Winner::Fresh(stream, candidate, running.negotiation.take())
                    }
                    Some(ControlFlow::Continue(Err(error))) => {
                        let AioductError::Io(ref source) = error else {
                            return Attempt::Fatal(error);
                        };
                        if !retryable(source) {
                            return Attempt::Fatal(error.with_remote_addr(addr));
                        }
                        // A middleware error can precede supervisor cleanup.
                        // This candidate already has a definitive outcome.
                        running.tcp = None;
                        report(addr, member.generation, source.kind());
                        if let Some(sender) = dials.warm(member) {
                            Winner::Warm(sender)
                        } else {
                            return Attempt::RetryableFailure(error.with_remote_addr(addr));
                        }
                    }
                };
                if track && !solo {
                    let _ = won.set(Instant::now());
                }
                Attempt::Connected(winner)
            })
        };
        let race = happy_eyeballs::race_candidates::<R, _, _, _, _, _>(
            &order,
            fallback,
            |member| dials.admit::<R>(member),
            dial,
        );
        // A single timer covers the earliest request, first-byte or connect
        // deadline, even if middleware never wakes the race.
        let budget = deadline.acquisition_deadline();
        let guarded = budget.before_dispatch(race);
        let result = if let Some(end) = budget.end {
            let timer = R::sleep(end.saturating_duration_since(Instant::now()));
            race_deadline(guarded, timer)
                .await
                .unwrap_or_else(|| Err(budget.timeout_error()))
        } else {
            guarded.await
        };
        // An already expired deadline can prevent the first poll altogether.
        self.first.get_mut().take();
        match result?? {
            Some((Winner::Fresh(stream, candidate, negotiation), member)) => {
                self.member = Some(member);
                if let Some(id) = negotiation {
                    active.negotiation = Some((self.key.clone(), id, Some(member)));
                }
                Ok(BalancedDial::Connected(stream, candidate, member.address))
            }
            Some((Winner::Warm(acquired), _)) => {
                Ok(BalancedDial::Reuse(Box::new(active.adopt_sender(acquired))))
            }
            None => Ok(BalancedDial::Reroute),
        }
    }
}
