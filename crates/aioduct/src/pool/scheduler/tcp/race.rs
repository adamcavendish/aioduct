//! Race the generations captured at balanced admission. Extra attempts share
//! the route cap, but each owns its own negotiation and disposal receipts.

#[cfg(all(feature = "http3", feature = "rustls"))]
mod quic;

use std::collections::HashSet;
use std::future::{Future, pending};
use std::io;
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::pin::{Pin, pin};
use std::sync::{Arc, OnceLock};

use futures_util::future::{Either, select};
use parking_lot::{Mutex, MutexGuard};

use super::{DialCandidates, DialProtocol};
use crate::AioductError;
use crate::client::{ConnectionDeadline, DispatchDeadline};
use crate::core::time::MonoTime;
use crate::error::is_retryable_endpoint_io_kind;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::h3_transport::{HandshakeFailure, handshake_failure};
use crate::happy_eyeballs::{
    self, Admission, Attempt, AttemptStart, HAPPY_EYEBALLS_DELAY, PendingTcp,
};
use crate::observer::{ConnectAttemptObserver, TransportKind};
use crate::pool::scheduler::{
    AcquireRejection, Acquired, Assignment, Balance, Candidate, Candidates, CapacityKey,
    DialObservation, DialOutcome, Effects, Failure, FailureSource, IoDisposal, PhysicalId,
    PoolMember, State, TriedMembers,
};
use crate::pool::{ActiveReservation, PoolKey, PooledConnection};
use crate::runtime::time::{MonoClock, RaceDeadline};
use crate::runtime::transport::{DialTicket, TransportControl};
use crate::runtime::{RuntimeCompletion, RuntimePoll};
use crate::timeout::race_deadline;

pub(crate) enum BalancedDial<B, S> {
    Connected(S, Candidate<PooledConnection<B>>, SocketAddr),
    Reuse(Box<PooledConnection<B>>),
    Reroute,
}

// Wake even when a connector or disposal never completes. Recheck the
// original deadline before every poll so a late wake cannot start a dial.
async fn within_budget<R: RuntimeCompletion, F: Future>(
    budget: DispatchDeadline,
    future: F,
) -> Result<F::Output, AioductError> {
    let guarded = budget.before_dispatch(future);
    match budget.clock_and_end() {
        Some((clock, end)) => RaceDeadline::<R, _>::new(clock, end, guarded)
            .await
            .unwrap_or_else(|| Err(budget.timeout_error())),
        None => guarded.await,
    }
}

// Only a transport failure during setup counts. A missing TLS backend,
// ALPN mismatch, local configuration error or h2c fallback is not evidence
// that a peer is unhealthy.
fn setup_failure(error: &AioductError) -> Option<Failure> {
    match error.unwrap_context() {
        AioductError::Io(io) => {
            is_retryable_endpoint_io_kind(io.kind()).then_some(Failure::Transport)
        }
        AioductError::Tls(tls) => {
            #[cfg(any(feature = "rustls", test, feature = "__fuzz"))]
            if tls.is_certificate() {
                return Some(Failure::Identity);
            }
            tls.is_retryable_endpoint_io().then_some(Failure::Transport)
        }
        AioductError::HttpProtocol(protocol) => protocol
            .is_retryable_endpoint_io()
            .then_some(Failure::Transport),
        _ => None,
    }
}

// The dispatch deadline can drop a blocked handshake without polling it
// again. Caller cancellation, shorter request budgets and FIFO waits must
// not be charged to a remote address.
struct PendingSetup<'a, B> {
    dials: &'a DialCandidates<PooledConnection<B>>,
    id: PhysicalId,
    quic: Option<&'a TransportControl>,
    connect_deadline: Option<(MonoClock, MonoTime)>,
}

impl<B> Drop for PendingSetup<'_, B> {
    fn drop(&mut self) {
        if self
            .connect_deadline
            .is_some_and(|(clock, end)| clock.now() >= end)
        {
            if self.quic.is_some_and(TransportControl::in_local_setup) {
                return;
            }
            self.dials.failed(self.id, Failure::Transport);
        }
    }
}

struct Change {
    listener: event_listener::EventListener,
    clock: MonoClock,
    until: Option<MonoTime>,
}

impl Change {
    fn listen<T>(state: &mut State<T>, key: &PoolKey, until: Option<MonoTime>) -> Self {
        let listener = state
            .dial_capacity
            .entry(CapacityKey::from(key))
            .or_default()
            .listen();
        Self {
            listener,
            clock: state.clock,
            until,
        }
    }

    async fn wait<R: RuntimeCompletion>(self) {
        self.clock.assert_runtime::<R>();
        if let Some(until) = self.until {
            let timer = self.clock.sleep_until::<R>(until);
            let _ = race_deadline(self.listener, timer).await;
        } else {
            self.listener.await;
        }
    }
}

impl<B> DialCandidates<PooledConnection<B>> {
    fn failed(&self, id: PhysicalId, cause: Failure) {
        self.pool.failed(
            &self.key,
            FailureSource::Candidate(id),
            self.recovery,
            cause,
        );
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    fn charge_quic_failure(&self, id: PhysicalId, failure: HandshakeFailure) -> bool {
        // With a physical cap, each connection owns an exclusive UDP socket.
        // Otherwise one receive error can reach every dial on a shared socket.
        let charge = match failure {
            HandshakeFailure::Peer => true,
            HandshakeFailure::EndpointLost => self.pool.lock_state().limits.connections != 0,
            HandshakeFailure::Fatal => false,
        };
        if charge {
            self.failed(id, Failure::Transport);
        }
        charge
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) fn quic_setup_failed(&self, id: PhysicalId, error: &AioductError) {
        if self.member.is_some() {
            self.charge_quic_failure(id, handshake_failure(error));
        }
    }

    /// Only a managed TCP transport failure before the first claim can
    /// re-enter admission. A failed identity check always ends this request.
    pub(crate) fn tcp_setup_failed(&self, id: PhysicalId, error: &AioductError, handoff: MonoTime) {
        let Some(member) = self.member else {
            return;
        };
        let Some(cause) = setup_failure(error) else {
            return;
        };
        self.failed(id, cause);
        if cause == Failure::Transport {
            self.record_failed_setup(member, id, handoff);
        }
    }

    fn record_failed_setup(&self, member: PoolMember, id: PhysicalId, at: MonoTime) {
        if let Some(balance) = &self.balance {
            balance.lock().tried.setup_failed(member, at);
            let _ = self.failed_setup.set(id);
        }
    }

    pub(crate) fn take_prior_failure(&mut self) -> Option<Box<AioductError>> {
        self.prior_failure.take()
    }

    pub(crate) fn take_tried(&mut self) -> Option<TriedMembers> {
        self.balance
            .take()
            .map(|balance| balance.into_inner().tried)
    }

    /// A failed handshake owns its physical slot until both the driver
    /// tasks and native I/O are disposed. Never borrow another dial's receipt.
    pub(crate) async fn wait_for_failover<R: RuntimeCompletion>(
        &self,
        deadline: ConnectionDeadline,
    ) -> Result<bool, AioductError> {
        self.pool.assert_runtime::<R>();
        #[cfg(debug_assertions)]
        self.pool
            .clock_for_runtime::<R>()
            .assert_same_timeline(deadline.clock());
        let Some(&id) = self.failed_setup.get() else {
            return Ok(false);
        };
        let budget = deadline.acquisition_deadline();
        within_budget::<R, _>(budget, self.wait_for_release(id, Release::Disposed)).await
    }

    /// Wait until every candidate started through this `DialCandidates` has
    /// finished disposing its native I/O and driver tasks under a finite
    /// physical connection cap. Uses the acquisition deadline (not the pool
    /// wait timeout) so a zero wait timeout cannot abort cleanup before the
    /// next address tier attempts to acquire capacity.
    #[cfg(feature = "rustls")]
    pub(crate) async fn wait_for_disposal<R: RuntimeCompletion>(
        &self,
        deadline: ConnectionDeadline,
    ) -> Result<(), AioductError> {
        self.pool.assert_runtime::<R>();
        self.release_unstarted();
        let ids = std::mem::take(&mut *self.started.lock());
        if ids.is_empty() || self.pool.lock_state().limits.connections == 0 {
            return Ok(());
        }
        within_budget::<R, _>(deadline.acquisition_deadline(), async {
            for id in ids {
                let _ = self.wait_for_release(id, Release::Disposed).await;
            }
        })
        .await
    }

    /// Setup belongs to the selected generation. A stalled QUIC, TLS or h2c
    /// handshake must wake on withdrawal or stale expiry.
    pub(crate) async fn while_current<R: RuntimeCompletion, F: Future>(
        &self,
        id: PhysicalId,
        deadline: DispatchDeadline,
        setup: F,
    ) -> Option<F::Output> {
        self.pool.assert_runtime::<R>();
        let Some(member) = self.member else {
            return Some(setup.await);
        };
        self.while_member_current::<R, _>(member, id, None, deadline, setup)
            .await
    }

    async fn while_member_current<R: RuntimeCompletion, F: Future>(
        &self,
        member: PoolMember,
        id: PhysicalId,
        quic: Option<&TransportControl>,
        deadline: DispatchDeadline,
        setup: F,
    ) -> Option<F::Output> {
        // If both wake together, stop before polling a withdrawn transport.
        // Once setup reports an error, preserve it (including TLS failures).
        // A success is still subject to the atomic first claim in attach().
        let mut pending = PendingSetup {
            dials: self,
            id,
            quic,
            connect_deadline: deadline.connect_clock_and_end(),
        };
        let result = match select(pin!(self.withdrawn::<R>(member)), pin!(setup)).await {
            Either::Left(_) => None,
            Either::Right((result, _)) => Some(result),
        };
        pending.connect_deadline = None;
        result
    }
}

#[derive(PartialEq, Eq)]
enum Release {
    Capacity,
    Disposed,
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
        member: PoolMember,
        within: Option<&HashSet<PoolMember>>,
    ) -> io::Result<Admission<Acquired<T>>> {
        self.pool.assert_runtime::<R>();
        if self.member == Some(member) {
            if self.dial_protocol == DialProtocol::Http1Only {
                // An h2c redial has no initial reservation. Reserve a fresh
                // H1 slot for the same generation under the original deadline.
                return match self.reserve::<R>().await {
                    Ok(slot) => Ok(Admission::Ready(Acquired::Dial(slot))),
                    Err(err) if err.kind() == io::ErrorKind::AddrNotAvailable => {
                        Ok(Admission::Reroute)
                    }
                    Err(err) => Err(err),
                };
            }
            return Ok(self.first.lock().take().map_or(Admission::Reroute, |slot| {
                Admission::Ready(Acquired::Dial(slot))
            }));
        }
        let clock = self.pool.clock_for_runtime::<R>();
        let reuse = self.reuse;
        let capacity = CapacityKey::from(&self.key);
        loop {
            let mut effects = Effects::default();
            let result = {
                let mut state = self.pool.lock_state();
                if state.closed {
                    return Err(io::Error::other("connection pool is closed"));
                }
                let now = clock.now();
                let Ok(until) = state.members.claim_window(&self.key, member, now) else {
                    return Ok(self.skipped(&state, within, now));
                };
                if state.waiting.contains_key(&capacity) {
                    effects.insert_changed(capacity.clone());
                    state.schedule(now, &mut effects);
                }
                // At the QUIC cap, another ticket may have used the only
                // slot to publish a healthy sender on the first member.
                // Reuse it under the same generation and FIFO checks.
                let exclude = self.member.filter(|_| {
                    self.key.h3_endpoint.is_none() || state.has_physical_capacity(&capacity)
                });
                if let Some(sender) =
                    self.claim_warm(&mut state, &capacity, exclude, within, &mut effects)
                {
                    Ok(Admission::Ready(sender))
                } else {
                    let assignment = if reuse
                        && self.key.allows_multiplex()
                        && state.awaits_reuse(&self.key, Some(member))
                    {
                        // A balanced H3 ticket can use any member. Wait for
                        // capacity or cancellation without losing this backup.
                        if self.key.h3_endpoint.is_some() {
                            Err(AcquireRejection::Capacity)
                        } else {
                            Err(AcquireRejection::Http2Busy)
                        }
                    } else {
                        state.assign(&self.key, Some(member), now, &mut effects, reuse, None)
                    };
                    match assignment {
                        Ok(assignment) => {
                            let claimed =
                                self.claim_current(&mut state, member, assignment, &mut effects);
                            Ok(claimed.map_or_else(
                                || self.skipped(&state, within, clock.now()),
                                Admission::Ready,
                            ))
                        }
                        Err(AcquireRejection::Capacity) => {
                            Err(Change::listen(&mut state, &self.key, until))
                        }
                        Err(AcquireRejection::Http2Busy) => Ok(Admission::SkipMember),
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

    // Replacing every generation invalidates the original QUIC route even
    // when the refreshed view contains the very same socket addresses.
    fn route_available(
        &self,
        state: &State<T>,
        within: Option<&HashSet<PoolMember>>,
        now: MonoTime,
    ) -> bool {
        if self.recovery.is_some()
            && let Some(first) = self.member
            && within.is_none_or(|allowed| allowed.contains(&first))
            && state
                .members
                .setup_window(&self.key, first, now, self.recovery)
                .is_ok()
        {
            return true;
        }
        match within {
            Some(members) => members
                .iter()
                .any(|&member| state.members.claim_window(&self.key, member, now).is_ok()),
            None => state.members.first_eligible(&self.key, now).is_some(),
        }
    }

    fn skipped(
        &self,
        state: &State<T>,
        within: Option<&HashSet<PoolMember>>,
        now: MonoTime,
    ) -> Admission<Acquired<T>> {
        if self.route_available(state, within, now) {
            Admission::SkipMember
        } else {
            Admission::Reroute
        }
    }

    /// Membership changes and shortened cutoffs wake a dial even if its
    /// middleware or connector has not returned. Renewal can extend the timer.
    async fn withdrawn<R: RuntimeCompletion>(&self, member: PoolMember) {
        let clock = self.pool.clock_for_runtime::<R>();
        loop {
            let change = {
                let mut state = self.pool.lock_state();
                let Ok(until) =
                    state
                        .members
                        .setup_window(&self.key, member, clock.now(), self.recovery)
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
        self.wait_for_release(id, Release::Capacity).await;
    }

    async fn wait_for_release(&self, id: PhysicalId, until: Release) -> bool {
        loop {
            let listener = {
                let mut state = self.pool.lock_state();
                let Some(record) = state.physical.get(&id) else {
                    return true;
                };
                if state.closed || record.io == IoDisposal::Unconfirmed {
                    return false;
                }
                if until == Release::Capacity
                    && (state.has_physical_capacity(&record.capacity)
                        || (self.key.h3_endpoint.is_some()
                            && !state.members.can_redial(&self.key, state.now())))
                {
                    return true;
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
    pub(crate) fn member_withdrawn(&self) -> bool {
        self.member.is_some_and(|member| !self.current(member))
    }

    fn current(&self, member: PoolMember) -> bool {
        let state = self.pool.lock_state();
        !state.closed
            && state
                .members
                .setup_window(&self.key, member, state.now(), self.recovery)
                .is_ok()
    }

    fn withdrawn_outcome<S>(&self, within: Option<&HashSet<PoolMember>>) -> Attempt<S> {
        let state = self.pool.lock_state();
        if state.closed {
            Attempt::Fatal(io::Error::other("connection pool is closed").into())
        } else if self.route_available(&state, within, state.now()) {
            Attempt::SkipMember
        } else {
            Attempt::Reroute
        }
    }

    fn begin_failure<S>(
        &self,
        error: AcquireRejection,
        within: Option<&HashSet<PoolMember>>,
    ) -> Attempt<S> {
        match error {
            AcquireRejection::Withdrawn | AcquireRejection::Stale | AcquireRejection::Isolated => {
                self.withdrawn_outcome(within)
            }
            _ => Attempt::Fatal(io::Error::other("connection pool is closed").into()),
        }
    }

    fn record_outcome(&self, member: PoolMember, outcome: DialOutcome) {
        if let Some(balance) = &self.balance {
            balance.lock().tried.record(member, outcome);
        }
    }

    fn consume_redial(&self, member: PoolMember) {
        if let Some(balance) = &self.balance {
            balance.lock().tried.consume_redial(member);
        }
    }

    fn reuse_balance(&self) -> Option<MutexGuard<'_, Balance>> {
        self.balance
            .as_ref()
            .filter(|_| self.reuse)
            .map(Mutex::lock)
    }

    fn claim_current(
        &self,
        state: &mut State<T>,
        member: PoolMember,
        assignment: Assignment<T>,
        effects: &mut Effects<T>,
    ) -> Option<Acquired<T>> {
        let now = state.now();
        if state.members.claim_window(&self.key, member, now).is_err() {
            state.return_assignment(assignment, effects);
            state.schedule(now, effects);
            return None;
        }
        state
            .members
            .advance(&self.key, self.reuse_balance().as_deref(), Some(member));
        Some(state.claim(
            &Arc::downgrade(&self.pool.0),
            assignment,
            None,
            now,
            effects,
        ))
    }

    fn claim_warm(
        &self,
        state: &mut State<T>,
        capacity: &CapacityKey,
        exclude: Option<PoolMember>,
        within: Option<&HashSet<PoolMember>>,
        effects: &mut Effects<T>,
    ) -> Option<Acquired<T>> {
        if state.closed {
            return None;
        }
        let now = state.now();
        let member = state
            .select_member(
                &self.key,
                capacity,
                self.reuse_balance().as_deref()?,
                Candidates::Warm {
                    auto_h1: self.auto_h1.as_deref(),
                    exclude,
                    within,
                },
                None,
                now,
            )
            .ok()?;
        if self.key.allows_multiplex() && state.awaits_reuse(&self.key, Some(member)) {
            return None;
        }
        let assignment = state
            .try_cached_h1(self.auto_h1.as_deref(), Some(member), now, effects)
            .or_else(|| {
                state
                    .try_reuse(&self.key, Some(member), now, effects, None)
                    .ok()
            })?;
        self.claim_current(state, member, assignment, effects)
    }

    fn warm(
        &self,
        exclude: PoolMember,
        within: Option<&HashSet<PoolMember>>,
    ) -> Option<Acquired<T>> {
        if !self.reuse {
            return None;
        }
        let capacity = CapacityKey::from(&self.key);
        let mut effects = Effects::default();
        let result = {
            let mut state = self.pool.lock_state();
            if state.waiting.contains_key(&capacity) {
                effects.insert_changed(capacity.clone());
                let now = state.now();
                state.schedule(now, &mut effects);
            }
            self.claim_warm(&mut state, &capacity, Some(exclude), within, &mut effects)
        };
        effects.run();
        result
    }
}

/// A negotiation belongs to one candidate until it wins. Releasing it is
/// independent of the physical charge, which survives until actual disposal.
struct Running<'a, T, Report>
where
    Report: Fn(PoolMember, PhysicalId, io::ErrorKind),
{
    dials: &'a DialCandidates<T>,
    member: PoolMember,
    id: PhysicalId,
    negotiation: Option<PhysicalId>,
    tcp: Option<PendingTcp>,
    control: Option<&'a TransportControl>,
    connect_end: Option<MonoTime>,
    won: &'a OnceLock<MonoTime>,
    report: Report,
}

impl<T, Report: Fn(PoolMember, PhysicalId, io::ErrorKind)> Drop for Running<'_, T, Report> {
    fn drop(&mut self) {
        // A refusal can be waiting at the supervisor or in middleware
        // when another address wins. Charge it once even if unpolled.
        if let Some(control) = self.control {
            // Revoke an unused ticket before checking whether its supervisor
            // entered the connector. Its first poll may still be running.
            control.close();
        }
        let failure = self.control.and_then(|control| control.tcp_failure(None));
        let stalled = self.tcp.as_ref().is_some_and(|tcp| match self.won.get() {
            Some(at) => tcp.stalled_at(*at),
            None => self
                .connect_end
                .is_some_and(|end| tcp.pending_at(end) && self.dials.pool.now() >= end),
        });
        if let Some(control) = self.control {
            if let Some(kind) = failure {
                self.dials.record_outcome(self.member, DialOutcome::Failed);
                // The supervisor has only published the socket kind. A
                // polled error below retains the complete original source.
                let error = AioductError::Io(kind.into()).with_remote_addr(self.member.address);
                let _ = self.dials.prior_failure.set(Box::new(error));
            } else if control.was_invoked() {
                if self.won.get().is_some() {
                    self.dials
                        .record_outcome(self.member, DialOutcome::Cancelled);
                } else {
                    // Another candidate can trigger a reroute before this
                    // dial gets to observe its own withdrawal.
                    self.dials.consume_redial(self.member);
                }
            }
        }
        if let Some(kind) = failure.or(stalled.then_some(io::ErrorKind::TimedOut))
            && self.dials.current(self.member)
        {
            (self.report)(self.member, self.id, kind);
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

#[derive(Clone, Copy)]
struct TcpRaceParams<'local, 'call> {
    clock: MonoClock,
    first: PoolMember,
    fallback: bool,
    track: bool,
    negotiate: bool,
    connect_end: Option<MonoTime>,
    won: &'local OnceLock<MonoTime>,
    observer: Option<&'call dyn ConnectAttemptObserver>,
}

struct PreparedTcpRace {
    clock: MonoClock,
    budget: DispatchDeadline,
    first: PoolMember,
    order: Vec<PoolMember>,
    fallback: bool,
    track: bool,
    negotiate: bool,
    connect_end: Option<MonoTime>,
}

impl PreparedTcpRace {
    fn params<'local, 'call>(
        &self,
        won: &'local OnceLock<MonoTime>,
        observer: Option<&'call dyn ConnectAttemptObserver>,
    ) -> TcpRaceParams<'local, 'call> {
        TcpRaceParams {
            clock: self.clock,
            first: self.first,
            fallback: self.fallback,
            track: self.track,
            negotiate: self.negotiate,
            connect_end: self.connect_end,
            won,
            observer,
        }
    }
}

fn claim_or_start_tcp_candidate<B, S>(
    resource: Acquired<PooledConnection<B>>,
    clock: MonoClock,
    won: &OnceLock<MonoTime>,
) -> ControlFlow<Winner<PooledConnection<B>, S>, super::super::Reservation<PooledConnection<B>>> {
    let Acquired::Dial(reservation) = resource else {
        let _ = won.set(clock.now());
        return ControlFlow::Break(Winner::Warm(resource));
    };
    ControlFlow::Continue(reservation)
}

async fn tcp_allow_parallel(fallback: bool) {
    if fallback {
        // TCP owns its SYN timer and warm handoff in connect_or_reuse.
        pending::<()>().await;
    }
}

type SendConnectFuture<'a, S> = Pin<Box<dyn Future<Output = io::Result<S>> + Send + 'a>>;
type LocalConnectFuture<'a, S> = Pin<Box<dyn Future<Output = io::Result<S>> + 'a>>;
type TcpRaceWinner<B, S> = (Winner<PooledConnection<B>, S>, PoolMember, usize);

impl<B> DialCandidates<PooledConnection<B>> {
    /// Limit the fallback clock to the actual TCP connect. If the warm sender
    /// has lost credit, keep waiting for the only viable socket.
    async fn connect_or_reuse<R: RuntimeCompletion, S>(
        &self,
        member: PoolMember,
        fallback: Option<(futures_channel::oneshot::Receiver<MonoTime>, &PendingTcp)>,
        connect: impl Future<Output = S>,
    ) -> ControlFlow<Acquired<PooledConnection<B>>, S> {
        self.pool.assert_runtime::<R>();
        let mut connect = pin!(connect);
        if let Some((started, tcp)) = fallback {
            let clock = self.pool.clock_for_runtime::<R>();
            let delay = async {
                if let Ok(at) = started.await {
                    let deadline = at.saturating_add(HAPPY_EYEBALLS_DELAY);
                    clock.sleep_until::<R>(deadline).await;
                }
            };
            match race_deadline(connect.as_mut(), delay).await {
                Some(result) => return ControlFlow::Continue(result),
                None => {
                    if tcp.stalled_at(clock.now())
                        && let Some(sender) = self.warm(member, None)
                    {
                        return ControlFlow::Break(sender);
                    }
                }
            }
        }
        ControlFlow::Continue(connect.await)
    }

    #[allow(clippy::too_many_arguments)]
    async fn dial_one_candidate<R, S, ConnectFut>(
        &self,
        reservation: super::super::Reservation<PooledConnection<B>>,
        member: PoolMember,
        index: usize,
        mut started: AttemptStart,
        params: TcpRaceParams<'_, '_>,
        spawn: impl Fn(DialObservation<PooledConnection<B>>) + Copy,
        connect: impl Fn(SocketAddr, DialTicket) -> ConnectFut + Copy,
        #[cfg(test)] report_cb: impl Fn(SocketAddr, u64, io::ErrorKind) + Copy,
    ) -> Attempt<Winner<PooledConnection<B>, S>>
    where
        R: RuntimeCompletion,
        ConnectFut: Future<Output = io::Result<S>>,
    {
        let TcpRaceParams {
            clock,
            first,
            fallback,
            track,
            negotiate,
            connect_end,
            won,
            observer,
        } = params;
        let dials = self;
        let report = move |_member: PoolMember, id, _kind| {
            dials.failed(id, Failure::Transport);
            #[cfg(test)]
            report_cb(_member.address, _member.generation, _kind);
        };
        let solo = fallback && member == first;
        let fallback_start = solo.then(|| started.fallback_clock()).flatten();
        let id = reservation.id;
        let (candidate, ticket, observe) = match reservation.begin() {
            Ok(parts) => parts,
            Err(error) => return dials.begin_failure(error, None),
        };
        let control = ticket.control().clone();
        let mut running = Running {
            dials,
            member,
            id,
            negotiation: negotiate.then_some(id),
            tcp: track.then(|| started.track_tcp()).flatten(),
            control: Some(&control),
            connect_end,
            won,
            report,
        };
        spawn(observe);
        if !dials.current(member) {
            drop(ticket);
            drop(candidate);
            dials.release_withdrawn(id).await;
            return dials.withdrawn_outcome(None);
        }
        let addr = member.address;
        let tcp = happy_eyeballs::observed(
            observer,
            TransportKind::Tcp,
            addr,
            Some(member.generation),
            index,
            async {
                connect(addr, ticket.with_start(started))
                    .await
                    .map_err(AioductError::from)
            },
        );
        let attempt =
            dials.connect_or_reuse::<R, _>(member, fallback_start.zip(running.tcp.as_ref()), tcp);
        // A warm sender has already been claimed under the scheduler
        // lock. A later withdrawal of the cold member is irrelevant.
        let result = race_deadline(attempt, dials.withdrawn::<R>(member))
            .await
            .filter(|result| result.is_break() || dials.current(member));
        running.connect_end = None;
        running.control = None;
        if result.is_none() {
            control.close();
        }
        if matches!(result, Some(ControlFlow::Continue(Ok(_))))
            || (result.is_none() && control.was_invoked())
        {
            dials.consume_redial(member);
        }
        let winner = match result {
            Some(ControlFlow::Break(sender)) => {
                if dials.current(member) {
                    running.tcp = None;
                    (running.report)(member, id, io::ErrorKind::TimedOut);
                }
                Winner::Warm(sender)
            }
            None => {
                drop(candidate);
                dials.release_withdrawn(id).await;
                return dials.withdrawn_outcome(None);
            }
            Some(ControlFlow::Continue(Ok(stream))) => {
                Winner::Fresh(stream, candidate, running.negotiation.take())
            }
            Some(ControlFlow::Continue(Err(error))) => {
                let (retryable, direct_kind) = match error {
                    AioductError::Io(ref source) => {
                        let retryable = is_retryable_endpoint_io_kind(source.kind());
                        (retryable, retryable.then_some(source.kind()))
                    }
                    _ => (false, None),
                };
                running.tcp = None;
                // The outer error governs fallback. A layer can
                // wrap a real refusal or reject before invocation.
                let failure = control.tcp_failure(direct_kind);
                if let Some(kind) = failure {
                    (running.report)(member, id, kind);
                }
                if !retryable {
                    return Attempt::Fatal(error.with_remote_addr(addr));
                }
                // H1 followers and h2c downgrades are pinned to
                // one generation. A real refusal releases that pin.
                if dials.dial_protocol == DialProtocol::Http1Only {
                    dials.record_failed_setup(member, id, clock.now());
                    return Attempt::RetryableFailure(error.with_remote_addr(addr));
                }
                dials.record_outcome(member, DialOutcome::Failed);
                if let Some(sender) = dials.warm(member, None) {
                    Winner::Warm(sender)
                } else {
                    return Attempt::RetryableFailure(error.with_remote_addr(addr));
                }
            }
        };
        if track && !solo {
            let _ = won.set(clock.now());
        }
        Attempt::Connected(winner)
    }

    async fn prepare_tcp_race<R: RuntimeCompletion>(
        &mut self,
        active: &mut ActiveReservation<B>,
        deadline: ConnectionDeadline,
    ) -> Result<Option<PreparedTcpRace>, AioductError> {
        self.pool.assert_runtime::<R>();
        #[cfg(debug_assertions)]
        self.pool
            .clock_for_runtime::<R>()
            .assert_same_timeline(deadline.clock());
        let Some(first) = self.member else {
            return Ok(None);
        };
        let clock = self.pool.clock_for_runtime::<R>();
        let budget = deadline.acquisition_deadline();
        //= references/rfc/rfc8305.txt#section-5
        //# More specifically, a
        //# subsequent connection MUST NOT be started within 10 milliseconds of
        //# the previous attempt.
        // RFC 8305 §5 still applies across re-admission. The previous TCP
        // handoff bounds the last start, including cancelled race losers.
        // A returned sender needs no connection attempt delay.
        if let Some(handoff) = self
            .balance
            .as_mut()
            .and_then(|b| b.get_mut().tried.last_handoff())
        {
            let delay_end = handoff.saturating_add(happy_eyeballs::MIN_ATTEMPT_DELAY);
            if clock.now() < delay_end {
                within_budget::<R, _>(budget, clock.sleep_until::<R>(delay_end)).await?;
            }
        }
        let (order, fallback) = if self.dial_protocol == DialProtocol::Http1Only {
            (vec![first], false)
        } else {
            let candidates = Candidates::for_request(self.reuse, self.auto_h1.as_deref());
            let balance = self.balance.as_mut().map(Mutex::get_mut);
            self.pool.lock_state().dial_order(
                &self.key,
                first,
                candidates,
                balance.as_deref(),
                |_| true,
            )
        };
        let connect_end = budget.connect_end();
        let track = fallback || order.len() > 1 || connect_end.is_some();
        // An H1 redial leaves the original h2c negotiation on the active
        // request until establishment succeeds or the request drops.
        let negotiate =
            self.dial_protocol != DialProtocol::Http1Only && active.negotiation.take().is_some();
        Ok(Some(PreparedTcpRace {
            clock,
            budget,
            first,
            order,
            fallback,
            track,
            negotiate,
            connect_end,
        }))
    }

    fn finalize_tcp_race<S>(
        &mut self,
        active: &mut ActiveReservation<B>,
        result: Result<Option<TcpRaceWinner<B, S>>, AioductError>,
        failure: Option<AioductError>,
        observer: Option<&dyn ConnectAttemptObserver>,
    ) -> Result<BalancedDial<B, S>, AioductError> {
        // An already expired deadline can prevent the first poll altogether.
        self.first.get_mut().take();
        let result = result?;
        if let Some(error) = failure {
            self.prior_failure = OnceLock::from(Box::new(error));
        }
        Ok(self.finish_race(active, result, observer, TransportKind::Tcp))
    }

    async fn race_erased_local<'cb, 'fut: 'cb, R: RuntimeCompletion, S: 'fut>(
        &mut self,
        active: &mut ActiveReservation<B>,
        deadline: ConnectionDeadline,
        observer: Option<&dyn ConnectAttemptObserver>,
        spawn: &'cb dyn Fn(DialObservation<PooledConnection<B>>),
        connect: &'cb dyn Fn(SocketAddr, DialTicket) -> LocalConnectFuture<'fut, S>,
        #[cfg(test)] report: &'cb dyn Fn(SocketAddr, u64, io::ErrorKind),
    ) -> Result<BalancedDial<B, S>, AioductError>
    where
        B: 'fut,
    {
        let Some(prepared) = self.prepare_tcp_race::<R>(active, deadline).await? else {
            return Ok(BalancedDial::Reroute);
        };
        let won = OnceLock::new();
        let mut failure = None;
        let result = {
            let params = prepared.params(&won, observer);
            let dials = &*self;
            let race = happy_eyeballs::race_candidates::<R, _, _, _, _, _>(
                prepared.clock,
                &prepared.order,
                &mut failure,
                tcp_allow_parallel(prepared.fallback),
                move |member| dials.admit::<R>(member, None),
                move |resource, member, index, started| match claim_or_start_tcp_candidate(
                    resource,
                    prepared.clock,
                    params.won,
                ) {
                    ControlFlow::Break(warm) => ControlFlow::Break(warm),
                    ControlFlow::Continue(reservation) => {
                        ControlFlow::Continue(dials.dial_one_candidate::<R, S, _>(
                            reservation,
                            member,
                            index,
                            started,
                            params,
                            spawn,
                            connect,
                            #[cfg(test)]
                            report,
                        ))
                    }
                },
            );
            within_budget::<R, _>(prepared.budget, pin!(race))
                .await
                .and_then(|inner| inner)
        };
        self.finalize_tcp_race(active, result, failure, observer)
    }

    async fn race_erased_send<'cb, 'fut: 'cb, R: RuntimePoll, S: Send + 'static>(
        &mut self,
        active: &mut ActiveReservation<B>,
        deadline: ConnectionDeadline,
        observer: Option<&dyn ConnectAttemptObserver>,
        spawn: &'cb (dyn Fn(DialObservation<PooledConnection<B>>) + Send + Sync),
        connect: &'cb (dyn Fn(SocketAddr, DialTicket) -> SendConnectFuture<'fut, S> + Send + Sync),
        #[cfg(test)] report: &'cb (dyn Fn(SocketAddr, u64, io::ErrorKind) + Send + Sync),
    ) -> Result<BalancedDial<B, S>, AioductError>
    where
        B: Send + 'static,
    {
        let Some(prepared) = self.prepare_tcp_race::<R>(active, deadline).await? else {
            return Ok(BalancedDial::Reroute);
        };
        let won = OnceLock::new();
        let mut failure = None;
        let result = {
            let params = prepared.params(&won, observer);
            let dials = &*self;
            let race = happy_eyeballs::race_candidates_send::<R, _, _, _, _, _>(
                prepared.clock,
                &prepared.order,
                &mut failure,
                tcp_allow_parallel(prepared.fallback),
                move |member| dials.admit::<R>(member, None),
                move |resource, member, index, started| match claim_or_start_tcp_candidate(
                    resource,
                    prepared.clock,
                    params.won,
                ) {
                    ControlFlow::Break(warm) => ControlFlow::Break(warm),
                    ControlFlow::Continue(reservation) => {
                        ControlFlow::Continue(dials.dial_one_candidate::<R, S, _>(
                            reservation,
                            member,
                            index,
                            started,
                            params,
                            spawn,
                            connect,
                            #[cfg(test)]
                            report,
                        ))
                    }
                },
            );
            within_budget::<R, _>(prepared.budget, pin!(race))
                .await
                .and_then(|inner| inner)
        };
        self.finalize_tcp_race(active, result, failure, observer)
    }

    /// Finish at TCP handoff. TLS and protocol negotiation continue under
    /// the caller's original connection deadline and the winner's generation.
    pub(crate) async fn race<
        'a,
        R: RuntimeCompletion,
        S: 'a,
        Dial: Future<Output = io::Result<S>> + 'a,
    >(
        &mut self,
        active: &mut ActiveReservation<B>,
        deadline: ConnectionDeadline,
        observer: Option<&dyn ConnectAttemptObserver>,
        spawn: impl Fn(DialObservation<PooledConnection<B>>),
        connect: impl Fn(SocketAddr, DialTicket) -> Dial + 'a,
        #[cfg(test)] report: impl Fn(SocketAddr, u64, io::ErrorKind),
    ) -> Result<BalancedDial<B, S>, AioductError>
    where
        B: 'a,
    {
        let connect_erased = move |addr: SocketAddr, ticket: DialTicket| {
            Box::pin(connect(addr, ticket)) as LocalConnectFuture<'a, S>
        };
        self.race_erased_local::<R, S>(
            active,
            deadline,
            observer,
            &spawn,
            &connect_erased,
            #[cfg(test)]
            &report,
        )
        .await
    }

    /// Fuzz facade forwarding to [`Self::race`] without requiring `#[cfg(test)]`
    /// inside out-of-crate fuzz shims.
    #[cfg(feature = "__fuzz")]
    pub(crate) async fn race_for_fuzz<
        'a,
        R: RuntimeCompletion,
        S: 'a,
        Dial: Future<Output = io::Result<S>> + 'a,
    >(
        &mut self,
        active: &mut ActiveReservation<B>,
        deadline: ConnectionDeadline,
        observer: Option<&dyn ConnectAttemptObserver>,
        spawn: impl Fn(DialObservation<PooledConnection<B>>),
        connect: impl Fn(SocketAddr, DialTicket) -> Dial + 'a,
    ) -> Result<BalancedDial<B, S>, AioductError>
    where
        B: 'a,
    {
        self.race::<R, S, Dial>(
            active,
            deadline,
            observer,
            spawn,
            connect,
            #[cfg(test)]
            |_, _, _| {},
        )
        .await
    }

    /// [`crate::mode::SendMode`] variant of [`Self::race`] keeping the returned future `Send`.
    pub(crate) async fn race_send<
        'a,
        R: RuntimePoll,
        S: Send + 'static,
        Dial: Future<Output = io::Result<S>> + Send + 'a,
    >(
        &mut self,
        active: &mut ActiveReservation<B>,
        deadline: ConnectionDeadline,
        observer: Option<&dyn ConnectAttemptObserver>,
        spawn: impl Fn(DialObservation<PooledConnection<B>>) + Send + Sync,
        connect: impl Fn(SocketAddr, DialTicket) -> Dial + Send + Sync + 'a,
        #[cfg(test)] report: impl Fn(SocketAddr, u64, io::ErrorKind) + Send + Sync,
    ) -> Result<BalancedDial<B, S>, AioductError>
    where
        B: Send + 'static,
    {
        let connect_erased = move |addr: SocketAddr, ticket: DialTicket| {
            Box::pin(connect(addr, ticket)) as SendConnectFuture<'a, S>
        };
        self.race_erased_send::<R, S>(
            active,
            deadline,
            observer,
            &spawn,
            &connect_erased,
            #[cfg(test)]
            &report,
        )
        .await
    }

    fn finish_race<S>(
        &mut self,
        active: &mut ActiveReservation<B>,
        result: Option<(Winner<PooledConnection<B>, S>, PoolMember, usize)>,
        observer: Option<&dyn ConnectAttemptObserver>,
        kind: TransportKind,
    ) -> BalancedDial<B, S> {
        match result {
            Some((Winner::Fresh(stream, candidate, negotiation), member, index)) => {
                self.member = Some(member);
                if let Some(id) = negotiation {
                    active.negotiation = Some((self.key.clone(), id, Some(member)));
                }
                happy_eyeballs::selected(
                    observer,
                    kind,
                    member.address,
                    Some(member.generation),
                    index,
                );
                BalancedDial::Connected(stream, candidate, member.address)
            }
            Some((Winner::Warm(acquired), _, _)) => {
                BalancedDial::Reuse(Box::new(active.adopt_sender(acquired)))
            }
            None => BalancedDial::Reroute,
        }
    }
}
