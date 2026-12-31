//! Managed QUIC uses the native scheduler's generation and disposal rules.
//! The transport owns handshake error classification and socket lifetimes.

use std::borrow::Cow;
use std::collections::HashSet;
use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::pin::{Pin, pin};
use std::task::Poll;

use super::Failure;
use super::{
    Acquired, ActiveReservation, BalancedDial, Candidates, CapacityKey, Change, DialCandidates,
    DialOutcome, PoolMember, PooledConnection, Winner,
};
use crate::AioductError;
use crate::client::DispatchDeadline;
use crate::endpoint_discovery::membership::canonical_address;
use crate::h3_transport::{
    HandshakeFailure, handshake_failure, identity_failure, is_local_candidate_retryable,
};
use crate::happy_eyeballs::{self, Attempt};
use crate::observer::{ConnectAttemptObserver, TransportKind};
use crate::runtime::transport::DialTicket;
use crate::runtime::{RuntimeCompletion, RuntimeLocal, RuntimePoll};

type QuicDialFuture<'a, S> = Pin<Box<dyn Future<Output = Result<S, AioductError>> + Send + 'a>>;
#[allow(dead_code)] // Consumed by LocalMode HTTP/3 candidate racing.
type LocalQuicDialFuture<'a, S> = Pin<Box<dyn Future<Output = Result<S, AioductError>> + 'a>>;

impl<B: 'static> DialCandidates<PooledConnection<B>> {
    /// Keep the first handshake alive while a warm fallback is available.
    /// Withdrawal, expiry or losing the last stream credit lets cold backups
    /// join the race without imposing a TCP SYN timeout on QUIC.
    async fn wait_for_warm_loss<R: RuntimeCompletion>(&self, within: &HashSet<PoolMember>) {
        let clock = self.pool.clock_for_runtime::<R>();
        let capacity = CapacityKey::from(&self.key);
        let warm = Candidates::Warm {
            auto_h1: None,
            exclude: self.member,
            within: Some(within),
        };
        loop {
            let change = {
                let mut state = self.pool.lock_state();
                let now = clock.now();
                if state.closed {
                    return;
                }
                let Some(balance) = self.reuse_balance() else {
                    return;
                };
                let Ok(member) =
                    state.select_member(&self.key, &capacity, &balance, warm, None, now)
                else {
                    return;
                };
                let Ok(until) = state.members.claim_window(&self.key, member, now) else {
                    return;
                };
                Change::listen(&mut state, &self.key, until)
            };
            change.wait::<R>().await;
        }
    }

    fn prepare_quic_order<'a>(
        &mut self,
        first: &'a PoolMember,
        addrs: &[SocketAddr],
    ) -> Option<(Cow<'a, [PoolMember]>, HashSet<PoolMember>, bool)> {
        // Admission, withdrawal and warm handoffs use one generation snapshot,
        // including the local UDP family restriction. A lone preferred address
        // has no alternative and its withdrawal always reroutes.
        let mut eligible = HashSet::new();
        if let [addr] = addrs
            && canonical_address(*addr) == first.address
        {
            return Some((Cow::Borrowed(std::slice::from_ref(first)), eligible, false));
        }
        let allowed: HashSet<_> = addrs.iter().copied().map(canonical_address).collect();
        let reuse = self.reuse;
        eligible.reserve(allowed.len());
        let (mut order, warm) = self.pool.lock_state().dial_order(
            &self.key,
            *first,
            Candidates::for_request(reuse, None),
            self.balance.as_mut().map(|balance| &*balance.get_mut()),
            |member| {
                if !allowed.contains(&member.address) {
                    return false;
                }
                eligible.insert(member);
                true
            },
        );
        if !allowed.contains(&first.address) {
            // An unavailable local socket family must not hold the only slot.
            self.first.get_mut().take();
            order.remove(0);
            if order.is_empty() {
                return None;
            }
        } else {
            eligible.insert(*first);
        }
        Some((Cow::Owned(order), eligible, warm))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "shared managed QUIC attempt driver across SendMode and LocalMode"
    )]
    async fn run_quic_member_attempt<R, S, Dial>(
        &self,
        reservation: super::super::super::Reservation<PooledConnection<B>>,
        member: PoolMember,
        index: usize,
        started: happy_eyeballs::AttemptStart,
        eligible: &HashSet<PoolMember>,
        is_current: impl Fn() -> bool,
        observer: Option<&dyn ConnectAttemptObserver>,
        connect: impl FnOnce(DialTicket, SocketAddr) -> Dial,
        spawn_observe: fn(super::super::super::DialObservation<PooledConnection<B>>),
        deadline: DispatchDeadline,
    ) -> Attempt<Winner<PooledConnection<B>, S>>
    where
        R: RuntimeCompletion,
        Dial: Future<Output = Result<S, AioductError>>,
    {
        let within = Some(eligible);
        let (candidate, ticket, observe) = match reservation.begin() {
            Ok(parts) => parts,
            Err(error) => return self.begin_failure(error, within),
        };
        spawn_observe(observe);
        let id = candidate.physical_id();
        let control = ticket.control().clone();
        control.expect_local_setup();
        let addr = member.address;
        let attempt = happy_eyeballs::observed(
            observer,
            TransportKind::Quic,
            addr,
            Some(member.generation),
            index,
            async move { started.observe(connect(ticket, addr)).await },
        );
        // The observer may have invalidated the route or just
        // this generation. Neither should start a new socket.
        if !is_current() {
            return Attempt::Reroute;
        }
        let Some(result) = self
            .while_member_current::<R, _>(member, id, Some(&control), deadline, pin!(attempt))
            .await
        else {
            return self.withdrawn_outcome(within);
        };
        let result = result.map_err(|error| (handshake_failure(&error), error));
        match result {
            // Local address-family / remote-address unavailability retries
            // remaining candidates without charging peer isolation
            // (`charge_quic_failure` ignores `HandshakeFailure::Fatal`).
            Err((HandshakeFailure::Fatal, error)) if !is_local_candidate_retryable(&error) => {
                if identity_failure(&error) {
                    self.failed(id, Failure::Identity);
                }
                Attempt::Fatal(error.with_remote_addr(addr))
            }
            _ if !is_current() => Attempt::Reroute,
            _ if !self.current(member) => self.withdrawn_outcome(within),
            Ok(connection) => Attempt::Connected(Winner::Fresh(connection, candidate, None)),
            Err((failure, error)) => {
                if !control.in_local_setup()
                    && self.charge_quic_failure(id, failure)
                    && !eligible.is_empty()
                    && let Some(mut balance) = self.reuse_balance()
                    && balance.recovery_peers.recovering_quic()
                {
                    // During replay, newly returned credit cannot undo a
                    // failed handshake. Ordinary acquisitions can still
                    // take a concurrent sender at the physical cap.
                    balance.tried.record(member, DialOutcome::Failed);
                }
                if !eligible.is_empty()
                    && let Some(sender) = self.warm(member, within)
                {
                    return Attempt::Connected(Winner::Warm(sender));
                }
                Attempt::RetryableFailure(error.with_remote_addr(addr))
            }
        }
    }

    /// Thread-local (`LocalMode`) counterpart to [`Self::race_quic`] preserving
    /// the chosen generation through QUIC and H3 setup without `+ Send` bounds.
    #[allow(dead_code)] // Consumed by LocalMode HTTP/3 candidate racing and tests.
    pub(crate) async fn race_quic_local<
        'a,
        R: RuntimeLocal,
        S: 'static,
        Dial: Future<Output = Result<S, AioductError>> + 'a,
    >(
        &mut self,
        active: &mut ActiveReservation<B>,
        addrs: &[SocketAddr],
        is_current: impl Fn() -> bool,
        observer: Option<&dyn ConnectAttemptObserver>,
        connect: impl Fn(DialTicket, SocketAddr) -> Dial + 'a,
        deadline: DispatchDeadline,
    ) -> Result<BalancedDial<B, S>, AioductError> {
        let connect_erased = move |ticket: DialTicket, addr: SocketAddr| {
            Box::pin(connect(ticket, addr)) as LocalQuicDialFuture<'a, S>
        };
        self.race_quic_local_erased::<R, S>(
            active,
            addrs,
            &is_current,
            observer,
            &connect_erased,
            deadline,
        )
        .await
    }

    #[allow(dead_code)] // Consumed by LocalMode HTTP/3 candidate racing and tests.
    async fn race_quic_local_erased<'cb, 'fut: 'cb, R: RuntimeLocal, S: 'static>(
        &mut self,
        active: &mut ActiveReservation<B>,
        addrs: &[SocketAddr],
        is_current: &'cb dyn Fn() -> bool,
        observer: Option<&dyn ConnectAttemptObserver>,
        connect: &'cb dyn Fn(DialTicket, SocketAddr) -> LocalQuicDialFuture<'fut, S>,
        deadline: DispatchDeadline,
    ) -> Result<BalancedDial<B, S>, AioductError> {
        self.pool.assert_runtime::<R>();
        let Some(first) = self.member else {
            return Ok(BalancedDial::Reroute);
        };
        let clock = self.pool.clock_for_runtime::<R>();
        let Some((order, eligible, warm)) = self.prepare_quic_order(&first, addrs) else {
            return Ok(BalancedDial::Reroute);
        };

        let dials = &*self;
        let eligible = &eligible;
        let within = Some(eligible);
        let mut first_id = None;
        let mut backups = Vec::new();
        let outcome = {
            let mut failure = None;
            let race = happy_eyeballs::race_candidates::<R, _, _, _, _, _>(
                clock,
                &order,
                &mut failure,
                async {
                    if warm {
                        dials.wait_for_warm_loss::<R>(eligible).await;
                    }
                },
                |member| dials.admit::<R>(member, within),
                |resource, member: PoolMember, index, started| {
                    let Acquired::Dial(reservation) = resource else {
                        return ControlFlow::Break(Winner::Warm(resource));
                    };
                    if first_id.is_none() {
                        first_id = Some(reservation.id);
                    } else {
                        backups.push(reservation.id);
                    }
                    ControlFlow::Continue(dials.run_quic_member_attempt::<R, S, _>(
                        reservation,
                        member,
                        index,
                        started,
                        eligible,
                        is_current,
                        observer,
                        connect,
                        |observe| R::spawn_local(observe.run()),
                        deadline,
                    ))
                },
            );
            let mut race = pin!(race);
            poll_fn(|cx| {
                if is_current() {
                    race.as_mut().poll(cx)
                } else {
                    Poll::Ready(Ok(None))
                }
            })
            .await?
        };
        if outcome.is_none() && is_current() {
            for id in first_id.into_iter().chain(backups) {
                self.release_withdrawn(id).await;
            }
        }
        Ok(self.finish_race(active, outcome, observer, TransportKind::Quic))
    }
}

impl<B: Send + 'static> DialCandidates<PooledConnection<B>> {
    /// Preserve the chosen generation through QUIC and the subsequent H3
    /// setup. A later re-addition of the same IP cannot win this race.
    pub(crate) async fn race_quic<
        'a,
        R: RuntimePoll,
        S: Send + 'static,
        Dial: Future<Output = Result<S, AioductError>> + Send + 'a,
    >(
        &mut self,
        active: &mut ActiveReservation<B>,
        addrs: &[SocketAddr],
        is_current: impl Fn() -> bool + Send + Sync,
        observer: Option<&dyn ConnectAttemptObserver>,
        connect: impl Fn(DialTicket, SocketAddr) -> Dial + Send + Sync + 'a,
        deadline: DispatchDeadline,
    ) -> Result<BalancedDial<B, S>, AioductError> {
        let connect_erased = move |ticket: DialTicket, addr: SocketAddr| {
            Box::pin(connect(ticket, addr)) as QuicDialFuture<'a, S>
        };
        self.race_quic_erased::<R, S>(
            active,
            addrs,
            &is_current,
            observer,
            &connect_erased,
            deadline,
        )
        .await
    }

    async fn race_quic_erased<'cb, 'fut: 'cb, R: RuntimePoll, S: Send + 'static>(
        &mut self,
        active: &mut ActiveReservation<B>,
        addrs: &[SocketAddr],
        is_current: &'cb (dyn Fn() -> bool + Send + Sync),
        observer: Option<&dyn ConnectAttemptObserver>,
        connect: &'cb (dyn Fn(DialTicket, SocketAddr) -> QuicDialFuture<'fut, S> + Send + Sync),
        deadline: DispatchDeadline,
    ) -> Result<BalancedDial<B, S>, AioductError> {
        self.pool.assert_runtime::<R>();
        let Some(first) = self.member else {
            return Ok(BalancedDial::Reroute);
        };
        let clock = self.pool.clock_for_runtime::<R>();
        let Some((order, eligible, warm)) = self.prepare_quic_order(&first, addrs) else {
            return Ok(BalancedDial::Reroute);
        };

        let dials = &*self;
        let eligible = &eligible;
        let within = Some(eligible);
        // Keep the single-address path allocation-free. The race can drop
        // several attempts at once when the entire DNS generation changes.
        let mut first_id = None;
        let mut backups = Vec::new();
        let outcome = {
            let mut failure = None;
            let race = happy_eyeballs::race_candidates_send::<R, _, _, _, _, _>(
                clock,
                &order,
                &mut failure,
                async {
                    if warm {
                        dials.wait_for_warm_loss::<R>(eligible).await;
                    }
                },
                |member| dials.admit::<R>(member, within),
                |resource, member: PoolMember, index, started| {
                    let Acquired::Dial(reservation) = resource else {
                        return ControlFlow::Break(Winner::Warm(resource));
                    };
                    if first_id.is_none() {
                        first_id = Some(reservation.id);
                    } else {
                        backups.push(reservation.id);
                    }
                    ControlFlow::Continue(dials.run_quic_member_attempt::<R, S, _>(
                        reservation,
                        member,
                        index,
                        started,
                        eligible,
                        is_current,
                        observer,
                        connect,
                        |observe| R::spawn_send(observe.run()),
                        deadline,
                    ))
                },
            );
            let mut race = pin!(race);
            // Route invalidation also covers waits for a physical slot.
            poll_fn(|cx| {
                if is_current() {
                    race.as_mut().poll(cx)
                } else {
                    Poll::Ready(Ok(None))
                }
            })
            .await?
        };
        // A withdrawn candidate may still own the only physical slot.
        // Release the race futures first, then wait only for our own teardown.
        // Losing an advertisement instead switches to a separate TCP key.
        if outcome.is_none() && is_current() {
            for id in first_id.into_iter().chain(backups) {
                self.release_withdrawn(id).await;
            }
        }
        Ok(self.finish_race(active, outcome, observer, TransportKind::Quic))
    }
}
