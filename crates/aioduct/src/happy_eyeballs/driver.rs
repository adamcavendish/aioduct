//! Thin multi-runtime async driver over [`HappyEyeballsMachine`].
//!
//! Bridges runtime monotonic clocks ([`MonoClock`], [`SleepUntilMono`]),
//! supervised transport start receipts ([`AttemptStart`], [`PendingTcp`]),
//! lazy `allow_parallel` gating, capacity admission, and connect-attempt
//! observability onto the pure synchronous state machine.

#![forbid(unsafe_code)]

use std::future::{Future, poll_fn, ready};
use std::io;
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::pin::{Pin, pin};
use std::sync::{Arc, OnceLock};
use std::task::Poll;

use futures_channel::oneshot;

use super::machine::{
    AdmissionOutcome, AttemptOutcome, HAPPY_EYEBALLS_DELAY, HappyEyeballsAction,
    HappyEyeballsEvent, HappyEyeballsMachine, RaceOutcome,
};
use crate::core::time::MonoTime;
use crate::error::AioductError;
use crate::observer::{ConnectAttempt, ConnectAttemptObserver, TransportKind};
use crate::runtime::RuntimeCompletion;
use crate::runtime::time::{MonoClock, SleepUntilMono};

enum AttemptStartState {
    Unobserved,
    Clocked {
        clock: MonoClock,
        next: Option<oneshot::Sender<MonoTime>>,
        fallback: Option<oneshot::Sender<MonoTime>>,
        tcp: Option<PendingTcp>,
    },
}

/// The native dialing task reports the first poll that actually invoked its
/// connector. A singleton or the last candidate has no successor to wake.
pub(crate) struct AttemptStart(AttemptStartState);

/// Only managed TCP attempts need to distinguish a pending socket from
/// middleware waiting before invocation or after the socket has connected.
#[derive(Clone, Default)]
pub(crate) struct PendingTcp(Arc<TcpInterval>);

#[derive(Default)]
struct TcpInterval {
    start: OnceLock<MonoTime>,
    end: OnceLock<MonoTime>,
}

impl PendingTcp {
    /// The supervisor can finish cancellation on another thread before the
    /// losing attempt drops. Classify at selection time, not at drop time.
    pub(crate) fn stalled_at(&self, selected: MonoTime) -> bool {
        self.pending_at(selected)
            && self
                .0
                .start
                .get()
                .is_some_and(|&at| selected.saturating_duration_since(at) >= HAPPY_EYEBALLS_DELAY)
    }

    pub(crate) fn pending_at(&self, at: MonoTime) -> bool {
        self.0.start.get().is_some_and(|start| *start <= at)
            && self.0.end.get().is_none_or(|&end| end > at)
    }
}

impl AttemptStart {
    pub(crate) const fn unobserved() -> Self {
        Self(AttemptStartState::Unobserved)
    }

    const fn for_clock(clock: MonoClock) -> Self {
        Self(AttemptStartState::Clocked {
            clock,
            next: None,
            fallback: None,
            tcp: None,
        })
    }

    pub(crate) fn track_tcp(&mut self) -> Option<PendingTcp> {
        match &mut self.0 {
            AttemptStartState::Unobserved => None,
            AttemptStartState::Clocked { tcp, .. } => Some(tcp.get_or_insert_default().clone()),
        }
    }

    pub(crate) fn channel_for(clock: MonoClock) -> (Self, oneshot::Receiver<MonoTime>) {
        let (tx, rx) = oneshot::channel();
        (
            Self(AttemptStartState::Clocked {
                clock,
                next: Some(tx),
                fallback: None,
                tcp: None,
            }),
            rx,
        )
    }

    pub(crate) fn is_observed(&self) -> bool {
        match &self.0 {
            AttemptStartState::Unobserved => false,
            AttemptStartState::Clocked {
                next,
                fallback,
                tcp,
                ..
            } => next.is_some() || fallback.is_some() || tcp.is_some(),
        }
    }

    pub(crate) fn fallback_clock(&mut self) -> Option<oneshot::Receiver<MonoTime>> {
        match &mut self.0 {
            AttemptStartState::Unobserved => None,
            AttemptStartState::Clocked { fallback, .. } => {
                let (tx, rx) = oneshot::channel();
                *fallback = Some(tx);
                Some(rx)
            }
        }
    }

    fn record(self, pending: bool) -> Option<(PendingTcp, MonoClock)> {
        let AttemptStartState::Clocked {
            clock,
            next,
            fallback,
            tcp,
        } = self.0
        else {
            return None;
        };
        if next.is_none() && fallback.is_none() && tcp.is_none() {
            return None;
        }
        let at = clock.now();
        let tcp = tcp.filter(|_| pending);
        if let Some(tcp) = &tcp {
            let _ = tcp.0.start.set(at);
        }
        for tx in [next, fallback].into_iter().flatten() {
            let _ = tx.send(at);
        }
        tcp.map(|tcp| (tcp, clock))
    }

    /// Observe a blocking connector invocation (e.g. on a `smol::unblock`
    /// worker thread; assumes `R::now()` is thread-safe, as on `SmolRuntime`).
    #[cfg(feature = "smol")]
    pub(crate) fn observe_blocking<T>(self, connect: impl FnOnce() -> T) -> T {
        let tcp = self.record(true);
        let result = connect();
        if let Some((tcp, clock)) = tcp {
            let _ = tcp.0.end.set(clock.now());
        }
        result
    }

    #[cfg(any(test, feature = "compio", all(feature = "http3", feature = "rustls")))]
    pub(crate) async fn observe<F: Future>(self, future: F) -> F::Output {
        if self.is_observed() {
            Self::observe_with(|| self, future).await
        } else {
            future.await
        }
    }

    pub(crate) async fn observe_with<F: Future>(
        start: impl FnOnce() -> Self,
        future: F,
    ) -> F::Output {
        let mut start = Some(start);
        let mut tcp = None;
        let mut future = pin!(future);
        poll_fn(|cx| {
            let result = future.as_mut().poll(cx);
            if let Some(take) = start.take() {
                tcp = take().record(result.is_pending());
            } else if result.is_ready()
                && let Some((tcp, clock)) = &tcp
            {
                let _ = tcp.0.end.set(clock.now());
            }
            result
        })
        .await
    }
}

/// Withdrawal of one address does not invalidate its siblings. Only the
/// transport adapter knows whether an error permits another attempt.
pub(crate) enum Attempt<T> {
    Connected(T),
    SkipMember,
    Reroute,
    RetryableFailure(AioductError),
    Fatal(AioductError),
}

/// Capacity can become available after a candidate or its entire route
/// has disappeared. Only a single-member skip preserves previous failures.
pub(crate) enum Admission<A> {
    Ready(A),
    SkipMember,
    Reroute,
}

/// An address waiting for a physical slot must never stall a viable dial.
/// Only one admission can be pending per race. Start the stagger for the
/// following address when the preceding address actually gets a slot.
pub(crate) async fn race<R, A, T, Reserve, Dial>(
    addrs: &[SocketAddr],
    kind: TransportKind,
    observer: Option<&impl ConnectAttemptObserver>,
    reserve: impl Fn() -> Reserve,
    connect: impl Fn(A, SocketAddr, AttemptStart) -> Dial,
) -> Result<(T, SocketAddr), AioductError>
where
    R: RuntimeCompletion,
    Reserve: Future<Output = io::Result<A>>,
    Dial: Future<Output = Result<T, AioductError>>,
{
    Ok(
        race_while::<R, _, _, _, _>(addrs, kind, observer, reserve, || true, connect)
            .await?
            .unwrap_or_else(|| unreachable!("unconditional dial admission")),
    )
}

/// Recheck an advertised route after capacity admission, immediately before
/// starting each candidate. A withdrawn route returns the request to dispatch.
pub(crate) async fn race_while<R, A, T, Reserve, Dial>(
    addrs: &[SocketAddr],
    kind: TransportKind,
    observer: Option<&impl ConnectAttemptObserver>,
    reserve: impl Fn() -> Reserve,
    route_is_current: impl Fn() -> bool,
    connect: impl Fn(A, SocketAddr, AttemptStart) -> Dial,
) -> Result<Option<(T, SocketAddr)>, AioductError>
where
    R: RuntimeCompletion,
    Reserve: Future<Output = io::Result<A>>,
    Dial: Future<Output = Result<T, AioductError>>,
{
    race_while_classified::<R, _, _, _, _>(
        addrs,
        kind,
        observer,
        reserve,
        route_is_current,
        connect,
        Attempt::RetryableFailure,
    )
    .await
}

/// Variant of [`race_while`] where the transport adapter classifies each failed
/// attempt as [`Attempt::Fatal`] or [`Attempt::RetryableFailure`].
pub(crate) async fn race_while_classified<R, A, T, Reserve, Dial>(
    addrs: &[SocketAddr],
    kind: TransportKind,
    observer: Option<&impl ConnectAttemptObserver>,
    reserve: impl Fn() -> Reserve,
    route_is_current: impl Fn() -> bool,
    connect: impl Fn(A, SocketAddr, AttemptStart) -> Dial,
    classify_error: impl Fn(AioductError) -> Attempt<T>,
) -> Result<Option<(T, SocketAddr)>, AioductError>
where
    R: RuntimeCompletion,
    Reserve: Future<Output = io::Result<A>>,
    Dial: Future<Output = Result<T, AioductError>>,
{
    race_candidates::<R, _, _, _, _, _>(
        MonoClock::for_runtime::<R>(),
        addrs,
        &mut None,
        ready(()),
        |_| async { reserve().await.map(Admission::Ready) },
        |slot, addr, index, started| {
            let route_is_current = &route_is_current;
            let connect = &connect;
            let classify_error = &classify_error;
            ControlFlow::Continue(async move {
                if !route_is_current() {
                    return Attempt::Reroute;
                }
                match observed(observer, kind, addr, None, index, async {
                    connect(slot, addr, started).await
                })
                .await
                {
                    Ok(stream) => Attempt::Connected(stream),
                    Err(error) => classify_error(error),
                }
            })
        },
    )
    .await
    .map(|winner| {
        winner.map(|(stream, addr, index)| {
            selected(observer, kind, addr, None, index);
            (stream, addr)
        })
    })
}

fn candidate(
    kind: TransportKind,
    remote_addr: SocketAddr,
    generation: Option<u64>,
    index: usize,
) -> ConnectAttempt {
    ConnectAttempt {
        sequence: u32::try_from(index)
            .unwrap_or_else(|_| unreachable!("connection attempt sequence overflow")),
        kind,
        remote_addr,
        generation,
    }
}

/// Report only the transport handed off by the race, after releasing losers.
pub(crate) fn selected(
    observer: Option<&impl ConnectAttemptObserver>,
    kind: TransportKind,
    addr: SocketAddr,
    generation: Option<u64>,
    index: usize,
) {
    if let Some(observer) = observer.filter(|o| o.connect_attempts_enabled()) {
        observer.connect_attempt_selected(candidate(kind, addr, generation, index));
    }
}

/// Open the scope now so a withdrawal triggered by the start callback can
/// cancel the attempt before its first transport poll.
///
/// # Panics
///
/// The connection attempt sequence must fit the observer's 32-bit counter.
#[must_use = "dropping the attempt cancels it without polling the transport"]
pub(crate) fn observed<T>(
    observer: Option<&impl ConnectAttemptObserver>,
    kind: TransportKind,
    addr: SocketAddr,
    generation: Option<u64>,
    index: usize,
    connect: impl Future<Output = Result<T, AioductError>>,
) -> impl Future<Output = Result<T, AioductError>> {
    let mut scope = observer.and_then(|observer| {
        observer.connect_attempt_scope(candidate(kind, addr, generation, index))
    });
    async move {
        let result = connect.await;
        if let Some(scope) = &mut scope {
            match &result {
                Ok(_) => scope.succeeded(),
                Err(error) => scope.failed(error),
            }
        }
        result
    }
}

fn map_terminal_outcome<T, M>(
    outcome: RaceOutcome<M>,
    winning_stream: Option<(usize, T)>,
) -> Result<Option<(T, M, usize)>, AioductError> {
    match outcome {
        RaceOutcome::Winner { id, member } => {
            let Some((win_id, stream)) = winning_stream else {
                debug_assert!(false, "Winner without matching stream");
                return Ok(None);
            };
            debug_assert_eq!(win_id, id);
            Ok(Some((stream, member, id)))
        }
        RaceOutcome::Reroute => Ok(None),
        RaceOutcome::Failed(error) => Err(error),
    }
}

fn finish_single_or_empty<T, M>(
    machine: &mut HappyEyeballsMachine<M>,
    failure: &mut Option<AioductError>,
    winning_stream: Option<(usize, T)>,
) -> Result<Option<(T, M, usize)>, AioductError> {
    match machine.poll_action() {
        Some(HappyEyeballsAction::Finish(outcome)) => {
            *failure = machine.take_last_failure();
            map_terminal_outcome(outcome, winning_stream)
        }
        _ => {
            debug_assert!(false, "single-candidate machine stalled without Finish");
            Ok(None)
        }
    }
}

/// Zero-allocation driver for empty and single-candidate races through
/// [`HappyEyeballsMachine`].
///
/// Linearized so neither the admitted slot `A` nor the winning transport `T`
/// is retained across `.await` suspension points.
async fn race_single_or_empty<M, A, T, Reserve, Dial>(
    clock: MonoClock,
    addrs: &[M],
    failure: &mut Option<AioductError>,
    reserve: impl FnOnce(M) -> Reserve,
    dial: impl FnOnce(A, M, usize, AttemptStart) -> ControlFlow<T, Dial>,
) -> Result<Option<(T, M, usize)>, AioductError>
where
    M: Copy + Into<SocketAddr>,
    Reserve: Future<Output = io::Result<Admission<A>>>,
    Dial: Future<Output = Attempt<T>>,
{
    // Empty and single-candidate races never arm stagger or spacing timers, so
    // `MonoTime::ZERO` avoids redundant clock reads on the hot path while
    // `AttemptStart::for_clock(clock)` keeps `PendingTcp` and `fallback_clock`
    // anchored to the caller's shared `MonoClock`.
    let mut machine = HappyEyeballsMachine::new(addrs);
    machine.handle_event(HappyEyeballsEvent::Start {
        now: MonoTime::ZERO,
    });

    let (id, member) = match machine.poll_action() {
        Some(HappyEyeballsAction::Admit { id, member }) => (id, member),
        Some(HappyEyeballsAction::Finish(outcome)) => {
            *failure = machine.take_last_failure();
            return map_terminal_outcome(outcome, None);
        }
        _ => {
            debug_assert!(false, "unexpected initial single-candidate action");
            return Ok(None);
        }
    };

    let (outcome, slot) = match reserve(member).await {
        Ok(Admission::Ready(slot)) => (AdmissionOutcome::Ready, Some(slot)),
        Ok(Admission::SkipMember) => (AdmissionOutcome::SkipMember, None),
        Ok(Admission::Reroute) => (AdmissionOutcome::Reroute, None),
        Err(error) => (AdmissionOutcome::Failed(error.into()), None),
    };
    machine.handle_event(HappyEyeballsEvent::Admitted {
        id,
        outcome,
        now: MonoTime::ZERO,
    });

    let attempt = match machine.poll_action() {
        Some(HappyEyeballsAction::StartAttempt {
            id: start_id,
            member: start_member,
            observe_start,
        }) => {
            debug_assert_eq!(start_id, id);
            debug_assert!(!observe_start);
            let Some(slot) = slot else {
                debug_assert!(false, "StartAttempt without matching admitted slot");
                return Ok(None);
            };
            match dial(slot, start_member, start_id, AttemptStart::for_clock(clock)) {
                ControlFlow::Break(ready) => {
                    machine.handle_event(HappyEyeballsEvent::ImmediateWin { id: start_id });
                    return finish_single_or_empty(&mut machine, failure, Some((start_id, ready)));
                }
                ControlFlow::Continue(attempt) => attempt,
            }
        }
        Some(HappyEyeballsAction::Finish(outcome)) => {
            *failure = machine.take_last_failure();
            return map_terminal_outcome(outcome, None);
        }
        _ => {
            debug_assert!(false, "unexpected post-admit single-candidate action");
            return Ok(None);
        }
    };

    let (outcome, stream) = match attempt.await {
        Attempt::Connected(stream) => (AttemptOutcome::Connected, Some((id, stream))),
        Attempt::SkipMember => (AttemptOutcome::SkipMember, None),
        Attempt::Reroute => (AttemptOutcome::Reroute, None),
        Attempt::RetryableFailure(error) => (AttemptOutcome::RetryableFailure(error), None),
        Attempt::Fatal(error) => (AttemptOutcome::Fatal(error), None),
    };
    machine.handle_event(HappyEyeballsEvent::AttemptCompleted {
        id,
        outcome,
        now: MonoTime::ZERO,
    });
    finish_single_or_empty(&mut machine, failure, stream)
}

enum DrainOutcome<T, M> {
    Continue,
    Finished(Result<Option<(T, M, usize)>, AioductError>),
}

struct MultiRaceDriver<'a, M, Dial> {
    clock: MonoClock,
    machine: HappyEyeballsMachine<M>,
    failure: &'a mut Option<AioductError>,
    attempts: Vec<(usize, Pin<Box<Dial>>)>,
    starting: Option<(usize, oneshot::Receiver<MonoTime>)>,
    pending_admit: Option<(usize, M)>,
    admission_id: Option<usize>,
    delay_deadline: Option<MonoTime>,
}

impl<M, Dial> Drop for MultiRaceDriver<'_, M, Dial> {
    fn drop(&mut self) {
        // Flush any unconsumed retryable failure to the caller's out-slot on
        // mid-flight cancellation without cloning errors during the race.
        if let Some(err) = self.machine.take_last_failure() {
            *self.failure = Some(err);
        }
    }
}

impl<'a, M, Dial> MultiRaceDriver<'a, M, Dial>
where
    M: Copy + Into<SocketAddr>,
{
    fn new(clock: MonoClock, addrs: &[M], failure: &'a mut Option<AioductError>) -> Self {
        let mut machine = HappyEyeballsMachine::new(addrs);
        machine.handle_event(HappyEyeballsEvent::Start { now: clock.now() });
        Self {
            clock,
            machine,
            failure,
            attempts: Vec::new(),
            starting: None,
            pending_admit: None,
            admission_id: None,
            delay_deadline: None,
        }
    }

    fn drain_actions<R, A, T, Reserve>(
        &mut self,
        pending_slot: &mut Option<(usize, A)>,
        winning_stream: &mut Option<(usize, T)>,
        admission: &mut Pin<&mut Option<Reserve>>,
        delay: &mut Pin<&mut Option<SleepUntilMono<R>>>,
        dial: &mut impl FnMut(A, M, usize, AttemptStart) -> ControlFlow<T, Dial>,
    ) -> DrainOutcome<T, M>
    where
        R: RuntimeCompletion,
    {
        while let Some(action) = self.machine.poll_action() {
            match action {
                HappyEyeballsAction::Admit { id, member } => {
                    // Defer constructing `reserve(member)` until active attempts
                    // have been polled so a ready attempt wins first.
                    self.pending_admit = Some((id, member));
                }
                HappyEyeballsAction::CancelAdmission { id } => {
                    if self.pending_admit.is_some_and(|(pid, _)| pid == id) {
                        self.pending_admit = None;
                    }
                    if self.admission_id == Some(id) {
                        self.admission_id = None;
                        admission.set(None);
                    }
                }
                HappyEyeballsAction::StartAttempt {
                    id,
                    member,
                    observe_start,
                } => {
                    let Some((slot_id, slot)) = pending_slot.take() else {
                        debug_assert!(false, "StartAttempt without matching admitted slot");
                        return DrainOutcome::Finished(Ok(None));
                    };
                    debug_assert_eq!(slot_id, id);
                    let (started, rx) = if observe_start {
                        let (started, rx) = AttemptStart::channel_for(self.clock);
                        (started, Some(rx))
                    } else {
                        (AttemptStart::for_clock(self.clock), None)
                    };
                    // Admission may have claimed a sender. Commit that
                    // handoff before polling an older candidate that could
                    // now be ready.
                    match dial(slot, member, id, started) {
                        ControlFlow::Break(ready) => {
                            *winning_stream = Some((id, ready));
                            self.machine
                                .handle_event(HappyEyeballsEvent::ImmediateWin { id });
                        }
                        ControlFlow::Continue(attempt) => {
                            self.starting = rx.map(|rx| (id, rx));
                            self.attempts.push((id, Box::pin(attempt)));
                        }
                    }
                }
                HappyEyeballsAction::CancelAttempt { id } => {
                    if let Some(pos) = self.attempts.iter().position(|(aid, _)| *aid == id) {
                        drop(self.attempts.remove(pos));
                    }
                    if self.starting.as_ref().is_some_and(|(sid, _)| *sid == id) {
                        self.starting = None;
                    }
                }
                HappyEyeballsAction::Finish(outcome) => {
                    admission.set(None);
                    delay.set(None);
                    self.pending_admit = None;
                    self.admission_id = None;
                    self.delay_deadline = None;
                    self.starting = None;
                    self.attempts.clear();
                    *self.failure = self.machine.take_last_failure();
                    return DrainOutcome::Finished(map_terminal_outcome(
                        outcome,
                        winning_stream.take(),
                    ));
                }
            }
        }

        self.sync_delay::<R>(delay);
        DrainOutcome::Continue
    }

    fn sync_delay<R: RuntimeCompletion>(
        &mut self,
        delay: &mut Pin<&mut Option<SleepUntilMono<R>>>,
    ) {
        match self.machine.next_timeout() {
            Some(target) if self.delay_deadline != Some(target) => {
                delay.set(Some(self.clock.sleep_until::<R>(target)));
                self.delay_deadline = Some(target);
            }
            None if self.delay_deadline.is_some() => {
                delay.set(None);
                self.delay_deadline = None;
            }
            _ => {}
        }
    }
}

/// Keep the full identity, including any membership generation, through
/// interleaving and capacity admission. Return the original candidate index
/// in race order, even when older attempts have been removed from the list.
/// A skipped slot never starts a timer.
/// After the stagger, a warm alternative may still defer parallel attempts.
/// Once the first attempt ends, subsequent addresses need no such permission.
/// Clear `failure` on entry, then leave the race's last retryable error in it
/// if the race wins, reroutes, aborts on a fatal/admission error, or is
/// canceled mid-flight. Return that error directly (and leave `failure` as
/// `None`) when exhaustion itself fails the race.
pub(crate) async fn race_candidates<R, M, A, T, Reserve, Dial>(
    clock: MonoClock,
    addrs: &[M],
    failure: &mut Option<AioductError>,
    allow_parallel: impl Future<Output = ()>,
    reserve: impl Fn(M) -> Reserve,
    mut dial: impl FnMut(A, M, usize, AttemptStart) -> ControlFlow<T, Dial>,
) -> Result<Option<(T, M, usize)>, AioductError>
where
    R: RuntimeCompletion,
    M: Copy + Into<SocketAddr>,
    Reserve: Future<Output = io::Result<Admission<A>>>,
    Dial: Future<Output = Attempt<T>>,
{
    clock.assert_runtime::<R>();
    *failure = None;
    if addrs.len() <= 1 {
        drop(allow_parallel);
        return race_single_or_empty(clock, addrs, failure, reserve, dial).await;
    }

    let mut driver = MultiRaceDriver::new(clock, addrs, failure);
    let mut admission = pin!(None::<Reserve>);
    let mut delay = pin!(None::<SleepUntilMono<R>>);
    let mut allow_parallel = pin!(allow_parallel);

    poll_fn(|cx| {
        // Ephemeral per-poll handoff slots: always `None` across `Poll::Pending`,
        // keeping `A` and `T` out of the suspended async state machine.
        let mut pending_slot: Option<(usize, A)> = None;
        let mut winning_stream: Option<(usize, T)> = None;
        loop {
            if let DrainOutcome::Finished(done) = driver.drain_actions::<R, _, _, _>(
                &mut pending_slot,
                &mut winning_stream,
                &mut admission,
                &mut delay,
                &mut dial,
            ) {
                return Poll::Ready(done);
            }

            // Poll active attempts before constructing or polling capacity admission
            // so an already-connected dial is never overtaken by starting another candidate.
            let completed = driver.attempts.iter_mut().enumerate().find_map(
                |(idx, (id, attempt))| match attempt.as_mut().poll(cx) {
                    Poll::Ready(result) => Some((idx, *id, result)),
                    Poll::Pending => None,
                },
            );
            if let Some((idx, id, result)) = completed {
                let (_, finished) = driver.attempts.remove(idx);
                drop(finished);
                let now = driver.clock.now();
                let outcome = match result {
                    Attempt::Connected(stream) => {
                        winning_stream = Some((id, stream));
                        AttemptOutcome::Connected
                    }
                    Attempt::SkipMember => AttemptOutcome::SkipMember,
                    Attempt::Reroute => AttemptOutcome::Reroute,
                    Attempt::RetryableFailure(error) => AttemptOutcome::RetryableFailure(error),
                    Attempt::Fatal(error) => AttemptOutcome::Fatal(error),
                };
                driver
                    .machine
                    .handle_event(HappyEyeballsEvent::AttemptCompleted { id, outcome, now });
                continue;
            }

            // Poll pending first-poll start receipt in-place without repolling active attempts.
            if let Some((id, rx)) = driver.starting.as_mut()
                && let Poll::Ready(result) = Pin::new(rx).poll(cx)
            {
                let id = *id;
                driver.starting = None;
                let now = driver.clock.now();
                match result {
                    Ok(at) => driver
                        .machine
                        .handle_event(HappyEyeballsEvent::AttemptStarted { id, at, now }),
                    Err(_) => {
                        driver
                            .machine
                            .handle_event(HappyEyeballsEvent::AttemptStartRevoked { id, now });
                    }
                }
                if let DrainOutcome::Finished(done) = driver.drain_actions::<R, _, _, _>(
                    &mut pending_slot,
                    &mut winning_stream,
                    &mut admission,
                    &mut delay,
                    &mut dial,
                ) {
                    return Poll::Ready(done);
                }
            }

            // Poll stagger / minimum-spacing timer in-place without repolling active attempts.
            if let Some(timer) = delay.as_mut().as_pin_mut()
                && timer.poll(cx).is_ready()
            {
                delay.set(None);
                driver.delay_deadline = None;
                let now = driver.clock.now();
                driver
                    .machine
                    .handle_event(HappyEyeballsEvent::Timeout { now });
                if let DrainOutcome::Finished(done) = driver.drain_actions::<R, _, _, _>(
                    &mut pending_slot,
                    &mut winning_stream,
                    &mut admission,
                    &mut delay,
                    &mut dial,
                ) {
                    return Poll::Ready(done);
                }
            }

            // Only poll `allow_parallel` lazily when the machine is gated on it,
            // draining resulting actions in-place without repolling active attempts.
            if driver.machine.awaiting_parallel_gate()
                && allow_parallel.as_mut().poll(cx).is_ready()
            {
                let now = driver.clock.now();
                driver
                    .machine
                    .handle_event(HappyEyeballsEvent::ParallelAllowed { now });
                if let DrainOutcome::Finished(done) = driver.drain_actions::<R, _, _, _>(
                    &mut pending_slot,
                    &mut winning_stream,
                    &mut admission,
                    &mut delay,
                    &mut dial,
                ) {
                    return Poll::Ready(done);
                }
            }

            // Materialize any deferred `Admit` now that active attempts have been polled
            // and timers / parallel permission have settled.
            if let Some((id, member)) = driver.pending_admit.take() {
                debug_assert!(driver.admission_id.is_none());
                driver.admission_id = Some(id);
                admission.set(Some(reserve(member)));
            }

            // Poll pending capacity admission. On readiness, loop back to the top so
            // `ControlFlow::Break` wins before repolling older attempts, while
            // `SkipMember` polls remaining attempts before reserving the next candidate.
            if let Some(slot) = admission.as_mut().as_pin_mut()
                && let Poll::Ready(result) = slot.poll(cx)
            {
                admission.set(None);
                if let Some(id) = driver.admission_id.take() {
                    let now = driver.clock.now();
                    let outcome = match result {
                        Ok(Admission::Ready(slot)) => {
                            pending_slot = Some((id, slot));
                            AdmissionOutcome::Ready
                        }
                        Ok(Admission::SkipMember) => AdmissionOutcome::SkipMember,
                        Ok(Admission::Reroute) => AdmissionOutcome::Reroute,
                        Err(error) => AdmissionOutcome::Failed(error.into()),
                    };
                    driver
                        .machine
                        .handle_event(HappyEyeballsEvent::Admitted { id, outcome, now });
                    continue;
                }
            }

            debug_assert!(pending_slot.is_none() && winning_stream.is_none());
            return Poll::Pending;
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;
    use std::time::Duration;

    use super::*;
    use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};

    #[test]
    fn tcp_stall_is_measured_at_selection_even_if_cancellation_completed_before_drop() {
        let pending = PendingTcp::default();
        let start = MonoTime::ZERO;
        let selected = start.plus(HAPPY_EYEBALLS_DELAY);
        assert!(!pending.stalled_at(selected));
        pending.0.start.set(start).unwrap();
        let end = selected.plus(Duration::from_millis(1));
        pending.0.end.set(end).unwrap();
        assert!(!pending.stalled_at(selected.minus(Duration::from_nanos(1))));
        assert!(pending.stalled_at(selected));
        assert!(!pending.stalled_at(end));
    }

    #[test]
    fn pending_tcp_handles_pre_zero_and_mono_max_boundaries() {
        let pre_zero = PendingTcp::default();
        let start = MonoTime::ZERO.minus(Duration::from_secs(2));
        let cutoff = start.plus(HAPPY_EYEBALLS_DELAY);
        pre_zero.0.start.set(start).unwrap();
        assert!(!pre_zero.pending_at(start.minus(Duration::from_nanos(1))));
        assert!(pre_zero.pending_at(start));
        assert!(!pre_zero.stalled_at(cutoff.minus(Duration::from_nanos(1))));
        assert!(pre_zero.stalled_at(cutoff));
        assert!(pre_zero.stalled_at(MonoTime::ZERO));

        let near_max = PendingTcp::default();
        let late_start = MonoTime::MAX.minus(Duration::from_millis(5));
        near_max.0.start.set(late_start).unwrap();
        assert!(near_max.pending_at(MonoTime::MAX));
        assert!(!near_max.stalled_at(MonoTime::MAX));
    }

    #[test]
    fn unobserved_attempt_start_rejects_hooks_and_runs_cleanly() {
        let mut start = AttemptStart::unobserved();
        assert!(!start.is_observed());
        assert!(start.track_tcp().is_none());
        assert!(start.fallback_clock().is_none());
        assert!(!start.is_observed());

        let mut fut = pin!(AttemptStart::observe_with(move || start, async { 11u8 }));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(11u8));
    }

    fn assert_attempt_start_records_monotime<R: RuntimeCompletion>(
        rt: &crate::runtime::fake::FakeHandle,
    ) {
        let clock = MonoClock::for_runtime::<R>();
        rt.advance(Duration::from_millis(20));

        let (mut start, mut next_rx) = AttemptStart::channel_for(clock);
        let mut fallback_rx = start.fallback_clock().unwrap();
        let tcp = start.track_tcp().unwrap();
        let (tx, rx) = oneshot::channel::<()>();

        let mut fut = pin!(AttemptStart::observe_with(move || start, async move {
            let _ = rx.await;
            7u8
        }));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(fut.as_mut().poll(&mut cx).is_pending());

        let expected_start = MonoTime::ZERO.plus(Duration::from_millis(20));
        assert_eq!(next_rx.try_recv().unwrap(), Some(expected_start));
        assert_eq!(fallback_rx.try_recv().unwrap(), Some(expected_start));
        assert!(tcp.pending_at(expected_start));
        assert!(!tcp.stalled_at(expected_start.plus(Duration::from_millis(249))));
        assert!(tcp.stalled_at(expected_start.plus(HAPPY_EYEBALLS_DELAY)));

        rt.advance(Duration::from_millis(300));
        tx.send(()).unwrap();
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(7u8));

        let expected_end = expected_start.plus(Duration::from_millis(300));
        assert!(tcp.stalled_at(expected_start.plus(HAPPY_EYEBALLS_DELAY)));
        assert!(!tcp.pending_at(expected_end));
        assert!(!tcp.stalled_at(expected_end));
    }

    #[test]
    fn attempt_start_records_monotime_on_shared_timeline() {
        FakeRuntime::enter(assert_attempt_start_records_monotime::<FakeRuntime>);
        FakeLocalRuntime::enter(assert_attempt_start_records_monotime::<FakeLocalRuntime>);
    }

    fn assert_driver_stagger_and_drop_flush<R: RuntimeCompletion>(
        rt: &crate::runtime::fake::FakeHandle,
    ) {
        let addrs: [SocketAddr; 2] = [
            "[2001:db8::1]:443".parse().unwrap(),
            "192.0.2.1:443".parse().unwrap(),
        ];

        // Single-candidate path shares MonoClock with AttemptStart hooks and clears failure.
        let clock = MonoClock::for_runtime::<R>();
        let tcp_slot = Rc::new(RefCell::new(None::<PendingTcp>));
        let fb_slot = Rc::new(RefCell::new(None::<oneshot::Receiver<MonoTime>>));
        let tcp_dial = Rc::clone(&tcp_slot);
        let fb_dial = Rc::clone(&fb_slot);
        let mut failure = Some(AioductError::from(io::Error::from(
            io::ErrorKind::ConnectionReset,
        )));
        let won = rt
            .block_on(race_candidates::<R, _, _, usize, _, _>(
                clock,
                &addrs[..1],
                &mut failure,
                std::future::pending(),
                |_| ready(Ok(Admission::Ready(()))),
                move |(), _, _, mut started| {
                    *tcp_dial.borrow_mut() = started.track_tcp();
                    *fb_dial.borrow_mut() = started.fallback_clock();
                    ControlFlow::Continue(started.observe(async {
                        R::sleep(Duration::from_millis(12)).await;
                        Attempt::Connected(3)
                    }))
                },
            ))
            .unwrap();
        assert_eq!(won, Some((3, addrs[0], 0)));
        assert!(failure.is_none());
        let start_at = fb_slot.borrow_mut().as_mut().unwrap().try_recv().unwrap();
        assert_eq!(start_at, Some(MonoTime::ZERO));
        let tcp = tcp_slot.borrow();
        let tcp = tcp.as_ref().unwrap();
        assert!(tcp.pending_at(MonoTime::ZERO));
        assert!(!tcp.pending_at(clock.now()));

        // Multi-candidate stagger + mid-flight drop flushes prior retryable failure cleanly.
        let err0 = AioductError::from(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "miri c0 refused",
        ));
        let err0_dial = err0.clone();
        let c1_dropped = Rc::new(Cell::new(false));
        let c1_dropped_dial = Rc::clone(&c1_dropped);
        struct DropFlag(Rc<Cell<bool>>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }
        let mut failure = None;
        {
            let clock = MonoClock::for_runtime::<R>();
            let mut race = pin!(race_candidates::<R, _, _, (), _, _>(
                clock,
                &addrs,
                &mut failure,
                ready(()),
                |_| ready(Ok(Admission::Ready(()))),
                move |(), addr, _, started| {
                    let err0 = err0_dial.clone();
                    let c1_dropped = Rc::clone(&c1_dropped_dial);
                    if addr == addrs[0] {
                        ControlFlow::Continue(Box::pin(started.observe(async move {
                            R::sleep(Duration::from_millis(15)).await;
                            Attempt::RetryableFailure(err0)
                        }))
                            as Pin<Box<dyn Future<Output = Attempt<()>>>>)
                    } else {
                        ControlFlow::Continue(Box::pin(started.observe(async move {
                            let _guard = DropFlag(c1_dropped);
                            std::future::pending::<Attempt<()>>().await
                        }))
                            as Pin<Box<dyn Future<Output = Attempt<()>>>>)
                    }
                },
            ));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(race.as_mut().poll(&mut cx).is_pending());
            rt.advance(Duration::from_millis(15));
            assert!(race.as_mut().poll(&mut cx).is_pending());
            assert!(!c1_dropped.get());
        }
        assert!(c1_dropped.get());
        assert_eq!(failure, Some(err0));
    }

    #[test]
    fn multi_and_single_driver_stagger_and_drop_flush_under_fake_runtimes() {
        FakeRuntime::enter(assert_driver_stagger_and_drop_flush::<FakeRuntime>);
        FakeLocalRuntime::enter(assert_driver_stagger_and_drop_flush::<FakeLocalRuntime>);
    }

    fn assert_race_while_classified_fatal_vs_retryable<R: RuntimeCompletion>(
        rt: &crate::runtime::fake::FakeHandle,
    ) {
        let addrs = [
            SocketAddr::from(([127, 0, 0, 1], 4431)),
            SocketAddr::from(([127, 0, 0, 1], 4432)),
        ];

        // Fatal classification stops immediately without dialing the second address.
        let attempted = Rc::new(RefCell::new(Vec::new()));
        let attempted_fatal = Rc::clone(&attempted);
        let fatal_err = AioductError::InvalidConfig {
            field: "tls_sni",
            message: "fatal handshake".to_owned(),
        };
        let fatal_dial = fatal_err.clone();
        let outcome = rt.block_on(race_while_classified::<R, _, usize, _, _>(
            &addrs,
            TransportKind::Quic,
            None::<&crate::observer::ConnectionObservationOwner>,
            || ready(Ok(())),
            || true,
            move |(), addr, _started| {
                attempted_fatal.borrow_mut().push(addr);
                let fatal_dial = fatal_dial.clone();
                async move {
                    if addr == addrs[0] {
                        Err(fatal_dial)
                    } else {
                        Ok(2)
                    }
                }
            },
            Attempt::Fatal,
        ));
        assert_eq!(outcome, Err(fatal_err));
        assert_eq!(attempted.borrow().as_slice(), &[addrs[0]]);

        // Retryable classification advances to the second candidate and succeeds.
        attempted.borrow_mut().clear();
        let attempted_retry = Rc::clone(&attempted);
        let retry_err = AioductError::from(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "address family unavailable",
        ));
        let retry_dial = retry_err.clone();
        let outcome = rt
            .block_on(race_while_classified::<R, _, usize, _, _>(
                &addrs,
                TransportKind::Quic,
                None::<&crate::observer::ConnectionObservationOwner>,
                || ready(Ok(())),
                || true,
                move |(), addr, _started| {
                    attempted_retry.borrow_mut().push(addr);
                    let retry_dial = retry_dial.clone();
                    async move {
                        if addr == addrs[0] {
                            Err(retry_dial)
                        } else {
                            Ok(2)
                        }
                    }
                },
                Attempt::RetryableFailure,
            ))
            .unwrap();
        assert_eq!(outcome, Some((2, addrs[1])));
        assert_eq!(attempted.borrow().as_slice(), &addrs);
    }

    #[test]
    fn race_while_classified_stops_on_fatal_and_continues_on_retryable_under_fake_runtimes() {
        FakeRuntime::enter(assert_race_while_classified_fatal_vs_retryable::<FakeRuntime>);
        FakeLocalRuntime::enter(
            assert_race_while_classified_fatal_vs_retryable::<FakeLocalRuntime>,
        );
    }
}
