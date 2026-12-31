//! Thin multi-runtime async driver over [`HappyEyeballsMachine`].
//!
//! Bridges runtime monotonic clocks ([`MonoClock`],
//! [`crate::runtime::time::SleepUntilMono`]),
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
use std::task::{Context, Poll};

use futures_channel::oneshot;
use futures_util::future::Either;

use super::machine::{
    AdmissionOutcome, AttemptOutcome, HAPPY_EYEBALLS_DELAY, HappyEyeballsAction,
    HappyEyeballsEvent, HappyEyeballsMachine, RaceOutcome,
};
use crate::core::time::MonoTime;
use crate::error::AioductError;
use crate::mode::{LocalMode, SendMode};
use crate::observer::{ConnectAttempt, ConnectAttemptObserver, ConnectAttemptScope, TransportKind};
use crate::runtime::time::MonoClock;
use crate::runtime::{RuntimeCompletion, RuntimePoll};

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

fn always_current() -> bool {
    true
}

/// An address waiting for a physical slot must never stall a viable dial.
/// Only one admission can be pending per race. Start the stagger for the
/// following address when the preceding address actually gets a slot.
pub(crate) async fn race<R, A, T, Reserve, Dial>(
    addrs: &[SocketAddr],
    kind: TransportKind,
    observer: Option<&dyn ConnectAttemptObserver>,
    reserve: impl Fn() -> Reserve,
    connect: impl Fn(A, SocketAddr, AttemptStart) -> Dial,
) -> Result<(T, SocketAddr), AioductError>
where
    R: RuntimeCompletion,
    Reserve: Future<Output = io::Result<A>>,
    Dial: Future<Output = Result<T, AioductError>>,
{
    Ok(
        race_while::<R, _, _, _, _>(addrs, kind, observer, reserve, always_current, connect)
            .await?
            .unwrap_or_else(|| unreachable!("unconditional dial admission")),
    )
}

/// [`SendMode`] variant of [`race`] keeping the returned future `Send` while
/// erasing multi-candidate closures and futures behind `dyn Future + Send`.
pub(crate) async fn race_send<R, A, T, Reserve, Dial>(
    addrs: &[SocketAddr],
    kind: TransportKind,
    observer: Option<&dyn ConnectAttemptObserver>,
    reserve: impl Fn() -> Reserve + Send + Sync,
    connect: impl Fn(A, SocketAddr, AttemptStart) -> Dial + Send + Sync,
) -> Result<(T, SocketAddr), AioductError>
where
    R: RuntimePoll,
    A: Send,
    T: Send,
    Reserve: Future<Output = io::Result<A>> + Send,
    Dial: Future<Output = Result<T, AioductError>> + Send,
{
    Ok(
        race_while_send::<R, _, _, _, _>(addrs, kind, observer, reserve, always_current, connect)
            .await?
            .unwrap_or_else(|| unreachable!("unconditional dial admission")),
    )
}

/// Recheck an advertised route after capacity admission, immediately before
/// starting each candidate. A withdrawn route returns the request to dispatch.
pub(crate) async fn race_while<R, A, T, Reserve, Dial>(
    addrs: &[SocketAddr],
    kind: TransportKind,
    observer: Option<&dyn ConnectAttemptObserver>,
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

#[derive(Clone, Copy)]
struct AttemptContext<'a> {
    observer: Option<&'a dyn ConnectAttemptObserver>,
    kind: TransportKind,
    addr: SocketAddr,
    index: usize,
}

async fn run_classified_attempt<A, T, Dial>(
    ctx: AttemptContext<'_>,
    slot: A,
    started: AttemptStart,
    route_is_current: impl Fn() -> bool,
    connect: impl Fn(A, SocketAddr, AttemptStart) -> Dial,
    classify_error: fn(AioductError) -> Attempt<T>,
) -> Attempt<T>
where
    Dial: Future<Output = Result<T, AioductError>>,
{
    if !route_is_current() {
        return Attempt::Reroute;
    }
    match observed(ctx.observer, ctx.kind, ctx.addr, None, ctx.index, async {
        connect(slot, ctx.addr, started).await
    })
    .await
    {
        Ok(stream) => Attempt::Connected(stream),
        Err(error) => classify_error(error),
    }
}

fn select_winner<T>(
    observer: Option<&dyn ConnectAttemptObserver>,
    kind: TransportKind,
    winner: Option<(T, SocketAddr, usize)>,
) -> Option<(T, SocketAddr)> {
    winner.map(|(stream, addr, index)| {
        selected(observer, kind, addr, None, index);
        (stream, addr)
    })
}

/// Variant of [`race_while`] where the transport adapter classifies each failed
/// attempt as [`Attempt::Fatal`] or [`Attempt::RetryableFailure`].
pub(crate) async fn race_while_classified<R, A, T, Reserve, Dial>(
    addrs: &[SocketAddr],
    kind: TransportKind,
    observer: Option<&dyn ConnectAttemptObserver>,
    reserve: impl Fn() -> Reserve,
    route_is_current: impl Fn() -> bool,
    connect: impl Fn(A, SocketAddr, AttemptStart) -> Dial,
    classify_error: fn(AioductError) -> Attempt<T>,
) -> Result<Option<(T, SocketAddr)>, AioductError>
where
    R: RuntimeCompletion,
    Reserve: Future<Output = io::Result<A>>,
    Dial: Future<Output = Result<T, AioductError>>,
{
    let route_is_current = &route_is_current;
    let connect = &connect;
    race_candidates::<R, _, _, _, _, _>(
        MonoClock::for_runtime::<R>(),
        addrs,
        &mut None,
        ready(()),
        |_| async { reserve().await.map(Admission::Ready) },
        |slot, addr, index, started| {
            ControlFlow::Continue(run_classified_attempt(
                AttemptContext {
                    observer,
                    kind,
                    addr,
                    index,
                },
                slot,
                started,
                route_is_current,
                connect,
                classify_error,
            ))
        },
    )
    .await
    .map(|winner| select_winner(observer, kind, winner))
}

/// [`SendMode`] variant of [`race_while`] keeping the returned future `Send`.
pub(crate) async fn race_while_send<R, A, T, Reserve, Dial>(
    addrs: &[SocketAddr],
    kind: TransportKind,
    observer: Option<&dyn ConnectAttemptObserver>,
    reserve: impl Fn() -> Reserve + Send + Sync,
    route_is_current: impl Fn() -> bool + Send + Sync,
    connect: impl Fn(A, SocketAddr, AttemptStart) -> Dial + Send + Sync,
) -> Result<Option<(T, SocketAddr)>, AioductError>
where
    R: RuntimePoll,
    A: Send,
    T: Send,
    Reserve: Future<Output = io::Result<A>> + Send,
    Dial: Future<Output = Result<T, AioductError>> + Send,
{
    race_while_classified_send::<R, _, _, _, _>(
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

/// [`SendMode`] variant of [`race_while_classified`] keeping the returned
/// future `Send`.
pub(crate) async fn race_while_classified_send<R, A, T, Reserve, Dial>(
    addrs: &[SocketAddr],
    kind: TransportKind,
    observer: Option<&dyn ConnectAttemptObserver>,
    reserve: impl Fn() -> Reserve + Send + Sync,
    route_is_current: impl Fn() -> bool + Send + Sync,
    connect: impl Fn(A, SocketAddr, AttemptStart) -> Dial + Send + Sync,
    classify_error: fn(AioductError) -> Attempt<T>,
) -> Result<Option<(T, SocketAddr)>, AioductError>
where
    R: RuntimePoll,
    A: Send,
    T: Send,
    Reserve: Future<Output = io::Result<A>> + Send,
    Dial: Future<Output = Result<T, AioductError>> + Send,
{
    let route_is_current = &route_is_current;
    let reserve_ref = &reserve;
    let connect_ref = &connect;
    race_candidates_send::<R, _, _, _, _, _>(
        MonoClock::for_runtime::<R>(),
        addrs,
        &mut None,
        ready(()),
        move |_| async move { reserve_ref().await.map(Admission::Ready) },
        move |slot, addr, index, started| {
            ControlFlow::Continue(run_classified_attempt(
                AttemptContext {
                    observer,
                    kind,
                    addr,
                    index,
                },
                slot,
                started,
                route_is_current,
                connect_ref,
                classify_error,
            ))
        },
    )
    .await
    .map(|winner| select_winner(observer, kind, winner))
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
    observer: Option<&dyn ConnectAttemptObserver>,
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
    observer: Option<&dyn ConnectAttemptObserver>,
    kind: TransportKind,
    addr: SocketAddr,
    generation: Option<u64>,
    index: usize,
    connect: impl Future<Output = Result<T, AioductError>>,
) -> impl Future<Output = Result<T, AioductError>> {
    let mut scope = observer.and_then(|observer| {
        ConnectAttemptScope::open(observer, candidate(kind, addr, generation, index))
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

#[inline(never)]
fn finish_single_or_empty_meta<M: Copy + Into<SocketAddr>>(
    machine: &mut HappyEyeballsMachine<M>,
    failure: &mut Option<AioductError>,
) -> Result<Option<(M, usize)>, AioductError> {
    match machine.poll_action() {
        Some(HappyEyeballsAction::Finish(outcome)) => {
            *failure = machine.take_last_failure();
            match outcome {
                RaceOutcome::Winner { id, member } => Ok(Some((member, id))),
                RaceOutcome::Reroute => Ok(None),
                RaceOutcome::Failed(error) => Err(error),
            }
        }
        _ => {
            debug_assert!(false, "single-candidate machine stalled without Finish");
            Ok(None)
        }
    }
}

#[inline(never)]
fn single_start<M: Copy + Into<SocketAddr>>(
    first: Option<M>,
    failure: &mut Option<AioductError>,
) -> Result<Option<(HappyEyeballsMachine<M>, usize, M)>, AioductError> {
    // Empty and single-candidate races never arm stagger or spacing timers, so
    // `MonoTime::ZERO` avoids redundant clock reads on the hot path while
    // `AttemptStart::for_clock(clock)` keeps `PendingTcp` and `fallback_clock`
    // anchored to the caller's shared `MonoClock`.
    let mut machine = HappyEyeballsMachine::new(first.as_slice());
    machine.handle_event(HappyEyeballsEvent::Start {
        now: MonoTime::ZERO,
    });
    match machine.poll_action() {
        Some(HappyEyeballsAction::Admit { id, member }) => Ok(Some((machine, id, member))),
        Some(HappyEyeballsAction::Finish(outcome)) => {
            *failure = machine.take_last_failure();
            match outcome {
                RaceOutcome::Reroute => Ok(None),
                RaceOutcome::Failed(error) => Err(error),
                RaceOutcome::Winner { .. } => {
                    debug_assert!(false, "unexpected Winner before admit");
                    Ok(None)
                }
            }
        }
        _ => {
            debug_assert!(false, "unexpected initial single-candidate action");
            Ok(None)
        }
    }
}

#[inline(never)]
fn single_after_admit<M: Copy + Into<SocketAddr>>(
    machine: &mut HappyEyeballsMachine<M>,
    id: usize,
    outcome: AdmissionOutcome,
    failure: &mut Option<AioductError>,
) -> Result<Option<M>, AioductError> {
    machine.handle_event(HappyEyeballsEvent::Admitted {
        id,
        outcome,
        now: MonoTime::ZERO,
    });
    match machine.poll_action() {
        Some(HappyEyeballsAction::StartAttempt {
            id: start_id,
            member: start_member,
            observe_start,
        }) => {
            debug_assert_eq!(start_id, id);
            debug_assert!(!observe_start);
            Ok(Some(start_member))
        }
        Some(HappyEyeballsAction::Finish(outcome)) => {
            *failure = machine.take_last_failure();
            match outcome {
                RaceOutcome::Reroute => Ok(None),
                RaceOutcome::Failed(error) => Err(error),
                RaceOutcome::Winner { .. } => {
                    debug_assert!(false, "unexpected Winner without attempt");
                    Ok(None)
                }
            }
        }
        _ => {
            debug_assert!(false, "unexpected post-admit single-candidate action");
            Ok(None)
        }
    }
}

#[inline(never)]
fn single_immediate_win<M: Copy + Into<SocketAddr>>(
    machine: &mut HappyEyeballsMachine<M>,
    id: usize,
    failure: &mut Option<AioductError>,
) -> Result<Option<(M, usize)>, AioductError> {
    machine.handle_event(HappyEyeballsEvent::ImmediateWin { id });
    finish_single_or_empty_meta(machine, failure)
}

#[inline(never)]
fn single_after_attempt<M: Copy + Into<SocketAddr>>(
    machine: &mut HappyEyeballsMachine<M>,
    id: usize,
    outcome: AttemptOutcome,
    failure: &mut Option<AioductError>,
) -> Result<Option<(M, usize)>, AioductError> {
    machine.handle_event(HappyEyeballsEvent::AttemptCompleted {
        id,
        outcome,
        now: MonoTime::ZERO,
    });
    finish_single_or_empty_meta(machine, failure)
}

fn assert_runtime_fn<R: RuntimeCompletion>(clock: MonoClock) {
    clock.assert_runtime::<R>();
}

/// Zero-allocation driver for empty and single-candidate races through
/// [`HappyEyeballsMachine`].
///
/// Machine transitions stay in `M`-only `#[inline(never)]` helpers so per-caller
/// monomorphization only polls `reserve` and `dial` without duplicating state
/// machine dispatch, while keeping `A` and `T` out of suspended async states.
async fn race_single_or_empty<M, A, T, Reserve, Dial>(
    clock: MonoClock,
    first: Option<M>,
    failure: &mut Option<AioductError>,
    assert_runtime: fn(MonoClock),
    allow_parallel: impl Future<Output = ()>,
    reserve: impl FnOnce(M) -> Reserve,
    dial: impl FnOnce(A, M, usize, AttemptStart) -> ControlFlow<T, Dial>,
) -> Result<Option<(T, M, usize)>, AioductError>
where
    M: Copy + Into<SocketAddr>,
    Reserve: Future<Output = io::Result<Admission<A>>>,
    Dial: Future<Output = Attempt<T>>,
{
    assert_runtime(clock);
    *failure = None;
    drop(allow_parallel);
    let Some((mut machine, id, member)) = single_start(first, failure)? else {
        return Ok(None);
    };

    let (outcome, slot) = match reserve(member).await {
        Ok(Admission::Ready(slot)) => (AdmissionOutcome::Ready, Some(slot)),
        Ok(Admission::SkipMember) => (AdmissionOutcome::SkipMember, None),
        Ok(Admission::Reroute) => (AdmissionOutcome::Reroute, None),
        Err(error) => (AdmissionOutcome::Failed(error.into()), None),
    };
    let Some(start_member) = single_after_admit(&mut machine, id, outcome, failure)? else {
        return Ok(None);
    };
    let Some(slot) = slot else {
        debug_assert!(false, "StartAttempt without matching admitted slot");
        return Ok(None);
    };
    let attempt = match dial(slot, start_member, id, AttemptStart::for_clock(clock)) {
        ControlFlow::Break(ready) => {
            return Ok(single_immediate_win(&mut machine, id, failure)?
                .map(|(member, win_id)| (ready, member, win_id)));
        }
        ControlFlow::Continue(attempt) => attempt,
    };

    let (outcome, stream) = match attempt.await {
        Attempt::Connected(stream) => (AttemptOutcome::Connected, Some(stream)),
        Attempt::SkipMember => (AttemptOutcome::SkipMember, None),
        Attempt::Reroute => (AttemptOutcome::Reroute, None),
        Attempt::RetryableFailure(error) => (AttemptOutcome::RetryableFailure(error), None),
        Attempt::Fatal(error) => (AttemptOutcome::Fatal(error), None),
    };
    let Some((member, win_id)) = single_after_attempt(&mut machine, id, outcome, failure)? else {
        return Ok(None);
    };
    let Some(stream) = stream else {
        debug_assert!(false, "Winner without matching stream");
        return Ok(None);
    };
    Ok(Some((stream, member, win_id)))
}

trait RaceMode {
    type AllowParallel<'a>: Future<Output = ()> + Unpin + 'a;
    type SleepFuture: Future<Output = ()> + Unpin + 'static;
    type ReserveFuture<'a, A: 'a>: Future<Output = io::Result<Admission<A>>> + Unpin + 'a;
    type DialFuture<'a, T: 'a>: Future<Output = Attempt<T>> + Unpin + 'a;
    type ReserveFn<'a, M: 'a, A: 'a>: FnMut(M) -> Self::ReserveFuture<'a, A> + Unpin + 'a;
    type DialFn<'a, M: 'a, A: 'a, T: 'a>: FnMut(A, M, usize, AttemptStart) -> ControlFlow<T, Self::DialFuture<'a, T>>
        + Unpin
        + 'a;
}

impl RaceMode for SendMode {
    type AllowParallel<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
    type SleepFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
    type ReserveFuture<'a, A: 'a> =
        Pin<Box<dyn Future<Output = io::Result<Admission<A>>> + Send + 'a>>;
    type DialFuture<'a, T: 'a> = Pin<Box<dyn Future<Output = Attempt<T>> + Send + 'a>>;
    type ReserveFn<'a, M: 'a, A: 'a> = Box<dyn FnMut(M) -> Self::ReserveFuture<'a, A> + Send + 'a>;
    type DialFn<'a, M: 'a, A: 'a, T: 'a> = Box<
        dyn FnMut(A, M, usize, AttemptStart) -> ControlFlow<T, Self::DialFuture<'a, T>> + Send + 'a,
    >;
}

impl RaceMode for LocalMode {
    type AllowParallel<'a> = Pin<Box<dyn Future<Output = ()> + 'a>>;
    type SleepFuture = Pin<Box<dyn Future<Output = ()>>>;
    type ReserveFuture<'a, A: 'a> = Pin<Box<dyn Future<Output = io::Result<Admission<A>>> + 'a>>;
    type DialFuture<'a, T: 'a> = Pin<Box<dyn Future<Output = Attempt<T>> + 'a>>;
    type ReserveFn<'a, M: 'a, A: 'a> = Box<dyn FnMut(M) -> Self::ReserveFuture<'a, A> + 'a>;
    type DialFn<'a, M: 'a, A: 'a, T: 'a> =
        Box<dyn FnMut(A, M, usize, AttemptStart) -> ControlFlow<T, Self::DialFuture<'a, T>> + 'a>;
}

fn sleep_until_send<R: RuntimePoll>(
    clock: MonoClock,
    target: MonoTime,
) -> <SendMode as RaceMode>::SleepFuture {
    Box::pin(clock.sleep_until::<R>(target))
}

fn sleep_until_local<R: RuntimeCompletion>(
    clock: MonoClock,
    target: MonoTime,
) -> <LocalMode as RaceMode>::SleepFuture {
    Box::pin(clock.sleep_until::<R>(target))
}

enum DrainOutcome<T, M> {
    Continue,
    Finished(Result<Option<(T, M, usize)>, AioductError>),
}

struct MultiRaceDriver<'a, M, Mode: RaceMode, T: 'a> {
    clock: MonoClock,
    machine: HappyEyeballsMachine<M>,
    failure: &'a mut Option<AioductError>,
    attempts: Vec<(usize, Mode::DialFuture<'a, T>)>,
    starting: Option<(usize, oneshot::Receiver<MonoTime>)>,
    pending_admit: Option<(usize, M)>,
    admission_id: Option<usize>,
    delay_deadline: Option<MonoTime>,
}

impl<'a, M, Mode: RaceMode, T: 'a> Drop for MultiRaceDriver<'a, M, Mode, T> {
    fn drop(&mut self) {
        // Flush any unconsumed retryable failure to the caller's out-slot on
        // mid-flight cancellation without cloning errors during the race.
        if let Some(err) = self.machine.take_last_failure() {
            *self.failure = Some(err);
        }
    }
}

impl<'a, M, Mode, T> MultiRaceDriver<'a, M, Mode, T>
where
    M: Copy + Into<SocketAddr>,
    Mode: RaceMode,
    T: 'a,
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

    fn drain_actions<A: 'a>(
        &mut self,
        pending_slot: &mut Option<(usize, A)>,
        winning_stream: &mut Option<(usize, T)>,
        admission: &mut Option<Mode::ReserveFuture<'a, A>>,
        delay: &mut Option<Mode::SleepFuture>,
        sleep_until: fn(MonoClock, MonoTime) -> Mode::SleepFuture,
        dial: &mut Mode::DialFn<'a, M, A, T>,
    ) -> DrainOutcome<T, M> {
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
                        *admission = None;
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
                            self.attempts.push((id, attempt));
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
                    *admission = None;
                    *delay = None;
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

        self.sync_delay(delay, sleep_until);
        DrainOutcome::Continue
    }

    fn sync_delay(
        &mut self,
        delay: &mut Option<Mode::SleepFuture>,
        sleep_until: fn(MonoClock, MonoTime) -> Mode::SleepFuture,
    ) {
        match self.machine.next_timeout() {
            Some(target) if self.delay_deadline != Some(target) => {
                *delay = Some(sleep_until(self.clock, target));
                self.delay_deadline = Some(target);
            }
            None if self.delay_deadline.is_some() => {
                *delay = None;
                self.delay_deadline = None;
            }
            _ => {}
        }
    }
}

// Field order is load-bearing: Rust drops struct fields in declaration order.
// Drop the parallel gate, stagger timer, and capacity admission before the
// driver cancels active attempts and flushes retryable failures.
struct MultiRaceFuture<'a, M: 'a, A: 'a, T: 'a, Mode: RaceMode> {
    allow_parallel: Mode::AllowParallel<'a>,
    delay: Option<Mode::SleepFuture>,
    admission: Option<Mode::ReserveFuture<'a, A>>,
    driver: MultiRaceDriver<'a, M, Mode, T>,
    sleep_until: fn(MonoClock, MonoTime) -> Mode::SleepFuture,
    dial: Mode::DialFn<'a, M, A, T>,
    reserve: Mode::ReserveFn<'a, M, A>,
}

impl<'a, M, A, T, Mode> MultiRaceFuture<'a, M, A, T, Mode>
where
    M: Copy + Into<SocketAddr> + 'a,
    A: 'a,
    T: 'a,
    Mode: RaceMode,
{
    fn new(
        clock: MonoClock,
        addrs: &[M],
        failure: &'a mut Option<AioductError>,
        allow_parallel: Mode::AllowParallel<'a>,
        sleep_until: fn(MonoClock, MonoTime) -> Mode::SleepFuture,
        reserve: Mode::ReserveFn<'a, M, A>,
        dial: Mode::DialFn<'a, M, A, T>,
    ) -> Self {
        Self {
            allow_parallel,
            delay: None,
            admission: None,
            driver: MultiRaceDriver::new(clock, addrs, failure),
            sleep_until,
            dial,
            reserve,
        }
    }
}

impl<'a, M, A, T, Mode> Future for MultiRaceFuture<'a, M, A, T, Mode>
where
    M: Copy + Into<SocketAddr> + Unpin + 'a,
    A: 'a,
    T: 'a,
    Mode: RaceMode,
{
    type Output = Result<Option<(T, M, usize)>, AioductError>;

    #[inline(never)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        // Ephemeral per-poll handoff slots: always `None` across `Poll::Pending`,
        // keeping `A` and `T` out of the suspended future state.
        let mut pending_slot: Option<(usize, A)> = None;
        let mut winning_stream: Option<(usize, T)> = None;
        loop {
            if let DrainOutcome::Finished(done) = this.driver.drain_actions(
                &mut pending_slot,
                &mut winning_stream,
                &mut this.admission,
                &mut this.delay,
                this.sleep_until,
                &mut this.dial,
            ) {
                return Poll::Ready(done);
            }

            // Poll active attempts before constructing or polling capacity admission
            // so an already-connected dial is never overtaken by starting another candidate.
            let completed =
                this.driver
                    .attempts
                    .iter_mut()
                    .enumerate()
                    .find_map(|(idx, (id, attempt))| match Pin::new(attempt).poll(cx) {
                        Poll::Ready(result) => Some((idx, *id, result)),
                        Poll::Pending => None,
                    });
            if let Some((idx, id, result)) = completed {
                let (_, finished) = this.driver.attempts.remove(idx);
                drop(finished);
                let now = this.driver.clock.now();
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
                this.driver
                    .machine
                    .handle_event(HappyEyeballsEvent::AttemptCompleted { id, outcome, now });
                continue;
            }

            // Poll pending first-poll start receipt in-place without repolling active attempts.
            if let Some((id, rx)) = this.driver.starting.as_mut()
                && let Poll::Ready(result) = Pin::new(rx).poll(cx)
            {
                let id = *id;
                this.driver.starting = None;
                let now = this.driver.clock.now();
                match result {
                    Ok(at) => this
                        .driver
                        .machine
                        .handle_event(HappyEyeballsEvent::AttemptStarted { id, at, now }),
                    Err(_) => {
                        this.driver
                            .machine
                            .handle_event(HappyEyeballsEvent::AttemptStartRevoked { id, now });
                    }
                }
                if let DrainOutcome::Finished(done) = this.driver.drain_actions(
                    &mut pending_slot,
                    &mut winning_stream,
                    &mut this.admission,
                    &mut this.delay,
                    this.sleep_until,
                    &mut this.dial,
                ) {
                    return Poll::Ready(done);
                }
            }

            // Poll stagger / minimum-spacing timer in-place without repolling active attempts.
            if let Some(timer) = this.delay.as_mut()
                && Pin::new(timer).poll(cx).is_ready()
            {
                this.delay = None;
                this.driver.delay_deadline = None;
                let now = this.driver.clock.now();
                this.driver
                    .machine
                    .handle_event(HappyEyeballsEvent::Timeout { now });
                if let DrainOutcome::Finished(done) = this.driver.drain_actions(
                    &mut pending_slot,
                    &mut winning_stream,
                    &mut this.admission,
                    &mut this.delay,
                    this.sleep_until,
                    &mut this.dial,
                ) {
                    return Poll::Ready(done);
                }
            }

            // Only poll `allow_parallel` lazily when the machine is gated on it,
            // draining resulting actions in-place without repolling active attempts.
            if this.driver.machine.awaiting_parallel_gate()
                && Pin::new(&mut this.allow_parallel).poll(cx).is_ready()
            {
                let now = this.driver.clock.now();
                this.driver
                    .machine
                    .handle_event(HappyEyeballsEvent::ParallelAllowed { now });
                if let DrainOutcome::Finished(done) = this.driver.drain_actions(
                    &mut pending_slot,
                    &mut winning_stream,
                    &mut this.admission,
                    &mut this.delay,
                    this.sleep_until,
                    &mut this.dial,
                ) {
                    return Poll::Ready(done);
                }
            }

            // Materialize any deferred `Admit` now that active attempts have been polled
            // and timers / parallel permission have settled.
            if let Some((id, member)) = this.driver.pending_admit.take() {
                debug_assert!(this.driver.admission_id.is_none());
                this.driver.admission_id = Some(id);
                this.admission = Some((this.reserve)(member));
            }

            // Poll pending capacity admission. On readiness, loop back to the top so
            // `ControlFlow::Break` wins before repolling older attempts, while
            // `SkipMember` polls remaining attempts before reserving the next candidate.
            if let Some(slot) = this.admission.as_mut()
                && let Poll::Ready(result) = Pin::new(slot).poll(cx)
            {
                this.admission = None;
                if let Some(id) = this.driver.admission_id.take() {
                    let now = this.driver.clock.now();
                    let outcome = match result {
                        Ok(Admission::Ready(slot)) => {
                            pending_slot = Some((id, slot));
                            AdmissionOutcome::Ready
                        }
                        Ok(Admission::SkipMember) => AdmissionOutcome::SkipMember,
                        Ok(Admission::Reroute) => AdmissionOutcome::Reroute,
                        Err(error) => AdmissionOutcome::Failed(error.into()),
                    };
                    this.driver
                        .machine
                        .handle_event(HappyEyeballsEvent::Admitted { id, outcome, now });
                    continue;
                }
            }

            debug_assert!(pending_slot.is_none() && winning_stream.is_none());
            return Poll::Pending;
        }
    }
}

enum LazyMultiRace<'a, M: 'a, A: 'a, T: 'a, Mode: RaceMode> {
    // Field order preserves `allow_parallel` before `dial` and `reserve` if
    // dropped without ever being polled.
    Unstarted {
        allow_parallel: Mode::AllowParallel<'a>,
        clock: MonoClock,
        addrs: &'a [M],
        failure: &'a mut Option<AioductError>,
        assert_runtime: fn(MonoClock),
        sleep_until: fn(MonoClock, MonoTime) -> Mode::SleepFuture,
        dial: Mode::DialFn<'a, M, A, T>,
        reserve: Mode::ReserveFn<'a, M, A>,
    },
    Running(Box<MultiRaceFuture<'a, M, A, T, Mode>>),
    Done,
}

impl<'a, M, A, T, Mode> Future for LazyMultiRace<'a, M, A, T, Mode>
where
    M: Copy + Into<SocketAddr> + Unpin + 'a,
    A: 'a,
    T: 'a,
    Mode: RaceMode,
{
    type Output = Result<Option<(T, M, usize)>, AioductError>;

    #[inline(never)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        loop {
            match this {
                Self::Unstarted { .. } => {
                    let Self::Unstarted {
                        allow_parallel,
                        clock,
                        addrs,
                        failure,
                        assert_runtime,
                        sleep_until,
                        dial,
                        reserve,
                    } = std::mem::replace(this, Self::Done)
                    else {
                        unreachable!("matched Self::Unstarted");
                    };
                    assert_runtime(clock);
                    *failure = None;
                    *this = Self::Running(Box::new(MultiRaceFuture::new(
                        clock,
                        addrs,
                        failure,
                        allow_parallel,
                        sleep_until,
                        reserve,
                        dial,
                    )));
                }
                Self::Running(running) => {
                    let poll = Pin::new(&mut **running).poll(cx);
                    if poll.is_ready() {
                        // Drop `allow_parallel`, callbacks, and driver state
                        // immediately on completion even if the caller retains
                        // the pinned future.
                        *this = Self::Done;
                    }
                    return poll;
                }
                Self::Done => unreachable!("LazyMultiRace polled after completion"),
            }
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
#[must_use = "dropping an unpolled race cancels it without dialing any candidate"]
pub(crate) fn race_candidates<'a, R, M, A, T, Reserve, Dial>(
    clock: MonoClock,
    addrs: &'a [M],
    failure: &'a mut Option<AioductError>,
    allow_parallel: impl Future<Output = ()> + 'a,
    reserve: impl Fn(M) -> Reserve + 'a,
    mut dial: impl FnMut(A, M, usize, AttemptStart) -> ControlFlow<T, Dial> + 'a,
) -> impl Future<Output = Result<Option<(T, M, usize)>, AioductError>> + 'a
where
    R: RuntimeCompletion,
    M: Copy + Into<SocketAddr> + Unpin + 'a,
    A: 'a,
    T: 'a,
    Reserve: Future<Output = io::Result<Admission<A>>> + 'a,
    Dial: Future<Output = Attempt<T>> + 'a,
{
    if addrs.len() <= 1 {
        Either::Left(race_single_or_empty(
            clock,
            addrs.first().copied(),
            failure,
            assert_runtime_fn::<R>,
            allow_parallel,
            reserve,
            dial,
        ))
    } else {
        Either::Right(LazyMultiRace::<_, _, _, LocalMode>::Unstarted {
            allow_parallel: Box::pin(allow_parallel),
            clock,
            addrs,
            failure,
            assert_runtime: assert_runtime_fn::<R>,
            sleep_until: sleep_until_local::<R>,
            dial: Box::new(move |slot, member, id, started| {
                match dial(slot, member, id, started) {
                    ControlFlow::Break(ready) => ControlFlow::Break(ready),
                    ControlFlow::Continue(attempt) => ControlFlow::Continue(Box::pin(attempt) as _),
                }
            }),
            reserve: Box::new(move |member| Box::pin(reserve(member)) as _),
        })
    }
}

/// [`SendMode`] variant of [`race_candidates`] keeping the returned future
/// `Send` while erasing multi-candidate closures and futures behind
/// `dyn Future + Send`.
#[must_use = "dropping an unpolled race cancels it without dialing any candidate"]
pub(crate) fn race_candidates_send<'a, R, M, A, T, Reserve, Dial>(
    clock: MonoClock,
    addrs: &'a [M],
    failure: &'a mut Option<AioductError>,
    allow_parallel: impl Future<Output = ()> + Send + 'a,
    reserve: impl Fn(M) -> Reserve + Send + 'a,
    mut dial: impl FnMut(A, M, usize, AttemptStart) -> ControlFlow<T, Dial> + Send + 'a,
) -> impl Future<Output = Result<Option<(T, M, usize)>, AioductError>> + Send + 'a
where
    R: RuntimePoll,
    M: Copy + Into<SocketAddr> + Send + Sync + Unpin + 'a,
    A: Send + 'a,
    T: Send + 'a,
    Reserve: Future<Output = io::Result<Admission<A>>> + Send + 'a,
    Dial: Future<Output = Attempt<T>> + Send + 'a,
{
    if addrs.len() <= 1 {
        Either::Left(race_single_or_empty(
            clock,
            addrs.first().copied(),
            failure,
            assert_runtime_fn::<R>,
            allow_parallel,
            reserve,
            dial,
        ))
    } else {
        Either::Right(LazyMultiRace::<_, _, _, SendMode>::Unstarted {
            allow_parallel: Box::pin(allow_parallel),
            clock,
            addrs,
            failure,
            assert_runtime: assert_runtime_fn::<R>,
            sleep_until: sleep_until_send::<R>,
            dial: Box::new(move |slot, member, id, started| {
                match dial(slot, member, id, started) {
                    ControlFlow::Break(ready) => ControlFlow::Break(ready),
                    ControlFlow::Continue(attempt) => ControlFlow::Continue(Box::pin(attempt) as _),
                }
            }),
            reserve: Box::new(move |member| Box::pin(reserve(member)) as _),
        })
    }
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
            None,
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
                None,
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

    #[test]
    fn send_mode_driver_futures_are_send_and_handle_stagger() {
        fn assert_send<F: Future + Send>(fut: F) -> F {
            fut
        }

        FakeRuntime::enter(|rt| {
            let addrs: [SocketAddr; 2] = [
                "[2001:db8::1]:443".parse().unwrap(),
                "192.0.2.1:443".parse().unwrap(),
            ];
            let clock = MonoClock::for_runtime::<FakeRuntime>();

            let mut failure = None;
            let winner = rt
                .block_on(assert_send(race_candidates_send::<
                    FakeRuntime,
                    _,
                    _,
                    usize,
                    _,
                    _,
                >(
                    clock,
                    &addrs,
                    &mut failure,
                    ready(()),
                    |_| ready(Ok(Admission::Ready(()))),
                    move |(), addr, _, started| {
                        let (delay, value) = if addr == addrs[0] {
                            (Duration::from_millis(500), 1usize)
                        } else {
                            (Duration::from_millis(5), 2usize)
                        };
                        ControlFlow::Continue(started.observe(async move {
                            FakeRuntime::sleep(delay).await;
                            Attempt::Connected(value)
                        }))
                    },
                )))
                .unwrap();
            assert_eq!(winner, Some((2, addrs[1], 1)));
            assert!(failure.is_none());

            let (val, addr) = rt
                .block_on(assert_send(race_send::<FakeRuntime, _, _, _, _>(
                    &addrs,
                    TransportKind::Tcp,
                    None,
                    || ready(Ok(())),
                    move |(), addr, started| {
                        started.observe(async move {
                            if addr == addrs[0] {
                                Err(AioductError::from(io::Error::from(
                                    io::ErrorKind::ConnectionRefused,
                                )))
                            } else {
                                Ok(42usize)
                            }
                        })
                    },
                )))
                .unwrap();
            assert_eq!((val, addr), (42, addrs[1]));

            let withdrawn = rt
                .block_on(assert_send(race_while_send::<FakeRuntime, _, usize, _, _>(
                    &addrs,
                    TransportKind::Quic,
                    None,
                    || ready(Ok(())),
                    || false,
                    |(), _, _| ready(Ok(0)),
                )))
                .unwrap();
            assert!(withdrawn.is_none());

            let fatal_err = AioductError::InvalidConfig {
                field: "tls_sni",
                message: "fatal handshake".to_owned(),
            };
            let fatal_dial = fatal_err.clone();
            let classified = rt.block_on(assert_send(race_while_classified_send::<
                FakeRuntime,
                _,
                usize,
                _,
                _,
            >(
                &addrs,
                TransportKind::Quic,
                None,
                || ready(Ok(())),
                || true,
                move |(), _, _| {
                    let err = fatal_dial.clone();
                    async move { Err(err) }
                },
                Attempt::Fatal,
            )));
            assert_eq!(classified, Err(fatal_err));
        });
    }

    #[test]
    fn race_candidates_defers_side_effects_until_first_poll() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct FlagOnDrop(Arc<AtomicBool>);
        impl Drop for FlagOnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let addrs: [SocketAddr; 2] = [
            "[2001:db8::1]:443".parse().unwrap(),
            "192.0.2.1:443".parse().unwrap(),
        ];
        let preexisting = AioductError::from(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "preexisting failure",
        ));

        // Constructing a multi-address race outside `FakeRuntime::enter` using
        // a previously created runtime clock must not call `FakeRuntime::now()`
        // or clear `failure` before first poll.
        let clock = FakeRuntime::enter(|_| MonoClock::for_runtime::<FakeRuntime>());
        for use_send in [false, true] {
            for slice in [&addrs[..1], &addrs[..]] {
                let mut failure = Some(preexisting.clone());
                let gate_dropped = Arc::new(AtomicBool::new(false));
                let gate_guard = FlagOnDrop(Arc::clone(&gate_dropped));
                {
                    let gate = async move {
                        let _guard = gate_guard;
                        std::future::pending::<()>().await;
                    };
                    if use_send {
                        let fut = race_candidates_send::<FakeRuntime, _, _, (), _, _>(
                            clock,
                            slice,
                            &mut failure,
                            gate,
                            |_| ready(Ok(Admission::Ready(()))),
                            |(), _, _, _| {
                                ControlFlow::<_, std::future::Ready<Attempt<()>>>::Break(())
                            },
                        );
                        assert!(
                            !gate_dropped.load(Ordering::SeqCst),
                            "gate must not drop during construction (send={use_send}, len={})",
                            slice.len()
                        );
                        drop(fut);
                    } else {
                        let fut = race_candidates::<FakeRuntime, _, _, (), _, _>(
                            clock,
                            slice,
                            &mut failure,
                            gate,
                            |_| ready(Ok(Admission::Ready(()))),
                            |(), _, _, _| {
                                ControlFlow::<_, std::future::Ready<Attempt<()>>>::Break(())
                            },
                        );
                        assert!(
                            !gate_dropped.load(Ordering::SeqCst),
                            "gate must not drop during construction (send={use_send}, len={})",
                            slice.len()
                        );
                        drop(fut);
                    }
                }
                assert!(gate_dropped.load(Ordering::SeqCst));
                assert_eq!(
                    failure,
                    Some(preexisting.clone()),
                    "unpolled drop must preserve preexisting failure (send={use_send}, len={})",
                    slice.len()
                );
            }
        }

        // Constructing outside `FakeRuntime::enter` and polling inside succeeds.
        for use_send in [false, true] {
            let mut failure = Some(preexisting.clone());
            if use_send {
                let fut = race_candidates_send::<FakeRuntime, _, _, usize, _, _>(
                    clock,
                    &addrs,
                    &mut failure,
                    ready(()),
                    |_| ready(Ok(Admission::Ready(()))),
                    |(), _, _, _| ControlFlow::<_, std::future::Ready<Attempt<usize>>>::Break(9),
                );
                let winner = FakeRuntime::enter(|rt| rt.block_on(fut)).unwrap();
                assert_eq!(winner, Some((9, addrs[0], 0)));
            } else {
                let fut = race_candidates::<FakeRuntime, _, _, usize, _, _>(
                    clock,
                    &addrs,
                    &mut failure,
                    ready(()),
                    |_| ready(Ok(Admission::Ready(()))),
                    |(), _, _, _| ControlFlow::<_, std::future::Ready<Attempt<usize>>>::Break(9),
                );
                let winner = FakeRuntime::enter(|rt| rt.block_on(fut)).unwrap();
                assert_eq!(winner, Some((9, addrs[0], 0)));
            }
            assert!(failure.is_none());
        }
    }

    #[test]
    fn multi_race_cancellation_preserves_drop_order() {
        use std::sync::Mutex;

        struct RecordDrop {
            log: Arc<Mutex<Vec<&'static str>>>,
            label: &'static str,
        }
        impl Drop for RecordDrop {
            fn drop(&mut self) {
                self.log.lock().unwrap().push(self.label);
            }
        }
        struct DropOnFuture<F> {
            inner: F,
            _guard: RecordDrop,
        }
        impl<F: Future + Unpin> Future for DropOnFuture<F> {
            type Output = F::Output;
            fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
                Pin::new(&mut self.inner).poll(cx)
            }
        }

        let addrs: [SocketAddr; 2] = [
            "[2001:db8::1]:443".parse().unwrap(),
            "192.0.2.1:443".parse().unwrap(),
        ];

        for use_send in [false, true] {
            // 1. Stagger timer pending: gate drops before active attempt.
            FakeRuntime::enter(|_rt| {
                let clock = MonoClock::for_runtime::<FakeRuntime>();
                let log = Arc::new(Mutex::new(Vec::new()));
                let gate_log = Arc::clone(&log);
                let attempt_log = Arc::clone(&log);
                let mut failure = None;
                {
                    let gate = DropOnFuture {
                        inner: std::future::pending::<()>(),
                        _guard: RecordDrop {
                            log: gate_log,
                            label: "gate",
                        },
                    };
                    let dial = move |(), _, _, started: AttemptStart| {
                        let attempt_log = Arc::clone(&attempt_log);
                        ControlFlow::Continue(started.observe(async move {
                            let _guard = RecordDrop {
                                log: attempt_log,
                                label: "attempt",
                            };
                            std::future::pending::<Attempt<()>>().await
                        }))
                    };
                    let mut cx = Context::from_waker(std::task::Waker::noop());
                    if use_send {
                        let mut race = pin!(race_candidates_send::<FakeRuntime, _, _, (), _, _>(
                            clock,
                            &addrs,
                            &mut failure,
                            gate,
                            |_| ready(Ok(Admission::Ready(()))),
                            dial,
                        ));
                        assert!(race.as_mut().poll(&mut cx).is_pending());
                        assert!(log.lock().unwrap().is_empty());
                    } else {
                        let mut race = pin!(race_candidates::<FakeRuntime, _, _, (), _, _>(
                            clock,
                            &addrs,
                            &mut failure,
                            gate,
                            |_| ready(Ok(Admission::Ready(()))),
                            dial,
                        ));
                        assert!(race.as_mut().poll(&mut cx).is_pending());
                        assert!(log.lock().unwrap().is_empty());
                    }
                }
                assert_eq!(*log.lock().unwrap(), vec!["gate", "attempt"]);
            });

            // 2. Capacity admission pending for candidate 1: gate -> admission -> attempt.
            FakeRuntime::enter(|rt| {
                let clock = MonoClock::for_runtime::<FakeRuntime>();
                let log = Arc::new(Mutex::new(Vec::new()));
                let gate_log = Arc::clone(&log);
                let admit_log = Arc::clone(&log);
                let attempt_log = Arc::clone(&log);
                let mut failure = None;
                {
                    let gate = DropOnFuture {
                        inner: ready(()),
                        _guard: RecordDrop {
                            log: gate_log,
                            label: "gate",
                        },
                    };
                    let reserve = move |addr: SocketAddr| {
                        let admit_log = Arc::clone(&admit_log);
                        async move {
                            if addr == addrs[0] {
                                Ok(Admission::Ready(()))
                            } else {
                                let _guard = RecordDrop {
                                    log: admit_log,
                                    label: "admission",
                                };
                                std::future::pending::<io::Result<Admission<()>>>().await
                            }
                        }
                    };
                    let dial = move |(), _, _, started: AttemptStart| {
                        let attempt_log = Arc::clone(&attempt_log);
                        ControlFlow::Continue(started.observe(async move {
                            let _guard = RecordDrop {
                                log: attempt_log,
                                label: "attempt",
                            };
                            std::future::pending::<Attempt<()>>().await
                        }))
                    };
                    let mut cx = Context::from_waker(std::task::Waker::noop());
                    if use_send {
                        let mut race = pin!(race_candidates_send::<FakeRuntime, _, _, (), _, _>(
                            clock,
                            &addrs,
                            &mut failure,
                            gate,
                            reserve,
                            dial,
                        ));
                        assert!(race.as_mut().poll(&mut cx).is_pending());
                        rt.advance(HAPPY_EYEBALLS_DELAY);
                        assert!(race.as_mut().poll(&mut cx).is_pending());
                        assert!(log.lock().unwrap().is_empty());
                    } else {
                        let mut race = pin!(race_candidates::<FakeRuntime, _, _, (), _, _>(
                            clock,
                            &addrs,
                            &mut failure,
                            gate,
                            reserve,
                            dial,
                        ));
                        assert!(race.as_mut().poll(&mut cx).is_pending());
                        rt.advance(HAPPY_EYEBALLS_DELAY);
                        assert!(race.as_mut().poll(&mut cx).is_pending());
                        assert!(log.lock().unwrap().is_empty());
                    }
                }
                assert_eq!(*log.lock().unwrap(), vec!["gate", "admission", "attempt"]);
            });

            // 3. Retryable failure followed by pending candidate 1: gate -> attempt + flush.
            FakeRuntime::enter(|rt| {
                let clock = MonoClock::for_runtime::<FakeRuntime>();
                let log = Arc::new(Mutex::new(Vec::new()));
                let gate_log = Arc::clone(&log);
                let attempt_log = Arc::clone(&log);
                let err0 = AioductError::from(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "candidate 0 failed",
                ));
                let err0_dial = err0.clone();
                let mut failure = None;
                {
                    let gate = DropOnFuture {
                        inner: std::future::pending::<()>(),
                        _guard: RecordDrop {
                            log: gate_log,
                            label: "gate",
                        },
                    };
                    let dial = move |(), addr, _, started: AttemptStart| {
                        let err0 = err0_dial.clone();
                        let attempt_log = Arc::clone(&attempt_log);
                        ControlFlow::Continue(started.observe(async move {
                            if addr == addrs[0] {
                                FakeRuntime::sleep(Duration::from_millis(15)).await;
                                Attempt::RetryableFailure(err0)
                            } else {
                                let _guard = RecordDrop {
                                    log: attempt_log,
                                    label: "attempt",
                                };
                                std::future::pending::<Attempt<()>>().await
                            }
                        }))
                    };
                    let mut cx = Context::from_waker(std::task::Waker::noop());
                    if use_send {
                        let mut race = pin!(race_candidates_send::<FakeRuntime, _, _, (), _, _>(
                            clock,
                            &addrs,
                            &mut failure,
                            gate,
                            |_| ready(Ok(Admission::Ready(()))),
                            dial,
                        ));
                        assert!(race.as_mut().poll(&mut cx).is_pending());
                        rt.advance(Duration::from_millis(15));
                        assert!(race.as_mut().poll(&mut cx).is_pending());
                        assert!(log.lock().unwrap().is_empty());
                    } else {
                        let mut race = pin!(race_candidates::<FakeRuntime, _, _, (), _, _>(
                            clock,
                            &addrs,
                            &mut failure,
                            gate,
                            |_| ready(Ok(Admission::Ready(()))),
                            dial,
                        ));
                        assert!(race.as_mut().poll(&mut cx).is_pending());
                        rt.advance(Duration::from_millis(15));
                        assert!(race.as_mut().poll(&mut cx).is_pending());
                        assert!(log.lock().unwrap().is_empty());
                    }
                }
                assert_eq!(*log.lock().unwrap(), vec!["gate", "attempt"]);
                assert_eq!(failure, Some(err0));
            });
        }
    }

    #[test]
    fn multi_race_releases_gate_immediately_on_completion_while_retained() {
        let addrs: [SocketAddr; 2] = [
            "[2001:db8::1]:443".parse().unwrap(),
            "192.0.2.1:443".parse().unwrap(),
        ];

        for use_send in [false, true] {
            FakeRuntime::enter(|_rt| {
                let clock = MonoClock::for_runtime::<FakeRuntime>();
                let (gate_tx, mut gate_rx) = oneshot::channel::<()>();
                let gate = async move {
                    let _tx = gate_tx;
                    std::future::pending::<()>().await;
                };
                let mut failure = None;
                let mut cx = Context::from_waker(std::task::Waker::noop());
                if use_send {
                    let mut race = pin!(race_candidates_send::<FakeRuntime, _, _, usize, _, _>(
                        clock,
                        &addrs,
                        &mut failure,
                        gate,
                        |_| ready(Ok(Admission::Ready(()))),
                        |(), _, _, _| ControlFlow::Continue(ready(Attempt::Connected(7))),
                    ));
                    assert_eq!(
                        race.as_mut().poll(&mut cx),
                        Poll::Ready(Ok(Some((7, addrs[0], 0))))
                    );
                    // Receiver observes cancellation immediately even while `race`
                    // stays pinned and live in scope.
                    assert!(matches!(gate_rx.try_recv(), Err(oneshot::Canceled)));
                    let _keep_alive = &race;
                } else {
                    let mut race = pin!(race_candidates::<FakeRuntime, _, _, usize, _, _>(
                        clock,
                        &addrs,
                        &mut failure,
                        gate,
                        |_| ready(Ok(Admission::Ready(()))),
                        |(), _, _, _| ControlFlow::Continue(ready(Attempt::Connected(7))),
                    ));
                    assert_eq!(
                        race.as_mut().poll(&mut cx),
                        Poll::Ready(Ok(Some((7, addrs[0], 0))))
                    );
                    assert!(matches!(gate_rx.try_recv(), Err(oneshot::Canceled)));
                    let _keep_alive = &race;
                }
            });
        }
    }
}
