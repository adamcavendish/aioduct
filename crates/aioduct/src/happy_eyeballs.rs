//! Happy Eyeballs v2 (RFC 8305) connection racing.
//!
//! When connecting to a host that resolves to multiple addresses (e.g. both IPv6
//! and IPv4), this module races connections in parallel with staggered starts:
//!
//! 1. Addresses are interleaved by family so neither starves the other. The
//!    family of the first address leads, so a caller preference such as
//!    [`AddressFamily::PreferIpv4`](crate::AddressFamily::PreferIpv4) (which
//!    puts IPv4 first) is honored: `[v4, v6, v4, v6, ...]`. Default resolver
//!    order typically leads with IPv6.
//! 2. The first connection attempt begins immediately.
//! 3. Every 250 ms (the Connection Attempt Delay), the next address is tried
//!    while all previous attempts **stay alive**.
//! 4. The first attempt to connect wins; the other candidates receive a close request.
//! 5. If the most recently started attempt fails before the timer fires, the
//!    next address can start after the RFC 8305 §5 minimum spacing of 10 ms
//!    while any older in-flight attempts stay alive.
//!
//! Dropping the race withdraws interest in its candidates. Each native dial
//! stays supervised until the connector returns and unclaimed I/O is disposed.

use std::future::{Future, poll_fn, ready};
use std::io;
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::pin::pin;
use std::sync::{Arc, OnceLock};
use std::task::Poll;
use std::time::{Duration, Instant};

use crate::error::AioductError;
use crate::observer::{ConnectAttempt, ConnectAttemptObserver, TransportKind};
use crate::runtime::RuntimeCompletion;
use crate::runtime::time::SleepUntil;

//= references/rfc/rfc8305.txt#section-5
//# A simple implementation can have a fixed delay for how long to wait
//# before starting the next connection attempt.  This delay is referred
//# to as the "Connection Attempt Delay".  One recommended value for a
//# default delay is 250 milliseconds.
//= references/rfc/rfc8305.txt#section-8
//#    o  Connection Attempt Delay (Section 5): The time to wait between
//#       connection attempts in the absence of RTT data.  Recommended to be
//#       250 milliseconds.
pub(crate) const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

//= references/rfc/rfc8305.txt#section-5
//# The Connection Attempt Delay MUST have a lower bound, especially if
//# it is computed using historical data.  More specifically, a
//# subsequent connection MUST NOT be started within 10 milliseconds of
//# the previous attempt.
//= references/rfc/rfc8305.txt#section-8
//#    o  Minimum Connection Attempt Delay (Section 5): The minimum time to
//#       wait between connection attempts.  Recommended to be 100
//#       milliseconds.  MUST NOT be less than 10 milliseconds.
pub(crate) const MIN_ATTEMPT_DELAY: Duration = Duration::from_millis(10);

//= references/rfc/rfc8305.txt#section-5
//# The Connection Attempt
//# Delay SHOULD have an upper bound, referred to as the "Maximum
//# Connection Attempt Delay".  The current recommended value is 2
//# seconds.
//= references/rfc/rfc8305.txt#section-8
//#    o  Maximum Connection Attempt Delay (Section 5): The maximum time to
//#       wait between connection attempts.  Recommended to be 2 seconds.
const MAX_ATTEMPT_DELAY: Duration = Duration::from_secs(2);

//= references/rfc/rfc8305.txt#section-8
//#    o  First Address Family Count (Section 4): The number of addresses
//#       belonging to the first address family (such as IPv6) that should
//#       be attempted before attempting another address family.
//#       Recommended to be 1; 2 may be used to more aggressively favor a
//#       particular address family.
const FIRST_ADDRESS_FAMILY_COUNT: usize = 1;

const _: () = {
    assert!(HAPPY_EYEBALLS_DELAY.as_millis() >= MIN_ATTEMPT_DELAY.as_millis());
    assert!(HAPPY_EYEBALLS_DELAY.as_millis() <= MAX_ATTEMPT_DELAY.as_millis());
    assert!(FIRST_ADDRESS_FAMILY_COUNT >= 1);
};

#[cfg(any(test, feature = "__fuzz"))]
pub(crate) fn interleave_addrs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    interleave(addrs)
}

fn is_canonical_ipv6(addr: SocketAddr) -> bool {
    addr.ip().to_canonical().is_ipv6()
}

fn interleave<M: Copy + Into<SocketAddr>>(addrs: &[M]) -> Vec<M> {
    // Interleave by canonical address family so neither starves the other and
    // IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) align with
    // `AddressFamily::apply`. The family of the first address leads,
    // preserving any caller-expressed preference (e.g.
    // `AddressFamily::PreferIpv4` puts IPv4 first).
    //= references/rfc/rfc8305.txt#section-4
    //# It is important that the ordered list involve all
    //# addresses from both families that have been received by this point,
    //# as this allows the client to get the racing effect of Happy Eyeballs
    //# for the entire list, not just the first IPv4 and first IPv6
    //# addresses.
    //= references/rfc/rfc8305.txt#section-4
    //# Next, the client SHOULD modify the ordered list to interleave address
    //# families.  Whichever address family is first in the list should be
    //# followed by an address of the other address family; that is, if the
    //# first address in the sorted list is IPv6, then the first IPv4 address
    //# should be moved up in the list to be second in the list.
    let lead_is_v6 = addrs.first().is_none_or(|&a| is_canonical_ipv6(a.into()));
    let (v6, v4): (Vec<&M>, Vec<&M>) = addrs.iter().partition(|&&a| is_canonical_ipv6(a.into()));
    let mut result = Vec::with_capacity(addrs.len());
    let (mut first, mut second) = if lead_is_v6 {
        (v6.into_iter(), v4.into_iter())
    } else {
        (v4.into_iter(), v6.into_iter())
    };
    loop {
        let before = result.len();
        result.extend(first.by_ref().take(FIRST_ADDRESS_FAMILY_COUNT).copied());
        if let Some(&addr) = second.next() {
            result.push(addr);
        }
        if result.len() == before {
            break;
        }
    }
    result
}

/// The native dialing task reports the first poll that actually invoked its
/// connector. A singleton or the last candidate has no successor to wake.
pub(crate) struct AttemptStart {
    now: Option<fn() -> Instant>,
    next: Option<futures_channel::oneshot::Sender<Instant>>,
    fallback: Option<futures_channel::oneshot::Sender<Instant>>,
    tcp: Option<PendingTcp>,
}

#[cfg(test)]
impl Default for AttemptStart {
    fn default() -> Self {
        Self {
            now: Some(Instant::now),
            next: None,
            fallback: None,
            tcp: None,
        }
    }
}

/// Only managed TCP attempts need to distinguish a pending socket from
/// middleware waiting before invocation or after the socket has connected.
#[derive(Clone, Default)]
pub(crate) struct PendingTcp(Arc<TcpInterval>);

#[derive(Default)]
struct TcpInterval {
    start: OnceLock<Instant>,
    end: OnceLock<Instant>,
}

impl PendingTcp {
    /// The supervisor can finish cancellation on another thread before the
    /// losing attempt drops. Classify at selection time, not at drop time.
    pub(crate) fn stalled_at(&self, selected: Instant) -> bool {
        self.pending_at(selected)
            && self
                .0
                .start
                .get()
                .is_some_and(|&at| selected.saturating_duration_since(at) >= HAPPY_EYEBALLS_DELAY)
    }

    pub(crate) fn pending_at(&self, at: Instant) -> bool {
        self.0.start.get().is_some_and(|start| *start <= at)
            && self.0.end.get().is_none_or(|&end| end > at)
    }
}

impl AttemptStart {
    pub(crate) const fn unobserved() -> Self {
        Self {
            now: None,
            next: None,
            fallback: None,
            tcp: None,
        }
    }

    pub(crate) fn for_runtime<R: RuntimeCompletion>() -> Self {
        Self {
            now: Some(R::now),
            next: None,
            fallback: None,
            tcp: None,
        }
    }

    pub(crate) fn track_tcp(&mut self) -> PendingTcp {
        self.tcp.get_or_insert_default().clone()
    }

    #[cfg(test)]
    pub(crate) fn channel() -> (Self, futures_channel::oneshot::Receiver<Instant>) {
        let (tx, rx) = futures_channel::oneshot::channel();
        (
            Self {
                next: Some(tx),
                ..Self::default()
            },
            rx,
        )
    }

    pub(crate) fn channel_for<R: RuntimeCompletion>()
    -> (Self, futures_channel::oneshot::Receiver<Instant>) {
        let (tx, rx) = futures_channel::oneshot::channel();
        (
            Self {
                now: Some(R::now),
                next: Some(tx),
                fallback: None,
                tcp: None,
            },
            rx,
        )
    }

    pub(crate) fn is_observed(&self) -> bool {
        self.next.is_some() || self.fallback.is_some() || self.tcp.is_some()
    }

    pub(crate) fn fallback_clock(&mut self) -> futures_channel::oneshot::Receiver<Instant> {
        let (tx, rx) = futures_channel::oneshot::channel();
        self.fallback = Some(tx);
        rx
    }

    fn record(self, pending: bool) -> Option<(PendingTcp, fn() -> Instant)> {
        if !self.is_observed() {
            return None;
        }
        let Some(now) = self.now else {
            debug_assert!(false, "observed AttemptStart must carry a runtime clock");
            return None;
        };
        let at = now();
        let tcp = self.tcp.filter(|_| pending);
        if let Some(tcp) = &tcp {
            let _ = tcp.0.start.set(at);
        }
        for tx in [self.next, self.fallback].into_iter().flatten() {
            let _ = tx.send(at);
        }
        tcp.map(|tcp| (tcp, now))
    }

    #[cfg(feature = "smol")]
    pub(crate) fn observe_blocking<T>(self, connect: impl FnOnce() -> T) -> T {
        let tcp = self.record(true);
        let result = connect();
        if let Some((tcp, now)) = tcp {
            let _ = tcp.0.end.set(now());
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
                && let Some((tcp, now)) = &tcp
            {
                let _ = tcp.0.end.set(now());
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

enum RaceEvent<T, A> {
    Completed(usize, Attempt<T>),
    Admitted(io::Result<Admission<A>>),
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
    race_candidates::<R, _, _, _, _, _>(
        addrs,
        &mut None,
        ready(()),
        |_| async { reserve().await.map(Admission::Ready) },
        |slot, addr, index, started| {
            let route_is_current = &route_is_current;
            let connect = &connect;
            ControlFlow::Continue(async move {
                if !route_is_current() {
                    return Attempt::Reroute;
                }
                // Unmanaged TCP and QUIC retain their existing retry policy.
                match observed(observer, kind, addr, None, index, async {
                    connect(slot, addr, started).await
                })
                .await
                {
                    Ok(stream) => Attempt::Connected(stream),
                    Err(error) => Attempt::RetryableFailure(error),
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

/// Keep the full identity, including any membership generation, through
/// interleaving and capacity admission. Return the original candidate index
/// in race order, even when older attempts have been removed from the list.
/// A skipped slot never starts a timer.
/// After the stagger, a warm alternative may still defer parallel attempts.
/// Once the first attempt ends, subsequent addresses need no such permission.
/// Leave the last retryable error with the caller if the winner is later
/// withdrawn during setup. Return it directly when the race itself fails.
pub(crate) async fn race_candidates<R, M, A, T, Reserve, Dial>(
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
    let Some(&first) = addrs.first() else {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no addresses to connect to",
        )
        .into());
    };
    if addrs.len() == 1 {
        let Admission::Ready(slot) = reserve(first).await? else {
            return Ok(None);
        };
        let attempt = match dial(slot, first, 0, AttemptStart::for_runtime::<R>()) {
            ControlFlow::Break(ready) => return Ok(Some((ready, first, 0))),
            ControlFlow::Continue(attempt) => attempt,
        };
        return match attempt.await {
            Attempt::Connected(stream) => Ok(Some((stream, first, 0))),
            Attempt::SkipMember | Attempt::Reroute => Ok(None),
            Attempt::RetryableFailure(error) | Attempt::Fatal(error) => Err(error),
        };
    }

    let addrs = interleave(addrs);
    let mut next = 0;
    let mut starting = None::<futures_channel::oneshot::Receiver<Instant>>;
    let mut latest_id = None::<usize>;
    let mut attempts = Vec::<(usize, M, std::pin::Pin<Box<Dial>>)>::new();
    let mut last_start = None;
    let mut delay = pin!(None::<SleepUntil<R>>);
    let mut admission = pin!(None::<Reserve>);
    let mut allow_parallel = pin!(allow_parallel);
    loop {
        if attempts.is_empty() && next == addrs.len() {
            return failure.take().map_or(Ok(None), Err);
        }
        let event = poll_fn(|cx| {
            let completed = attempts
                .iter_mut()
                .enumerate()
                .find_map(|(index, (_, _, attempt))| match attempt.as_mut().poll(cx) {
                    Poll::Ready(result) => Some(RaceEvent::Completed(index, result)),
                    Poll::Pending => None,
                });
            if let Some(rx) = starting.as_mut()
                && let Poll::Ready(result) = std::pin::Pin::new(rx).poll(cx)
            {
                starting = None;
                if let Ok(at) = result {
                    last_start = Some(at);
                    let latest_completed = matches!(
                        &completed,
                        Some(RaceEvent::Completed(index, _)) if latest_id == Some(attempts[*index].0)
                    );
                    let spacing = if latest_id.is_none() || latest_completed {
                        MIN_ATTEMPT_DELAY
                    } else {
                        HAPPY_EYEBALLS_DELAY
                    };
                    let deadline = at.checked_add(spacing).filter(|&end| R::now() < end);
                    delay.set(deadline.map(SleepUntil::<R>::new));
                }
            }
            if let Some(completed) = completed {
                return Poll::Ready(completed);
            }
            //= references/rfc/rfc8305.txt#section-5
            //# In order
            //# to avoid unreasonable network load, connection attempts SHOULD NOT be
            //# made simultaneously.  Instead, one connection attempt to a single
            //# address is started first, followed by the others in the list, one at
            //# a time.  Starting a new connection attempt does not affect previous
            //# attempts, as multiple connection attempts may occur in parallel.
            if next < addrs.len() && starting.is_none() {
                if admission.is_none()
                    && delay
                        .as_mut()
                        .as_pin_mut()
                        .is_none_or(|timer| timer.poll(cx).is_ready())
                {
                    delay.set(None);
                    if next == 1
                        && !attempts.is_empty()
                        && allow_parallel.as_mut().poll(cx).is_pending()
                    {
                        return Poll::Pending;
                    }
                    admission.set(Some(reserve(addrs[next])));
                }
                if let Some(slot) = admission.as_mut().as_pin_mut()
                    && let Poll::Ready(result) = slot.poll(cx)
                {
                    return Poll::Ready(RaceEvent::Admitted(result));
                }
            }
            Poll::Pending
        })
        .await;
        match event {
            RaceEvent::Completed(index, result) => {
                // A layer can finish before a supervisor on another thread
                // reports its first poll. Wait for the receipt or revocation.
                let (id, addr, finished) = attempts.remove(index);
                drop(finished);
                let was_latest = latest_id == Some(id);
                if was_latest {
                    latest_id = None;
                }
                match result {
                    //= references/rfc/rfc8305.txt#section-5
                    //# Once one of the connection attempts succeeds (generally when the TCP
                    //# handshake completes), all other connections attempts that have not
                    //# yet succeeded SHOULD be canceled.
                    //= references/rfc/rfc8305.txt#section-5
                    //# Any address that was not yet
                    //# attempted as a connection SHOULD be ignored.
                    Attempt::Connected(stream) => return Ok(Some((stream, addr, id))),
                    Attempt::Reroute => return Ok(None),
                    Attempt::Fatal(error) => return Err(error),
                    Attempt::RetryableFailure(error) => *failure = Some(error),
                    Attempt::SkipMember => {}
                }
                if was_latest && starting.is_none() && admission.is_none() && next < addrs.len() {
                    let deadline = last_start
                        .and_then(|at| at.checked_add(MIN_ATTEMPT_DELAY))
                        .filter(|&end| R::now() < end);
                    delay.set(deadline.map(SleepUntil::<R>::new));
                }
            }
            RaceEvent::Admitted(slot) => {
                admission.set(None);
                delay.set(None);
                //= references/rfc/rfc8305.txt#section-6
                //# If the removed address had not yet
                //# had a connection attempt started, it SHOULD be removed from the list
                //# of addresses to try.
                let slot = match slot? {
                    Admission::Ready(slot) => slot,
                    Admission::SkipMember => {
                        next += 1;
                        continue;
                    }
                    Admission::Reroute => return Ok(None),
                };
                let id = next;
                let addr = addrs[next];
                let (started, rx) = if next + 1 < addrs.len() {
                    let (started, rx) = AttemptStart::channel_for::<R>();
                    (started, Some(rx))
                } else {
                    (AttemptStart::for_runtime::<R>(), None)
                };
                // Admission may have claimed a sender. Commit that handoff
                // before polling an older candidate that could now be ready.
                let attempt = match dial(slot, addr, next, started) {
                    ControlFlow::Break(ready) => return Ok(Some((ready, addr, id))),
                    ControlFlow::Continue(attempt) => attempt,
                };
                starting = rx;
                latest_id = Some(id);
                attempts.push((id, addr, Box::pin(attempt)));
                next += 1;
            }
        }
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
    use std::future::{Future, pending};
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
    use std::ops::ControlFlow;
    use std::pin::Pin;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};
    use std::time::{Duration, Instant};

    use futures_channel::oneshot;
    use parking_lot::Mutex;

    use super::{
        Admission, Attempt, AttemptStart, HAPPY_EYEBALLS_DELAY, MIN_ATTEMPT_DELAY, PendingTcp,
        interleave, is_canonical_ipv6, race, race_candidates, race_while,
    };
    use crate::error::AioductError;
    use crate::mode::SendMode;
    use crate::observer::{ConnectAttempt, ConnectAttemptObserver, TransportKind};
    use crate::runtime::transport::{DialTicket, DisposalReceipt, connect_send};
    use crate::runtime::{
        ConnectorSend, RuntimeCompletion, RuntimePoll, SocketConfig, TransportLifetime,
    };
    use crate::timeout::race_deadline;

    const MAX_STALLED_POLLS: usize = 4_096;
    const MAX_DRIVE_STEPS: usize = 4_096;

    // ── Deterministic virtual-clock runtime (no real sleeps or sockets) ──────

    struct FuzzClockState {
        origin: Instant,
        elapsed: Duration,
        next_id: u64,
        timers: BTreeMap<(Instant, u64), Waker>,
    }

    #[derive(Clone)]
    struct FuzzClock {
        state: Arc<Mutex<FuzzClockState>>,
    }

    fn current_instant(origin: Instant, elapsed: Duration) -> Instant {
        origin.checked_add(elapsed).unwrap_or(origin)
    }

    impl FuzzClock {
        fn new() -> Self {
            Self {
                state: Arc::new(Mutex::new(FuzzClockState {
                    origin: Instant::now(),
                    elapsed: Duration::ZERO,
                    next_id: 0,
                    timers: BTreeMap::new(),
                })),
            }
        }

        fn now(&self) -> Instant {
            let state = self.state.lock();
            current_instant(state.origin, state.elapsed)
        }

        fn advance_to(&self, target: Instant) {
            let mut wakers = Vec::new();
            {
                let mut state = self.state.lock();
                let current = current_instant(state.origin, state.elapsed);
                let delta = target.saturating_duration_since(current);
                if !delta.is_zero() {
                    let candidate = state.elapsed.saturating_add(delta);
                    if state.origin.checked_add(candidate).is_some() {
                        state.elapsed = candidate;
                    }
                }
                let now = current_instant(state.origin, state.elapsed);
                while let Some((&(deadline, id), _)) = state.timers.first_key_value() {
                    if deadline > now {
                        break;
                    }
                    if let Some(waker) = state.timers.remove(&(deadline, id)) {
                        wakers.push(waker);
                    }
                }
            }
            for waker in wakers {
                waker.wake();
            }
        }

        fn next_deadline(&self) -> Option<Instant> {
            self.state
                .lock()
                .timers
                .first_key_value()
                .map(|(&(deadline, _), _)| deadline)
        }

        fn pending_timers(&self) -> usize {
            self.state.lock().timers.len()
        }

        fn sleep(&self, duration: Duration) -> FuzzSleep {
            let target = self.now().checked_add(duration);
            FuzzSleep {
                clock: self.clone(),
                target,
                registered_id: None,
            }
        }

        fn sleep_until(&self, deadline: Instant) -> FuzzSleep {
            FuzzSleep {
                clock: self.clone(),
                target: Some(deadline),
                registered_id: None,
            }
        }
    }

    struct FuzzSleep {
        clock: FuzzClock,
        target: Option<Instant>,
        registered_id: Option<u64>,
    }

    impl Future for FuzzSleep {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let this = self.as_mut().get_mut();
            let Some(deadline) = this.target else {
                return Poll::Pending;
            };
            let mut state = this.clock.state.lock();
            let now = current_instant(state.origin, state.elapsed);
            if now >= deadline {
                if let Some(id) = this.registered_id.take() {
                    state.timers.remove(&(deadline, id));
                }
                return Poll::Ready(());
            }
            let id = match this.registered_id {
                Some(id) => id,
                None => {
                    let id = state.next_id;
                    state.next_id = state.next_id.wrapping_add(1);
                    this.registered_id = Some(id);
                    id
                }
            };
            state.timers.insert((deadline, id), cx.waker().clone());
            Poll::Pending
        }
    }

    impl Drop for FuzzSleep {
        fn drop(&mut self) {
            if let Some(id) = self.registered_id.take()
                && let Some(deadline) = self.target
            {
                self.clock.state.lock().timers.remove(&(deadline, id));
            }
        }
    }

    #[derive(Default)]
    struct ReadyQueue {
        order: VecDeque<u64>,
        queued: HashSet<u64>,
    }

    impl ReadyQueue {
        fn push(&mut self, id: u64) {
            if self.queued.insert(id) {
                self.order.push_back(id);
            }
        }

        fn pop(&mut self) -> Option<u64> {
            let id = self.order.pop_front()?;
            self.queued.remove(&id);
            Some(id)
        }

        fn clear(&mut self) {
            self.order.clear();
            self.queued.clear();
        }
    }

    struct TaskWaker {
        task_id: u64,
        ready: Arc<Mutex<ReadyQueue>>,
    }

    impl Wake for TaskWaker {
        fn wake(self: Arc<Self>) {
            self.ready.lock().push(self.task_id);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.ready.lock().push(self.task_id);
        }
    }

    struct RootWaker(Arc<AtomicBool>);

    impl Wake for RootWaker {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    type BoxedTask = Pin<Box<dyn Future<Output = ()> + 'static>>;

    struct FuzzContext {
        clock: FuzzClock,
        next_task_id: Cell<u64>,
        tasks: RefCell<HashMap<u64, BoxedTask>>,
        ready: Arc<Mutex<ReadyQueue>>,
    }

    impl FuzzContext {
        fn new() -> Self {
            Self {
                clock: FuzzClock::new(),
                next_task_id: Cell::new(0),
                tasks: RefCell::new(HashMap::new()),
                ready: Arc::new(Mutex::new(ReadyQueue::default())),
            }
        }

        fn spawn(&self, future: BoxedTask) {
            let id = self.next_task_id.get();
            self.next_task_id.set(id.wrapping_add(1));
            self.tasks.borrow_mut().insert(id, future);
            self.ready.lock().push(id);
        }

        fn pending_tasks(&self) -> usize {
            self.tasks.borrow().len()
        }

        fn run_until_stalled(&self) {
            for _ in 0..MAX_STALLED_POLLS {
                let Some(task_id) = self.ready.lock().pop() else {
                    return;
                };
                let Some(mut task) = self.tasks.borrow_mut().remove(&task_id) else {
                    continue;
                };
                let waker = Waker::from(Arc::new(TaskWaker {
                    task_id,
                    ready: Arc::clone(&self.ready),
                }));
                let mut cx = Context::from_waker(&waker);
                let outcome = task.as_mut().poll(&mut cx);
                if outcome.is_pending() {
                    self.tasks.borrow_mut().insert(task_id, task);
                } else {
                    drop(task);
                }
            }
            assert!(
                self.ready.lock().order.is_empty(),
                "happy_eyeballs fuzz runtime exceeded {MAX_STALLED_POLLS} spawned-task polls"
            );
        }

        fn drain_tasks(&self) {
            loop {
                let batch: Vec<BoxedTask> = {
                    let mut tasks = self.tasks.borrow_mut();
                    if tasks.is_empty() {
                        break;
                    }
                    tasks.drain().map(|(_, task)| task).collect()
                };
                self.ready.lock().clear();
                drop(batch);
            }
        }
    }

    thread_local! {
        static FUZZ_CTX: RefCell<Option<Rc<FuzzContext>>> = const { RefCell::new(None) };
    }

    fn current_ctx() -> Option<Rc<FuzzContext>> {
        FUZZ_CTX
            .try_with(|slot| slot.borrow().clone())
            .ok()
            .flatten()
    }

    struct FuzzRuntime;

    impl FuzzRuntime {
        fn enter<T>(f: impl FnOnce(&Rc<FuzzContext>) -> T) -> T {
            struct RestoreGuard(Option<Rc<FuzzContext>>);
            impl Drop for RestoreGuard {
                fn drop(&mut self) {
                    let _ = FUZZ_CTX.try_with(|slot| {
                        *slot.borrow_mut() = self.0.take();
                    });
                }
            }

            struct DrainGuard(Rc<FuzzContext>);
            impl Drop for DrainGuard {
                fn drop(&mut self) {
                    self.0.drain_tasks();
                }
            }

            let ctx = Rc::new(FuzzContext::new());
            let prev = FUZZ_CTX.with(|slot| slot.borrow_mut().replace(Rc::clone(&ctx)));
            let _restore = RestoreGuard(prev);
            let _drain = DrainGuard(Rc::clone(&ctx));
            f(&ctx)
        }
    }

    impl RuntimeCompletion for FuzzRuntime {
        type Mode = SendMode;
        type Sleep = FuzzSleep;

        fn now() -> Instant {
            current_ctx().map_or_else(Instant::now, |ctx| ctx.clock.now())
        }

        fn system_time() -> std::time::SystemTime {
            std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
        }

        fn sleep(duration: Duration) -> Self::Sleep {
            current_ctx()
                .map_or_else(FuzzClock::new, |ctx| ctx.clock.clone())
                .sleep(duration)
        }

        fn sleep_until(deadline: Instant) -> Self::Sleep {
            current_ctx()
                .map_or_else(FuzzClock::new, |ctx| ctx.clock.clone())
                .sleep_until(deadline)
        }

        fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
            let run = |ctx: &Rc<FuzzContext>| match drive_until_done_or_cancel(ctx, future, None) {
                DriveOutcome::Finished(output) => Ok(output),
                DriveOutcome::Cancelled | DriveOutcome::Stalled => Err(AioductError::Timeout),
            };
            if let Some(ctx) = current_ctx() {
                run(&ctx)
            } else {
                FuzzRuntime::enter(run)
            }
        }
    }

    impl RuntimePoll for FuzzRuntime {
        fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
            if let Some(ctx) = current_ctx() {
                ctx.spawn(Box::pin(future));
            }
        }
    }

    enum DriveOutcome<T> {
        Finished(T),
        Cancelled,
        Stalled,
    }

    fn drive_until_done_or_cancel<F: Future>(
        ctx: &Rc<FuzzContext>,
        future: F,
        cancel_after_ms: Option<u64>,
    ) -> DriveOutcome<F::Output> {
        let start = ctx.clock.now();
        let cancel_at = cancel_after_ms.and_then(|ms| start.checked_add(Duration::from_millis(ms)));
        let mut future = std::pin::pin!(future);
        let root_ready = Arc::new(AtomicBool::new(true));
        let root_waker = Waker::from(Arc::new(RootWaker(Arc::clone(&root_ready))));
        let mut cx = Context::from_waker(&root_waker);

        for _ in 0..MAX_DRIVE_STEPS {
            if root_ready.swap(false, Ordering::AcqRel)
                && let Poll::Ready(output) = future.as_mut().poll(&mut cx)
            {
                return DriveOutcome::Finished(output);
            }

            ctx.run_until_stalled();

            if root_ready.load(Ordering::Acquire) {
                continue;
            }

            if let Some(cancel_at) = cancel_at {
                match ctx.clock.next_deadline() {
                    Some(deadline) if deadline < cancel_at => {
                        ctx.clock.advance_to(deadline);
                        continue;
                    }
                    _ => {
                        ctx.clock.advance_to(cancel_at);
                        return DriveOutcome::Cancelled;
                    }
                }
            }

            if let Some(deadline) = ctx.clock.next_deadline() {
                ctx.clock.advance_to(deadline);
                continue;
            }

            return DriveOutcome::Stalled;
        }

        assert!(
            ctx.pending_tasks() == 0 && ctx.clock.pending_timers() == 0,
            "happy_eyeballs fuzz driver exceeded {MAX_DRIVE_STEPS} steps (possible busy-spin loop)"
        );
        DriveOutcome::Stalled
    }

    fn drain_spawned_tasks_to_completion(ctx: &Rc<FuzzContext>) {
        for _ in 0..MAX_DRIVE_STEPS {
            ctx.run_until_stalled();
            if ctx.pending_tasks() == 0 {
                return;
            }
            let Some(deadline) = ctx.clock.next_deadline() else {
                return;
            };
            ctx.clock.advance_to(deadline);
        }
    }

    // ── Public fuzz input specs ──────────────────────────────────────────────

    #[derive(Clone, Copy, Debug)]
    pub enum FuzzAddrSpec {
        V4 { octet: u8, port: u16 },
        V6 { host: u8, port: u16, flowinfo: u32 },
        V4MappedV6 { octet: u8, port: u16, flowinfo: u32 },
    }

    impl FuzzAddrSpec {
        fn into_socket_addr(self) -> SocketAddr {
            match self {
                Self::V4 { octet, port } => {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, octet)), port)
                }
                Self::V6 {
                    host,
                    port,
                    flowinfo,
                } => SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, u16::from(host)),
                    port,
                    flowinfo,
                    0,
                )),
                Self::V4MappedV6 {
                    octet,
                    port,
                    flowinfo,
                } => SocketAddr::V6(SocketAddrV6::new(
                    Ipv4Addr::new(192, 0, 2, octet).to_ipv6_mapped(),
                    port,
                    flowinfo,
                    0,
                )),
            }
        }
    }

    #[derive(Clone, Copy, Debug)]
    pub enum FuzzAdmissionSpec {
        Ready { delay_ms: u16 },
        SkipMember { delay_ms: u16 },
        Reroute { delay_ms: u16 },
        IoError { delay_ms: u16 },
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FuzzAttemptOutcome {
        Connected,
        RetryableFailure,
        Fatal,
        SkipMember,
        Reroute,
        Hang,
    }

    #[derive(Clone, Copy, Debug)]
    pub enum FuzzDialMode {
        Async {
            delay_ms: u16,
            outcome: FuzzAttemptOutcome,
            track_tcp: bool,
            use_fallback_clock: bool,
        },
        BreakImmediate,
        DropStartWithoutObserving {
            outcome: FuzzAttemptOutcome,
        },
    }

    #[derive(Clone, Copy, Debug)]
    pub struct FuzzCandidateSpec {
        pub addr: FuzzAddrSpec,
        pub generation: u64,
        pub admission: FuzzAdmissionSpec,
        pub dial: FuzzDialMode,
    }

    #[derive(Clone, Copy, Debug)]
    pub enum FuzzParallelGate {
        Immediate,
        DelayMs(u16),
        Never,
    }

    #[derive(Clone, Copy, Debug)]
    pub struct FuzzSupervisedCandidateSpec {
        pub addr: FuzzAddrSpec,
        pub reserve_delay_ms: u16,
        pub reserve_error: bool,
        pub connect_delay_ms: u16,
        pub connect_succeeds: bool,
        pub connect_hangs: bool,
        pub cleanup_delay_ms: u8,
    }

    // ── Part 1: RFC 8305 §4 interleaving oracle ──────────────────────────────

    pub fn check_interleave(specs: &[FuzzAddrSpec]) {
        let addrs: Vec<SocketAddr> = specs
            .iter()
            .take(32)
            .map(|spec| spec.into_socket_addr())
            .collect();
        let out = interleave(&addrs);

        assert_eq!(out.len(), addrs.len(), "interleave must preserve length");

        let mut in_counts: HashMap<SocketAddr, usize> = HashMap::new();
        for &addr in &addrs {
            *in_counts.entry(addr).or_default() += 1;
        }
        let mut out_counts: HashMap<SocketAddr, usize> = HashMap::new();
        for &addr in &out {
            *out_counts.entry(addr).or_default() += 1;
        }
        assert_eq!(
            out_counts, in_counts,
            "interleave must be an exact permutation of its input"
        );

        for (spec, &addr) in specs.iter().take(32).zip(&addrs) {
            if matches!(spec, FuzzAddrSpec::V4MappedV6 { .. }) {
                assert!(
                    !is_canonical_ipv6(addr),
                    "IPv4-mapped IPv6 {addr} must be classified as canonical IPv4"
                );
            }
        }

        if let Some(&first) = addrs.first() {
            let lead_is_v6 = is_canonical_ipv6(first);
            assert_eq!(
                is_canonical_ipv6(out[0]),
                lead_is_v6,
                "interleave must preserve the leading canonical address family"
            );

            let in_v6: Vec<SocketAddr> = addrs
                .iter()
                .copied()
                .filter(|&a| is_canonical_ipv6(a))
                .collect();
            let out_v6: Vec<SocketAddr> = out
                .iter()
                .copied()
                .filter(|&a| is_canonical_ipv6(a))
                .collect();
            assert_eq!(
                out_v6, in_v6,
                "interleave must preserve relative order within canonical IPv6"
            );

            let in_v4: Vec<SocketAddr> = addrs
                .iter()
                .copied()
                .filter(|&a| !is_canonical_ipv6(a))
                .collect();
            let out_v4: Vec<SocketAddr> = out
                .iter()
                .copied()
                .filter(|&a| !is_canonical_ipv6(a))
                .collect();
            assert_eq!(
                out_v4, in_v4,
                "interleave must preserve relative order within canonical IPv4"
            );

            let pairs = in_v6.len().min(in_v4.len());
            for (idx, &addr) in out.iter().take(2 * pairs).enumerate() {
                let expected_v6 = if idx % 2 == 0 {
                    lead_is_v6
                } else {
                    !lead_is_v6
                };
                assert_eq!(
                    is_canonical_ipv6(addr),
                    expected_v6,
                    "interleave must alternate canonical families while both remain (index {idx})"
                );
            }
            let surplus_is_v6 = in_v6.len() > in_v4.len();
            for (offset, &addr) in out.iter().skip(2 * pairs).enumerate() {
                assert_eq!(
                    is_canonical_ipv6(addr),
                    surplus_is_v6,
                    "surplus tail must contain only the remaining family (index {})",
                    2 * pairs + offset
                );
            }
        }

        assert_eq!(
            interleave(&out),
            out,
            "interleave must be idempotent on already-interleaved output"
        );
    }

    // ── Part 2: PendingTcp & AttemptStart unit-level invariants ──────────────

    pub fn check_pending_tcp_and_attempt_start(
        delay_ms: u16,
        probe_offset_ms: u16,
        drop_before_ready: bool,
        use_unobserved: bool,
    ) {
        let delay = Duration::from_millis(u64::from(delay_ms.min(1_000)));
        let probe_offset = Duration::from_millis(u64::from(probe_offset_ms.min(1_500)));

        FuzzRuntime::enter(|ctx| {
            let start_t0 = ctx.clock.now();

            if use_unobserved {
                let mut start = AttemptStart::unobserved();
                assert!(!start.is_observed());
                let _ = start.track_tcp();
                assert!(start.is_observed());
                return;
            }

            let (mut start, mut next_rx) = AttemptStart::channel_for::<FuzzRuntime>();
            let pending_tcp = start.track_tcp();
            let mut fallback_rx = start.fallback_clock();
            assert!(start.is_observed());
            assert!(!pending_tcp.pending_at(start_t0));
            assert!(!pending_tcp.stalled_at(start_t0 + HAPPY_EYEBALLS_DELAY));

            let fut = AttemptStart::observe_with(move || start, async move {
                if !delay.is_zero() {
                    FuzzRuntime::sleep(delay).await;
                }
                42u8
            });

            let cancel = if drop_before_ready && !delay.is_zero() {
                Some(u64::from(delay_ms.min(1_000)) / 2)
            } else {
                None
            };

            let outcome = drive_until_done_or_cancel(ctx, fut, cancel);
            let next_ts = next_rx.try_recv().ok().flatten();
            let fallback_ts = fallback_rx.try_recv().ok().flatten();

            assert_eq!(next_ts, Some(start_t0));
            assert_eq!(fallback_ts, Some(start_t0));

            if delay.is_zero() {
                assert!(matches!(outcome, DriveOutcome::Finished(42)));
                assert!(
                    !pending_tcp.pending_at(start_t0),
                    "synchronously-ready attempt must not mark PendingTcp as pending"
                );
                assert!(!pending_tcp.stalled_at(start_t0 + HAPPY_EYEBALLS_DELAY));
            } else {
                let probe_at = start_t0.checked_add(probe_offset).unwrap_or(start_t0);
                match outcome {
                    DriveOutcome::Finished(42) => {
                        let end_at = start_t0 + delay;
                        assert_eq!(ctx.clock.now(), end_at);
                        assert!(pending_tcp.pending_at(start_t0));
                        assert!(!pending_tcp.pending_at(end_at));
                        assert!(!pending_tcp.stalled_at(end_at));
                        let expected_pending = probe_at >= start_t0 && probe_at < end_at;
                        assert_eq!(pending_tcp.pending_at(probe_at), expected_pending);
                        let expected_stalled = expected_pending
                            && probe_at.saturating_duration_since(start_t0) >= HAPPY_EYEBALLS_DELAY;
                        assert_eq!(pending_tcp.stalled_at(probe_at), expected_stalled);
                    }
                    DriveOutcome::Cancelled => {
                        assert!(pending_tcp.pending_at(start_t0));
                        assert!(pending_tcp.pending_at(probe_at));
                        assert_eq!(
                            pending_tcp.stalled_at(probe_at),
                            probe_at.saturating_duration_since(start_t0) >= HAPPY_EYEBALLS_DELAY
                        );
                    }
                    DriveOutcome::Finished(other) => {
                        assert_eq!(other, 42, "unexpected observe_with return value");
                    }
                    DriveOutcome::Stalled => {
                        assert!(delay.is_zero(), "observe_with stalled unexpectedly");
                    }
                }
            }

            assert_eq!(ctx.clock.pending_timers(), 0);
        });
    }

    // ── Part 3: Direct `race_candidates` virtual-clock harness ───────────────

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct FuzzMember {
        addr: SocketAddr,
        spec_idx: usize,
        generation: u64,
    }

    impl From<FuzzMember> for SocketAddr {
        fn from(value: FuzzMember) -> Self {
            value.addr
        }
    }

    struct SlotToken {
        live_slots: Rc<Cell<usize>>,
    }

    impl SlotToken {
        fn new(live_slots: Rc<Cell<usize>>) -> Self {
            live_slots.set(live_slots.get() + 1);
            Self { live_slots }
        }
    }

    impl Drop for SlotToken {
        fn drop(&mut self) {
            self.live_slots.set(self.live_slots.get().saturating_sub(1));
        }
    }

    struct AttemptRecord {
        race_index: usize,
        member: FuzzMember,
        admitted_at: Instant,
        observed_start_at: Option<Instant>,
        completed_at: Option<Instant>,
        returned_pending_first_poll: bool,
        disposed: bool,
        pending_tcp: Option<PendingTcp>,
        fallback_rx: Option<oneshot::Receiver<Instant>>,
    }

    #[derive(Default)]
    struct RaceTrace {
        admissions: Vec<(FuzzMember, Instant)>,
        attempts: Vec<AttemptRecord>,
        active_handles: usize,
    }

    struct TrackedHandle {
        trace: Rc<RefCell<RaceTrace>>,
        record_idx: usize,
        member: FuzzMember,
        race_index: usize,
        _slot: SlotToken,
        armed: bool,
    }

    impl TrackedHandle {
        fn new(
            trace: Rc<RefCell<RaceTrace>>,
            record_idx: usize,
            member: FuzzMember,
            race_index: usize,
            slot: SlotToken,
        ) -> Self {
            trace.borrow_mut().active_handles += 1;
            Self {
                trace,
                record_idx,
                member,
                race_index,
                _slot: slot,
                armed: true,
            }
        }
    }

    impl Drop for TrackedHandle {
        fn drop(&mut self) {
            if self.armed {
                self.armed = false;
                let mut trace = self.trace.borrow_mut();
                trace.active_handles = trace.active_handles.saturating_sub(1);
                if let Some(rec) = trace.attempts.get_mut(self.record_idx) {
                    rec.disposed = true;
                }
            }
        }
    }

    pub fn run_race_candidates_scenario(
        specs: &[FuzzCandidateSpec],
        parallel_gate: FuzzParallelGate,
        cancel_after_ms: Option<u16>,
    ) {
        let specs: Vec<FuzzCandidateSpec> = specs.iter().copied().take(8).collect();
        let members: Vec<FuzzMember> = specs
            .iter()
            .enumerate()
            .map(|(spec_idx, spec)| FuzzMember {
                addr: spec.addr.into_socket_addr(),
                spec_idx,
                generation: spec.generation,
            })
            .collect();
        let expected_order = interleave(&members);

        FuzzRuntime::enter(|ctx| {
            let t0 = ctx.clock.now();
            let live_slots = Rc::new(Cell::new(0usize));
            let trace = Rc::new(RefCell::new(RaceTrace::default()));

            let allow_parallel = async {
                match parallel_gate {
                    FuzzParallelGate::Immediate => {}
                    FuzzParallelGate::DelayMs(ms) => {
                        let d = Duration::from_millis(u64::from(ms.min(800)));
                        if !d.is_zero()
                            && let Some(target) = t0.checked_add(d)
                        {
                            FuzzRuntime::sleep_until(target).await;
                        }
                    }
                    FuzzParallelGate::Never => pending::<()>().await,
                }
            };

            let mut last_failure = None;
            let specs_ref = &specs;
            let live_slots_reserve = Rc::clone(&live_slots);
            let trace_reserve = Rc::clone(&trace);
            let trace_dial = Rc::clone(&trace);

            let race_fut = race_candidates::<FuzzRuntime, FuzzMember, SlotToken, TrackedHandle, _, _>(
                &members,
                &mut last_failure,
                allow_parallel,
                move |member| {
                    let admission_spec = specs_ref[member.spec_idx].admission;
                    let live_slots = Rc::clone(&live_slots_reserve);
                    let trace = Rc::clone(&trace_reserve);
                    async move {
                        let delay_ms = match admission_spec {
                            FuzzAdmissionSpec::Ready { delay_ms }
                            | FuzzAdmissionSpec::SkipMember { delay_ms }
                            | FuzzAdmissionSpec::Reroute { delay_ms }
                            | FuzzAdmissionSpec::IoError { delay_ms } => delay_ms.min(600),
                        };
                        trace
                            .borrow_mut()
                            .admissions
                            .push((member, FuzzRuntime::now()));
                        if delay_ms > 0 {
                            FuzzRuntime::sleep(Duration::from_millis(u64::from(delay_ms))).await;
                        }
                        match admission_spec {
                            FuzzAdmissionSpec::Ready { .. } => {
                                Ok(Admission::Ready(SlotToken::new(live_slots)))
                            }
                            FuzzAdmissionSpec::SkipMember { .. } => Ok(Admission::SkipMember),
                            FuzzAdmissionSpec::Reroute { .. } => Ok(Admission::Reroute),
                            FuzzAdmissionSpec::IoError { .. } => Err(io::Error::new(
                                io::ErrorKind::WouldBlock,
                                "fuzz admission io error",
                            )),
                        }
                    }
                },
                move |slot, member, race_index, mut started| {
                    let dial_mode = specs_ref[member.spec_idx].dial;
                    let admitted_at = FuzzRuntime::now();
                    let record_idx = {
                        let mut guard = trace_dial.borrow_mut();
                        let idx = guard.attempts.len();
                        guard.attempts.push(AttemptRecord {
                            race_index,
                            member,
                            admitted_at,
                            observed_start_at: None,
                            completed_at: None,
                            returned_pending_first_poll: false,
                            disposed: false,
                            pending_tcp: None,
                            fallback_rx: None,
                        });
                        idx
                    };
                    let handle = TrackedHandle::new(
                        Rc::clone(&trace_dial),
                        record_idx,
                        member,
                        race_index,
                        slot,
                    );
                    let trace_inner = Rc::clone(&trace_dial);

                    match dial_mode {
                        FuzzDialMode::BreakImmediate => {
                            trace_inner.borrow_mut().attempts[record_idx].completed_at =
                                Some(admitted_at);
                            ControlFlow::Break(handle)
                        }
                        FuzzDialMode::DropStartWithoutObserving { outcome } => {
                            drop(started);
                            ControlFlow::Continue(Box::pin(async move {
                                let now = FuzzRuntime::now();
                                trace_inner.borrow_mut().attempts[record_idx].completed_at =
                                    Some(now);
                                outcome_to_attempt(outcome, handle)
                            })
                                as Pin<Box<dyn Future<Output = Attempt<TrackedHandle>>>>)
                        }
                        FuzzDialMode::Async {
                            delay_ms,
                            outcome,
                            track_tcp,
                            use_fallback_clock,
                        } => {
                            if track_tcp {
                                let pending_tcp = started.track_tcp();
                                trace_inner.borrow_mut().attempts[record_idx].pending_tcp =
                                    Some(pending_tcp);
                            }
                            if use_fallback_clock {
                                let rx = started.fallback_clock();
                                trace_inner.borrow_mut().attempts[record_idx].fallback_rx =
                                    Some(rx);
                            }
                            let delay_ms = delay_ms.min(800);
                            let will_be_pending =
                                matches!(outcome, FuzzAttemptOutcome::Hang) || delay_ms > 0;
                            ControlFlow::Continue(Box::pin(async move {
                                AttemptStart::observe_with(move || started, async move {
                                    {
                                        let mut guard = trace_inner.borrow_mut();
                                        let rec = &mut guard.attempts[record_idx];
                                        rec.observed_start_at = Some(FuzzRuntime::now());
                                        rec.returned_pending_first_poll = will_be_pending;
                                    }
                                    if matches!(outcome, FuzzAttemptOutcome::Hang) {
                                        let _keep = handle;
                                        pending::<Attempt<TrackedHandle>>().await
                                    } else {
                                        if delay_ms > 0 {
                                            FuzzRuntime::sleep(Duration::from_millis(u64::from(
                                                delay_ms,
                                            )))
                                            .await;
                                        }
                                        trace_inner.borrow_mut().attempts[record_idx]
                                            .completed_at = Some(FuzzRuntime::now());
                                        outcome_to_attempt(outcome, handle)
                                    }
                                })
                                .await
                            })
                                as Pin<Box<dyn Future<Output = Attempt<TrackedHandle>>>>)
                        }
                    }
                },
            );

            let cancel = cancel_after_ms.map(|ms| u64::from(ms.min(1_200)));
            let drive = drive_until_done_or_cancel(ctx, race_fut, cancel);

            // Check winner before dropping it so we can assert live-winner vs disposed-losers.
            let mut winner_record_idx = None;
            match drive {
                DriveOutcome::Finished(Ok(Some((winner, winner_member, winner_index)))) => {
                    assert_eq!(winner.member, winner_member);
                    assert_eq!(winner.race_index, winner_index);
                    assert_eq!(
                        expected_order.get(winner_index).copied(),
                        Some(winner_member),
                        "winner identity and race_index must match interleaved candidate list"
                    );
                    winner_record_idx = Some(winner.record_idx);
                    {
                        let guard = trace.borrow();
                        assert_eq!(
                            guard.active_handles, 1,
                            "only the winning handle may remain live once race_candidates returns"
                        );
                        for (idx, rec) in guard.attempts.iter().enumerate() {
                            if idx != winner.record_idx {
                                assert!(
                                    rec.disposed,
                                    "losing attempt {idx} must be disposed before returning winner"
                                );
                            }
                        }
                    }
                    drop(winner);
                }
                DriveOutcome::Finished(Ok(None)) => {
                    assert!(
                        !members.is_empty(),
                        "empty address list must return Err(AddrNotAvailable), not Ok(None)"
                    );
                }
                DriveOutcome::Finished(Err(error)) => {
                    if members.is_empty() {
                        assert!(
                            matches!(
                                error,
                                AioductError::Io(ref io_err)
                                    if io_err.kind() == io::ErrorKind::AddrNotAvailable
                            ),
                            "empty address list must return AddrNotAvailable, got {error:?}"
                        );
                    }
                }
                DriveOutcome::Cancelled => {}
                DriveOutcome::Stalled => {
                    let any_can_hang = specs.iter().any(|s| {
                        matches!(
                            s.dial,
                            FuzzDialMode::Async {
                                outcome: FuzzAttemptOutcome::Hang,
                                ..
                            } | FuzzDialMode::DropStartWithoutObserving {
                                outcome: FuzzAttemptOutcome::Hang
                            }
                        )
                    });
                    assert!(
                        any_can_hang,
                        "race_candidates stalled even though all candidates had finite outcomes"
                    );
                }
            }

            // Drop-cleanup invariants (zero leaks on finish, error, stall, or cancellation).
            let guard = trace.borrow();
            assert_eq!(
                guard.active_handles, 0,
                "all attempt and winner handles must be disposed after drop"
            );
            assert_eq!(
                live_slots.get(),
                0,
                "all admission slots must be released after drop"
            );
            assert_eq!(
                ctx.clock.pending_timers(),
                0,
                "all virtual timers must be deregistered after drop"
            );
            for (idx, rec) in guard.attempts.iter().enumerate() {
                assert!(rec.disposed, "attempt {idx} handle was leaked");
                assert_eq!(
                    expected_order.get(rec.race_index).copied(),
                    Some(rec.member),
                    "attempt {idx} member identity must match interleaved order"
                );
            }

            // Admission order must be an exact prefix of `interleave(&members)`.
            assert!(guard.admissions.len() <= expected_order.len());
            for (pos, &(admitted_member, _)) in guard.admissions.iter().enumerate() {
                assert_eq!(
                    admitted_member, expected_order[pos],
                    "admission order deviated from RFC 8305 interleave at index {pos}"
                );
            }

            // First attempt starts immediately at t = 0 when admission is Ready with 0ms delay.
            if let Some(first_member) = expected_order.first()
                && matches!(
                    specs[first_member.spec_idx].admission,
                    FuzzAdmissionSpec::Ready { delay_ms: 0 }
                )
                && let Some(first_rec) = guard.attempts.first()
                && first_rec.race_index == 0
            {
                assert_eq!(
                    first_rec.admitted_at, t0,
                    "first attempt with immediate admission must be admitted at t = 0"
                );
                if let Some(obs_start) = first_rec.observed_start_at {
                    assert_eq!(
                        obs_start, t0,
                        "first attempt must start immediately at t = 0"
                    );
                }
            }

            // RFC 8305 §5 timing invariants across all observed starts (addrs.len() >= 2).
            if members.len() >= 2 {
                let observed: Vec<&AttemptRecord> = guard
                    .attempts
                    .iter()
                    .filter(|r| r.observed_start_at.is_some())
                    .collect();
                for pair in observed.windows(2) {
                    let prev = pair[0];
                    let curr = pair[1];
                    if let (Some(prev_start), Some(curr_start)) =
                        (prev.observed_start_at, curr.observed_start_at)
                    {
                        let gap = curr_start.saturating_duration_since(prev_start);
                        assert!(
                            gap >= MIN_ATTEMPT_DELAY,
                            "RFC 8305 §5 violation: attempt {} started {:?} (< 10ms) after attempt {}",
                            curr.race_index,
                            gap,
                            prev.race_index
                        );

                        // If no unobserved attempt intervened between `prev` and `curr`, and
                        // `prev` was still pending when `curr` was admitted, `curr` MUST have
                        // respected the 250ms HAPPY_EYEBALLS_DELAY.
                        let no_intervening_attempt = !guard.attempts.iter().any(|mid| {
                            mid.race_index > prev.race_index && mid.race_index < curr.race_index
                        });
                        let prev_still_pending = prev.returned_pending_first_poll
                            && prev.completed_at.is_none_or(|done| done > curr.admitted_at);
                        if no_intervening_attempt && prev_still_pending {
                            let admit_gap = curr.admitted_at.saturating_duration_since(prev_start);
                            assert!(
                                admit_gap >= HAPPY_EYEBALLS_DELAY,
                                "RFC 8305 §5 violation: attempt {} admitted {:?} (< 250ms) while prior attempt {} was pending",
                                curr.race_index,
                                admit_gap,
                                prev.race_index
                            );
                        }
                    }
                }

                // Parallel-gate invariant for attempt 1 while attempt 0 is still pending.
                if let (Some(first), Some(second)) = (
                    guard.attempts.iter().find(|r| r.race_index == 0),
                    guard.attempts.iter().find(|r| r.race_index == 1),
                ) && first.returned_pending_first_poll
                    && first
                        .completed_at
                        .is_none_or(|done| done > second.admitted_at)
                {
                    match parallel_gate {
                        FuzzParallelGate::Immediate => {}
                        FuzzParallelGate::DelayMs(ms) => {
                            let min_time = t0 + Duration::from_millis(u64::from(ms.min(800)));
                            assert!(
                                second.admitted_at >= min_time,
                                "attempt 1 admitted before allow_parallel gate opened"
                            );
                        }
                        FuzzParallelGate::Never => {
                            assert!(
                                !matches!(parallel_gate, FuzzParallelGate::Never),
                                "attempt 1 must not be admitted while attempt 0 is pending and allow_parallel never resolves"
                            );
                        }
                    }
                }
            }

            drop(guard);

            // PendingTcp and fallback_clock consistency on recorded attempts.
            let mut guard = trace.borrow_mut();
            for (idx, rec) in guard.attempts.iter_mut().enumerate() {
                if let Some(obs_start) = rec.observed_start_at {
                    if let Some(rx) = rec.fallback_rx.as_mut() {
                        assert_eq!(
                            rx.try_recv().ok().flatten(),
                            Some(obs_start),
                            "fallback_clock for attempt {idx} must record observed start time"
                        );
                    }
                    if let Some(pending_tcp) = &rec.pending_tcp {
                        if rec.returned_pending_first_poll {
                            assert!(
                                pending_tcp.pending_at(obs_start),
                                "pending attempt {idx} must report PendingTcp::pending_at(start) == true"
                            );
                            if let Some(done) = rec.completed_at {
                                assert!(
                                    !pending_tcp.pending_at(done),
                                    "completed attempt {idx} must not be pending at completion"
                                );
                                assert!(!pending_tcp.stalled_at(done));
                                if done.saturating_duration_since(obs_start) > HAPPY_EYEBALLS_DELAY
                                {
                                    assert!(
                                        pending_tcp.stalled_at(obs_start + HAPPY_EYEBALLS_DELAY)
                                    );
                                }
                            }
                        } else {
                            assert!(
                                !pending_tcp.pending_at(obs_start),
                                "synchronously-completed attempt {idx} must not set PendingTcp"
                            );
                        }
                    }
                }
                if winner_record_idx == Some(idx) {
                    assert!(rec.completed_at.is_some());
                }
            }

            // Drop trace borrow before leaving closure.
            drop(guard);
            let _ = last_failure;
        });
    }

    fn outcome_to_attempt(
        outcome: FuzzAttemptOutcome,
        handle: TrackedHandle,
    ) -> Attempt<TrackedHandle> {
        match outcome {
            FuzzAttemptOutcome::Connected => Attempt::Connected(handle),
            FuzzAttemptOutcome::RetryableFailure => Attempt::RetryableFailure(AioductError::Io(
                crate::error::IoError::new(io::ErrorKind::ConnectionRefused, "fuzz retryable"),
            )),
            FuzzAttemptOutcome::Fatal => Attempt::Fatal(AioductError::Io(
                crate::error::IoError::new(io::ErrorKind::PermissionDenied, "fuzz fatal"),
            )),
            FuzzAttemptOutcome::SkipMember => Attempt::SkipMember,
            FuzzAttemptOutcome::Reroute => Attempt::Reroute,
            FuzzAttemptOutcome::Hang => Attempt::RetryableFailure(AioductError::Timeout),
        }
    }

    // ── Part 4: Supervised `race` / `race_while` + `DialTicket` disposal ─────

    struct SupervisedStream {
        addr: SocketAddr,
        live_streams: Arc<AtomicUsize>,
        lifetime: Option<TransportLifetime>,
    }

    impl SupervisedStream {
        fn new(
            addr: SocketAddr,
            live_streams: Arc<AtomicUsize>,
            lifetime: TransportLifetime,
        ) -> Self {
            live_streams.fetch_add(1, Ordering::AcqRel);
            Self {
                addr,
                live_streams,
                lifetime: Some(lifetime),
            }
        }
    }

    impl Drop for SupervisedStream {
        fn drop(&mut self) {
            self.live_streams.fetch_sub(1, Ordering::AcqRel);
            if let Some(lifetime) = self.lifetime.take() {
                lifetime.finish(Ok(()));
            }
        }
    }

    impl hyper::rt::Read for SupervisedStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl hyper::rt::Write for SupervisedStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl SocketConfig for SupervisedStream {
        fn set_keepalive(
            &self,
            _time: Duration,
            _interval: Option<Duration>,
            _retries: Option<u32>,
        ) -> io::Result<()> {
            Ok(())
        }
    }

    #[derive(Clone)]
    struct FuzzSupervisedConnector {
        specs: Arc<Vec<FuzzSupervisedCandidateSpec>>,
        next_dial_idx: Arc<AtomicUsize>,
        live_streams: Arc<AtomicUsize>,
    }

    impl ConnectorSend for FuzzSupervisedConnector {
        type Stream = SupervisedStream;

        fn connect(
            &self,
            addr: SocketAddr,
            mut lifetime: TransportLifetime,
        ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
            let specs = Arc::clone(&self.specs);
            let idx = self.next_dial_idx.fetch_add(1, Ordering::AcqRel);
            let live_streams = Arc::clone(&self.live_streams);
            async move {
                let spec = specs.get(idx).copied().or_else(|| specs.last().copied());
                let Some(spec) = spec else {
                    lifetime.finish(Ok(()));
                    return Err(io::Error::from(io::ErrorKind::ConnectionRefused));
                };
                let delay = Duration::from_millis(u64::from(spec.connect_delay_ms.min(600)));
                let cleanup = Duration::from_millis(u64::from(spec.cleanup_delay_ms.min(5)));

                let dial_outcome = if spec.connect_hangs {
                    race_deadline(pending::<()>(), lifetime.close_requested()).await
                } else if delay.is_zero() {
                    Some(())
                } else {
                    race_deadline(FuzzRuntime::sleep(delay), lifetime.close_requested()).await
                };

                match dial_outcome {
                    Some(()) if spec.connect_succeeds => {
                        Ok(SupervisedStream::new(addr, live_streams, lifetime))
                    }
                    Some(()) => {
                        lifetime.finish(Ok(()));
                        Err(io::Error::from(io::ErrorKind::ConnectionRefused))
                    }
                    None => {
                        if !cleanup.is_zero() {
                            FuzzRuntime::sleep(cleanup).await;
                        }
                        lifetime.finish(Ok(()));
                        Err(io::Error::from(io::ErrorKind::Interrupted))
                    }
                }
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ObsEvent {
        Started(u32, SocketAddr),
        Succeeded(u32),
        Failed(u32),
        Cancelled(u32),
        Selected(u32, SocketAddr),
    }

    #[derive(Default)]
    struct FuzzObserver {
        events: Mutex<Vec<ObsEvent>>,
    }

    impl ConnectAttemptObserver for FuzzObserver {
        fn connect_attempt_started(&self, attempt: ConnectAttempt) {
            self.events
                .lock()
                .push(ObsEvent::Started(attempt.sequence, attempt.remote_addr));
        }

        fn connect_attempt_succeeded(&self, attempt: ConnectAttempt) {
            self.events
                .lock()
                .push(ObsEvent::Succeeded(attempt.sequence));
        }

        fn connect_attempt_selected(&self, attempt: ConnectAttempt) {
            self.events
                .lock()
                .push(ObsEvent::Selected(attempt.sequence, attempt.remote_addr));
        }

        fn connect_attempt_failed(&self, attempt: ConnectAttempt, _error: &AioductError) {
            self.events.lock().push(ObsEvent::Failed(attempt.sequence));
        }

        fn connect_attempt_cancelled(&self, attempt: ConnectAttempt) {
            self.events
                .lock()
                .push(ObsEvent::Cancelled(attempt.sequence));
        }
    }

    pub fn run_race_supervised_scenario(
        specs: &[FuzzSupervisedCandidateSpec],
        withdraw_after_checks: Option<u8>,
        cancel_after_ms: Option<u16>,
    ) {
        let specs: Vec<FuzzSupervisedCandidateSpec> = specs.iter().copied().take(6).collect();
        let addrs: Vec<SocketAddr> = specs
            .iter()
            .map(|spec| spec.addr.into_socket_addr())
            .collect();
        let expected_order = interleave(&addrs);

        // Align per-dial specs with interleaved order so each candidate carries its own spec.
        let mut by_addr: Vec<(SocketAddr, FuzzSupervisedCandidateSpec)> = specs
            .iter()
            .map(|&spec| (spec.addr.into_socket_addr(), spec))
            .collect();
        let mut ordered_specs = Vec::with_capacity(expected_order.len());
        for &addr in &expected_order {
            if let Some(pos) = by_addr.iter().position(|(a, _)| *a == addr) {
                ordered_specs.push(by_addr.remove(pos).1);
            }
        }
        let ordered_specs = Arc::new(ordered_specs);

        FuzzRuntime::enter(|ctx| {
            let live_streams = Arc::new(AtomicUsize::new(0));
            let connector = FuzzSupervisedConnector {
                specs: Arc::clone(&ordered_specs),
                next_dial_idx: Arc::new(AtomicUsize::new(0)),
                live_streams: Arc::clone(&live_streams),
            };
            let observer = FuzzObserver::default();
            let reserve_idx = Cell::new(0usize);
            let receipts: RefCell<Vec<DisposalReceipt>> = RefCell::new(Vec::new());
            let route_checks = Cell::new(0u8);

            let reserve_specs = Arc::clone(&ordered_specs);
            let reserve_fn = || {
                let idx = reserve_idx.get();
                reserve_idx.set(idx + 1);
                let spec = reserve_specs.get(idx).copied();
                let receipts_ref = &receipts;
                async move {
                    let Some(spec) = spec else {
                        return Err(io::Error::from(io::ErrorKind::WouldBlock));
                    };
                    let delay_ms = spec.reserve_delay_ms.min(400);
                    if delay_ms > 0 {
                        FuzzRuntime::sleep(Duration::from_millis(u64::from(delay_ms))).await;
                    }
                    if spec.reserve_error {
                        return Err(io::Error::from(io::ErrorKind::WouldBlock));
                    }
                    let (ticket, receipt) = DialTicket::new();
                    receipts_ref.borrow_mut().push(receipt);
                    Ok(ticket)
                }
            };

            let connector_ref = &connector;
            let connect_fn = move |ticket: DialTicket, addr: SocketAddr, started: AttemptStart| {
                let ticket = ticket.with_start(started);
                async move {
                    connect_send::<FuzzRuntime, FuzzSupervisedConnector>(
                        connector_ref,
                        addr,
                        None,
                        ticket,
                    )
                    .await
                    .map_err(AioductError::from)
                }
            };

            let cancel = cancel_after_ms.map(|ms| u64::from(ms.min(1_200)));

            let outcome: DriveOutcome<
                Result<Option<(SupervisedStream, SocketAddr)>, AioductError>,
            > = if let Some(limit) = withdraw_after_checks {
                let fut = race_while::<FuzzRuntime, _, _, _, _>(
                    &addrs,
                    TransportKind::Tcp,
                    Some(&observer),
                    reserve_fn,
                    || {
                        let count = route_checks.get();
                        route_checks.set(count.saturating_add(1));
                        count < limit
                    },
                    connect_fn,
                );
                drive_until_done_or_cancel(ctx, fut, cancel)
            } else {
                let fut = race::<FuzzRuntime, _, _, _, _>(
                    &addrs,
                    TransportKind::Tcp,
                    Some(&observer),
                    reserve_fn,
                    connect_fn,
                );
                match drive_until_done_or_cancel(ctx, fut, cancel) {
                    DriveOutcome::Finished(res) => DriveOutcome::Finished(res.map(Some)),
                    DriveOutcome::Cancelled => DriveOutcome::Cancelled,
                    DriveOutcome::Stalled => DriveOutcome::Stalled,
                }
            };

            let mut winner_addr = None;
            match outcome {
                DriveOutcome::Finished(Ok(Some((winner, addr)))) => {
                    assert_eq!(winner.addr, addr);
                    winner_addr = Some(addr);
                    // Drain losing tasks while winner is still held.
                    drain_spawned_tasks_to_completion(ctx);
                    assert_eq!(
                        ctx.pending_tasks(),
                        0,
                        "all supervised dial tasks must exit after race completes"
                    );
                    assert_eq!(
                        live_streams.load(Ordering::Acquire),
                        1,
                        "only the winning stream may remain alive after losing tasks drain"
                    );
                    drop(winner);
                }
                DriveOutcome::Finished(Ok(None))
                | DriveOutcome::Finished(Err(_))
                | DriveOutcome::Cancelled => {
                    drain_spawned_tasks_to_completion(ctx);
                }
                DriveOutcome::Stalled => {
                    let any_hangs = ordered_specs.iter().any(|s| s.connect_hangs);
                    assert!(
                        any_hangs,
                        "supervised race stalled even though no candidate hung"
                    );
                    drain_spawned_tasks_to_completion(ctx);
                }
            }

            assert_eq!(
                ctx.pending_tasks(),
                0,
                "leaked supervised dial tasks after race teardown"
            );
            assert_eq!(
                ctx.clock.pending_timers(),
                0,
                "leaked virtual timers after supervised race teardown"
            );
            assert_eq!(
                live_streams.load(Ordering::Acquire),
                0,
                "leaked supervised streams after teardown"
            );

            // Every issued DialTicket must have confirmed disposal (`Ok(())`).
            let mut cx = Context::from_waker(Waker::noop());
            for (idx, receipt) in receipts.into_inner().into_iter().enumerate() {
                let mut disposed = std::pin::pin!(receipt.disposed());
                let poll = disposed.as_mut().poll(&mut cx);
                assert!(
                    matches!(poll, Poll::Ready(Ok(()))),
                    "DialTicket #{idx} did not complete clean disposal: {poll:?}"
                );
            }

            // Observer lifecycle invariants.
            let events = observer.events.lock().clone();
            let mut started_seqs: HashMap<u32, SocketAddr> = HashMap::new();
            let mut terminal_counts: HashMap<u32, usize> = HashMap::new();
            let mut succeeded_seqs: HashSet<u32> = HashSet::new();
            let mut selected_events: Vec<(u32, SocketAddr)> = Vec::new();

            for event in &events {
                match *event {
                    ObsEvent::Started(seq, addr) => {
                        let prev = started_seqs.insert(seq, addr);
                        assert!(prev.is_none(), "duplicate started event for seq {seq}");
                        assert_eq!(
                            expected_order.get(seq as usize).copied(),
                            Some(addr),
                            "observer started addr mismatch for seq {seq}"
                        );
                    }
                    ObsEvent::Succeeded(seq) => {
                        assert!(started_seqs.contains_key(&seq));
                        succeeded_seqs.insert(seq);
                        *terminal_counts.entry(seq).or_default() += 1;
                    }
                    ObsEvent::Failed(seq) | ObsEvent::Cancelled(seq) => {
                        assert!(started_seqs.contains_key(&seq));
                        *terminal_counts.entry(seq).or_default() += 1;
                    }
                    ObsEvent::Selected(seq, addr) => {
                        selected_events.push((seq, addr));
                    }
                }
            }

            for &seq in started_seqs.keys() {
                assert_eq!(
                    terminal_counts.get(&seq).copied().unwrap_or(0),
                    1,
                    "started attempt seq {seq} must have exactly one terminal event"
                );
            }

            if let Some(win_addr) = winner_addr {
                assert_eq!(
                    selected_events.len(),
                    1,
                    "winning race must emit exactly one selected event"
                );
                let (sel_seq, sel_addr) = selected_events[0];
                assert_eq!(sel_addr, win_addr);
                assert!(succeeded_seqs.contains(&sel_seq));
                assert_eq!(
                    events.last().copied(),
                    Some(ObsEvent::Selected(sel_seq, sel_addr)),
                    "selected event must be emitted last after releasing losers"
                );
            } else {
                assert!(
                    selected_events.is_empty(),
                    "non-winning race must not emit any selected event"
                );
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::marker::PhantomData;
    use std::net::IpAddr;
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use futures_channel::{mpsc, oneshot};
    use futures_core::Stream;
    use futures_util::StreamExt;

    use super::*;
    use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};
    use crate::runtime::{ConnectorLocal, ConnectorSend, TransportLifetime};
    use crate::timeout::race_deadline;

    fn test_ticket() -> std::future::Ready<io::Result<crate::runtime::transport::DialTicket>> {
        std::future::ready(Ok(crate::runtime::transport::DialTicket::new().0))
    }

    fn into_io_error(error: AioductError) -> io::Error {
        match error {
            AioductError::Io(error) => io::Error::new(error.kind(), error.to_string()),
            error => io::Error::other(error),
        }
    }

    async fn connect_happy_eyeballs<R: crate::runtime::RuntimePoll, C: ConnectorSend>(
        connector: &C,
        addrs: &[SocketAddr],
        local: Option<IpAddr>,
    ) -> io::Result<(C::Stream, SocketAddr)> {
        race::<R, _, _, _, _>(
            addrs,
            TransportKind::Tcp,
            None::<&CandidateRecords>,
            test_ticket,
            |ticket, addr, started| async move {
                let ticket = ticket.with_start(started);
                crate::runtime::transport::connect_send::<R, C>(connector, addr, local, ticket)
                    .await
                    .map_err(AioductError::from)
            },
        )
        .await
        .map_err(into_io_error)
    }

    async fn connect_happy_eyeballs_local<
        R: crate::runtime::RuntimeLocal,
        C: ConnectorLocal + Clone,
    >(
        connector: &C,
        addrs: &[SocketAddr],
        local: Option<IpAddr>,
    ) -> io::Result<(C::Stream, SocketAddr)> {
        race::<R, _, _, _, _>(
            addrs,
            TransportKind::Tcp,
            None::<&CandidateRecords>,
            test_ticket,
            |ticket, addr, started| async move {
                let ticket = ticket.with_start(started);
                crate::runtime::transport::connect_local::<R, C>(connector, addr, local, ticket)
                    .await
                    .map_err(AioductError::from)
            },
        )
        .await
        .map_err(into_io_error)
    }

    #[derive(Debug)]
    struct DummyStream;

    impl hyper::rt::Read for DummyStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl hyper::rt::Write for DummyStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(0))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl crate::runtime::SocketConfig for DummyStream {
        fn set_keepalive(
            &self,
            _time: Duration,
            _interval: Option<Duration>,
            _retries: Option<u32>,
        ) -> io::Result<()> {
            Ok(())
        }
    }

    #[derive(Clone)]
    struct PendingConnector {
        started: mpsc::UnboundedSender<PendingAttempt>,
    }

    struct PendingAttempt {
        addr: SocketAddr,
        finished: oneshot::Receiver<()>,
    }

    async fn pending_attempt(
        connector: PendingConnector,
        addr: SocketAddr,
        mut lifetime: TransportLifetime,
    ) -> io::Result<DummyStream> {
        let (finish, finished) = oneshot::channel();
        connector
            .started
            .unbounded_send(PendingAttempt { addr, finished })
            .unwrap();
        lifetime.close_requested().await;
        lifetime.finish(Ok(()));
        let _ = finish.send(());
        Err(io::ErrorKind::Interrupted.into())
    }

    impl ConnectorSend for PendingConnector {
        type Stream = DummyStream;

        fn connect(
            &self,
            addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
            pending_attempt(self.clone(), addr, lifetime)
        }
    }

    impl ConnectorLocal for PendingConnector {
        type Stream = DummyStream;

        async fn connect(
            &self,
            addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<Self::Stream> {
            pending_attempt(self.clone(), addr, lifetime).await
        }
    }

    async fn assert_parent_cancellation_addrs<R: RuntimeCompletion>(
        addrs: &[SocketAddr],
        connect: impl AsyncFnOnce(
            &PendingConnector,
            &[SocketAddr],
            Option<IpAddr>,
        ) -> io::Result<(DummyStream, SocketAddr)>,
    ) {
        let (started, mut attempts) = mpsc::unbounded();
        let connector = PendingConnector { started };
        let check = async {
            // The stagger controls admission, not when the executor polls the second dial.
            // Drop the race only after every target connector has actually started.
            let mut pending = Vec::new();
            let all_started = async {
                for &addr in addrs {
                    let attempt = attempts.next().await.unwrap();
                    assert_eq!(attempt.addr, addr);
                    pending.push(attempt);
                }
            };
            let result = race_deadline(connect(&connector, addrs, None), all_started).await;
            assert!(
                result.is_none(),
                "a pending dial completed before cancellation"
            );
            for attempt in pending {
                assert!(
                    attempt.finished.await.is_ok(),
                    "{} dropped without acknowledging close",
                    attempt.addr
                );
            }
        };
        race_deadline(check, R::sleep(Duration::from_secs(5)))
            .await
            .expect("dials should start and acknowledge parent cancellation");
    }

    #[test]
    fn parent_cancellation_signals_fake_send_and_local_attempts() {
        let addrs = pending_addrs();
        FakeRuntime::enter(|rt| {
            rt.block_on(assert_parent_cancellation_addrs::<FakeRuntime>(
                &addrs,
                connect_happy_eyeballs::<FakeRuntime, PendingConnector>,
            ));
        });
        FakeLocalRuntime::enter(|rt| {
            rt.block_on(assert_parent_cancellation_addrs::<FakeLocalRuntime>(
                &addrs,
                connect_happy_eyeballs_local::<FakeLocalRuntime, PendingConnector>,
            ));
        });
    }

    #[derive(Default)]
    #[allow(dead_code)]
    struct CandidateRecords(Mutex<Vec<(u32, &'static str)>>);

    impl ConnectAttemptObserver for CandidateRecords {
        fn connect_attempt_started(&self, attempt: ConnectAttempt) {
            self.0.lock().unwrap().push((attempt.sequence, "started"));
        }

        fn connect_attempt_succeeded(&self, attempt: ConnectAttempt) {
            self.0.lock().unwrap().push((attempt.sequence, "succeeded"));
        }

        fn connect_attempt_selected(&self, attempt: ConnectAttempt) {
            self.0.lock().unwrap().push((attempt.sequence, "selected"));
        }

        fn connect_attempt_failed(&self, attempt: ConnectAttempt, _error: &AioductError) {
            self.0.lock().unwrap().push((attempt.sequence, "failed"));
        }

        fn connect_attempt_cancelled(&self, attempt: ConnectAttempt) {
            self.0.lock().unwrap().push((attempt.sequence, "cancelled"));
        }
    }

    #[derive(Debug)]
    #[allow(dead_code)]
    struct CandidateSource;

    impl std::fmt::Display for CandidateSource {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("candidate source")
        }
    }

    impl std::error::Error for CandidateSource {}

    #[derive(Clone, Copy)]
    #[allow(dead_code)]
    struct ErrorThenSuccessConnector;

    impl ConnectorSend for ErrorThenSuccessConnector {
        type Stream = DummyStream;

        #[allow(clippy::manual_async_fn)]
        fn connect(
            &self,
            addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
            async move {
                lifetime.finish(Ok(()));
                if addr.port() == 1 {
                    Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        CandidateSource,
                    ))
                } else {
                    Ok(DummyStream)
                }
            }
        }
    }

    #[cfg(feature = "compio")]
    impl ConnectorLocal for ErrorThenSuccessConnector {
        type Stream = DummyStream;

        async fn connect(
            &self,
            addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<Self::Stream> {
            lifetime.finish(Ok(()));
            if addr.port() == 1 {
                Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    CandidateSource,
                ))
            } else {
                Ok(DummyStream)
            }
        }
    }

    #[allow(dead_code)]
    struct ErrorSourceRecords(AtomicBool);

    impl ConnectAttemptObserver for ErrorSourceRecords {
        fn connect_attempt_started(&self, _attempt: ConnectAttempt) {}
        fn connect_attempt_succeeded(&self, _attempt: ConnectAttempt) {}
        fn connect_attempt_cancelled(&self, _attempt: ConnectAttempt) {}

        fn connect_attempt_failed(&self, _attempt: ConnectAttempt, error: &AioductError) {
            let AioductError::Io(error) = error else {
                return;
            };
            if error.kind() == io::ErrorKind::ConnectionRefused
                && error.message() == "candidate source"
            {
                self.0.store(true, Ordering::SeqCst);
            }
        }
    }

    fn pending_addrs() -> [SocketAddr; 2] {
        [
            "192.0.2.1:80".parse().unwrap(),
            "198.51.100.1:80".parse().unwrap(),
        ]
    }

    #[test]
    fn tcp_stall_is_measured_at_selection_even_if_cancellation_completed_before_drop() {
        let pending = PendingTcp::default();
        let start = Instant::now();
        let selected = start + HAPPY_EYEBALLS_DELAY;
        assert!(!pending.stalled_at(selected));
        pending.0.start.set(start).unwrap();
        let end = selected + Duration::from_millis(1);
        pending.0.end.set(end).unwrap();
        assert!(!pending.stalled_at(selected - Duration::from_nanos(1)));
        assert!(pending.stalled_at(selected));
        assert!(!pending.stalled_at(end));
    }

    //= references/rfc/rfc8305.txt#section-4
    //= type=test
    //# It is important that the ordered list involve all
    //# addresses from both families that have been received by this point,
    //# as this allows the client to get the racing effect of Happy Eyeballs
    //# for the entire list, not just the first IPv4 and first IPv6
    //# addresses.
    //= references/rfc/rfc8305.txt#section-4
    //= type=test
    //# Next, the client SHOULD modify the ordered list to interleave address
    //# families.  Whichever address family is first in the list should be
    //# followed by an address of the other address family; that is, if the
    //# first address in the sorted list is IPv6, then the first IPv4 address
    //# should be moved up in the list to be second in the list.
    #[test]
    fn interleave_leads_with_first_family_v6() {
        // First address is IPv6 → IPv6 leads, families interleaved.
        let addrs = vec![
            "[::1]:80".parse().unwrap(),
            "127.0.0.1:80".parse().unwrap(),
            "[::2]:80".parse().unwrap(),
            "10.0.0.1:80".parse().unwrap(),
        ];
        let result = interleave_addrs(&addrs);
        assert!(result[0].is_ipv6());
        assert!(result[1].is_ipv4());
        assert!(result[2].is_ipv6());
        assert!(result[3].is_ipv4());
    }

    #[test]
    fn interleave_leads_with_first_family_v4() {
        // First address is IPv4 (e.g. after AddressFamily::PreferIpv4) → IPv4
        // leads, so the preference survives interleaving.
        let addrs = vec![
            "10.0.0.1:80".parse().unwrap(),
            "10.0.0.2:80".parse().unwrap(),
            "[::1]:80".parse().unwrap(),
            "[::2]:80".parse().unwrap(),
        ];
        let result = interleave_addrs(&addrs);
        assert!(result[0].is_ipv4());
        assert!(result[1].is_ipv6());
        assert!(result[2].is_ipv4());
        assert!(result[3].is_ipv6());
    }

    #[test]
    fn interleave_only_v4() {
        let addrs = vec![
            "1.1.1.1:443".parse().unwrap(),
            "8.8.8.8:443".parse().unwrap(),
        ];
        let result = interleave_addrs(&addrs);
        assert_eq!(result.len(), 2);
        assert!(result.iter().all(|a| a.is_ipv4()));
    }

    #[test]
    fn interleave_empty() {
        let result = interleave_addrs(&[]);
        assert!(result.is_empty());
    }

    #[test]
    fn interleave_only_v6() {
        let addrs = vec!["[::1]:443".parse().unwrap(), "[::2]:443".parse().unwrap()];
        let result = interleave_addrs(&addrs);
        assert_eq!(result.len(), 2);
        assert!(result.iter().all(|a| a.is_ipv6()));
    }

    #[test]
    fn interleave_single_v4() {
        let addrs = vec!["1.2.3.4:80".parse().unwrap()];
        let result = interleave_addrs(&addrs);
        assert_eq!(result.len(), 1);
        assert!(result[0].is_ipv4());
    }

    #[test]
    fn interleave_single_v6() {
        let addrs = vec!["[::1]:80".parse().unwrap()];
        let result = interleave_addrs(&addrs);
        assert_eq!(result.len(), 1);
        assert!(result[0].is_ipv6());
    }

    #[test]
    fn interleave_uneven_more_v6() {
        let addrs = vec![
            "[::1]:80".parse().unwrap(),
            "[::2]:80".parse().unwrap(),
            "[::3]:80".parse().unwrap(),
            "1.1.1.1:80".parse().unwrap(),
        ];
        let result = interleave_addrs(&addrs);
        assert_eq!(result.len(), 4);
        assert!(result[0].is_ipv6()); // ::1
        assert!(result[1].is_ipv4()); // 1.1.1.1
        assert!(result[2].is_ipv6()); // ::2
        assert!(result[3].is_ipv6()); // ::3
    }

    #[test]
    fn interleave_uneven_more_v4() {
        let addrs = vec![
            "1.1.1.1:80".parse().unwrap(),
            "2.2.2.2:80".parse().unwrap(),
            "3.3.3.3:80".parse().unwrap(),
            "[::1]:80".parse().unwrap(),
        ];
        let result = interleave_addrs(&addrs);
        assert_eq!(result.len(), 4);
        // First address is IPv4, so IPv4 leads; the lone IPv6 slots in second.
        assert!(result[0].is_ipv4()); // 1.1.1.1
        assert!(result[1].is_ipv6()); // ::1
        assert!(result[2].is_ipv4()); // 2.2.2.2
        assert!(result[3].is_ipv4()); // 3.3.3.3
    }

    #[test]
    fn interleave_preserves_order_within_family() {
        let addrs = vec![
            "1.0.0.1:80".parse().unwrap(),
            "[2001:db8::1]:80".parse().unwrap(),
            "8.8.8.8:80".parse().unwrap(),
            "[2001:db8::2]:80".parse().unwrap(),
        ];
        let result = interleave_addrs(&addrs);
        let v6: Vec<_> = result.iter().filter(|a| a.is_ipv6()).collect();
        let v4: Vec<_> = result.iter().filter(|a| a.is_ipv4()).collect();
        assert_eq!(v6[0].to_string(), "[2001:db8::1]:80");
        assert_eq!(v6[1].to_string(), "[2001:db8::2]:80");
        assert_eq!(v4[0].to_string(), "1.0.0.1:80");
        assert_eq!(v4[1].to_string(), "8.8.8.8:80");
    }

    #[test]
    fn interleave_treats_ipv4_mapped_ipv6_as_ipv4() {
        let v6_1: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let v6_2: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let mapped_1: SocketAddr = "[::ffff:192.0.2.1]:443".parse().unwrap();
        let mapped_2: SocketAddr = "[::ffff:192.0.2.2]:443".parse().unwrap();
        let v4_1: SocketAddr = "10.0.0.1:443".parse().unwrap();

        assert_eq!(
            interleave_addrs(&[v6_1, v6_2, mapped_1, mapped_2]),
            vec![v6_1, mapped_1, v6_2, mapped_2]
        );
        assert_eq!(
            interleave_addrs(&[mapped_1, v4_1, v6_1, v6_2]),
            vec![mapped_1, v6_1, v4_1, v6_2]
        );
    }

    //= references/rfc/rfc8305.txt#section-5
    //= type=test
    //# A simple implementation can have a fixed delay for how long to wait
    //# before starting the next connection attempt.  This delay is referred
    //# to as the "Connection Attempt Delay".  One recommended value for a
    //# default delay is 250 milliseconds.
    //= references/rfc/rfc8305.txt#section-5
    //= type=test
    //# The Connection Attempt
    //# Delay SHOULD have an upper bound, referred to as the "Maximum
    //# Connection Attempt Delay".  The current recommended value is 2
    //# seconds.
    //= references/rfc/rfc8305.txt#section-8
    //= type=test
    //#    o  First Address Family Count (Section 4): The number of addresses
    //#       belonging to the first address family (such as IPv6) that should
    //#       be attempted before attempting another address family.
    //#       Recommended to be 1; 2 may be used to more aggressively favor a
    //#       particular address family.
    //= references/rfc/rfc8305.txt#section-8
    //= type=test
    //#    o  Connection Attempt Delay (Section 5): The time to wait between
    //#       connection attempts in the absence of RTT data.  Recommended to be
    //#       250 milliseconds.
    //= references/rfc/rfc8305.txt#section-8
    //= type=test
    //#    o  Minimum Connection Attempt Delay (Section 5): The minimum time to
    //#       wait between connection attempts.  Recommended to be 100
    //#       milliseconds.  MUST NOT be less than 10 milliseconds.
    //= references/rfc/rfc8305.txt#section-8
    //= type=test
    //#    o  Maximum Connection Attempt Delay (Section 5): The maximum time to
    //#       wait between connection attempts.  Recommended to be 2 seconds.
    #[test]
    fn delay_constants_match_rfc8305_bounds() {
        assert_eq!(FIRST_ADDRESS_FAMILY_COUNT, 1);
        assert_eq!(HAPPY_EYEBALLS_DELAY, Duration::from_millis(250));
        assert_eq!(MIN_ATTEMPT_DELAY, Duration::from_millis(10));
        assert_eq!(MAX_ATTEMPT_DELAY, Duration::from_secs(2));
        assert!(HAPPY_EYEBALLS_DELAY >= MIN_ATTEMPT_DELAY);
        assert!(HAPPY_EYEBALLS_DELAY <= MAX_ATTEMPT_DELAY);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn connect_empty_addrs_errors() {
        use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};
        let connector = TcpConnector;
        let result =
            connect_happy_eyeballs::<TokioRuntime, TcpConnector>(&connector, &[], None).await;
        let err = result.err().expect("should be an error");
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn connect_single_addr_succeeds() {
        use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};
        let connector = TcpConnector;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stream, connected_addr) =
            connect_happy_eyeballs::<TokioRuntime, TcpConnector>(&connector, &[addr], None)
                .await
                .unwrap();
        assert_eq!(connected_addr, addr);
        drop(stream);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn connect_multi_addrs_first_succeeds() {
        use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};
        let connector = TcpConnector;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = listener.local_addr().unwrap();
        let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let (stream, connected_addr) = connect_happy_eyeballs::<TokioRuntime, TcpConnector>(
            &connector,
            &[good_addr, bad_addr],
            None,
        )
        .await
        .unwrap();
        assert_eq!(connected_addr, good_addr);
        drop(stream);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn connect_multi_addrs_second_succeeds() {
        use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};
        let connector = TcpConnector;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = listener.local_addr().unwrap();
        let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let (stream, connected_addr) = connect_happy_eyeballs::<TokioRuntime, TcpConnector>(
            &connector,
            &[bad_addr, good_addr],
            None,
        )
        .await
        .unwrap();
        assert_eq!(connected_addr, good_addr);
        drop(stream);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(start_paused = true)]
    async fn tokio_a_claimed_sender_wins_before_repolling_an_older_dial() {
        let addrs = ["127.0.0.1:1", "127.0.0.1:2"].map(|s| s.parse::<SocketAddr>().unwrap());
        let first_ready = std::cell::Cell::new(false);
        let winner = race_candidates::<crate::runtime::TokioRuntime, _, _, _, _, _>(
            &addrs,
            &mut None,
            ready(()),
            |addr| {
                // The first candidate becomes ready during the warm claim.
                first_ready.set(addr == addrs[1]);
                ready(Ok(Admission::Ready(())))
            },
            |(), addr, _, started| {
                if addr == addrs[1] {
                    return ControlFlow::Break(());
                }
                ControlFlow::Continue(started.observe(poll_fn(|_| {
                    if first_ready.get() {
                        Poll::Ready(Attempt::Connected(()))
                    } else {
                        Poll::Pending
                    }
                })))
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner.1, addrs[1]);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(start_paused = true)]
    async fn tokio_middleware_failure_cannot_overtake_the_first_poll_receipt() {
        let addrs = ["127.0.0.1:1", "127.0.0.1:2"].map(|s| s.parse::<SocketAddr>().unwrap());
        let held = Mutex::new(None);
        let race = race::<crate::runtime::TokioRuntime, _, _, _, _>(
            &addrs,
            TransportKind::Tcp,
            None::<&CandidateRecords>,
            || std::future::ready(Ok(())),
            |(), addr, started| {
                // The supervisor owns the first poll, but its middleware
                // has already given up waiting on another thread.
                if addr == addrs[0] {
                    *held.lock().unwrap() = Some(started);
                    std::future::ready(Err(io::Error::from(io::ErrorKind::TimedOut).into()))
                } else {
                    std::future::ready(Ok(()))
                }
            },
        );
        let mut race = Box::pin(race);
        assert!(futures_util::poll!(&mut race).is_pending());
        let started = held.lock().unwrap().take().unwrap();
        let at = crate::runtime::TokioRuntime::now();
        started.observe(std::future::ready(())).await;
        assert_eq!(race.await.unwrap().1, addrs[1]);
        assert!(
            crate::runtime::TokioRuntime::now().saturating_duration_since(at) >= MIN_ATTEMPT_DELAY
        );
    }

    //= references/rfc/rfc8305.txt#section-6
    //= type=test
    //# If the removed address had not yet
    //# had a connection attempt started, it SHOULD be removed from the list
    //# of addresses to try.
    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn tokio_skipped_candidates_neither_wait_for_revoked_tickets_nor_hide_the_last_failure() {
        let addrs =
            ["127.0.0.1:1", "127.0.0.1:2", "[::1]:3"].map(|s| s.parse::<SocketAddr>().unwrap());
        let held = Mutex::new(None);
        let order = Mutex::new(Vec::new());
        let mut last_error = None;
        let result = race_candidates::<crate::runtime::TokioRuntime, _, _, (), _, _>(
            &addrs,
            &mut last_error,
            ready(()),
            |addr| {
                order.lock().unwrap().push(addr);
                ready(Ok(if addr == addrs[1] {
                    Admission::SkipMember
                } else {
                    Admission::Ready(())
                }))
            },
            |(), addr, _, started| {
                let outcome = if addr == addrs[0] {
                    let ticket = crate::runtime::transport::DialTicket::new()
                        .0
                        .with_start(started);
                    ticket.control().close();
                    *held.lock().unwrap() = Some(ticket);
                    Attempt::SkipMember
                } else {
                    Attempt::RetryableFailure(
                        io::Error::from(io::ErrorKind::ConnectionReset).into(),
                    )
                };
                ControlFlow::Continue(std::future::ready(outcome))
            },
        );
        let error = tokio::time::timeout(Duration::from_secs(1), result)
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(error, AioductError::Io(err) if err.kind() == io::ErrorKind::ConnectionReset)
        );
        assert_eq!(*order.lock().unwrap(), [addrs[0], addrs[2], addrs[1]]);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn withdrawn_candidate_returns_without_dialing_or_reporting_an_attempt() {
        let records = CandidateRecords::default();
        let admitted = std::cell::Cell::new(false);
        let result = race_while::<crate::runtime::TokioRuntime, _, (), _, _>(
            &["127.0.0.1:443".parse().unwrap()],
            TransportKind::Quic,
            Some(&records),
            || async {
                admitted.set(true);
                Ok(())
            },
            || {
                assert!(admitted.get());
                false
            },
            |(), _, _| async { panic!("withdrawn candidate reached the connector") },
        )
        .await
        .unwrap();
        assert!(result.is_none());
        assert!(records.0.lock().unwrap().is_empty());
    }

    //= references/rfc/rfc8305.txt#section-5
    //= type=test
    //# The Connection Attempt Delay MUST have a lower bound, especially if
    //# it is computed using historical data.  More specifically, a
    //# subsequent connection MUST NOT be started within 10 milliseconds of
    //# the previous attempt.
    #[test]
    fn immediate_failures_preserve_minimum_spacing_between_each_dial() {
        FakeRuntime::enter(|rt| check_minimum_spacing::<FakeRuntime>(|fut| rt.block_on(fut)));
        FakeLocalRuntime::enter(|rt| {
            check_minimum_spacing::<FakeLocalRuntime>(|fut| rt.block_on(fut));
        });
    }

    fn check_minimum_spacing<R: RuntimeCompletion>(
        drive: impl FnOnce(
            Pin<&mut dyn Future<Output = Result<((), SocketAddr), AioductError>>>,
        ) -> Result<((), SocketAddr), AioductError>,
    ) {
        let addrs = ["127.0.0.1:1", "[::1]:2", "127.0.0.1:3"].map(|s| s.parse().unwrap());
        let starts = Mutex::new(Vec::new());
        let result = {
            let mut fut = pin!(race::<R, _, (), _, _>(
                &addrs,
                TransportKind::Tcp,
                None::<&CandidateRecords>,
                || std::future::ready(Ok(())),
                |(), _, started| {
                    started.observe(async {
                        starts.lock().unwrap().push(R::now());
                        Err(io::Error::from(io::ErrorKind::ConnectionRefused).into())
                    })
                },
            ));
            drive(fut.as_mut())
        };
        assert!(result.is_err());
        let starts = starts.into_inner().unwrap();
        assert_eq!(starts.len(), addrs.len());
        assert!(
            starts
                .windows(2)
                .all(|pair| pair[1].saturating_duration_since(pair[0]) >= MIN_ATTEMPT_DELAY)
        );
    }

    #[cfg(any(feature = "tokio", feature = "compio"))]
    #[derive(Default, Clone)]
    struct RecordDials<C>(C, std::sync::Arc<Mutex<Vec<Instant>>>);

    #[cfg(feature = "tokio")]
    impl<C: ConnectorSend> ConnectorSend for RecordDials<C> {
        type Stream = C::Stream;
        async fn connect(
            &self,
            addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<Self::Stream> {
            self.1.lock().unwrap().push(Instant::now());
            self.0.connect(addr, lifetime).await
        }
    }

    #[cfg(feature = "compio")]
    impl<C: ConnectorLocal + Clone> ConnectorLocal for RecordDials<C> {
        type Stream = C::Stream;
        async fn connect(
            &self,
            addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<Self::Stream> {
            self.1.lock().unwrap().push(Instant::now());
            self.0.connect(addr, lifetime).await
        }
    }

    #[cfg(any(feature = "tokio", feature = "compio"))]
    async fn stalled_dial_spacing<C, F: Future<Output = io::Result<(S, SocketAddr)>>, S>(
        connector: &RecordDials<C>,
        dial: F,
    ) {
        let mut dial = pin!(dial);
        assert!(futures_util::poll!(&mut dial).is_pending());
        assert!(connector.1.lock().unwrap().is_empty());
        // The race has queued the native task on this single-thread executor.
        std::thread::sleep(Duration::from_millis(25));
        assert!(dial.await.is_err());
        let starts = connector.1.lock().unwrap();
        assert_eq!(starts.len(), 2);
        assert!(starts[1] - starts[0] >= MIN_ATTEMPT_DELAY, "{starts:?}");
    }

    #[cfg(any(feature = "tokio", feature = "compio"))]
    fn refused_loopback_addrs() -> [SocketAddr; 2] {
        let sockets = [(); 2].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        sockets
            .each_ref()
            .map(|socket| socket.local_addr().unwrap())
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(flavor = "current_thread")]
    async fn supervised_tcp_dials_stay_spaced_after_executor_stall() {
        use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};
        let connector = RecordDials::<TcpConnector>::default();
        let addrs = refused_loopback_addrs();
        stalled_dial_spacing(
            &connector,
            connect_happy_eyeballs::<TokioRuntime, _>(&connector, &addrs, None),
        )
        .await;
    }

    #[cfg(feature = "compio")]
    #[test]
    fn local_supervised_tcp_dials_stay_spaced_after_executor_stall() {
        use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};
        CompioRuntime::block_on(async {
            let connector = RecordDials::<TcpConnector>::default();
            let addrs = refused_loopback_addrs();
            stalled_dial_spacing(
                &connector,
                connect_happy_eyeballs_local::<CompioRuntime, _>(&connector, &addrs, None),
            )
            .await;
        })
        .unwrap();
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn observed_connect_reports_each_candidate() {
        use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};

        let connector = TcpConnector;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = listener.local_addr().unwrap();
        let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let records = CandidateRecords::default();

        let (stream, connected_addr) = race::<TokioRuntime, _, _, _, _>(
            &[bad_addr, good_addr],
            TransportKind::Tcp,
            Some(&records),
            test_ticket,
            |ticket, addr, started| async move {
                let ticket = ticket.with_start(started);
                crate::runtime::transport::connect_send::<TokioRuntime, TcpConnector>(
                    &connector, addr, None, ticket,
                )
                .await
                .map_err(AioductError::from)
            },
        )
        .await
        .unwrap();
        assert_eq!(connected_addr, good_addr);
        drop(stream);

        assert_eq!(
            *records.0.lock().unwrap(),
            [
                (0, "started"),
                (0, "failed"),
                (1, "started"),
                (1, "succeeded"),
                (1, "selected"),
            ]
        );
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn observed_candidate_failure_keeps_the_original_error_source() {
        use crate::runtime::tokio_rt::TokioRuntime;

        let connector = ErrorThenSuccessConnector;
        let records = ErrorSourceRecords(AtomicBool::new(false));
        let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let good_addr: SocketAddr = "127.0.0.1:2".parse().unwrap();

        let (_, connected_addr) = race::<TokioRuntime, _, _, _, _>(
            &[bad_addr, good_addr],
            TransportKind::Tcp,
            Some(&records),
            test_ticket,
            |ticket, addr, started| async move {
                let ticket = ticket.with_start(started);
                crate::runtime::transport::connect_send::<TokioRuntime, ErrorThenSuccessConnector>(
                    &connector, addr, None, ticket,
                )
                .await
                .map_err(AioductError::from)
            },
        )
        .await
        .unwrap();

        assert_eq!(connected_addr, good_addr);
        assert!(records.0.load(Ordering::SeqCst));
    }

    #[cfg(feature = "compio")]
    #[test]
    fn local_observed_candidate_failure_keeps_the_original_error_source() {
        use crate::runtime::compio_rt::CompioRuntime;

        compio_runtime::Runtime::new().unwrap().block_on(async {
            let connector = ErrorThenSuccessConnector;
            let records = ErrorSourceRecords(AtomicBool::new(false));
            let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
            let good_addr: SocketAddr = "127.0.0.1:2".parse().unwrap();

            let (_, connected_addr) = race::<CompioRuntime, _, _, _, _>(
                &[bad_addr, good_addr],
                TransportKind::Tcp,
                Some(&records),
                test_ticket,
                |ticket, addr, started| async move {
                    let ticket = ticket.with_start(started);
                    crate::runtime::transport::connect_local::<
                        CompioRuntime,
                        ErrorThenSuccessConnector,
                    >(&connector, addr, None, ticket)
                    .await
                    .map_err(AioductError::from)
                },
            )
            .await
            .unwrap();

            assert_eq!(connected_addr, good_addr);
            assert!(records.0.load(Ordering::SeqCst));
        });
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn connect_all_fail() {
        use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};
        let connector = TcpConnector;
        let bad1: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let bad2: SocketAddr = "127.0.0.1:2".parse().unwrap();
        let result =
            connect_happy_eyeballs::<TokioRuntime, TcpConnector>(&connector, &[bad1, bad2], None)
                .await;
        assert!(result.is_err());
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(start_paused = true)]
    async fn parent_cancellation_signals_tokio_attempts() {
        use crate::runtime::tokio_rt::TokioRuntime;

        let addrs = pending_addrs();
        assert_parent_cancellation_addrs::<TokioRuntime>(
            &addrs,
            connect_happy_eyeballs::<TokioRuntime, PendingConnector>,
        )
        .await;
    }

    #[cfg(feature = "compio")]
    #[test]
    fn local_connect_empty_addrs_errors() {
        use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let connector = TcpConnector;
            let result =
                connect_happy_eyeballs_local::<CompioRuntime, TcpConnector>(&connector, &[], None)
                    .await;
            let err = result.err().expect("should be an error");
            assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
        });
    }

    #[cfg(feature = "compio")]
    #[test]
    fn local_connect_single_addr_succeeds() {
        use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let connector = TcpConnector;
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let (_stream, connected_addr) = connect_happy_eyeballs_local::<
                CompioRuntime,
                TcpConnector,
            >(&connector, &[addr], None)
            .await
            .unwrap();
            assert_eq!(connected_addr, addr);
        });
    }

    #[cfg(feature = "compio")]
    #[test]
    fn local_connect_multi_addrs_first_succeeds() {
        use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let connector = TcpConnector;
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let good_addr = listener.local_addr().unwrap();
            let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
            let (_stream, connected_addr) = connect_happy_eyeballs_local::<
                CompioRuntime,
                TcpConnector,
            >(&connector, &[good_addr, bad_addr], None)
            .await
            .unwrap();
            assert_eq!(connected_addr, good_addr);
        });
    }

    #[cfg(feature = "compio")]
    #[test]
    fn local_connect_multi_addrs_second_succeeds() {
        use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let connector = TcpConnector;
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let good_addr = listener.local_addr().unwrap();
            let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
            let (_stream, connected_addr) = connect_happy_eyeballs_local::<
                CompioRuntime,
                TcpConnector,
            >(&connector, &[bad_addr, good_addr], None)
            .await
            .unwrap();
            assert_eq!(connected_addr, good_addr);
        });
    }

    #[cfg(feature = "compio")]
    #[test]
    fn local_connect_all_fail() {
        use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let connector = TcpConnector;
            let bad1: SocketAddr = "127.0.0.1:1".parse().unwrap();
            let bad2: SocketAddr = "127.0.0.1:2".parse().unwrap();
            let result = connect_happy_eyeballs_local::<CompioRuntime, TcpConnector>(
                &connector,
                &[bad1, bad2],
                None,
            )
            .await;
            assert!(result.is_err());
        });
    }

    #[cfg(feature = "compio")]
    #[test]
    fn parent_cancellation_signals_compio_attempts() {
        use crate::runtime::compio_rt::CompioRuntime;

        let single = [pending_addrs()[0]];
        compio_runtime::Runtime::new()
            .unwrap()
            .block_on(assert_parent_cancellation_addrs::<CompioRuntime>(
                &single,
                connect_happy_eyeballs_local::<CompioRuntime, PendingConnector>,
            ));
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn connect_single_addr_with_local_address() {
        use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};
        let connector = TcpConnector;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let local_ip: IpAddr = "127.0.0.1".parse().unwrap();
        let result = connect_happy_eyeballs::<TokioRuntime, TcpConnector>(
            &connector,
            &[addr],
            Some(local_ip),
        )
        .await;
        assert!(result.is_ok());
        let (_, connected_addr) = result.unwrap();
        assert_eq!(connected_addr, addr);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn connect_multi_with_local_address() {
        use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};
        let connector = TcpConnector;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = listener.local_addr().unwrap();
        let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let local_ip: IpAddr = "127.0.0.1".parse().unwrap();
        let result = connect_happy_eyeballs::<TokioRuntime, TcpConnector>(
            &connector,
            &[bad_addr, good_addr],
            Some(local_ip),
        )
        .await;
        assert!(result.is_ok());
    }

    #[cfg(feature = "compio")]
    #[test]
    fn local_connect_single_with_local_address() {
        use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let connector = TcpConnector;
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let local_ip: IpAddr = "127.0.0.1".parse().unwrap();
            let result = connect_happy_eyeballs_local::<CompioRuntime, TcpConnector>(
                &connector,
                &[addr],
                Some(local_ip),
            )
            .await;
            assert!(result.is_ok());
        });
    }

    #[cfg(feature = "compio")]
    #[test]
    fn local_connect_multi_with_local_address() {
        use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let connector = TcpConnector;
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let good_addr = listener.local_addr().unwrap();
            let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
            let local_ip: IpAddr = "127.0.0.1".parse().unwrap();
            let result = connect_happy_eyeballs_local::<CompioRuntime, TcpConnector>(
                &connector,
                &[bad_addr, good_addr],
                Some(local_ip),
            )
            .await;
            assert!(result.is_ok());
        });
    }

    // ── smol tests ────────────────────────────────────────────────────

    #[cfg(feature = "smol")]
    #[test]
    fn smol_connect_empty_addrs_errors() {
        use crate::runtime::smol_rt::{SmolRuntime, TcpConnector};
        smol::block_on(async {
            let connector = TcpConnector;
            let result =
                connect_happy_eyeballs::<SmolRuntime, TcpConnector>(&connector, &[], None).await;
            let err = result.err().expect("should be an error");
            assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
        });
    }

    #[cfg(feature = "smol")]
    #[test]
    fn smol_connect_single_addr_succeeds() {
        use crate::runtime::smol_rt::{SmolRuntime, TcpConnector};
        smol::block_on(async {
            let connector = TcpConnector;
            let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (_stream, connected_addr) =
                connect_happy_eyeballs::<SmolRuntime, TcpConnector>(&connector, &[addr], None)
                    .await
                    .unwrap();
            assert_eq!(connected_addr, addr);
        });
    }

    #[cfg(feature = "smol")]
    #[test]
    fn smol_connect_multi_addrs_second_succeeds() {
        use crate::runtime::smol_rt::{SmolRuntime, TcpConnector};
        smol::block_on(async {
            let connector = TcpConnector;
            let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let good_addr = listener.local_addr().unwrap();
            let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
            let (_stream, connected_addr) = connect_happy_eyeballs::<SmolRuntime, TcpConnector>(
                &connector,
                &[bad_addr, good_addr],
                None,
            )
            .await
            .unwrap();
            assert_eq!(connected_addr, good_addr);
        });
    }

    #[cfg(feature = "smol")]
    #[test]
    fn smol_connect_all_fail() {
        use crate::runtime::smol_rt::{SmolRuntime, TcpConnector};
        smol::block_on(async {
            let connector = TcpConnector;
            let bad1: SocketAddr = "127.0.0.1:1".parse().unwrap();
            let bad2: SocketAddr = "127.0.0.1:2".parse().unwrap();
            let result = connect_happy_eyeballs::<SmolRuntime, TcpConnector>(
                &connector,
                &[bad1, bad2],
                None,
            )
            .await;
            assert!(result.is_err());
        });
    }

    #[cfg(feature = "smol")]
    #[test]
    fn parent_cancellation_signals_smol_attempts() {
        use crate::runtime::smol_rt::SmolRuntime;

        let single = [pending_addrs()[0]];
        smol::block_on(assert_parent_cancellation_addrs::<SmolRuntime>(
            &single,
            connect_happy_eyeballs::<SmolRuntime, PendingConnector>,
        ));
    }

    #[cfg(feature = "smol")]
    #[test]
    fn smol_connect_single_with_local_address() {
        use crate::runtime::smol_rt::{SmolRuntime, TcpConnector};
        smol::block_on(async {
            let connector = TcpConnector;
            let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let local_ip: IpAddr = "127.0.0.1".parse().unwrap();
            let result = connect_happy_eyeballs::<SmolRuntime, TcpConnector>(
                &connector,
                &[addr],
                Some(local_ip),
            )
            .await;
            assert!(result.is_ok());
        });
    }

    #[test]
    fn waiting_for_capacity_keeps_polling_the_viable_first_dial() {
        use std::cell::Cell;

        FakeRuntime::enter(|rt| {
            rt.block_on(async {
                let addrs = pending_addrs();
                let (ready, signal) = futures_channel::oneshot::channel();
                let wake_first = Cell::new(Some(ready));
                let first_dial = Cell::new(Some(signal));
                let reservations = Cell::new(0);
                let records = CandidateRecords::default();

                let race = race::<FakeRuntime, _, _, _, _>(
                    &addrs,
                    TransportKind::Tcp,
                    Some(&records),
                    || {
                        let index = reservations.replace(reservations.get() + 1);
                        let signal = (index == 1).then(|| wake_first.take().unwrap());
                        async move {
                            if let Some(signal) = signal {
                                signal.send(()).unwrap();
                                std::future::pending::<()>().await;
                            }
                            Ok(())
                        }
                    },
                    |(), _, started| {
                        let signal = first_dial.take().expect("only one candidate was admitted");
                        started.observe(async move {
                            signal.await.unwrap();
                            Ok(())
                        })
                    },
                );
                let ((), winner) = race_deadline(race, FakeRuntime::sleep(Duration::from_secs(3)))
                    .await
                    .expect("waiting for capacity timed out")
                    .unwrap();
                assert_eq!(winner, addrs[0]);
                assert_eq!(reservations.get(), 2);
                assert_eq!(
                    *records.0.lock().unwrap(),
                    [(0, "started"), (0, "succeeded"), (0, "selected")]
                );
            });
        });
    }

    /// Tests the DeadlineReached path: first address is non-routable (hangs),
    /// so the happy-eyeballs timer fires and tries the second (good) address.
    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn connect_deadline_reached_then_second_succeeds() {
        use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};
        let connector = TcpConnector;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = listener.local_addr().unwrap();
        // TEST-NET-1: non-routable, connection will hang (triggers DeadlineReached)
        let hanging_addr: SocketAddr = "192.0.2.1:80".parse().unwrap();
        let (stream, connected_addr) = connect_happy_eyeballs::<TokioRuntime, TcpConnector>(
            &connector,
            &[hanging_addr, good_addr],
            None,
        )
        .await
        .unwrap();
        assert_eq!(connected_addr, good_addr);
        drop(stream);
    }

    struct ScriptedConnector<R> {
        started: mpsc::UnboundedSender<ScriptedAttempt>,
        _runtime: PhantomData<fn() -> R>,
    }

    impl<R> Clone for ScriptedConnector<R> {
        fn clone(&self) -> Self {
            Self {
                started: self.started.clone(),
                _runtime: PhantomData,
            }
        }
    }

    impl<R> ScriptedConnector<R> {
        fn new(started: mpsc::UnboundedSender<ScriptedAttempt>) -> Self {
            Self {
                started,
                _runtime: PhantomData,
            }
        }
    }

    struct ScriptedAttempt {
        addr: SocketAddr,
        started_at: Instant,
        outcome: oneshot::Sender<io::Result<()>>,
        cancelled: oneshot::Receiver<()>,
        finished: oneshot::Receiver<()>,
    }

    async fn scripted_attempt<R: RuntimeCompletion>(
        connector: ScriptedConnector<R>,
        addr: SocketAddr,
        mut lifetime: TransportLifetime,
    ) -> io::Result<DummyStream> {
        let started_at = R::now();
        let (outcome_tx, outcome_rx) = oneshot::channel();
        let (cancel_tx, cancel_rx) = oneshot::channel();
        let (finish_tx, finish_rx) = oneshot::channel();
        connector
            .started
            .unbounded_send(ScriptedAttempt {
                addr,
                started_at,
                outcome: outcome_tx,
                cancelled: cancel_rx,
                finished: finish_rx,
            })
            .unwrap();
        let result = match race_deadline(outcome_rx, lifetime.close_requested()).await {
            Some(Ok(Ok(()))) => {
                lifetime.finish(Ok(()));
                Ok(DummyStream)
            }
            Some(Ok(Err(error))) => {
                lifetime.finish(Ok(()));
                Err(error)
            }
            Some(Err(_)) | None => {
                let _ = cancel_tx.send(());
                lifetime.finish(Ok(()));
                Err(io::ErrorKind::Interrupted.into())
            }
        };
        let _ = finish_tx.send(());
        result
    }

    impl<R: RuntimeCompletion> ConnectorSend for ScriptedConnector<R> {
        type Stream = DummyStream;

        fn connect(
            &self,
            addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
            scripted_attempt(self.clone(), addr, lifetime)
        }
    }

    impl<R: RuntimeCompletion> ConnectorLocal for ScriptedConnector<R> {
        type Stream = DummyStream;

        async fn connect(
            &self,
            addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<Self::Stream> {
            scripted_attempt(self.clone(), addr, lifetime).await
        }
    }

    async fn race_scripted_send<R: crate::runtime::RuntimePoll>(
        connector: &ScriptedConnector<R>,
        addrs: &[SocketAddr],
        records: Option<&CandidateRecords>,
    ) -> Result<(DummyStream, SocketAddr), AioductError> {
        race::<R, _, _, _, _>(
            addrs,
            TransportKind::Tcp,
            records,
            test_ticket,
            |ticket, addr, started| async move {
                let ticket = ticket.with_start(started);
                crate::runtime::transport::connect_send::<R, ScriptedConnector<R>>(
                    connector, addr, None, ticket,
                )
                .await
                .map_err(AioductError::from)
            },
        )
        .await
    }

    async fn race_scripted_local<R: crate::runtime::RuntimeLocal>(
        connector: &ScriptedConnector<R>,
        addrs: &[SocketAddr],
        records: Option<&CandidateRecords>,
    ) -> Result<(DummyStream, SocketAddr), AioductError> {
        race::<R, _, _, _, _>(
            addrs,
            TransportKind::Tcp,
            records,
            test_ticket,
            |ticket, addr, started| async move {
                let ticket = ticket.with_start(started);
                crate::runtime::transport::connect_local::<R, ScriptedConnector<R>>(
                    connector, addr, None, ticket,
                )
                .await
                .map_err(AioductError::from)
            },
        )
        .await
    }

    fn dual_stack_three_addrs() -> [SocketAddr; 3] {
        [
            "[2001:db8::1]:443".parse().unwrap(),
            "192.0.2.1:443".parse().unwrap(),
            "[2001:db8::2]:443".parse().unwrap(),
        ]
    }

    //= references/rfc/rfc8305.txt#section-5
    //= type=test
    //# In order
    //# to avoid unreasonable network load, connection attempts SHOULD NOT be
    //# made simultaneously.  Instead, one connection attempt to a single
    //# address is started first, followed by the others in the list, one at
    //# a time.  Starting a new connection attempt does not affect previous
    //# attempts, as multiple connection attempts may occur in parallel.
    //= references/rfc/rfc8305.txt#section-5
    //= type=test
    //# Once one of the connection attempts succeeds (generally when the TCP
    //# handshake completes), all other connections attempts that have not
    //# yet succeeded SHOULD be canceled.
    //= references/rfc/rfc8305.txt#section-5
    //= type=test
    //# Any address that was not yet
    //# attempted as a connection SHOULD be ignored.
    async fn assert_staggered_race_and_loser_cancellation<R: RuntimeCompletion>(
        run_race: impl AsyncFn(
            &ScriptedConnector<R>,
            &[SocketAddr],
            Option<&CandidateRecords>,
        ) -> Result<(DummyStream, SocketAddr), AioductError>,
    ) {
        let addrs = dual_stack_three_addrs();

        // Case 1: second attempt wins after Connection Attempt Delay; first stays alive
        // in parallel until second succeeds, then is cancelled; third is never attempted.
        {
            let (started_tx, mut attempts) = mpsc::unbounded();
            let connector = ScriptedConnector::new(started_tx);
            let records = CandidateRecords::default();
            let mut race_fut = pin!(run_race(&connector, &addrs, Some(&records)));

            let check =
                async {
                    let mut first = None::<ScriptedAttempt>;
                    let mut second_finished = None::<oneshot::Receiver<()>>;
                    let handle = |attempt: ScriptedAttempt,
                              first: &mut Option<ScriptedAttempt>,
                              second_finished: &mut Option<oneshot::Receiver<()>>| {
                    if first.is_none() {
                        *first = Some(attempt);
                    } else if second_finished.is_none() {
                        let first_ref = first.as_mut().unwrap();
                        assert_eq!(first_ref.addr, addrs[0]);
                        assert_eq!(attempt.addr, addrs[1]);
                        assert!(
                            attempt
                                .started_at
                                .saturating_duration_since(first_ref.started_at)
                                >= HAPPY_EYEBALLS_DELAY,
                            "second attempt started too early"
                        );
                        assert_eq!(
                            first_ref.cancelled.try_recv(),
                            Ok(None),
                            "starting second attempt must keep first attempt alive"
                        );
                        attempt.outcome.send(Ok(())).unwrap();
                        *second_finished = Some(attempt.finished);
                    } else {
                        panic!("unattempted third address {} should be ignored", attempt.addr);
                    }
                };
                    let winner = poll_fn(|cx| {
                        while let Ok(attempt) = attempts.try_recv() {
                            handle(attempt, &mut first, &mut second_finished);
                        }
                        if let Poll::Ready(result) = race_fut.as_mut().poll(cx) {
                            return Poll::Ready(result.unwrap().1);
                        }
                        if let Poll::Ready(Some(attempt)) = Pin::new(&mut attempts).poll_next(cx) {
                            handle(attempt, &mut first, &mut second_finished);
                            cx.waker().wake_by_ref();
                        }
                        Poll::Pending
                    })
                    .await;

                    assert_eq!(winner, addrs[1]);
                    let first = first.expect("first attempt should have started");
                    assert!(
                        second_finished
                            .expect("second attempt should have started")
                            .await
                            .is_ok()
                    );
                    assert!(
                        first.cancelled.await.is_ok(),
                        "losing first attempt must be cancelled on second success"
                    );
                    assert!(
                        first.finished.await.is_ok(),
                        "losing first attempt must finish disposal"
                    );
                    assert!(
                        attempts.try_recv().is_err(),
                        "third address must remain unattempted"
                    );
                    let recorded = records.0.lock().unwrap().clone();
                    assert!(recorded.contains(&(0, "started")));
                    assert!(recorded.contains(&(1, "started")));
                    assert!(recorded.contains(&(1, "succeeded")));
                    assert!(recorded.contains(&(0, "cancelled")));
                    assert_eq!(recorded.last(), Some(&(1, "selected")));
                    assert!(!recorded.iter().any(|&(seq, _)| seq == 2));
                };
            race_deadline(check, R::sleep(Duration::from_secs(5)))
                .await
                .expect("staggered race case 1 timed out");
        }

        // Case 2: first attempt wins AFTER second attempt has already started;
        // second attempt is cancelled and third is never attempted.
        {
            let (started_tx, mut attempts) = mpsc::unbounded();
            let connector = ScriptedConnector::new(started_tx);
            let mut race_fut = pin!(run_race(&connector, &addrs, None));

            let check = async {
                let mut first = None::<ScriptedAttempt>;
                let mut second = None::<ScriptedAttempt>;
                let winner = poll_fn(|cx| {
                    let handle =
                        |attempt: ScriptedAttempt,
                         first: &mut Option<ScriptedAttempt>,
                         second: &mut Option<ScriptedAttempt>| {
                            if first.is_none() {
                                *first = Some(attempt);
                            } else if second.is_none() {
                                let first_ref = first.as_mut().unwrap();
                                assert_eq!(
                                    first_ref.cancelled.try_recv(),
                                    Ok(None),
                                    "first attempt must remain alive while second starts"
                                );
                                let first_owned = first.take().unwrap();
                                first_owned.outcome.send(Ok(())).unwrap();
                                *second = Some(attempt);
                            } else {
                                panic!(
                                    "unattempted third address {} should be ignored",
                                    attempt.addr
                                );
                            }
                        };
                    while let Ok(attempt) = attempts.try_recv() {
                        handle(attempt, &mut first, &mut second);
                    }
                    if let Poll::Ready(result) = race_fut.as_mut().poll(cx) {
                        return Poll::Ready(result.unwrap().1);
                    }
                    if let Poll::Ready(Some(attempt)) = Pin::new(&mut attempts).poll_next(cx) {
                        handle(attempt, &mut first, &mut second);
                        cx.waker().wake_by_ref();
                    }
                    Poll::Pending
                })
                .await;

                assert_eq!(winner, addrs[0]);
                let second = second.expect("second attempt should have started");
                assert!(
                    second.cancelled.await.is_ok(),
                    "losing second attempt must be cancelled when first wins"
                );
                assert!(
                    second.finished.await.is_ok(),
                    "losing second attempt must finish disposal"
                );
                assert!(
                    attempts.try_recv().is_err(),
                    "third address must remain unattempted"
                );
            };
            race_deadline(check, R::sleep(Duration::from_secs(5)))
                .await
                .expect("staggered race case 2 timed out");
        }
    }

    async fn assert_latest_failure_advances_while_older_stays_pending<R: RuntimeCompletion>(
        run_race: impl AsyncFn(
            &ScriptedConnector<R>,
            &[SocketAddr],
            Option<&CandidateRecords>,
        ) -> Result<(DummyStream, SocketAddr), AioductError>,
    ) {
        let addrs = dual_stack_three_addrs();
        let (started_tx, mut attempts) = mpsc::unbounded();
        let connector = ScriptedConnector::new(started_tx);
        let mut race_fut = pin!(run_race(&connector, &addrs, None));

        let check = async {
            let mut first = None::<ScriptedAttempt>;
            let mut second_started_at = None::<Instant>;
            let mut third_started_at = None::<Instant>;

            let winner = poll_fn(|cx| {
                let handle = |attempt: ScriptedAttempt,
                              first: &mut Option<ScriptedAttempt>,
                              second_started_at: &mut Option<Instant>,
                              third_started_at: &mut Option<Instant>| {
                    if first.is_none() {
                        assert_eq!(attempt.addr, addrs[0]);
                        *first = Some(attempt);
                    } else if second_started_at.is_none() {
                        assert_eq!(attempt.addr, addrs[1]);
                        *second_started_at = Some(attempt.started_at);
                        // Fail the latest attempt immediately while the older attempt stays pending.
                        attempt
                            .outcome
                            .send(Err(io::Error::from(io::ErrorKind::ConnectionRefused)))
                            .unwrap();
                    } else if third_started_at.is_none() {
                        assert_eq!(attempt.addr, addrs[2]);
                        *third_started_at = Some(attempt.started_at);
                        assert_eq!(
                            first.as_mut().unwrap().cancelled.try_recv(),
                            Ok(None),
                            "older attempt must remain alive while third starts"
                        );
                        attempt.outcome.send(Ok(())).unwrap();
                    } else {
                        panic!("unexpected extra attempt for {}", attempt.addr);
                    }
                };
                while let Ok(attempt) = attempts.try_recv() {
                    handle(
                        attempt,
                        &mut first,
                        &mut second_started_at,
                        &mut third_started_at,
                    );
                }
                if let Poll::Ready(result) = race_fut.as_mut().poll(cx) {
                    return Poll::Ready(result.unwrap().1);
                }
                if let Poll::Ready(Some(attempt)) = Pin::new(&mut attempts).poll_next(cx) {
                    handle(
                        attempt,
                        &mut first,
                        &mut second_started_at,
                        &mut third_started_at,
                    );
                    cx.waker().wake_by_ref();
                }
                Poll::Pending
            })
            .await;

            assert_eq!(winner, addrs[2]);
            let spacing = third_started_at
                .unwrap()
                .saturating_duration_since(second_started_at.unwrap());
            assert!(
                spacing >= MIN_ATTEMPT_DELAY,
                "third attempt violated RFC 8305 minimum 10ms spacing: {spacing:?}"
            );
            assert!(
                spacing < Duration::from_millis(150),
                "third attempt waited out Connection Attempt Delay after second failed: {spacing:?}"
            );
            let first = first.unwrap();
            assert!(
                first.cancelled.await.is_ok(),
                "older pending attempt must be cancelled once third wins"
            );
            assert!(first.finished.await.is_ok());
        };
        race_deadline(check, R::sleep(Duration::from_secs(5)))
            .await
            .expect("latest failure advance test timed out");
    }

    async fn assert_older_failure_does_not_shorten_latest_delay<R: RuntimeCompletion>(
        run_race: impl AsyncFn(
            &ScriptedConnector<R>,
            &[SocketAddr],
            Option<&CandidateRecords>,
        ) -> Result<(DummyStream, SocketAddr), AioductError>,
    ) {
        let addrs = dual_stack_three_addrs();
        let (started_tx, mut attempts) = mpsc::unbounded();
        let connector = ScriptedConnector::new(started_tx);
        let mut race_fut = pin!(run_race(&connector, &addrs, None));

        let check = async {
            let mut first = None::<ScriptedAttempt>;
            let mut second = None::<ScriptedAttempt>;
            let mut wait_after_first_fail = pin!(None::<R::Sleep>);

            let winner = poll_fn(|cx| {
                let handle =
                    |attempt: ScriptedAttempt,
                     first: &mut Option<ScriptedAttempt>,
                     second: &mut Option<ScriptedAttempt>,
                     wait: &mut std::pin::Pin<&mut Option<R::Sleep>>| {
                        if first.is_none() {
                            assert_eq!(attempt.addr, addrs[0]);
                            *first = Some(attempt);
                        } else if second.is_none() {
                            assert_eq!(attempt.addr, addrs[1]);
                            // Fail the OLDER attempt immediately after the second starts.
                            let first_owned = first.take().unwrap();
                            first_owned
                                .outcome
                                .send(Err(io::Error::from(io::ErrorKind::ConnectionRefused)))
                                .unwrap();
                            *second = Some(attempt);
                            wait.set(Some(R::sleep(Duration::from_millis(80))));
                        } else {
                            panic!(
                                "third attempt {} started early after older attempt failed",
                                attempt.addr
                            );
                        }
                    };
                while let Ok(attempt) = attempts.try_recv() {
                    handle(attempt, &mut first, &mut second, &mut wait_after_first_fail);
                }
                if let Some(timer) = wait_after_first_fail.as_mut().as_pin_mut()
                    && timer.poll(cx).is_ready()
                {
                    wait_after_first_fail.set(None);
                    // 80 ms after the older attempt failed (> 10 ms min spacing,
                    // < 250 ms Connection Attempt Delay): third must NOT have
                    // started, and second can now win cleanly.
                    second.take().unwrap().outcome.send(Ok(())).unwrap();
                }
                if let Poll::Ready(result) = race_fut.as_mut().poll(cx) {
                    return Poll::Ready(result.unwrap().1);
                }
                if let Poll::Ready(Some(attempt)) = Pin::new(&mut attempts).poll_next(cx) {
                    handle(attempt, &mut first, &mut second, &mut wait_after_first_fail);
                    cx.waker().wake_by_ref();
                }
                Poll::Pending
            })
            .await;

            assert_eq!(winner, addrs[1]);
            assert!(
                attempts.try_recv().is_err(),
                "third address must never have been attempted"
            );
        };
        race_deadline(check, R::sleep(Duration::from_secs(5)))
            .await
            .expect("older failure preserves latest delay test timed out");
    }

    #[test]
    fn staggered_race_cancels_losers_and_ignores_unattempted_across_runtimes() {
        FakeRuntime::enter(|rt| {
            rt.block_on(assert_staggered_race_and_loser_cancellation::<FakeRuntime>(
                race_scripted_send::<FakeRuntime>,
            ));
        });
        FakeLocalRuntime::enter(|rt| {
            rt.block_on(assert_staggered_race_and_loser_cancellation::<
                FakeLocalRuntime,
            >(race_scripted_local::<FakeLocalRuntime>));
        });
    }

    #[test]
    fn latest_failure_advances_next_attempt_while_older_stays_pending_across_runtimes() {
        FakeRuntime::enter(|rt| {
            rt.block_on(assert_latest_failure_advances_while_older_stays_pending::<
                FakeRuntime,
            >(race_scripted_send::<FakeRuntime>));
        });
        FakeLocalRuntime::enter(|rt| {
            rt.block_on(assert_latest_failure_advances_while_older_stays_pending::<
                FakeLocalRuntime,
            >(race_scripted_local::<FakeLocalRuntime>));
        });
    }

    #[test]
    fn older_attempt_failure_does_not_shorten_latest_delay_across_runtimes() {
        FakeRuntime::enter(|rt| {
            rt.block_on(assert_older_failure_does_not_shorten_latest_delay::<
                FakeRuntime,
            >(race_scripted_send::<FakeRuntime>));
        });
        FakeLocalRuntime::enter(|rt| {
            rt.block_on(assert_older_failure_does_not_shorten_latest_delay::<
                FakeLocalRuntime,
            >(race_scripted_local::<FakeLocalRuntime>));
        });
    }

    #[test]
    fn simultaneous_readiness_returns_winner_and_drops_loser() {
        FakeRuntime::enter(|rt| {
            rt.block_on(check_simultaneous_readiness::<FakeRuntime>());
        });
        FakeLocalRuntime::enter(|rt| {
            rt.block_on(check_simultaneous_readiness::<FakeLocalRuntime>());
        });
    }

    async fn check_simultaneous_readiness<R: RuntimeCompletion>() {
        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let addrs = dual_stack_three_addrs();

        // Both in-flight attempts ready on the same poll -> first wins, second dropped, third never reserved.
        let both_ready = Arc::new(AtomicBool::new(false));
        let loser_dropped = Arc::new(AtomicBool::new(false));
        let reserved = Arc::new(Mutex::new(Vec::new()));
        let winner = race_candidates::<R, _, _, (), _, _>(
            &addrs,
            &mut None,
            ready(()),
            |addr| {
                reserved.lock().unwrap().push(addr);
                ready(Ok(Admission::Ready(())))
            },
            |(), addr, _, started| {
                let both_ready = Arc::clone(&both_ready);
                let loser_dropped = Arc::clone(&loser_dropped);
                ControlFlow::Continue(started.observe(async move {
                    let _guard = (addr == addrs[1]).then(|| DropFlag(loser_dropped));
                    let mut armed = false;
                    poll_fn(|cx| {
                        if addr == addrs[1] && !armed {
                            armed = true;
                            both_ready.store(true, Ordering::SeqCst);
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        if both_ready.load(Ordering::SeqCst) {
                            Poll::Ready(Attempt::Connected(()))
                        } else {
                            Poll::Pending
                        }
                    })
                    .await
                }))
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner.1, addrs[0]);
        assert!(loser_dropped.load(Ordering::SeqCst));
        assert_eq!(*reserved.lock().unwrap(), vec![addrs[0], addrs[1]]);

        // First fails and second succeeds on the same poll -> second wins, third never reserved.
        let trigger = Arc::new(AtomicBool::new(false));
        let reserved = Arc::new(Mutex::new(Vec::new()));
        let winner = race_candidates::<R, _, _, (), _, _>(
            &addrs,
            &mut None,
            ready(()),
            |addr| {
                reserved.lock().unwrap().push(addr);
                ready(Ok(Admission::Ready(())))
            },
            |(), addr, _, started| {
                let trigger = Arc::clone(&trigger);
                ControlFlow::Continue(started.observe(async move {
                    let mut armed = false;
                    poll_fn(|cx| {
                        if addr == addrs[1] && !armed {
                            armed = true;
                            trigger.store(true, Ordering::SeqCst);
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        if trigger.load(Ordering::SeqCst) {
                            if addr == addrs[0] {
                                Poll::Ready(Attempt::RetryableFailure(
                                    io::Error::from(io::ErrorKind::ConnectionRefused).into(),
                                ))
                            } else {
                                Poll::Ready(Attempt::Connected(()))
                            }
                        } else {
                            Poll::Pending
                        }
                    })
                    .await
                }))
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner.1, addrs[1]);
        assert_eq!(*reserved.lock().unwrap(), vec![addrs[0], addrs[1]]);
    }
}
