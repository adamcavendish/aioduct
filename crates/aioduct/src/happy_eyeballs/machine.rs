//! Pure Sans-IO Happy Eyeballs v2 (RFC 8305) connection racing state machine.
//!
//! This module contains zero async primitives, zero runtime hooks, zero
//! ambient clock reads, and zero `unsafe` code. All time travels explicitly on
//! [`MonoTime`] event timestamps and [`HappyEyeballsMachine::next_timeout`].

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use crate::core::time::MonoTime;
use crate::error::AioductError;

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
pub(super) const MAX_ATTEMPT_DELAY: Duration = Duration::from_secs(2);

//= references/rfc/rfc8305.txt#section-8
//#    o  First Address Family Count (Section 4): The number of addresses
//#       belonging to the first address family (such as IPv6) that should
//#       be attempted before attempting another address family.
//#       Recommended to be 1; 2 may be used to more aggressively favor a
//#       particular address family.
pub(super) const FIRST_ADDRESS_FAMILY_COUNT: usize = 1;

const _: () = {
    assert!(HAPPY_EYEBALLS_DELAY.as_millis() >= MIN_ATTEMPT_DELAY.as_millis());
    assert!(HAPPY_EYEBALLS_DELAY.as_millis() <= MAX_ATTEMPT_DELAY.as_millis());
    assert!(FIRST_ADDRESS_FAMILY_COUNT >= 1);
};

#[cfg(any(test, feature = "__fuzz"))]
pub(crate) fn interleave_addrs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    interleave(addrs)
}

pub(super) fn is_canonical_ipv6(addr: SocketAddr) -> bool {
    addr.ip().to_canonical().is_ipv6()
}

pub(super) fn interleave<M: Copy + Into<SocketAddr>>(addrs: &[M]) -> Vec<M> {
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

/// Capacity admission outcome reported back to [`HappyEyeballsMachine`].
#[derive(Debug)]
pub(super) enum AdmissionOutcome {
    /// Physical capacity was granted; the candidate is ready to start dialing.
    Ready,
    /// Candidate was removed before dialing; skip it without arming a timer.
    SkipMember,
    /// Entire route was withdrawn; cancel peers and return to dispatch.
    Reroute,
    /// Admission failed with a fatal error.
    Failed(AioductError),
}

/// Outcome of one connection attempt reported back to [`HappyEyeballsMachine`].
///
/// The transport stream payload stays owned by the driver; the machine tracks
/// only the candidate identity, lifecycle transitions, and retryable error.
#[derive(Debug)]
pub(super) enum AttemptOutcome {
    /// Attempt connected and won the race.
    Connected,
    /// Candidate was withdrawn; ignore without masking prior retryable errors.
    SkipMember,
    /// Entire route was withdrawn; cancel peers and return to dispatch.
    Reroute,
    /// Attempt failed with a retryable transport error.
    RetryableFailure(AioductError),
    /// Attempt failed with a non-retryable fatal error; abort immediately.
    Fatal(AioductError),
}

/// Synchronous input events for [`HappyEyeballsMachine::handle_event`].
#[derive(Debug)]
pub(super) enum HappyEyeballsEvent {
    /// Begin racing the configured candidate list at `now`.
    Start { now: MonoTime },
    /// Capacity admission for candidate `id` settled with `outcome` at `now`.
    Admitted {
        id: usize,
        outcome: AdmissionOutcome,
        now: MonoTime,
    },
    /// Candidate `id` claimed a warm sender synchronously inside `StartAttempt`
    /// before any older attempt was repolled.
    ImmediateWin { id: usize },
    /// Candidate `id` reported its first native transport poll at `at`,
    /// observed by the driver at `now`.
    AttemptStarted {
        id: usize,
        at: MonoTime,
        now: MonoTime,
    },
    /// Candidate `id`'s start-receipt channel closed without reporting a start
    /// (for example, a revoked ticket or unobserved connector).
    AttemptStartRevoked { id: usize, now: MonoTime },
    /// Active candidate `id` completed with `outcome` at `now`.
    AttemptCompleted {
        id: usize,
        outcome: AttemptOutcome,
        now: MonoTime,
    },
    /// Parallel backup attempts are now permitted while candidate 0 is active.
    ParallelAllowed { now: MonoTime },
    /// The stagger or minimum-spacing timer reached `now`.
    Timeout { now: MonoTime },
}

/// Terminal outcome emitted via [`HappyEyeballsAction::Finish`].
#[derive(Debug, PartialEq, Eq)]
pub(super) enum RaceOutcome<M> {
    /// Candidate `id` (`member`) won the race.
    Winner { id: usize, member: M },
    /// Route was withdrawn or every candidate was skipped without a failure.
    Reroute,
    /// Race terminated with `error`.
    Failed(AioductError),
}

/// Synchronous commands emitted by [`HappyEyeballsMachine::poll_action`].
#[derive(Debug, PartialEq, Eq)]
pub(super) enum HappyEyeballsAction<M> {
    /// Request capacity admission for candidate `id` (`member`).
    Admit { id: usize, member: M },
    /// Cancel the currently pending capacity admission for candidate `id`.
    CancelAdmission { id: usize },
    /// Begin dialing admitted candidate `id` (`member`).
    ///
    /// When `observe_start` is `true`, the driver should attach a start-receipt
    /// channel and later deliver [`HappyEyeballsEvent::AttemptStarted`] or
    /// [`HappyEyeballsEvent::AttemptStartRevoked`].
    StartAttempt {
        id: usize,
        member: M,
        observe_start: bool,
    },
    /// Cancel active attempt `id` (losing candidate on winner, reroute, or fatal error).
    CancelAttempt { id: usize },
    /// Race has reached a terminal outcome. No further actions will be emitted.
    Finish(RaceOutcome<M>),
}

/// Inline storage avoiding heap allocations for empty and single-address races.
#[derive(Debug)]
enum Candidates<M> {
    Empty,
    Single(M),
    Many(Vec<M>),
}

impl<M> Candidates<M> {
    fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Single(_) => 1,
            Self::Many(list) => list.len(),
        }
    }

    #[cfg(any(test, feature = "__fuzz"))]
    fn as_slice(&self) -> &[M] {
        match self {
            Self::Empty => &[],
            Self::Single(only) => std::slice::from_ref(only),
            Self::Many(list) => list.as_slice(),
        }
    }
}

impl<M: Copy + Into<SocketAddr>> Candidates<M> {
    fn from_slice(addrs: &[M]) -> Self {
        match addrs {
            [] => Self::Empty,
            [only] => Self::Single(*only),
            many => Self::Many(interleave(many)),
        }
    }

    fn get(&self, idx: usize) -> Option<M> {
        match self {
            Self::Empty => None,
            Self::Single(only) => (idx == 0).then_some(*only),
            Self::Many(list) => list.get(idx).copied(),
        }
    }
}

/// Inline active-attempt set avoiding heap allocation when at most one attempt
/// is active (the common single-address and fast-first-candidate cases).
#[derive(Debug, Default)]
enum ActiveAttempts {
    #[default]
    Empty,
    One(usize),
    Many(Vec<usize>),
}

impl ActiveAttempts {
    fn is_empty(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::One(_) => false,
            Self::Many(list) => list.is_empty(),
        }
    }

    fn push(&mut self, id: usize) {
        match self {
            Self::Empty => *self = Self::One(id),
            Self::One(first) => *self = Self::Many(vec![*first, id]),
            Self::Many(list) => list.push(id),
        }
    }

    fn remove(&mut self, id: usize) -> bool {
        match self {
            Self::Empty => false,
            Self::One(first) if *first == id => {
                *self = Self::Empty;
                true
            }
            Self::One(_) => false,
            Self::Many(list) => {
                if let Some(pos) = list.iter().position(|&item| item == id) {
                    list.remove(pos);
                    if list.is_empty() {
                        *self = Self::Empty;
                    }
                    true
                } else {
                    false
                }
            }
        }
    }

    fn drain_into<M>(&mut self, actions: &mut ActionQueue<M>) {
        match std::mem::take(self) {
            Self::Empty => {}
            Self::One(id) => actions.push_back(HappyEyeballsAction::CancelAttempt { id }),
            Self::Many(list) => {
                for id in list {
                    actions.push_back(HappyEyeballsAction::CancelAttempt { id });
                }
            }
        }
    }
}

/// Inline FIFO action queue avoiding heap allocation when at most one action
/// is queued (all empty, single-address, and normal stagger transitions).
#[derive(Debug)]
enum ActionQueue<M> {
    Empty,
    One(HappyEyeballsAction<M>),
    Many(VecDeque<HappyEyeballsAction<M>>),
}

impl<M> ActionQueue<M> {
    fn push_back(&mut self, action: HappyEyeballsAction<M>) {
        match std::mem::replace(self, Self::Empty) {
            Self::Empty => *self = Self::One(action),
            Self::One(first) => {
                let mut queue = VecDeque::with_capacity(4);
                queue.push_back(first);
                queue.push_back(action);
                *self = Self::Many(queue);
            }
            Self::Many(mut queue) => {
                queue.push_back(action);
                *self = Self::Many(queue);
            }
        }
    }

    fn pop_front(&mut self) -> Option<HappyEyeballsAction<M>> {
        match std::mem::replace(self, Self::Empty) {
            Self::Empty => None,
            Self::One(action) => Some(action),
            Self::Many(mut queue) => {
                let action = queue.pop_front();
                if !queue.is_empty() {
                    *self = Self::Many(queue);
                }
                action
            }
        }
    }
}

/// Pure synchronous Sans-IO state machine for RFC 8305 Happy Eyeballs v2
/// connection racing.
///
/// The machine owns candidate interleaving, RFC 8305 §5 stagger (250 ms) and
/// minimum attempt spacing (10 ms), lazy parallel-permission gating for a warm
/// alternative, first-poll start receipt sequencing, loser cancellation, and
/// last-retryable-error preservation.
#[derive(Debug)]
pub(super) struct HappyEyeballsMachine<M> {
    candidates: Candidates<M>,
    started: bool,
    finished: bool,
    next: usize,
    admission_in_flight: Option<usize>,
    awaiting_start_receipt: Option<usize>,
    latest_id: Option<usize>,
    active: ActiveAttempts,
    last_start: Option<MonoTime>,
    delay_until: Option<MonoTime>,
    parallel_allowed: bool,
    awaiting_parallel_gate: bool,
    last_failure: Option<AioductError>,
    actions: ActionQueue<M>,
}

impl<M> HappyEyeballsMachine<M> {
    /// Return the interleaved candidate slice in race order.
    #[cfg(any(test, feature = "__fuzz"))]
    pub(super) fn candidates(&self) -> &[M] {
        self.candidates.as_slice()
    }

    /// Next monotonic deadline at which the driver must feed
    /// [`HappyEyeballsEvent::Timeout`], if any.
    pub(super) const fn next_timeout(&self) -> Option<MonoTime> {
        self.delay_until
    }

    /// Whether the machine is currently waiting for parallel backup permission
    /// before admitting candidate 1 while candidate 0 is still active.
    pub(super) const fn awaiting_parallel_gate(&self) -> bool {
        self.awaiting_parallel_gate
    }

    /// Whether the machine has emitted [`HappyEyeballsAction::Finish`].
    #[cfg(any(test, feature = "__fuzz"))]
    pub(super) const fn is_finished(&self) -> bool {
        self.finished
    }

    /// Pop the next queued action to execute in the driver.
    pub(super) fn poll_action(&mut self) -> Option<HappyEyeballsAction<M>> {
        self.actions.pop_front()
    }

    /// Take the last retryable failure recorded during the race, if any.
    ///
    /// On a winning, rerouted, or non-exhaustion aborted race
    /// (`AttemptOutcome::Fatal` / `AdmissionOutcome::Failed`), callers retain
    /// this error in case a winner is later withdrawn during post-connect setup
    /// or diagnostics need prior retryable context. On exhaustion, the error
    /// has already been moved into [`RaceOutcome::Failed`].
    pub(super) fn take_last_failure(&mut self) -> Option<AioductError> {
        self.last_failure.take()
    }
}

impl<M: Copy + Into<SocketAddr>> HappyEyeballsMachine<M> {
    /// Create a new machine for `addrs`, interleaving canonical address
    /// families per RFC 8305 §4.
    pub(super) fn new(addrs: &[M]) -> Self {
        Self {
            candidates: Candidates::from_slice(addrs),
            started: false,
            finished: false,
            next: 0,
            admission_in_flight: None,
            awaiting_start_receipt: None,
            latest_id: None,
            active: ActiveAttempts::Empty,
            last_start: None,
            delay_until: None,
            parallel_allowed: false,
            awaiting_parallel_gate: false,
            last_failure: None,
            actions: ActionQueue::Empty,
        }
    }

    /// Feed one event into the state machine and enqueue resulting actions.
    pub(super) fn handle_event(&mut self, event: HappyEyeballsEvent) {
        if self.finished {
            return;
        }
        match event {
            HappyEyeballsEvent::Start { now } => {
                if self.started {
                    return;
                }
                self.started = true;
                if self.candidates.len() == 0 {
                    self.finish(RaceOutcome::Failed(no_addresses_error()));
                    return;
                }
                self.advance(now);
            }
            HappyEyeballsEvent::Admitted { id, outcome, now } => {
                if !self.started || self.admission_in_flight != Some(id) {
                    return;
                }
                self.admission_in_flight = None;
                self.delay_until = None;
                //= references/rfc/rfc8305.txt#section-6
                //# If the removed address had not yet
                //# had a connection attempt started, it SHOULD be removed from the list
                //# of addresses to try.
                match outcome {
                    AdmissionOutcome::Ready => {
                        let Some(member) = self.candidates.get(id) else {
                            return;
                        };
                        let observe_start = id + 1 < self.candidates.len();
                        self.next = id + 1;
                        self.latest_id = Some(id);
                        self.awaiting_start_receipt = observe_start.then_some(id);
                        self.active.push(id);
                        self.actions.push_back(HappyEyeballsAction::StartAttempt {
                            id,
                            member,
                            observe_start,
                        });
                    }
                    AdmissionOutcome::SkipMember => {
                        self.next = id + 1;
                        self.advance(now);
                    }
                    AdmissionOutcome::Reroute => {
                        self.terminate_with_cancels(RaceOutcome::Reroute);
                    }
                    AdmissionOutcome::Failed(error) => {
                        self.terminate_with_cancels(RaceOutcome::Failed(error));
                    }
                }
            }
            HappyEyeballsEvent::ImmediateWin { id } => {
                if !self.started || !self.active.remove(id) {
                    return;
                }
                let Some(member) = self.candidates.get(id) else {
                    return;
                };
                self.terminate_with_cancels(RaceOutcome::Winner { id, member });
            }
            HappyEyeballsEvent::AttemptStarted { id, at, now } => {
                if !self.started || self.awaiting_start_receipt != Some(id) {
                    return;
                }
                self.awaiting_start_receipt = None;
                let effective_at = self.last_start.map_or(at, |prev| prev.max(at));
                self.last_start = Some(effective_at);
                let spacing = if self.latest_id.is_none() {
                    MIN_ATTEMPT_DELAY
                } else {
                    HAPPY_EYEBALLS_DELAY
                };
                self.arm_delay_from(effective_at, spacing, now);
                self.advance(now);
            }
            HappyEyeballsEvent::AttemptStartRevoked { id, now } => {
                if !self.started || self.awaiting_start_receipt != Some(id) {
                    return;
                }
                self.awaiting_start_receipt = None;
                if let Some(last) = self.last_start {
                    self.arm_delay_from(last, MIN_ATTEMPT_DELAY, now);
                }
                self.advance(now);
            }
            HappyEyeballsEvent::AttemptCompleted { id, outcome, now } => {
                // A layer can finish before a supervisor on another thread
                // reports its first poll. Keep waiting for the receipt or
                // revocation whenever `awaiting_start_receipt` is still set.
                if !self.started || !self.active.remove(id) {
                    return;
                }
                let was_latest = self.latest_id == Some(id);
                if was_latest {
                    self.latest_id = None;
                }
                match outcome {
                    //= references/rfc/rfc8305.txt#section-5
                    //# Once one of the connection attempts succeeds (generally when the TCP
                    //# handshake completes), all other connections attempts that have not
                    //# yet succeeded SHOULD be canceled.
                    //= references/rfc/rfc8305.txt#section-5
                    //# Any address that was not yet
                    //# attempted as a connection SHOULD be ignored.
                    AttemptOutcome::Connected => {
                        let Some(member) = self.candidates.get(id) else {
                            return;
                        };
                        self.terminate_with_cancels(RaceOutcome::Winner { id, member });
                        return;
                    }
                    AttemptOutcome::Reroute => {
                        self.terminate_with_cancels(RaceOutcome::Reroute);
                        return;
                    }
                    AttemptOutcome::Fatal(error) => {
                        self.terminate_with_cancels(RaceOutcome::Failed(error));
                        return;
                    }
                    AttemptOutcome::RetryableFailure(error) => {
                        self.last_failure = Some(error);
                    }
                    AttemptOutcome::SkipMember => {}
                }
                if self.active.is_empty() {
                    self.awaiting_parallel_gate = false;
                }
                if was_latest
                    && self.awaiting_start_receipt.is_none()
                    && self.admission_in_flight.is_none()
                    && self.next < self.candidates.len()
                {
                    self.delay_until = None;
                    if let Some(last) = self.last_start {
                        self.arm_delay_from(last, MIN_ATTEMPT_DELAY, now);
                    }
                }
                self.advance(now);
            }
            HappyEyeballsEvent::ParallelAllowed { now } => {
                if !self.started {
                    return;
                }
                self.parallel_allowed = true;
                self.awaiting_parallel_gate = false;
                self.advance(now);
            }
            HappyEyeballsEvent::Timeout { now } => {
                if !self.started {
                    return;
                }
                self.advance(now);
            }
        }
    }

    fn arm_delay_from(&mut self, base: MonoTime, spacing: Duration, now: MonoTime) {
        if self.finished
            || self.admission_in_flight.is_some()
            || self.awaiting_start_receipt.is_some()
            || self.next >= self.candidates.len()
        {
            self.delay_until = None;
            return;
        }
        let deadline = base.saturating_add(spacing);
        self.delay_until = (now < deadline).then_some(deadline);
    }

    fn advance(&mut self, now: MonoTime) {
        if self.finished {
            return;
        }
        if self.active.is_empty() && self.next >= self.candidates.len() {
            let outcome = match self.last_failure.take() {
                Some(error) => RaceOutcome::Failed(error),
                None => RaceOutcome::Reroute,
            };
            self.finish(outcome);
            return;
        }
        //= references/rfc/rfc8305.txt#section-5
        //# In order
        //# to avoid unreasonable network load, connection attempts SHOULD NOT be
        //# made simultaneously.  Instead, one connection attempt to a single
        //# address is started first, followed by the others in the list, one at
        //# a time.  Starting a new connection attempt does not affect previous
        //# attempts, as multiple connection attempts may occur in parallel.
        if self.next >= self.candidates.len()
            || self.admission_in_flight.is_some()
            || self.awaiting_start_receipt.is_some()
        {
            self.delay_until = None;
            self.awaiting_parallel_gate = false;
            return;
        }
        if let Some(deadline) = self.delay_until {
            if now < deadline {
                return;
            }
            self.delay_until = None;
        }
        if self.next == 1 && !self.active.is_empty() && !self.parallel_allowed {
            self.awaiting_parallel_gate = true;
            return;
        }
        self.awaiting_parallel_gate = false;
        let id = self.next;
        if let Some(member) = self.candidates.get(id) {
            self.admission_in_flight = Some(id);
            self.actions
                .push_back(HappyEyeballsAction::Admit { id, member });
        }
    }

    fn terminate_with_cancels(&mut self, outcome: RaceOutcome<M>) {
        if let Some(id) = self.admission_in_flight.take() {
            self.actions
                .push_back(HappyEyeballsAction::CancelAdmission { id });
        }
        self.active.drain_into(&mut self.actions);
        self.finish(outcome);
    }

    fn finish(&mut self, outcome: RaceOutcome<M>) {
        self.finished = true;
        self.awaiting_start_receipt = None;
        self.latest_id = None;
        self.delay_until = None;
        self.awaiting_parallel_gate = false;
        self.admission_in_flight = None;
        self.actions.push_back(HappyEyeballsAction::Finish(outcome));
    }
}

fn no_addresses_error() -> AioductError {
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "no addresses to connect to",
    )
    .into()
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::time::Duration;

    use super::*;
    use crate::error::IoError;

    fn addr(s: &str) -> SocketAddr {
        s.parse().expect("valid test socket address")
    }

    fn ms(n: u64) -> MonoTime {
        MonoTime::ZERO.plus(Duration::from_millis(n))
    }

    fn retryable(msg: &str) -> AioductError {
        AioductError::Io(IoError::new(io::ErrorKind::ConnectionRefused, msg))
    }

    fn fatal(msg: &str) -> AioductError {
        AioductError::Io(IoError::new(io::ErrorKind::PermissionDenied, msg))
    }

    fn drain<M: Copy + Into<SocketAddr>>(
        machine: &mut HappyEyeballsMachine<M>,
    ) -> Vec<HappyEyeballsAction<M>> {
        let mut out = Vec::new();
        while let Some(action) = machine.poll_action() {
            out.push(action);
        }
        out
    }

    #[test]
    fn empty_candidates_fail_immediately_with_addr_not_available() {
        let mut machine = HappyEyeballsMachine::<SocketAddr>::new(&[]);
        machine.handle_event(HappyEyeballsEvent::Start { now: ms(0) });
        let actions = drain(&mut machine);
        assert_eq!(actions.len(), 1);
        assert!(matches!(
            &actions[0],
            HappyEyeballsAction::Finish(RaceOutcome::Failed(AioductError::Io(err)))
                if err.kind() == io::ErrorKind::AddrNotAvailable
        ));
        assert!(machine.is_finished());
        assert_eq!(machine.next_timeout(), None);
        assert!(!machine.awaiting_parallel_gate());

        // Post-terminal events are ignored.
        machine.handle_event(HappyEyeballsEvent::Timeout { now: ms(1000) });
        assert!(drain(&mut machine).is_empty());
    }

    #[test]
    fn single_candidate_lifecycle_never_requests_start_receipt_or_parallel_gate() {
        let a0 = addr("127.0.0.1:443");

        // Connected path.
        let mut m = HappyEyeballsMachine::new(&[a0]);
        m.handle_event(HappyEyeballsEvent::Start { now: ms(0) });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 0, member: a0 }]
        );
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: ms(0),
        });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::StartAttempt {
                id: 0,
                member: a0,
                observe_start: false,
            }]
        );
        assert_eq!(m.next_timeout(), None);
        assert!(!m.awaiting_parallel_gate());
        m.handle_event(HappyEyeballsEvent::AttemptCompleted {
            id: 0,
            outcome: AttemptOutcome::Connected,
            now: ms(15),
        });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Finish(RaceOutcome::Winner {
                id: 0,
                member: a0,
            })]
        );
        assert!(m.take_last_failure().is_none());

        // ImmediateWin path.
        let mut m = HappyEyeballsMachine::new(&[a0]);
        m.handle_event(HappyEyeballsEvent::Start { now: ms(0) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: ms(0),
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::ImmediateWin { id: 0 });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Finish(RaceOutcome::Winner {
                id: 0,
                member: a0,
            })]
        );

        // Admission SkipMember -> Reroute.
        let mut m = HappyEyeballsMachine::new(&[a0]);
        m.handle_event(HappyEyeballsEvent::Start { now: ms(0) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::SkipMember,
            now: ms(0),
        });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Finish(RaceOutcome::Reroute)]
        );

        // RetryableFailure exhaustion -> Failed (and last_failure consumed).
        let mut m = HappyEyeballsMachine::new(&[a0]);
        m.handle_event(HappyEyeballsEvent::Start { now: ms(0) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: ms(0),
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptCompleted {
            id: 0,
            outcome: AttemptOutcome::RetryableFailure(retryable("refused")),
            now: ms(5),
        });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Finish(RaceOutcome::Failed(retryable(
                "refused"
            )))]
        );
        assert!(m.take_last_failure().is_none());
    }

    #[test]
    fn staggered_250ms_race_gates_parallel_and_cancels_loser_on_win() {
        let v6_a = addr("[2001:db8::1]:443");
        let v6_b = addr("[2001:db8::2]:443");
        let v4_a = addr("192.0.2.1:443");
        let mut m = HappyEyeballsMachine::new(&[v6_a, v6_b, v4_a]);
        assert_eq!(m.candidates(), &[v6_a, v4_a, v6_b]);

        // t = 0: start and admit candidate 0 (v6_a).
        m.handle_event(HappyEyeballsEvent::Start { now: ms(0) });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit {
                id: 0,
                member: v6_a,
            }]
        );
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: ms(0),
        });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::StartAttempt {
                id: 0,
                member: v6_a,
                observe_start: true,
            }]
        );
        assert_eq!(m.next_timeout(), None);

        // First-poll receipt at t = 5ms arms 250ms stagger -> deadline = 255ms.
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 0,
            at: ms(5),
            now: ms(5),
        });
        assert!(drain(&mut m).is_empty());
        assert_eq!(m.next_timeout(), Some(ms(255)));
        assert!(!m.awaiting_parallel_gate());

        // Premature timeout at 254ms does nothing.
        m.handle_event(HappyEyeballsEvent::Timeout { now: ms(254) });
        assert!(drain(&mut m).is_empty());
        assert_eq!(m.next_timeout(), Some(ms(255)));
        assert!(!m.awaiting_parallel_gate());

        // Timeout at 255ms enters parallel gate while attempt 0 is still active.
        m.handle_event(HappyEyeballsEvent::Timeout { now: ms(255) });
        assert!(drain(&mut m).is_empty());
        assert_eq!(m.next_timeout(), None);
        assert!(m.awaiting_parallel_gate());

        // Parallel permission releases candidate 1 (v4_a).
        m.handle_event(HappyEyeballsEvent::ParallelAllowed { now: ms(260) });
        assert!(!m.awaiting_parallel_gate());
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit {
                id: 1,
                member: v4_a,
            }]
        );

        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 1,
            outcome: AdmissionOutcome::Ready,
            now: ms(260),
        });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::StartAttempt {
                id: 1,
                member: v4_a,
                observe_start: true,
            }]
        );
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 1,
            at: ms(260),
            now: ms(260),
        });
        assert_eq!(m.next_timeout(), Some(ms(510)));

        // Candidate 1 wins at 280ms -> cancels candidate 0, ignores candidate 2.
        m.handle_event(HappyEyeballsEvent::AttemptCompleted {
            id: 1,
            outcome: AttemptOutcome::Connected,
            now: ms(280),
        });
        assert_eq!(
            drain(&mut m),
            vec![
                HappyEyeballsAction::CancelAttempt { id: 0 },
                HappyEyeballsAction::Finish(RaceOutcome::Winner {
                    id: 1,
                    member: v4_a,
                }),
            ]
        );
        assert!(m.is_finished());
        assert_eq!(m.next_timeout(), None);
    }

    #[test]
    fn latest_fast_failure_shortens_to_min_delay_while_older_stays_alive() {
        let a0 = addr("192.0.2.1:443");
        let a1 = addr("[2001:db8::1]:443");
        let a2 = addr("192.0.2.2:443");
        let mut m = HappyEyeballsMachine::new(&[a0, a1, a2]);

        m.handle_event(HappyEyeballsEvent::Start { now: ms(0) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: ms(0),
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 0,
            at: ms(0),
            now: ms(0),
        });
        m.handle_event(HappyEyeballsEvent::ParallelAllowed { now: ms(100) });
        assert!(
            drain(&mut m).is_empty(),
            "early ParallelAllowed must not bypass 250ms stagger"
        );
        assert_eq!(m.next_timeout(), Some(ms(250)));

        // t = 250ms: candidate 1 admitted immediately (ParallelAllowed already granted).
        m.handle_event(HappyEyeballsEvent::Timeout { now: ms(250) });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 1, member: a1 }]
        );
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 1,
            outcome: AdmissionOutcome::Ready,
            now: ms(250),
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 1,
            at: ms(250),
            now: ms(250),
        });
        assert_eq!(m.next_timeout(), Some(ms(500)));

        // Candidate 1 fails fast at 252ms -> shortens delay to 250 + 10 = 260ms.
        m.handle_event(HappyEyeballsEvent::AttemptCompleted {
            id: 1,
            outcome: AttemptOutcome::RetryableFailure(retryable("c1 failed")),
            now: ms(252),
        });
        assert!(drain(&mut m).is_empty());
        assert_eq!(m.next_timeout(), Some(ms(260)));

        // At 260ms, candidate 2 is admitted while candidate 0 is still active.
        m.handle_event(HappyEyeballsEvent::Timeout { now: ms(260) });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 2, member: a2 }]
        );

        // Candidate 0 wins while candidate 2's admission is in flight ->
        // cancels admission 2 and preserves c1's retryable failure.
        m.handle_event(HappyEyeballsEvent::AttemptCompleted {
            id: 0,
            outcome: AttemptOutcome::Connected,
            now: ms(265),
        });
        assert_eq!(
            drain(&mut m),
            vec![
                HappyEyeballsAction::CancelAdmission { id: 2 },
                HappyEyeballsAction::Finish(RaceOutcome::Winner { id: 0, member: a0 }),
            ]
        );
        assert_eq!(m.take_last_failure(), Some(retryable("c1 failed")));
    }

    #[test]
    fn older_attempt_failure_does_not_shorten_latest_stagger() {
        let a0 = addr("192.0.2.1:443");
        let a1 = addr("[2001:db8::1]:443");
        let a2 = addr("192.0.2.2:443");
        let mut m = HappyEyeballsMachine::new(&[a0, a1, a2]);

        m.handle_event(HappyEyeballsEvent::Start { now: ms(0) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: ms(0),
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 0,
            at: ms(0),
            now: ms(0),
        });
        m.handle_event(HappyEyeballsEvent::ParallelAllowed { now: ms(250) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 1,
            outcome: AdmissionOutcome::Ready,
            now: ms(250),
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 1,
            at: ms(250),
            now: ms(250),
        });
        assert_eq!(m.next_timeout(), Some(ms(500)));

        // Candidate 0 (older) fails at 300ms -> deadline stays at 500ms.
        m.handle_event(HappyEyeballsEvent::AttemptCompleted {
            id: 0,
            outcome: AttemptOutcome::RetryableFailure(retryable("old failed")),
            now: ms(300),
        });
        assert!(drain(&mut m).is_empty());
        assert_eq!(m.next_timeout(), Some(ms(500)));
    }

    #[test]
    fn completion_before_start_receipt_waits_for_receipt_then_enforces_min_spacing() {
        let a0 = addr("192.0.2.1:443");
        let a1 = addr("192.0.2.2:443");
        let mut m = HappyEyeballsMachine::new(&[a0, a1]);

        m.handle_event(HappyEyeballsEvent::Start { now: ms(0) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: ms(0),
        });
        let _ = drain(&mut m);

        // Middleware fails before supervisor reports first-poll start receipt.
        m.handle_event(HappyEyeballsEvent::AttemptCompleted {
            id: 0,
            outcome: AttemptOutcome::RetryableFailure(retryable("middleware timeout")),
            now: ms(3),
        });
        assert!(drain(&mut m).is_empty());
        assert_eq!(m.next_timeout(), None);
        assert!(!m.is_finished());

        // Supervisor reports first poll at t = 20ms -> arms MIN_ATTEMPT_DELAY (30ms).
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 0,
            at: ms(20),
            now: ms(20),
        });
        assert!(drain(&mut m).is_empty());
        assert_eq!(m.next_timeout(), Some(ms(30)));

        // At 30ms, candidate 1 is admitted without needing ParallelAllowed
        // because candidate 0 already ended.
        m.handle_event(HappyEyeballsEvent::Timeout { now: ms(30) });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 1, member: a1 }]
        );
    }

    #[test]
    fn start_revoked_and_skipped_admission_never_stall_or_hide_prior_failure() {
        let a0 = addr("192.0.2.1:443");
        let a1 = addr("[2001:db8::1]:443");
        let a2 = addr("192.0.2.2:443");
        let mut m = HappyEyeballsMachine::new(&[a0, a1, a2]);

        m.handle_event(HappyEyeballsEvent::Start { now: ms(0) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: ms(0),
        });
        let _ = drain(&mut m);

        // Attempt 0's ticket is revoked before dialing and completes as SkipMember.
        m.handle_event(HappyEyeballsEvent::AttemptCompleted {
            id: 0,
            outcome: AttemptOutcome::SkipMember,
            now: ms(0),
        });
        assert!(drain(&mut m).is_empty());
        m.handle_event(HappyEyeballsEvent::AttemptStartRevoked { id: 0, now: ms(0) });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 1, member: a1 }]
        );

        // Attempt 1 fails with retryable error and start revoked.
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 1,
            outcome: AdmissionOutcome::Ready,
            now: ms(0),
        });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::StartAttempt {
                id: 1,
                member: a1,
                observe_start: true,
            }]
        );
        m.handle_event(HappyEyeballsEvent::AttemptStartRevoked { id: 1, now: ms(0) });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 2, member: a2 }]
        );
        m.handle_event(HappyEyeballsEvent::AttemptCompleted {
            id: 1,
            outcome: AttemptOutcome::RetryableFailure(retryable("reset")),
            now: ms(0),
        });
        assert!(drain(&mut m).is_empty());

        // Candidate 2 is skipped during admission -> race surfaces candidate 1's error.
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 2,
            outcome: AdmissionOutcome::SkipMember,
            now: ms(0),
        });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Finish(RaceOutcome::Failed(retryable(
                "reset"
            )))]
        );
    }

    #[test]
    fn parallel_gate_releases_immediately_when_attempt_zero_finishes() {
        let a0 = addr("192.0.2.1:443");
        let a1 = addr("192.0.2.2:443");
        let mut m = HappyEyeballsMachine::new(&[a0, a1]);

        m.handle_event(HappyEyeballsEvent::Start { now: ms(0) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: ms(0),
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 0,
            at: ms(0),
            now: ms(0),
        });
        m.handle_event(HappyEyeballsEvent::Timeout { now: ms(250) });
        assert!(m.awaiting_parallel_gate());
        assert!(drain(&mut m).is_empty());

        // Attempt 0 fails while parallel gate never fired -> candidate 1 admitted immediately.
        m.handle_event(HappyEyeballsEvent::AttemptCompleted {
            id: 0,
            outcome: AttemptOutcome::RetryableFailure(retryable("c0 timed out")),
            now: ms(400),
        });
        assert!(!m.awaiting_parallel_gate());
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 1, member: a1 }]
        );
    }

    #[test]
    fn immediate_win_and_fatal_and_reroute_cancel_all_active_attempts() {
        let a0 = addr("192.0.2.1:443");
        let a1 = addr("192.0.2.2:443");
        let a2 = addr("192.0.2.3:443");

        // ImmediateWin cancels attempt 0.
        let mut m = HappyEyeballsMachine::new(&[a0, a1, a2]);
        m.handle_event(HappyEyeballsEvent::Start { now: ms(0) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: ms(0),
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 0,
            at: ms(0),
            now: ms(0),
        });
        m.handle_event(HappyEyeballsEvent::ParallelAllowed { now: ms(250) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 1,
            outcome: AdmissionOutcome::Ready,
            now: ms(250),
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::ImmediateWin { id: 1 });
        assert_eq!(
            drain(&mut m),
            vec![
                HappyEyeballsAction::CancelAttempt { id: 0 },
                HappyEyeballsAction::Finish(RaceOutcome::Winner { id: 1, member: a1 }),
            ]
        );

        // Fatal error on attempt 1 cancels attempt 0.
        let mut m = HappyEyeballsMachine::new(&[a0, a1]);
        m.handle_event(HappyEyeballsEvent::Start { now: ms(0) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: ms(0),
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 0,
            at: ms(0),
            now: ms(0),
        });
        m.handle_event(HappyEyeballsEvent::ParallelAllowed { now: ms(250) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 1,
            outcome: AdmissionOutcome::Ready,
            now: ms(250),
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptCompleted {
            id: 1,
            outcome: AttemptOutcome::Fatal(fatal("tls verify")),
            now: ms(260),
        });
        assert_eq!(
            drain(&mut m),
            vec![
                HappyEyeballsAction::CancelAttempt { id: 0 },
                HappyEyeballsAction::Finish(RaceOutcome::Failed(fatal("tls verify"))),
            ]
        );

        // Reroute during admission cancels active attempt 0.
        let mut m = HappyEyeballsMachine::new(&[a0, a1]);
        m.handle_event(HappyEyeballsEvent::Start { now: ms(0) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: ms(0),
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 0,
            at: ms(0),
            now: ms(0),
        });
        m.handle_event(HappyEyeballsEvent::ParallelAllowed { now: ms(250) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 1,
            outcome: AdmissionOutcome::Reroute,
            now: ms(255),
        });
        assert_eq!(
            drain(&mut m),
            vec![
                HappyEyeballsAction::CancelAttempt { id: 0 },
                HappyEyeballsAction::Finish(RaceOutcome::Reroute),
            ]
        );
    }

    #[test]
    fn mono_time_max_saturates_without_panicking_or_premature_firing() {
        let a0 = addr("192.0.2.1:443");
        let a1 = addr("192.0.2.2:443");
        let mut m = HappyEyeballsMachine::new(&[a0, a1]);

        let near_max = MonoTime::MAX.minus(Duration::from_millis(5));
        m.handle_event(HappyEyeballsEvent::Start { now: near_max });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: near_max,
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 0,
            at: near_max,
            now: near_max,
        });
        assert_eq!(m.next_timeout(), Some(MonoTime::MAX));
        assert!(drain(&mut m).is_empty());

        // Advancing to MonoTime::MAX releases the saturated timer.
        m.handle_event(HappyEyeballsEvent::ParallelAllowed { now: MonoTime::MAX });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 1, member: a1 }]
        );
    }

    #[test]
    fn stale_duplicate_and_out_of_order_events_are_ignored_safely() {
        let a0 = addr("192.0.2.1:443");
        let a1 = addr("192.0.2.2:443");
        let mut m = HappyEyeballsMachine::new(&[a0, a1]);

        // Pre-start events are ignored.
        m.handle_event(HappyEyeballsEvent::Timeout { now: ms(0) });
        m.handle_event(HappyEyeballsEvent::ParallelAllowed { now: ms(0) });
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: ms(0),
        });
        assert!(drain(&mut m).is_empty());

        m.handle_event(HappyEyeballsEvent::Start { now: ms(0) });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 0, member: a0 }]
        );
        // Duplicate Start and mismatched Admitted/AttemptStarted/AttemptCompleted are ignored.
        m.handle_event(HappyEyeballsEvent::Start { now: ms(1) });
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 99,
            outcome: AdmissionOutcome::Ready,
            now: ms(1),
        });
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 0,
            at: ms(1),
            now: ms(1),
        });
        m.handle_event(HappyEyeballsEvent::AttemptStartRevoked { id: 0, now: ms(1) });
        m.handle_event(HappyEyeballsEvent::AttemptCompleted {
            id: 0,
            outcome: AttemptOutcome::Connected,
            now: ms(1),
        });
        m.handle_event(HappyEyeballsEvent::ImmediateWin { id: 0 });
        assert!(drain(&mut m).is_empty());
        assert!(!m.is_finished());
    }

    #[test]
    fn interleave_canonical_families_and_order() {
        let v6_1 = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            443,
        );
        let v6_2 = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
            443,
        );
        let mapped = SocketAddr::new(
            IpAddr::V6(Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped()),
            443,
        );
        let v4_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443);
        assert_eq!(
            interleave(&[v6_1, v6_2, mapped, v4_1]),
            vec![v6_1, mapped, v6_2, v4_1]
        );
        assert_eq!(
            interleave(&[mapped, v4_1, v6_1, v6_2]),
            vec![mapped, v6_1, v4_1, v6_2]
        );
    }

    #[test]
    fn three_active_attempts_and_inflight_admission_cancel_via_many_storage() {
        let a0 = addr("192.0.2.1:443");
        let a1 = addr("192.0.2.2:443");
        let a2 = addr("192.0.2.3:443");
        let a3 = addr("192.0.2.4:443");
        let mut m = HappyEyeballsMachine::new(&[a0, a1, a2, a3]);

        // Start attempts 0, 1, 2 (promoting ActiveAttempts from Empty -> One -> Many)
        // and leave admission 3 in flight so termination queues 5 actions
        // (CancelAdmission + 3x CancelAttempt + Finish -> ActionQueue::Many).
        m.handle_event(HappyEyeballsEvent::Start { now: ms(0) });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 0, member: a0 }]
        );
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: ms(0),
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 0,
            at: ms(0),
            now: ms(0),
        });
        m.handle_event(HappyEyeballsEvent::ParallelAllowed { now: ms(250) });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 1, member: a1 }]
        );
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 1,
            outcome: AdmissionOutcome::Ready,
            now: ms(250),
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 1,
            at: ms(250),
            now: ms(250),
        });
        m.handle_event(HappyEyeballsEvent::Timeout { now: ms(500) });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 2, member: a2 }]
        );
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 2,
            outcome: AdmissionOutcome::Ready,
            now: ms(500),
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 2,
            at: ms(500),
            now: ms(500),
        });
        m.handle_event(HappyEyeballsEvent::Timeout { now: ms(750) });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 3, member: a3 }]
        );

        // Non-matching removal on ActiveAttempts::Many is ignored safely.
        m.handle_event(HappyEyeballsEvent::AttemptCompleted {
            id: 99,
            outcome: AttemptOutcome::Connected,
            now: ms(760),
        });
        assert!(drain(&mut m).is_empty());

        // Attempt 1 triggers AttemptOutcome::Reroute -> cancels admission 3 and
        // active attempts 0 and 2 in FIFO order before emitting Finish(Reroute).
        m.handle_event(HappyEyeballsEvent::AttemptCompleted {
            id: 1,
            outcome: AttemptOutcome::Reroute,
            now: ms(760),
        });
        assert_eq!(
            drain(&mut m),
            vec![
                HappyEyeballsAction::CancelAdmission { id: 3 },
                HappyEyeballsAction::CancelAttempt { id: 0 },
                HappyEyeballsAction::CancelAttempt { id: 2 },
                HappyEyeballsAction::Finish(RaceOutcome::Reroute),
            ]
        );
        assert!(m.is_finished());
        assert_eq!(m.next_timeout(), None);
    }

    #[test]
    fn admission_failed_and_many_drain_to_empty_preserve_prior_failure() {
        let a0 = addr("192.0.2.1:443");
        let a1 = addr("192.0.2.2:443");
        let a2 = addr("192.0.2.3:443");

        // AdmissionOutcome::Failed cancels active attempt and keeps prior retryable failure.
        let mut m = HappyEyeballsMachine::new(&[a0, a1, a2]);
        m.handle_event(HappyEyeballsEvent::Start { now: ms(0) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: ms(0),
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 0,
            at: ms(0),
            now: ms(0),
        });
        m.handle_event(HappyEyeballsEvent::ParallelAllowed { now: ms(250) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 1,
            outcome: AdmissionOutcome::Ready,
            now: ms(250),
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 1,
            at: ms(250),
            now: ms(250),
        });
        // Attempt 1 fails with retryable error -> admits candidate 2 at 260ms.
        m.handle_event(HappyEyeballsEvent::AttemptCompleted {
            id: 1,
            outcome: AttemptOutcome::RetryableFailure(retryable("c1 refused")),
            now: ms(260),
        });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 2, member: a2 }]
        );
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 2,
            outcome: AdmissionOutcome::Failed(fatal("slot error")),
            now: ms(265),
        });
        assert_eq!(
            drain(&mut m),
            vec![
                HappyEyeballsAction::CancelAttempt { id: 0 },
                HappyEyeballsAction::Finish(RaceOutcome::Failed(fatal("slot error"))),
            ]
        );
        assert_eq!(m.take_last_failure(), Some(retryable("c1 refused")));

        // Draining ActiveAttempts::Many down to Empty across multiple RetryableFailures
        // keeps the latest error, ignores SkipMember, and surfaces latest error on exhaustion.
        let mut m = HappyEyeballsMachine::new(&[a0, a1, a2]);
        m.handle_event(HappyEyeballsEvent::Start { now: ms(0) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: ms(0),
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 0,
            at: ms(0),
            now: ms(0),
        });
        m.handle_event(HappyEyeballsEvent::ParallelAllowed { now: ms(250) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 1,
            outcome: AdmissionOutcome::Ready,
            now: ms(250),
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 1,
            at: ms(250),
            now: ms(250),
        });
        m.handle_event(HappyEyeballsEvent::Timeout { now: ms(500) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 2,
            outcome: AdmissionOutcome::Ready,
            now: ms(500),
        });
        let _ = drain(&mut m);

        m.handle_event(HappyEyeballsEvent::AttemptCompleted {
            id: 0,
            outcome: AttemptOutcome::RetryableFailure(retryable("first")),
            now: ms(510),
        });
        m.handle_event(HappyEyeballsEvent::AttemptCompleted {
            id: 1,
            outcome: AttemptOutcome::RetryableFailure(retryable("second")),
            now: ms(520),
        });
        m.handle_event(HappyEyeballsEvent::AttemptCompleted {
            id: 2,
            outcome: AttemptOutcome::SkipMember,
            now: ms(530),
        });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Finish(RaceOutcome::Failed(retryable(
                "second"
            )))]
        );
        assert!(m.take_last_failure().is_none());
    }

    #[test]
    fn revoked_after_observed_start_backdated_start_and_all_skip_exhaustion() {
        let a0 = addr("192.0.2.1:443");
        let a1 = addr("192.0.2.2:443");
        let a2 = addr("192.0.2.3:443");

        // AttemptStartRevoked with `last_start.is_some()` after `MIN_ATTEMPT_DELAY`
        // has already elapsed advances immediately without stalling.
        let mut m = HappyEyeballsMachine::new(&[a0, a1, a2]);
        m.handle_event(HappyEyeballsEvent::Start { now: ms(0) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: ms(0),
        });
        let _ = drain(&mut m);
        // Already-elapsed start (`at = 0`, `now = 300ms >= 250ms`) advances immediately
        // into the parallel gate without arming a stale timer.
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 0,
            at: ms(0),
            now: ms(300),
        });
        assert_eq!(m.next_timeout(), None);
        assert!(m.awaiting_parallel_gate());

        // Candidate 1 admitted at 300ms, then start is revoked while `last_start = Some(0)`.
        m.handle_event(HappyEyeballsEvent::ParallelAllowed { now: ms(300) });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 1, member: a1 }]
        );
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 1,
            outcome: AdmissionOutcome::Ready,
            now: ms(300),
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptStartRevoked {
            id: 1,
            now: ms(300),
        });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 2, member: a2 }]
        );

        // Backdated AttemptStarted clamping: if `at < prev`, `last_start` never moves backward.
        let mut m = HappyEyeballsMachine::new(&[a0, a1, a2]);
        m.handle_event(HappyEyeballsEvent::Start { now: ms(100) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: ms(100),
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 0,
            at: ms(100),
            now: ms(100),
        });
        // Fail candidate 0 quickly so candidate 1 admits at 110ms (10ms min spacing).
        m.handle_event(HappyEyeballsEvent::AttemptCompleted {
            id: 0,
            outcome: AttemptOutcome::RetryableFailure(retryable("c0 fast fail")),
            now: ms(105),
        });
        assert_eq!(m.next_timeout(), Some(ms(110)));
        m.handle_event(HappyEyeballsEvent::Timeout { now: ms(110) });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 1, member: a1 }]
        );
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 1,
            outcome: AdmissionOutcome::Ready,
            now: ms(110),
        });
        let _ = drain(&mut m);
        // Backdated `at = 50ms < last_start (100ms)` MUST clamp to `100ms`,
        // arming `100ms + 250ms = 350ms` rather than unclamped `50ms + 250ms = 300ms`.
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 1,
            at: ms(50),
            now: ms(110),
        });
        assert!(drain(&mut m).is_empty());
        assert_eq!(m.next_timeout(), Some(ms(350)));
        m.handle_event(HappyEyeballsEvent::Timeout { now: ms(320) });
        assert!(drain(&mut m).is_empty());
        m.handle_event(HappyEyeballsEvent::Timeout { now: ms(350) });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 2, member: a2 }]
        );

        // Multi-candidate all-SkipMember exhaustion returns RaceOutcome::Reroute.
        let mut m = HappyEyeballsMachine::new(&[a0, a1]);
        m.handle_event(HappyEyeballsEvent::Start { now: ms(0) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::SkipMember,
            now: ms(0),
        });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 1, member: a1 }]
        );
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 1,
            outcome: AdmissionOutcome::SkipMember,
            now: ms(0),
        });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Finish(RaceOutcome::Reroute)]
        );
    }

    #[test]
    fn forward_skewed_start_timestamp_preserves_stagger_and_min_spacing() {
        let a0 = addr("192.0.2.1:443");
        let a1 = addr("192.0.2.2:443");
        let mut m = HappyEyeballsMachine::new(&[a0, a1]);
        m.handle_event(HappyEyeballsEvent::Start { now: ms(100) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: ms(100),
        });
        let _ = drain(&mut m);
        // Cross-thread clock skew delivers `at = 130ms > now = 100ms`.
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 0,
            at: ms(130),
            now: ms(100),
        });
        assert!(drain(&mut m).is_empty());
        assert_eq!(m.next_timeout(), Some(ms(380)));

        // Fast failure at `now = 110ms < at` shortens to `at + 10ms = 140ms`,
        // never firing prematurely before `140ms`.
        m.handle_event(HappyEyeballsEvent::AttemptCompleted {
            id: 0,
            outcome: AttemptOutcome::RetryableFailure(retryable("skewed fail")),
            now: ms(110),
        });
        assert!(drain(&mut m).is_empty());
        assert_eq!(m.next_timeout(), Some(ms(140)));

        m.handle_event(HappyEyeballsEvent::Timeout { now: ms(139) });
        assert!(drain(&mut m).is_empty());
        m.handle_event(HappyEyeballsEvent::Timeout { now: ms(140) });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 1, member: a1 }]
        );
    }

    #[test]
    fn pre_zero_and_mono_min_cross_zero_without_clamping() {
        let a0 = addr("192.0.2.1:443");
        let a1 = addr("192.0.2.2:443");

        // Pre-ZERO start crossing ZERO into positive MonoTime.
        let mut m = HappyEyeballsMachine::new(&[a0, a1]);
        let pre = MonoTime::ZERO.minus(Duration::from_millis(100));
        m.handle_event(HappyEyeballsEvent::Start { now: pre });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: pre,
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 0,
            at: pre,
            now: pre,
        });
        assert_eq!(m.next_timeout(), Some(ms(150)));
        m.handle_event(HappyEyeballsEvent::ParallelAllowed { now: ms(149) });
        assert!(drain(&mut m).is_empty());
        m.handle_event(HappyEyeballsEvent::Timeout { now: ms(150) });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 1, member: a1 }]
        );

        // MonoTime::MIN advances cleanly by stagger and min delay.
        let mut m_min = HappyEyeballsMachine::new(&[a0, a1]);
        m_min.handle_event(HappyEyeballsEvent::Start { now: MonoTime::MIN });
        let _ = drain(&mut m_min);
        m_min.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: MonoTime::MIN,
        });
        let _ = drain(&mut m_min);
        m_min.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 0,
            at: MonoTime::MIN,
            now: MonoTime::MIN,
        });
        let expected_stagger = MonoTime::MIN.plus(HAPPY_EYEBALLS_DELAY);
        assert_eq!(m_min.next_timeout(), Some(expected_stagger));
        m_min.handle_event(HappyEyeballsEvent::AttemptCompleted {
            id: 0,
            outcome: AttemptOutcome::RetryableFailure(retryable("min fail")),
            now: MonoTime::MIN,
        });
        let expected_min = MonoTime::MIN.plus(MIN_ATTEMPT_DELAY);
        assert_eq!(m_min.next_timeout(), Some(expected_min));
        m_min.handle_event(HappyEyeballsEvent::Timeout { now: expected_min });
        assert_eq!(
            drain(&mut m_min),
            vec![HappyEyeballsAction::Admit { id: 1, member: a1 }]
        );
    }

    #[test]
    fn backward_clock_step_and_revoked_within_min_delay_preserve_spacing() {
        let a0 = addr("192.0.2.1:443");
        let a1 = addr("192.0.2.2:443");
        let a2 = addr("192.0.2.3:443");
        let mut m = HappyEyeballsMachine::new(&[a0, a1, a2]);

        // Pre-Start events of every remaining kind are ignored safely.
        m.handle_event(HappyEyeballsEvent::ImmediateWin { id: 0 });
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 0,
            at: ms(0),
            now: ms(0),
        });
        m.handle_event(HappyEyeballsEvent::AttemptStartRevoked { id: 0, now: ms(0) });
        m.handle_event(HappyEyeballsEvent::AttemptCompleted {
            id: 0,
            outcome: AttemptOutcome::Connected,
            now: ms(0),
        });
        assert!(drain(&mut m).is_empty());

        m.handle_event(HappyEyeballsEvent::Start { now: ms(100) });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: ms(100),
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 0,
            at: ms(100),
            now: ms(100),
        });
        assert_eq!(m.next_timeout(), Some(ms(350)));

        // Backward `now` step during Timeout does not prematurely release timer.
        m.handle_event(HappyEyeballsEvent::Timeout { now: ms(50) });
        assert!(drain(&mut m).is_empty());
        assert_eq!(m.next_timeout(), Some(ms(350)));

        // Duplicate ParallelAllowed is harmless.
        m.handle_event(HappyEyeballsEvent::ParallelAllowed { now: ms(350) });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 1, member: a1 }]
        );
        m.handle_event(HappyEyeballsEvent::ParallelAllowed { now: ms(350) });
        assert!(drain(&mut m).is_empty());

        // Candidate 1 admitted and revoked before `last_start + 10ms` arms min delay.
        // Simulate last_start == 350ms? Here last_start == 100ms, so feed a backward
        // revocation timestamp `now = 105ms < 100ms + 10ms` to exercise cooldown arming.
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 1,
            outcome: AdmissionOutcome::Ready,
            now: ms(105),
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptStartRevoked {
            id: 1,
            now: ms(105),
        });
        assert!(drain(&mut m).is_empty());
        assert_eq!(m.next_timeout(), Some(ms(110)));
        m.handle_event(HappyEyeballsEvent::Timeout { now: ms(110) });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 2, member: a2 }]
        );
    }

    #[test]
    fn attempt_started_at_mono_max_advances_immediately_without_stalling() {
        let a0 = addr("192.0.2.1:443");
        let a1 = addr("192.0.2.2:443");
        let mut m = HappyEyeballsMachine::new(&[a0, a1]);
        m.handle_event(HappyEyeballsEvent::Start { now: MonoTime::MAX });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::Admitted {
            id: 0,
            outcome: AdmissionOutcome::Ready,
            now: MonoTime::MAX,
        });
        let _ = drain(&mut m);
        m.handle_event(HappyEyeballsEvent::AttemptStarted {
            id: 0,
            at: MonoTime::MAX,
            now: MonoTime::MAX,
        });
        assert_eq!(m.next_timeout(), None);
        assert!(m.awaiting_parallel_gate());
        m.handle_event(HappyEyeballsEvent::ParallelAllowed { now: MonoTime::MAX });
        assert_eq!(
            drain(&mut m),
            vec![HappyEyeballsAction::Admit { id: 1, member: a1 }]
        );
    }
}
