//! Pure Sans-IO connection-level lifecycle state machines for pooled DNS
//! transports (DoH HTTP/2, DoH HTTP/1.1 / inline keep-alive, DoQ, and DoH3).
//!
//! Runtime-free, socket-free, lock-free, `Waker`-free, `async`-free, and
//! `#![forbid(unsafe_code)]`. All time flows through explicit [`MonoTime`]
//! arguments so idle windows, stream-credit exhaustion, consecutive-reset
//! circuit breaking, `GOAWAY` drain grace, and idle-eviction races are
//! deterministically verifiable across unit tests, Miri, and libFuzzer.

#![forbid(unsafe_code)]

use std::time::Duration;

use crate::core::time::MonoTime;

/// Lower bound on DNS QUIC `max_idle_timeout` (`1 ms`, matching RFC 9000 §18.2
/// integer-millisecond wire granularity).
const MIN_DNS_QUIC_IDLE_TIMEOUT: Duration = Duration::from_millis(1);

/// Upper bound on QUIC `max_idle_timeout` passed into `quinn-proto` (365 days).
///
/// Stays far below host `Instant` overflow limits on macOS (`~584 yr`), Linux,
/// and Windows while remaining comfortably above `MAX_SLEEP_SEGMENT` (24 days)
/// so multi-segment pool idle timers exercise full segmentation.
const MAX_DNS_QUIC_IDLE_TIMEOUT: Duration = Duration::from_secs(365 * 86_400);

/// Maximum consecutive unsolicited `RESET_STREAM` frames accepted on a pooled
/// DoQ or DoH3 connection before proactively retiring/closing it
/// (RFC 9250 §4.3.2 / RFC 9114 §8.1).
const MAX_CONSECUTIVE_QUIC_STREAM_RESETS: u32 = 8;

/// Lower bound on DNS QUIC `max_idle_timeout` exposed solely for fuzz targets.
#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub const FUZZ_MIN_DNS_QUIC_IDLE_TIMEOUT: Duration = MIN_DNS_QUIC_IDLE_TIMEOUT;

/// Upper bound on DNS QUIC `max_idle_timeout` exposed solely for fuzz targets.
#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub const FUZZ_MAX_DNS_QUIC_IDLE_TIMEOUT: Duration = MAX_DNS_QUIC_IDLE_TIMEOUT;

/// Consecutive unsolicited QUIC stream-reset threshold exposed solely for fuzz
/// targets.
#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub const FUZZ_MAX_CONSECUTIVE_QUIC_STREAM_RESETS: u32 = MAX_CONSECUTIVE_QUIC_STREAM_RESETS;

/// Compute the usable QUIC idle safety window exposed solely for fuzz targets.
#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub fn fuzz_usable_quic_idle_window(idle_timeout: Duration) -> Duration {
    compute_usable_quic_idle_window(idle_timeout)
}

/// Maximum grace period a draining pooled DoH HTTP/2 driver waits for in-flight
/// streams and wire close after admission closes (`GOAWAY` or handle eviction,
/// RFC 9113 §6.8).
pub(crate) const DOH_H2_DRAIN_GRACE: Duration = Duration::from_secs(5);

/// Monotonic target deadline for a driver sleep timer.
///
/// [`Self::SaturatedPark`] represents an unreachable deadline (`since +
/// timeout` overflowed [`MonoTime::MAX`]) so the driver parks cleanly without
/// arming a timer that would immediately fire on `now >= MonoTime::MAX`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerDeadline {
    /// Sleep until this exact monotonic point.
    At(MonoTime),
    /// Deadline overflowed [`MonoTime::MAX`]; park cleanly without arming a timer.
    SaturatedPark,
}

impl TimerDeadline {
    fn after(since: MonoTime, timeout: Duration) -> Self {
        match since.checked_add(timeout) {
            Some(deadline) => Self::At(deadline),
            None => Self::SaturatedPark,
        }
    }
}

/// Returns `true` when `now >= since` and at least `timeout` has elapsed on
/// the monotonic timeline.
///
/// Handles all boundary cases cleanly:
/// - Backward cross-thread samples (`now < since`) return `false` even when
///   `timeout == Duration::ZERO`.
/// - Saturation at `since == MonoTime::MAX, now == MonoTime::MAX` returns
///   `false` for any `timeout > Duration::ZERO` so timers never prematurely
///   kill in-flight streams at the top of the clock range.
/// - Wide positive spans exceeding `Duration::MAX` (e.g., `MonoTime::ZERO` to
///   `MonoTime::MAX`) saturate elapsed time at `Duration::MAX` and return
///   `true`.
fn has_elapsed(since: MonoTime, now: MonoTime, timeout: Duration) -> bool {
    now >= since && now.saturating_duration_since(since) >= timeout
}

/// Returns `true` when `last_used <= now` and `now - last_used < idle_timeout`
/// on a monotonic timeline, failing closed on backward samples (`now <
/// last_used`) or spans exceeding `Duration::MAX`.
pub fn is_idle_fresh(last_used: MonoTime, now: MonoTime, idle_timeout: Duration) -> bool {
    now.checked_duration_since(last_used)
        .is_some_and(|age| age < idle_timeout)
}

/// Clamp a DNS QUIC idle timeout into `1 ms..=MAX_DNS_QUIC_IDLE_TIMEOUT` so
/// `quinn-proto`'s internal `now + dt` idle timer can never overflow host
/// `Instant`, and both transport negotiation and pool idle accounting agree.
pub fn clamp_dns_quic_idle_timeout(idle_timeout: Duration) -> Duration {
    idle_timeout.clamp(MIN_DNS_QUIC_IDLE_TIMEOUT, MAX_DNS_QUIC_IDLE_TIMEOUT)
}

/// Compute the effective QUIC idle timeout by clamping the local policy and
/// taking the minimum with the peer's non-zero advertised `max_idle_timeout`
/// (RFC 9000 §§10.1, 18.2; RFC 9250 §4.4).
///
/// Per RFC 9000 §10.1, a peer `max_idle_timeout` of zero means the peer
/// disabled idle timeout, so the sole non-zero local timeout governs. Non-zero
/// peer values are floored to `1 ms` (RFC 9000 §18.2 millisecond wire
/// granularity) so the derived usable idle window is always strictly positive.
pub fn effective_quic_idle_timeout(
    local_idle_timeout: Duration,
    peer_max_idle_timeout: Option<Duration>,
) -> Duration {
    //= references/rfc/rfc9000.txt#section-10.1
    //# Each endpoint advertises a max_idle_timeout, but the effective value
    //# at an endpoint is computed as the minimum of the two advertised
    //# values (or the sole advertised value, if only one endpoint advertises
    //# a non-zero value).
    let clamped = clamp_dns_quic_idle_timeout(local_idle_timeout);
    peer_max_idle_timeout
        .filter(|peer| !peer.is_zero())
        .map_or(clamped, |peer| {
            clamped.min(peer.max(MIN_DNS_QUIC_IDLE_TIMEOUT))
        })
}

/// Compute the usable idle safety margin below `idle_timeout` for pooled QUIC
/// connection reuse (RFC 9250 §4.4 / RFC 9000 §10.1).
fn compute_usable_quic_idle_window(idle_timeout: Duration) -> Duration {
    if idle_timeout >= Duration::from_secs(2) {
        idle_timeout.saturating_sub(Duration::from_secs(1))
    } else {
        idle_timeout / 2
    }
}

// ── Pooled QUIC connection lifecycle (shared by DoQ and DoH3) ────────────────

/// Bidirectional QUIC stream-credit availability observed by a pooled DoQ or
/// DoH3 driver (RFC 9250 §5.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuicStreamCredit {
    /// Bidirectional stream credit is available for new DNS queries.
    Available,
    /// Server granted zero bidirectional stream credit with zero active streams.
    Exhausted,
}

/// Whether graceful retirement (`GOAWAY`, pool eviction, or consecutive-reset
/// threshold) has been requested on a pooled DoQ or DoH3 connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuicRetirement {
    /// Connection remains open for new query submissions.
    Active,
    /// Graceful retirement was requested; drain active streams and close.
    Requested,
}

/// Shared handle-side liveness and submission-admission state for a pooled
/// DoQ (RFC 9250) or DoH3 (RFC 8484 over RFC 9114) QUIC connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuicConnLiveness {
    last_server_activity: MonoTime,
    last_dns_activity: MonoTime,
    active_streams: usize,
    usable_idle_window: Duration,
    stream_credit: QuicStreamCredit,
    retirement: QuicRetirement,
    closed: bool,
}

impl QuicConnLiveness {
    /// Construct initial handle-side liveness state from connection creation
    /// time, initial server activity, and negotiated effective idle timeout.
    pub fn new(
        created_at: MonoTime,
        initial_server_activity: MonoTime,
        effective_idle_timeout: Duration,
    ) -> Self {
        Self {
            last_server_activity: initial_server_activity,
            last_dns_activity: created_at,
            active_streams: 0,
            usable_idle_window: compute_usable_quic_idle_window(effective_idle_timeout),
            stream_credit: QuicStreamCredit::Available,
            retirement: QuicRetirement::Active,
            closed: false,
        }
    }

    /// Returns `true` while this pooled QUIC connection is open, unretired,
    /// has bidirectional stream credit, and its idle time remains sufficiently
    /// below the negotiated idle timeout (RFC 9250 §§4.4, 5.8).
    pub fn is_usable(&self, now: MonoTime) -> bool {
        //= references/rfc/rfc9250.txt#section-4.4
        //# When a client prepares to send a new DNS query to the server, it
        //# SHOULD check whether the idle time is sufficiently lower than the
        //# idle timer.  If it is, the client SHOULD send the DNS query over the
        //# existing connection.  If not, the client SHOULD establish a new
        //# connection and send the query over that connection.
        self.can_accept_submission()
            && now.saturating_duration_since(self.last_server_activity) < self.usable_idle_window
            && (self.active_streams > 0
                || now.saturating_duration_since(self.last_dns_activity) < self.usable_idle_window)
    }

    /// Returns `true` when the handle may enqueue a new query onto this
    /// connection without failing fast as `Retryable`.
    pub fn can_accept_submission(&self) -> bool {
        !self.closed
            && self.retirement == QuicRetirement::Active
            && self.stream_credit == QuicStreamCredit::Available
    }

    /// Return the current graceful-retirement state.
    pub fn retirement(&self) -> QuicRetirement {
        self.retirement
    }

    /// Return `true` after the connection driver has permanently closed.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Mark the connection for graceful retirement. Returns `false` when the
    /// connection is already closed (so the caller skips waking any driver).
    pub fn request_retirement(&mut self) -> bool {
        if self.closed {
            return false;
        }
        self.retirement = QuicRetirement::Requested;
        true
    }

    /// Permanently mark this connection handle as closed.
    pub fn mark_closed(&mut self) {
        self.closed = true;
    }

    /// Advance the monotonically observed last server packet activity time.
    pub fn record_server_activity(&mut self, server_activity: MonoTime) {
        if server_activity > self.last_server_activity {
            self.last_server_activity = server_activity;
        }
    }

    /// Publish the driver's latest bidirectional stream-credit state.
    pub fn set_stream_credit(&mut self, credit: QuicStreamCredit) {
        self.stream_credit = credit;
    }

    /// Publish the driver's latest DNS activity timestamp and active stream
    /// count.
    pub fn sync_driver_state(&mut self, last_dns_activity: MonoTime, active_streams: usize) {
        self.last_dns_activity = last_dns_activity;
        self.active_streams = active_streams;
    }
}

/// Action returned by [`QuicDriverLifecycle::on_peer_stream_reset`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuicResetAction {
    /// Consecutive reset count remains below [`MAX_CONSECUTIVE_QUIC_STREAM_RESETS`].
    Continue,
    /// Consecutive reset count reached [`MAX_CONSECUTIVE_QUIC_STREAM_RESETS`];
    /// retire or close the connection proactively.
    RetireThresholdReached,
}

/// Idle-management decision returned by [`QuicDriverLifecycle::poll_idle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuicIdleDecision {
    /// At least one stream is active; disarm any idle timer.
    Active,
    /// Zero streams are active and the connection should close gracefully now
    /// (retirement requested, stream credit exhausted with zero deferred
    /// queries, or idle timeout elapsed).
    ExitGracefully,
    /// Zero streams are active; arm/poll an idle timer until `deadline` (or
    /// park cleanly if [`TimerDeadline::SaturatedPark`]).
    WaitIdleUntil(TimerDeadline),
}

/// Driver-side lifecycle state machine shared by pooled DoQ and DoH3 drivers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuicDriverLifecycle {
    max_in_flight: usize,
    idle_timeout: Duration,
    last_activity: MonoTime,
    published_dns_activity: MonoTime,
    published_active_streams: usize,
    consecutive_stream_resets: u32,
    stream_credit: QuicStreamCredit,
}

impl QuicDriverLifecycle {
    /// Create a new QUIC driver lifecycle machine anchored at `created_at`.
    pub fn new(created_at: MonoTime, idle_timeout: Duration, max_in_flight: usize) -> Self {
        Self {
            max_in_flight: max_in_flight.max(1),
            idle_timeout,
            last_activity: created_at,
            published_dns_activity: created_at,
            published_active_streams: 0,
            consecutive_stream_resets: 0,
            stream_credit: QuicStreamCredit::Available,
        }
    }

    /// Return `true` when `active_streams` is below the configured in-flight
    /// cap.
    pub fn can_admit_stream(&self, active_streams: usize) -> bool {
        active_streams < self.max_in_flight
    }

    /// Advance the monotonically observed DNS activity timestamp.
    pub fn record_activity(&mut self, now: MonoTime) {
        self.last_activity = self.last_activity.max(now);
    }

    /// Record that `streams().open(Dir::Bi)` returned `None`.
    ///
    /// Per RFC 9250 §5.8, when zero streams are active and the server grants
    /// zero bidirectional stream credit, transitions to
    /// [`QuicStreamCredit::Exhausted`] and returns `Some(Exhausted)` so the
    /// driver publishes the update to [`QuicConnLiveness`] immediately.
    pub fn on_stream_credit_denied(&mut self, active_streams: usize) -> Option<QuicStreamCredit> {
        if active_streams == 0 && self.stream_credit == QuicStreamCredit::Available {
            self.stream_credit = QuicStreamCredit::Exhausted;
            return Some(QuicStreamCredit::Exhausted);
        }
        None
    }

    /// Record that bidirectional stream credit is available (either a stream
    /// opened or `StreamEvent::Available { dir: Dir::Bi }` arrived).
    ///
    /// Returns `Some(Available)` when transitioning out of exhaustion so the
    /// driver updates [`QuicConnLiveness`].
    pub fn on_stream_credit_available(&mut self) -> Option<QuicStreamCredit> {
        if self.stream_credit == QuicStreamCredit::Exhausted {
            self.stream_credit = QuicStreamCredit::Available;
            return Some(QuicStreamCredit::Available);
        }
        None
    }

    /// Return `(last_activity, active_streams)` if either value changed since
    /// the last sync to [`QuicConnLiveness`].
    pub fn take_published_update(&mut self, active_streams: usize) -> Option<(MonoTime, usize)> {
        if self.last_activity != self.published_dns_activity
            || active_streams != self.published_active_streams
        {
            self.published_dns_activity = self.last_activity;
            self.published_active_streams = active_streams;
            Some((self.last_activity, active_streams))
        } else {
            None
        }
    }

    /// Record a completed DNS response stream, advancing activity and clearing
    /// the consecutive peer-reset streak.
    pub fn on_stream_finished(&mut self, now: MonoTime) {
        self.record_activity(now);
        self.consecutive_stream_resets = 0;
    }

    /// Record an unsolicited peer `RESET_STREAM`, advancing activity and
    /// tripping [`QuicResetAction::RetireThresholdReached`] once
    /// [`MAX_CONSECUTIVE_QUIC_STREAM_RESETS`] consecutive resets occur.
    pub fn on_peer_stream_reset(&mut self, now: MonoTime) -> QuicResetAction {
        //= references/rfc/rfc9250.txt#section-4.3.2
        //# Clients MAY limit the number of
        //# unsolicited QUIC RESET_STREAM frames received on a connection before
        //# choosing to close the connection.
        self.record_activity(now);
        self.consecutive_stream_resets = self.consecutive_stream_resets.saturating_add(1);
        if self.consecutive_stream_resets >= MAX_CONSECUTIVE_QUIC_STREAM_RESETS {
            QuicResetAction::RetireThresholdReached
        } else {
            QuicResetAction::Continue
        }
    }

    /// Decide whether to disarm the idle timer, exit gracefully, or arm/poll
    /// an idle timer until `deadline`.
    pub fn poll_idle(
        &self,
        now: MonoTime,
        active_streams: usize,
        deferred_len: usize,
        retirement: QuicRetirement,
    ) -> QuicIdleDecision {
        if active_streams > 0 {
            return QuicIdleDecision::Active;
        }
        if retirement == QuicRetirement::Requested
            || (deferred_len == 0 && self.stream_credit == QuicStreamCredit::Exhausted)
        {
            return QuicIdleDecision::ExitGracefully;
        }
        if has_elapsed(self.last_activity, now, self.idle_timeout) {
            return QuicIdleDecision::ExitGracefully;
        }
        QuicIdleDecision::WaitIdleUntil(TimerDeadline::after(self.last_activity, self.idle_timeout))
    }
}

// ── Pooled DoH HTTP/2 connection lifecycle ───────────────────────────────────

/// Shared active-stream slot counter and monotonic last-activity timestamp for
/// a pooled HTTP/2 DoH connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DohH2Activity {
    active_streams: usize,
    last_activity: MonoTime,
}

impl DohH2Activity {
    /// Construct initial HTTP/2 connection activity anchored at `created_at`.
    pub fn new(created_at: MonoTime) -> Self {
        Self {
            active_streams: 0,
            last_activity: created_at,
        }
    }

    /// Attempt to claim one in-flight stream permit under `max_in_flight.max(1)`.
    ///
    /// Evaluates `now` lazily only when capacity is available so callers avoid
    /// unnecessary clock reads while at capacity.
    pub fn try_acquire_slot_with(
        &mut self,
        max_in_flight: usize,
        now: impl FnOnce() -> MonoTime,
    ) -> bool {
        if self.active_streams >= max_in_flight.max(1) {
            return false;
        }
        self.enter_slot(now());
        true
    }

    /// Claim an initial or direct stream permit without checking `max_in_flight`.
    pub fn enter_slot(&mut self, now: MonoTime) {
        self.active_streams = self.active_streams.saturating_add(1);
        self.last_activity = self.last_activity.max(now);
    }

    /// Release one previously acquired stream permit.
    pub fn release_slot(&mut self, now: MonoTime) {
        self.active_streams = self.active_streams.saturating_sub(1);
        self.last_activity = self.last_activity.max(now);
    }

    /// Return the current number of active in-flight streams.
    pub fn active_streams(&self) -> usize {
        self.active_streams
    }

    #[cfg(test)]
    fn last_activity(&self) -> MonoTime {
        self.last_activity
    }
}

/// Whether the underlying HTTP/2 connection still accepts new streams
/// (`H2Control::is_accepting()`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DohH2Admission {
    /// Connection still accepts new client-initiated HTTP/2 streams.
    Accepting,
    /// Peer sent `GOAWAY`, transport closed, or all handles were dropped.
    ClosedOrGoAway,
}

/// Action returned by [`DohH2DriverMachine::poll_step`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DohH2DriverAction {
    /// Streams are active on an accepting connection; disarm any idle timer.
    Active,
    /// Connection was evicted for idle while a concurrent stream raced in;
    /// keep driving until `active_streams` drops to `0`.
    WaitActiveDrain,
    /// Connection is idle; arm/poll an idle timer until `deadline` (or park
    /// cleanly if [`TimerDeadline::SaturatedPark`]).
    WaitIdleUntil(TimerDeadline),
    /// Idle timeout elapsed; evict from the pool, re-sample `active_streams`,
    /// and pass the count into [`DohH2DriverMachine::on_idle_evicted`].
    EvictForIdle,
    /// Admission closed (`GOAWAY` or all handles dropped); evict from the pool
    /// immediately and bound remaining drain time until `deadline` (or park
    /// cleanly if [`TimerDeadline::SaturatedPark`]).
    EvictAndWaitDrainUntil(TimerDeadline),
    /// Driver should evict (if not already evicted) and tear down immediately.
    Exit,
}

/// Outcome of re-checking `active_streams` immediately after evicting a pooled
/// HTTP/2 handle on idle expiry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DohH2IdleEvictOutcome {
    /// Zero streams raced in; tear down immediately.
    Exit,
    /// One or more streams raced in before eviction; keep driving until they
    /// finish without re-arming an idle timer.
    WaitActiveDrain,
}

/// Pure Sans-IO idle, `GOAWAY` drain-grace, and idle-eviction-race state
/// machine for pooled RFC 8484 HTTP/2 DoH background drivers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DohH2DriverMachine {
    idle_timeout: Duration,
    drain_grace: Duration,
    admission_closed: bool,
    evicted_for_idle: bool,
    exited: bool,
    drain_started_at: Option<MonoTime>,
}

impl DohH2DriverMachine {
    /// Construct a new pooled DoH HTTP/2 driver lifecycle state machine.
    pub fn new(idle_timeout: Duration, drain_grace: Duration) -> Self {
        Self {
            idle_timeout,
            drain_grace,
            admission_closed: false,
            evicted_for_idle: false,
            exited: false,
            drain_started_at: None,
        }
    }

    /// Evaluate one driver poll turn given current time `now`, HTTP/2
    /// admission state, and the latest [`DohH2Activity`] snapshot.
    ///
    /// Once [`DohH2Admission::ClosedOrGoAway`] is observed (RFC 9113 §6.8),
    /// admission closure is sticky and the machine remains permanently in the
    /// drain/exit path. Once [`DohH2DriverAction::Exit`] or
    /// [`DohH2IdleEvictOutcome::Exit`] is returned, `Exit` is sticky forever.
    pub fn poll_step(
        &mut self,
        now: MonoTime,
        admission: DohH2Admission,
        activity: DohH2Activity,
    ) -> DohH2DriverAction {
        if self.exited {
            return DohH2DriverAction::Exit;
        }
        if admission == DohH2Admission::ClosedOrGoAway {
            self.admission_closed = true;
        }
        if self.admission_closed {
            //= references/rfc/rfc9113.txt#section-6.8
            //# Receivers of a
            //# GOAWAY frame MUST NOT open additional streams on the connection,
            //# although a new connection can be established for new streams.
            if self.evicted_for_idle && activity.active_streams == 0 {
                self.exited = true;
                return DohH2DriverAction::Exit;
            }
            let started = *self.drain_started_at.get_or_insert(now);
            if has_elapsed(started, now, self.drain_grace) {
                self.exited = true;
                return DohH2DriverAction::Exit;
            }
            return DohH2DriverAction::EvictAndWaitDrainUntil(TimerDeadline::after(
                started,
                self.drain_grace,
            ));
        }

        if self.evicted_for_idle {
            if activity.active_streams == 0 {
                self.exited = true;
                return DohH2DriverAction::Exit;
            }
            return DohH2DriverAction::WaitActiveDrain;
        }
        if activity.active_streams > 0 {
            return DohH2DriverAction::Active;
        }
        if has_elapsed(activity.last_activity, now, self.idle_timeout) {
            return DohH2DriverAction::EvictForIdle;
        }
        DohH2DriverAction::WaitIdleUntil(TimerDeadline::after(
            activity.last_activity,
            self.idle_timeout,
        ))
    }

    /// Record the post-eviction `active_streams` count sampled right after
    /// removing the pooled handle on idle expiry.
    pub fn on_idle_evicted(&mut self, raced_active_streams: usize) -> DohH2IdleEvictOutcome {
        self.evicted_for_idle = true;
        if self.exited || raced_active_streams == 0 {
            self.exited = true;
            DohH2IdleEvictOutcome::Exit
        } else {
            DohH2IdleEvictOutcome::WaitActiveDrain
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    //= references/rfc/rfc9000.txt#section-10.1
    //= type=test
    //# Each endpoint advertises a max_idle_timeout, but the effective value
    //# at an endpoint is computed as the minimum of the two advertised
    //# values (or the sole advertised value, if only one endpoint advertises
    //# a non-zero value).
    #[test]
    fn quic_idle_timeout_clamping_effective_min_and_safety_window() {
        assert_eq!(
            clamp_dns_quic_idle_timeout(Duration::ZERO),
            Duration::from_millis(1)
        );
        assert_eq!(
            clamp_dns_quic_idle_timeout(Duration::from_secs(30)),
            Duration::from_secs(30)
        );
        assert_eq!(
            clamp_dns_quic_idle_timeout(Duration::MAX),
            MAX_DNS_QUIC_IDLE_TIMEOUT
        );

        assert_eq!(
            effective_quic_idle_timeout(Duration::from_secs(30), None),
            Duration::from_secs(30)
        );
        // RFC 9000 §10.1: peer `max_idle_timeout == 0` disables peer idle timeout,
        // so the sole non-zero local timeout governs.
        assert_eq!(
            effective_quic_idle_timeout(Duration::from_secs(30), Some(Duration::ZERO)),
            Duration::from_secs(30)
        );
        // Non-zero sub-millisecond peer timeout floors to 1 ms (RFC 9000 §18.2).
        assert_eq!(
            effective_quic_idle_timeout(Duration::from_secs(30), Some(Duration::from_nanos(1))),
            Duration::from_millis(1)
        );
        assert_eq!(
            effective_quic_idle_timeout(Duration::from_secs(30), Some(Duration::from_secs(10))),
            Duration::from_secs(10)
        );
        assert_eq!(
            effective_quic_idle_timeout(Duration::from_secs(10), Some(Duration::from_secs(30))),
            Duration::from_secs(10)
        );

        assert_eq!(
            compute_usable_quic_idle_window(Duration::from_secs(30)),
            Duration::from_secs(29)
        );
        assert_eq!(
            compute_usable_quic_idle_window(Duration::from_secs(2)),
            Duration::from_secs(1)
        );
        assert_eq!(
            compute_usable_quic_idle_window(Duration::from_millis(800)),
            Duration::from_millis(400)
        );
        assert_eq!(
            compute_usable_quic_idle_window(Duration::ZERO),
            Duration::ZERO
        );
    }

    #[test]
    fn is_idle_fresh_enforces_exact_monotonic_and_extreme_boundaries() {
        let t0 = MonoTime::ZERO;
        let ttl = Duration::from_secs(10);

        assert!(is_idle_fresh(t0, t0, ttl));
        assert!(is_idle_fresh(
            t0,
            t0.plus(ttl - Duration::from_nanos(1)),
            ttl
        ));
        assert!(!is_idle_fresh(t0, t0.plus(ttl), ttl));
        assert!(!is_idle_fresh(t0, t0, Duration::ZERO));
        assert!(!is_idle_fresh(t0.plus(Duration::from_secs(1)), t0, ttl));
        assert!(is_idle_fresh(MonoTime::MIN, MonoTime::MIN, ttl));
        assert!(is_idle_fresh(MonoTime::MAX, MonoTime::MAX, ttl));
        assert!(!is_idle_fresh(MonoTime::MIN, MonoTime::MAX, ttl));
        assert!(!is_idle_fresh(t0, MonoTime::MIN, ttl));
        assert!(!is_idle_fresh(t0, MonoTime::MAX, ttl));
    }

    //= references/rfc/rfc9250.txt#section-4.4
    //= type=test
    //# When a client prepares to send a new DNS query to the server, it
    //# SHOULD check whether the idle time is sufficiently lower than the
    //# idle timer.  If it is, the client SHOULD send the DNS query over the
    //# existing connection.  If not, the client SHOULD establish a new
    //# connection and send the query over that connection.
    //= references/rfc/rfc9250.txt#section-4.3.2
    //= type=test
    //# Clients MAY limit the number of
    //# unsolicited QUIC RESET_STREAM frames received on a connection before
    //# choosing to close the connection.
    #[test]
    fn quic_conn_liveness_and_driver_lifecycle_enforce_idle_credit_reset_and_retire() {
        let origin = MonoTime::ZERO.plus(Duration::from_secs(1_000));
        let eff_idle = effective_quic_idle_timeout(Duration::from_secs(10), None);
        let mut live = QuicConnLiveness::new(origin, origin, eff_idle);
        let mut drv = QuicDriverLifecycle::new(origin, eff_idle, 2);

        // Concurrent sample slightly earlier than origin saturates to 0s -> usable.
        assert!(live.is_usable(origin.minus(Duration::from_millis(5))));
        assert!(live.is_usable(origin));
        assert!(live.can_accept_submission());
        assert_eq!(live.retirement(), QuicRetirement::Active);
        assert!(!live.is_closed());
        assert!(live.is_usable(origin.plus(Duration::from_secs(8) + Duration::from_millis(999))));
        assert!(!live.is_usable(origin.plus(Duration::from_secs(9))));
        assert!(!live.is_usable(MonoTime::MAX));

        // Active stream keeps connection usable while server activity is fresh
        // even if DNS activity aged past usable window.
        assert!(drv.can_admit_stream(0));
        assert!(drv.can_admit_stream(1));
        assert!(!drv.can_admit_stream(2));
        let update = drv.take_published_update(1);
        assert_eq!(update, Some((origin, 1)));
        assert_eq!(drv.take_published_update(1), None);
        live.sync_driver_state(origin, 1);
        live.record_server_activity(origin.plus(Duration::from_secs(5)));
        // Non-monotonic older server activity must not regress timestamp.
        live.record_server_activity(origin.plus(Duration::from_secs(2)));
        assert!(live.is_usable(origin.plus(Duration::from_secs(10))));
        assert!(!live.is_usable(origin.plus(Duration::from_secs(14))));

        // Active stream disarms idle timer.
        assert_eq!(
            drv.poll_idle(
                origin.plus(Duration::from_secs(100)),
                1,
                0,
                QuicRetirement::Active
            ),
            QuicIdleDecision::Active
        );

        // Credit exhaustion only triggers when active_streams == 0 (RFC 9250 §5.8).
        assert_eq!(drv.on_stream_credit_denied(1), None);
        assert_eq!(
            drv.on_stream_credit_denied(0),
            Some(QuicStreamCredit::Exhausted)
        );
        assert_eq!(drv.on_stream_credit_denied(0), None);
        live.set_stream_credit(QuicStreamCredit::Exhausted);
        assert!(!live.is_usable(origin));
        assert!(!live.can_accept_submission());
        // Exhausted with zero deferred -> exit gracefully; with deferred -> wait idle.
        assert_eq!(
            drv.poll_idle(origin, 0, 0, QuicRetirement::Active),
            QuicIdleDecision::ExitGracefully
        );
        assert_eq!(
            drv.poll_idle(origin, 0, 1, QuicRetirement::Active),
            QuicIdleDecision::WaitIdleUntil(TimerDeadline::At(
                origin.plus(Duration::from_secs(10))
            ))
        );
        // Credit replenishment clears exhaustion cleanly.
        assert_eq!(
            drv.on_stream_credit_available(),
            Some(QuicStreamCredit::Available)
        );
        assert_eq!(drv.on_stream_credit_available(), None);
        live.set_stream_credit(QuicStreamCredit::Available);
        assert!(live.can_accept_submission());

        // Consecutive peer resets: 7 -> Continue, finish resets streak, 8 -> RetireThresholdReached.
        for i in 1..MAX_CONSECUTIVE_QUIC_STREAM_RESETS {
            assert_eq!(
                drv.on_peer_stream_reset(origin.plus(Duration::from_secs(u64::from(i)))),
                QuicResetAction::Continue
            );
        }
        drv.on_stream_finished(origin.plus(Duration::from_secs(8)));
        for i in 1..MAX_CONSECUTIVE_QUIC_STREAM_RESETS {
            assert_eq!(
                drv.on_peer_stream_reset(origin.plus(Duration::from_secs(8 + u64::from(i)))),
                QuicResetAction::Continue
            );
        }
        assert_eq!(
            drv.on_peer_stream_reset(origin.plus(Duration::from_secs(16))),
            QuicResetAction::RetireThresholdReached
        );

        // Idle deadline boundary: just before -> WaitIdleUntil; at/past -> ExitGracefully.
        assert_eq!(
            drv.poll_idle(
                origin.plus(Duration::from_secs(26) - Duration::from_nanos(1)),
                0,
                0,
                QuicRetirement::Active
            ),
            QuicIdleDecision::WaitIdleUntil(TimerDeadline::At(
                origin.plus(Duration::from_secs(26))
            ))
        );
        assert_eq!(
            drv.poll_idle(
                origin.plus(Duration::from_secs(26)),
                0,
                0,
                QuicRetirement::Active
            ),
            QuicIdleDecision::ExitGracefully
        );

        // MonoTime::MAX saturation emits `SaturatedPark` instead of prematurely exiting.
        drv.record_activity(MonoTime::MAX);
        assert_eq!(
            drv.poll_idle(MonoTime::MAX, 0, 0, QuicRetirement::Active),
            QuicIdleDecision::WaitIdleUntil(TimerDeadline::SaturatedPark)
        );

        // Retirement and close transitions.
        assert!(live.request_retirement());
        assert_eq!(live.retirement(), QuicRetirement::Requested);
        assert!(!live.can_accept_submission());
        assert_eq!(
            drv.poll_idle(MonoTime::MAX, 0, 1, live.retirement()),
            QuicIdleDecision::ExitGracefully
        );
        live.mark_closed();
        assert!(live.is_closed());
        assert!(!live.request_retirement());
    }

    //= references/rfc/rfc9113.txt#section-6.8
    //= type=test
    //# Receivers of a
    //# GOAWAY frame MUST NOT open additional streams on the connection,
    //# although a new connection can be established for new streams.
    #[test]
    fn doh_h2_activity_and_driver_machine_enforce_slots_goaway_drain_and_idle_race() {
        let t0 = MonoTime::ZERO.plus(Duration::from_secs(100));
        let mut act = DohH2Activity::new(t0);
        assert_eq!(act.active_streams(), 0);
        assert_eq!(act.last_activity(), t0);

        // Slot cap enforces `max_in_flight.max(1)`, lazy clock evaluation, and
        // monotonic `last_activity`.
        assert!(act.try_acquire_slot_with(0, || t0.plus(Duration::from_secs(1))));
        let mut clock_read_at_cap = false;
        assert!(!act.try_acquire_slot_with(0, || {
            clock_read_at_cap = true;
            t0.plus(Duration::from_secs(2))
        }));
        assert!(!clock_read_at_cap);
        assert_eq!(act.active_streams(), 1);
        assert_eq!(act.last_activity(), t0.plus(Duration::from_secs(1)));

        // Unbounded `enter_slot` advances count; `release_slot` saturates at 0.
        act.enter_slot(t0); // older timestamp must not regress last_activity
        assert_eq!(act.active_streams(), 2);
        assert_eq!(act.last_activity(), t0.plus(Duration::from_secs(1)));
        act.release_slot(t0.plus(Duration::from_secs(2)));
        act.release_slot(t0.plus(Duration::from_secs(3)));
        act.release_slot(t0.plus(Duration::from_secs(4)));
        assert_eq!(act.active_streams(), 0);
        assert_eq!(act.last_activity(), t0.plus(Duration::from_secs(4)));

        // 1. Accepting idle -> WaitIdleUntil -> EvictForIdle -> race-into-active -> drain -> Exit.
        let mut m = DohH2DriverMachine::new(Duration::from_secs(30), DOH_H2_DRAIN_GRACE);
        assert_eq!(
            m.poll_step(
                t0.plus(Duration::from_secs(33)),
                DohH2Admission::Accepting,
                act
            ),
            DohH2DriverAction::WaitIdleUntil(TimerDeadline::At(t0.plus(Duration::from_secs(34))))
        );
        assert_eq!(
            m.poll_step(
                t0.plus(Duration::from_secs(34)),
                DohH2Admission::Accepting,
                act
            ),
            DohH2DriverAction::EvictForIdle
        );
        // Zero streams raced in -> Exit AND terminal `exited` stays sticky
        // even if re-polled with active streams or `ClosedOrGoAway`.
        let mut m_clean = m;
        assert_eq!(m_clean.on_idle_evicted(0), DohH2IdleEvictOutcome::Exit);
        let mut busy = act;
        busy.enter_slot(t0.plus(Duration::from_secs(34)));
        assert_eq!(
            m_clean.poll_step(t0, DohH2Admission::Accepting, busy),
            DohH2DriverAction::Exit
        );
        assert_eq!(
            m_clean.poll_step(t0, DohH2Admission::ClosedOrGoAway, busy),
            DohH2DriverAction::Exit
        );
        assert_eq!(m_clean.on_idle_evicted(1), DohH2IdleEvictOutcome::Exit);

        // Stream raced in -> WaitActiveDrain until count drops to 0.
        assert_eq!(m.on_idle_evicted(1), DohH2IdleEvictOutcome::WaitActiveDrain);
        act.enter_slot(t0.plus(Duration::from_secs(34)));
        assert_eq!(
            m.poll_step(
                t0.plus(Duration::from_secs(35)),
                DohH2Admission::Accepting,
                act
            ),
            DohH2DriverAction::WaitActiveDrain
        );
        act.release_slot(t0.plus(Duration::from_secs(36)));
        assert_eq!(
            m.poll_step(
                t0.plus(Duration::from_secs(36)),
                DohH2Admission::Accepting,
                act
            ),
            DohH2DriverAction::Exit
        );
        // Also exits immediately if handles dropped (`ClosedOrGoAway`) once active == 0.
        assert_eq!(
            m.poll_step(
                t0.plus(Duration::from_secs(36)),
                DohH2Admission::ClosedOrGoAway,
                act
            ),
            DohH2DriverAction::Exit
        );

        // 2. GOAWAY / ClosedOrGoAway is sticky, latches 5s drain grace, and exits once elapsed.
        let mut m_goaway = DohH2DriverMachine::new(Duration::from_secs(30), DOH_H2_DRAIN_GRACE);
        act.enter_slot(t0.plus(Duration::from_secs(10)));
        assert_eq!(
            m_goaway.poll_step(
                t0.plus(Duration::from_secs(10)),
                DohH2Admission::Accepting,
                act
            ),
            DohH2DriverAction::Active
        );
        assert_eq!(
            m_goaway.poll_step(
                t0.plus(Duration::from_secs(12)),
                DohH2Admission::ClosedOrGoAway,
                act
            ),
            DohH2DriverAction::EvictAndWaitDrainUntil(TimerDeadline::At(
                t0.plus(Duration::from_secs(17))
            ))
        );
        // Subsequent poll passing `Accepting` must stay in sticky drain path (RFC 9113 §6.8).
        assert_eq!(
            m_goaway.poll_step(
                t0.plus(Duration::from_secs(16) + Duration::from_millis(999)),
                DohH2Admission::Accepting,
                act
            ),
            DohH2DriverAction::EvictAndWaitDrainUntil(TimerDeadline::At(
                t0.plus(Duration::from_secs(17))
            ))
        );
        assert_eq!(
            m_goaway.poll_step(
                t0.plus(Duration::from_secs(17)),
                DohH2Admission::Accepting,
                act
            ),
            DohH2DriverAction::Exit
        );

        // 3. MonoTime::MAX saturation emits `SaturatedPark` instead of prematurely exiting.
        let mut m_max = DohH2DriverMachine::new(Duration::from_secs(10), DOH_H2_DRAIN_GRACE);
        let idle_max = DohH2Activity::new(MonoTime::MAX);
        assert_eq!(
            m_max.poll_step(MonoTime::MAX, DohH2Admission::Accepting, idle_max),
            DohH2DriverAction::WaitIdleUntil(TimerDeadline::SaturatedPark)
        );
        assert_eq!(
            m_max.poll_step(MonoTime::MAX, DohH2Admission::ClosedOrGoAway, act),
            DohH2DriverAction::EvictAndWaitDrainUntil(TimerDeadline::SaturatedPark)
        );
    }
}
