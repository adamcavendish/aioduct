//! RFC 9113 §6.9 HTTP/2 flow-control windows and BDP adaptive receive window.

use std::mem;
use std::time::Duration;

use crate::core::time::MonoTime;
use crate::http2::Http2Config;

use super::frame::Reason;
use super::settings::DEFAULT_INITIAL_WINDOW_SIZE;

/// Maximum RFC 9113 flow-control window size (`2^31 - 1`).
pub(crate) const MAX_WINDOW_SIZE: i64 = Http2Config::MAX_FLOW_CONTROL_WINDOW as i64;

/// Maximum BDP adaptive stream window ceiling (16 MiB).
pub(super) const MAX_ADAPTIVE_WINDOW: u32 = 16 * 1024 * 1024;

/// Maximum BDP adaptive connection window ceiling (32 MiB), preserving 2:1
/// headroom above [`MAX_ADAPTIVE_WINDOW`].
pub(super) const MAX_ADAPTIVE_CONN_WINDOW: u32 = 32 * 1024 * 1024;

/// Minimum BDP adaptive window floor (RFC 9113 minimum frame size).
pub(super) const BDP_MIN_WINDOW: u32 = 16_384;

/// Minimum `WINDOW_UPDATE` increment treated as a productive partial
/// replenishment against unreplenished sent `DATA` octets.
const MIN_PRODUCTIVE_WINDOW_UPDATE: u32 = 512;

/// Compute the productive `WINDOW_UPDATE` floor for bytes sent while the peer's
/// `SETTINGS_INITIAL_WINDOW_SIZE` is `peer_initial_window`.
const fn productive_floor_for_window(peer_initial_window: u32) -> u32 {
    if peer_initial_window == 0 {
        return MIN_PRODUCTIVE_WINDOW_UPDATE;
    }
    let half = peer_initial_window / 2;
    let scaled = if half > 0 { half } else { 1 };
    if scaled < MIN_PRODUCTIVE_WINDOW_UPDATE {
        scaled
    } else {
        MIN_PRODUCTIVE_WINDOW_UPDATE
    }
}

/// Minimum elapsed time between BDP window adjustments (100 ms).
const BDP_MIN_INTERVAL: Duration = Duration::from_millis(100);

/// Minimum staleness timeout before abandoning an unacknowledged BDP probe PING.
const BDP_STALE_PING_MIN: Duration = Duration::from_secs(5);

/// Whether an outgoing `DATA` frame fit cleanly inside peer flow-control
/// windows or was truncated by a tighter peer window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SendFrameFit {
    /// The buffered payload fit within peer flow-control windows without truncation.
    Complete,
    /// The frame was truncated by a smaller peer connection or stream send window.
    WindowTruncated,
}

/// Outcome of evaluating an incoming `WINDOW_UPDATE` against
/// [`WindowUpdateGuard`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WindowUpdateVerdict {
    /// Update replenished `u32` previously sent unreplenished `DATA` bytes
    /// (productive forward upload progress).
    Replenished(u32),
    /// Update was covered by the initial handshake window-expansion allowance.
    InitialAllowance,
    /// Update was tiny or unsolicited and should be charged against the
    /// non-productive frame flood budget.
    NonProductive,
}

/// Per-window replenishment tracker distinguishing conformant peer
/// `WINDOW_UPDATE` frames (large bursts, sub-frame updates, small interactive
/// writes, and trailing remainders) from tiny or unsolicited floods.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WindowUpdateGuard {
    initial_credits: u32,
    unreplenished_bytes: u64,
    small_frame_credits: u32,
    /// Highest send-time productive floor among currently unreplenished sent
    /// bytes (resets to `0` once `unreplenished_bytes` drains to `0`).
    ///
    /// Recording the floor at send time lets arbitrary concurrent uploads to a
    /// conformant small-window peer (e.g. `SETTINGS_INITIAL_WINDOW_SIZE = 1000`
    /// replenishing in 500-byte increments on both stream and connection
    /// windows) succeed without weakening flood protection when an attacker
    /// lowers `SETTINGS_INITIAL_WINDOW_SIZE` after a large burst.
    min_productive_floor: u32,
}

impl WindowUpdateGuard {
    pub(crate) const fn new(initial_credits: u32) -> Self {
        Self {
            initial_credits,
            unreplenished_bytes: 0,
            small_frame_credits: 0,
            min_productive_floor: 0,
        }
    }

    pub(crate) fn on_data_sent(
        &mut self,
        sent_len: usize,
        fit: SendFrameFit,
        peer_initial_window: u32,
    ) {
        let floor = productive_floor_for_window(peer_initial_window);
        self.min_productive_floor = if self.unreplenished_bytes == 0 {
            floor
        } else {
            self.min_productive_floor.max(floor)
        };
        self.unreplenished_bytes = self.unreplenished_bytes.saturating_add(sent_len as u64);
        if sent_len < MIN_PRODUCTIVE_WINDOW_UPDATE as usize && fit == SendFrameFit::Complete {
            self.small_frame_credits = self.small_frame_credits.saturating_add(1);
        }
    }

    /// Record a non-zero incoming `WINDOW_UPDATE(increment)`.
    pub(crate) fn on_window_update(&mut self, increment: u32) -> WindowUpdateVerdict {
        let inc = u64::from(increment);
        if self.unreplenished_bytes > 0 {
            let min_productive = self.min_productive_floor.max(1);
            let completes_unreplenished = inc >= self.unreplenished_bytes;
            if increment >= min_productive || completes_unreplenished {
                let replenished = self.consume_unreplenished(inc);
                return WindowUpdateVerdict::Replenished(replenished);
            }
            if self.small_frame_credits > 0 {
                self.small_frame_credits -= 1;
                let replenished = self.consume_unreplenished(inc);
                return WindowUpdateVerdict::Replenished(replenished);
            }
        }
        if self.initial_credits > 0 {
            self.initial_credits -= 1;
            return WindowUpdateVerdict::InitialAllowance;
        }
        WindowUpdateVerdict::NonProductive
    }

    fn consume_unreplenished(&mut self, inc: u64) -> u32 {
        let consumed = inc.min(self.unreplenished_bytes) as u32;
        self.unreplenished_bytes = self.unreplenished_bytes.saturating_sub(inc);
        if self.unreplenished_bytes == 0 {
            self.small_frame_credits = 0;
            self.min_productive_floor = 0;
        }
        consumed
    }
}

/// One directional send flow-control window.
///
/// Per RFC 9113 §6.9.2, a stream send window can legitimately become negative
/// when a server lowers `SETTINGS_INITIAL_WINDOW_SIZE`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SendWindow {
    available: i64,
}

impl SendWindow {
    pub(crate) const fn new(initial: u32) -> Self {
        Self {
            available: initial as i64,
        }
    }

    #[inline]
    pub(crate) const fn available(&self) -> usize {
        if self.available <= 0 {
            0
        } else {
            self.available as usize
        }
    }

    #[cfg(feature = "__fuzz")]
    #[inline]
    pub(crate) const fn available_raw(&self) -> i64 {
        self.available
    }

    /// Consume `bytes` that have been framed into an outgoing `DATA` frame.
    #[inline]
    pub(crate) fn consume(&mut self, bytes: u32) {
        self.available -= i64::from(bytes);
    }

    //= references/rfc/rfc9113.txt#section-6.9.1
    //# A sender MUST NOT allow a flow-control window to exceed 2^31-1
    //# octets.  If a sender receives a WINDOW_UPDATE that causes a flow-
    //# control window to exceed this maximum, it MUST terminate either the
    //# stream or the connection, as appropriate.  For streams, the sender
    //# sends a RST_STREAM with an error code of FLOW_CONTROL_ERROR; for the
    //# connection, a GOAWAY frame with an error code of FLOW_CONTROL_ERROR
    //# is sent.
    pub(crate) fn increase(&mut self, increment: u32) -> Result<(), Reason> {
        let next = self.available.saturating_add(i64::from(increment));
        if next > MAX_WINDOW_SIZE {
            return Err(Reason::FlowControlError);
        }
        self.available = next;
        Ok(())
    }

    /// Check whether applying `delta` would keep the send window within
    /// RFC 9113 §6.9.2's `2^31 - 1` limit without mutating state.
    #[inline]
    pub(crate) fn can_apply_initial_window_delta(&self, delta: i64) -> bool {
        self.available.saturating_add(delta) <= MAX_WINDOW_SIZE
    }

    //= references/rfc/rfc9113.txt#section-6.9.2
    //# In addition to changing the flow-control window for streams that are
    //# not yet active, a SETTINGS frame can alter the initial flow-control
    //# window size for streams with active flow-control windows (that is,
    //# streams in the "open" or "half-closed (remote)" state).  When the
    //# value of SETTINGS_INITIAL_WINDOW_SIZE changes, a receiver MUST adjust
    //# the size of all stream flow-control windows that it maintains by the
    //# difference between the new value and the old value.
    //
    //= references/rfc/rfc9113.txt#section-6.9.2
    //# A change to SETTINGS_INITIAL_WINDOW_SIZE can cause the available
    //# space in a flow-control window to become negative.  A sender MUST
    //# track the negative flow-control window and MUST NOT send new flow-
    //# controlled frames until it receives WINDOW_UPDATE frames that cause
    //# the flow-control window to become positive.
    //
    //= references/rfc/rfc9113.txt#section-6.9.2
    //# An endpoint MUST treat a change to SETTINGS_INITIAL_WINDOW_SIZE that
    //# causes any flow-control window to exceed the maximum size as a
    //# connection error (Section 5.4.1) of type FLOW_CONTROL_ERROR.
    pub(crate) fn apply_initial_window_delta(&mut self, delta: i64) -> Result<(), Reason> {
        let next = self.available.saturating_add(delta);
        if next > MAX_WINDOW_SIZE {
            return Err(Reason::FlowControlError);
        }
        self.available = next;
        Ok(())
    }
}

/// Whether a [`RecvWindow`] tracks the shared connection receive window or an
/// individual stream's receive window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RecvWindowScope {
    /// Connection-wide receive window shared across all streams (stream 0).
    Connection,
    /// Per-stream receive window dedicated to a single stream.
    Stream,
}

/// Policy controlling when [`RecvWindow`] flushes accumulated `unreleased`
/// receive capacity into a wire `WINDOW_UPDATE` frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WindowUpdateMode {
    /// Batch updates until at least half of `target` (or, for the shared
    /// connection window, at least half of the unpinned usable window, i.e.
    /// `unreleased >= remaining`) has been released.
    Threshold,
    /// Flush immediately after target window growth (e.g. adaptive BDP).
    Immediate,
}

/// One directional receive flow-control window with lazy `WINDOW_UPDATE`
/// batching to avoid excessive tiny control frames.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RecvWindow {
    scope: RecvWindowScope,
    /// Bytes the peer is still permitted to send before violating flow control.
    remaining: u32,
    /// Bytes consumed by the local endpoint that have not yet been returned to
    /// the peer via `WINDOW_UPDATE`.
    unreleased: u64,
    /// Excess wire window (`wire_initial > target` or a reduced target) that
    /// must be absorbed from future releases before emitting `WINDOW_UPDATE`.
    shrink_credit: u64,
    /// Desired steady-state receive window size.
    target: u32,
}

impl RecvWindow {
    /// Create a shared connection receive window starting at `wire_initial`
    /// with desired `target`.
    pub(crate) const fn new_connection(wire_initial: u32, target: u32) -> Self {
        Self::new_with_scope(RecvWindowScope::Connection, wire_initial, target)
    }

    /// Create a per-stream receive window starting at `wire_initial` with
    /// desired `target`.
    pub(crate) const fn new_stream(wire_initial: u32, target: u32) -> Self {
        Self::new_with_scope(RecvWindowScope::Stream, wire_initial, target)
    }

    const fn new_with_scope(scope: RecvWindowScope, wire_initial: u32, target: u32) -> Self {
        Self {
            scope,
            remaining: wire_initial,
            unreleased: 0,
            shrink_credit: wire_initial.saturating_sub(target) as u64,
            target,
        }
    }

    #[inline]
    pub(crate) const fn target(&self) -> u32 {
        self.target
    }

    #[inline]
    pub(crate) const fn remaining(&self) -> u32 {
        self.remaining
    }

    /// True when the remaining peer send credit has fallen below one quarter
    /// of the target window size.
    #[inline]
    pub(crate) const fn is_low(&self) -> bool {
        let quarter = self.target / 4;
        let threshold = if quarter > 0 { quarter } else { 1 };
        self.remaining < threshold
    }

    /// Flush any already-released credit if incoming data drove `remaining`
    /// down to or below `unreleased` on the shared connection window.
    #[inline]
    pub(crate) fn flush_if_low(&mut self) -> Option<u32> {
        self.take_window_update(WindowUpdateMode::Threshold)
    }

    #[cfg(feature = "__fuzz")]
    #[inline]
    pub(crate) const fn unreleased(&self) -> u64 {
        self.unreleased
    }

    #[cfg(feature = "__fuzz")]
    #[inline]
    pub(crate) const fn shrink_credit(&self) -> u64 {
        self.shrink_credit
    }

    /// Record `flow_controlled_len` octets received on the wire (including any
    /// `DATA` frame padding per RFC 9113 §6.9.1).
    pub(crate) fn record_received(&mut self, flow_controlled_len: u32) -> Result<(), Reason> {
        let Some(next) = self.remaining.checked_sub(flow_controlled_len) else {
            return Err(Reason::FlowControlError);
        };
        self.remaining = next;
        Ok(())
    }

    /// Release `bytes` that have been consumed (or immediately discarded, such
    /// as padding or data for a closed stream) and return a `WINDOW_UPDATE`
    /// increment when the threshold is reached.
    pub(crate) fn release(&mut self, bytes: u32) -> Option<u32> {
        let bytes = u64::from(bytes);
        let absorbed = bytes.min(self.shrink_credit);
        self.shrink_credit -= absorbed;
        let effective = bytes - absorbed;
        self.unreleased = self.unreleased.saturating_add(effective);
        self.take_window_update(WindowUpdateMode::Threshold)
    }

    /// Raise or adjust the target window size (used by adaptive BDP estimation
    /// and initial connection window expansion above 65,535).
    pub(crate) fn set_target(&mut self, new_target: u32) -> Option<u32> {
        let clamped = new_target.min(Http2Config::MAX_FLOW_CONTROL_WINDOW);
        if clamped > self.target {
            let growth = u64::from(clamped - self.target);
            self.target = clamped;
            let cancel = growth.min(self.shrink_credit);
            self.shrink_credit -= cancel;
            let emit_growth = growth - cancel;
            if emit_growth > 0 {
                self.unreleased = self.unreleased.saturating_add(emit_growth);
                return self.take_window_update(WindowUpdateMode::Immediate);
            }
            return None;
        }
        if clamped < self.target {
            let shrink = u64::from(self.target - clamped);
            self.target = clamped;
            let cancel = shrink.min(self.unreleased);
            self.unreleased -= cancel;
            self.shrink_credit = self.shrink_credit.saturating_add(shrink - cancel);
        }
        None
    }

    /// Check whether applying a local `SETTINGS_INITIAL_WINDOW_SIZE` increase
    /// of `delta` keeps this receive window within RFC 9113 §6.9.2's
    /// `2^31 - 1` ceiling without mutating state.
    #[inline]
    pub(crate) const fn can_grow_from_local_settings(&self, delta: u32) -> bool {
        match self.remaining.checked_add(delta) {
            Some(next) => next <= Http2Config::MAX_FLOW_CONTROL_WINDOW,
            None => false,
        }
    }

    /// Account for a local `SETTINGS_INITIAL_WINDOW_SIZE` increase already
    /// queued on the wire (RFC 9113 §6.9.2).
    ///
    /// Per RFC 9113 §6.9.2, the remote peer adds `delta` to every open stream's
    /// send window upon processing our `SETTINGS` frame, so we grow both
    /// `remaining` and `target` without emitting a duplicate `WINDOW_UPDATE`,
    /// while preserving `shrink_credit` conservation if clamping occurs near
    /// `2^31 - 1`.
    pub(crate) fn grow_from_local_settings(&mut self, delta: u32) {
        let old_remaining = self.remaining;
        let old_target = self.target;
        self.remaining = old_remaining
            .saturating_add(delta)
            .min(Http2Config::MAX_FLOW_CONTROL_WINDOW);
        self.target = old_target
            .saturating_add(delta)
            .min(Http2Config::MAX_FLOW_CONTROL_WINDOW);
        let rem_gain = u64::from(self.remaining - old_remaining);
        let target_gain = u64::from(self.target - old_target);
        if target_gain > rem_gain {
            let excess = target_gain - rem_gain;
            let cancel = excess.min(self.shrink_credit);
            self.shrink_credit -= cancel;
            self.unreleased = self.unreleased.saturating_add(excess - cancel);
        } else if rem_gain > target_gain {
            let excess = rem_gain - target_gain;
            let cancel = excess.min(self.unreleased);
            self.unreleased -= cancel;
            self.shrink_credit = self.shrink_credit.saturating_add(excess - cancel);
        }
    }

    /// Compute initial connection `WINDOW_UPDATE` increment needed right after
    /// the client preface when `target > DEFAULT_INITIAL_WINDOW_SIZE`.
    pub(crate) fn initial_connection_increment(&mut self) -> Option<u32> {
        if self.target <= DEFAULT_INITIAL_WINDOW_SIZE {
            return None;
        }
        let desired = self.target.min(Http2Config::MAX_FLOW_CONTROL_WINDOW);
        let delta = desired.saturating_sub(self.remaining);
        if delta == 0 {
            return None;
        }
        self.remaining = self.remaining.saturating_add(delta);
        self.unreleased = self.unreleased.saturating_sub(u64::from(delta));
        Some(delta)
    }

    fn take_window_update(&mut self, mode: WindowUpdateMode) -> Option<u32> {
        if self.unreleased == 0 {
            return None;
        }
        let threshold = u64::from((self.target / 2).max(1));
        // For the shared connection window, if slow/paused streams pin `H`
        // unread bytes (`remaining == target - H - unreleased`), flushing when
        // `unreleased >= remaining` replenishes at 50% of the *unpinned*
        // window `(target - H)` instead of stalling permanently at `remaining == 0`,
        // while preserving exact `target / 2` batching whenever `H == 0`.
        let should_emit = mode == WindowUpdateMode::Immediate
            || self.unreleased >= threshold
            || (self.scope == RecvWindowScope::Connection
                && self.unreleased >= u64::from(self.remaining));
        if should_emit {
            let max_add = Http2Config::MAX_FLOW_CONTROL_WINDOW.saturating_sub(self.remaining);
            let inc = self.unreleased.min(u64::from(max_add)) as u32;
            if inc > 0 {
                self.remaining = self.remaining.saturating_add(inc);
                self.unreleased -= u64::from(inc);
                return Some(inc);
            }
        }
        None
    }
}

/// Outcome of matching an incoming `PING ACK` against [`BdpEstimator`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BdpPingAck {
    /// Payload did not match an active BDP probe.
    NotMatched,
    /// Payload matched the active BDP probe, but the target window did not grow.
    MatchedNoChange,
    /// Payload matched the active BDP probe and raised the target window to `u32`.
    WindowIncreased(u32),
}

/// Lightweight PING-based Bandwidth-Delay Product (BDP) estimator for
/// `Http2Config::adaptive_window(true)`.
#[derive(Clone, Debug)]
pub(crate) struct BdpEstimator {
    enabled: bool,
    current_window: u32,
    bytes_since_ping: usize,
    ping_sent_at: Option<MonoTime>,
    ping_payload: [u8; 8],
    next_seq: u64,
    last_adjusted: MonoTime,
    smoothed_rtt: Option<Duration>,
}

impl BdpEstimator {
    pub(crate) fn new(enabled: bool, initial_window: u32, now: MonoTime) -> Self {
        Self {
            enabled,
            current_window: initial_window.max(BDP_MIN_WINDOW),
            bytes_since_ping: 0,
            ping_sent_at: None,
            ping_payload: [0; 8],
            next_seq: 1,
            last_adjusted: now,
            smoothed_rtt: None,
        }
    }

    /// Record application-consumed `DATA` bytes; returns a BDP `PING` payload
    /// to send when a new RTT sample should be started.
    pub(crate) fn record_data(&mut self, bytes: usize, now: MonoTime) -> Option<[u8; 8]> {
        if !self.enabled || self.current_window >= MAX_ADAPTIVE_WINDOW {
            return None;
        }
        if let Some(sent_at) = self.ping_sent_at {
            let stale_after = self.smoothed_rtt.map_or(BDP_STALE_PING_MIN, |rtt| {
                rtt.saturating_mul(2).max(BDP_STALE_PING_MIN)
            });
            if now.saturating_duration_since(sent_at) >= stale_after {
                self.ping_sent_at = None;
                self.bytes_since_ping = 0;
            }
        }
        self.bytes_since_ping = self.bytes_since_ping.saturating_add(bytes);
        if self.ping_sent_at.is_none()
            && self.bytes_since_ping
                >= (self.current_window as usize / 3).max(BDP_MIN_WINDOW as usize)
            && now.saturating_duration_since(self.last_adjusted) >= BDP_MIN_INTERVAL
        {
            // Mix probe sequence deterministically (splitmix64 step) so probe
            // payloads are non-trivial without requiring OS entropy.
            let mixed = self
                .next_seq
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .rotate_left(27)
                .wrapping_mul(0xBF58_476D_1CE4_E5B9);
            let mut payload = mixed.to_be_bytes();
            // Mark highest byte with 0xBD to distinguish BDP pings from keep-alive pings.
            payload[0] = 0xBD;
            self.next_seq = self.next_seq.wrapping_add(1);
            self.ping_payload = payload;
            self.ping_sent_at = Some(now);
            self.bytes_since_ping = 0;
            return Some(payload);
        }
        None
    }

    /// Process a received `PING ACK` and report whether it matched an active
    /// BDP probe and whether the target receive window grew.
    pub(crate) fn on_ping_ack(&mut self, payload: [u8; 8], now: MonoTime) -> BdpPingAck {
        if !self.enabled {
            return BdpPingAck::NotMatched;
        }
        let Some(sent_at) = self.ping_sent_at else {
            return BdpPingAck::NotMatched;
        };
        if payload != self.ping_payload {
            return BdpPingAck::NotMatched;
        }
        self.ping_sent_at = None;
        self.last_adjusted = now;
        let bytes_measured = mem::take(&mut self.bytes_since_ping);

        let sample_rtt = now.saturating_duration_since(sent_at);
        // Ignore zero-duration samples (loopback or coarse clocks) before
        // updating EWMA so a single 0-ns ACK cannot poison `smoothed_rtt` to 0.
        if sample_rtt.is_zero() {
            return BdpPingAck::MatchedNoChange;
        }
        let rtt = match self.smoothed_rtt {
            Some(prev) => {
                // 7/8 * prev + 1/8 * sample_rtt in integer nanoseconds to avoid
                // floating-point edge cases or Duration::from_secs_f64 panics.
                let nanos = prev
                    .as_nanos()
                    .saturating_mul(7)
                    .saturating_add(sample_rtt.as_nanos())
                    / 8;
                let secs = (nanos / 1_000_000_000).min(u128::from(u64::MAX)) as u64;
                let subsec = (nanos % 1_000_000_000) as u32;
                Duration::new(secs, subsec)
            }
            None => sample_rtt,
        };
        self.smoothed_rtt = Some(rtt);

        if rtt.is_zero() || bytes_measured == 0 {
            return BdpPingAck::MatchedNoChange;
        }
        // Estimated BDP ≈ (bytes_measured / sample_rtt) * smoothed_rtt,
        // doubled for headroom, computed in integer nanoseconds. Clamp the
        // smoothed_rtt / sample_rtt scaling factor to 4x so a transient sub-µs
        // clock burst cannot jump the window straight to MAX_ADAPTIVE_WINDOW.
        let effective_rtt_nanos = rtt.as_nanos().min(sample_rtt.as_nanos().saturating_mul(4));
        let bdp_bytes =
            (bytes_measured as u128).saturating_mul(effective_rtt_nanos) / sample_rtt.as_nanos();
        let estimated = bdp_bytes
            .saturating_mul(2)
            .min(u128::from(MAX_ADAPTIVE_WINDOW)) as u32;
        let next = estimated.max(self.current_window);
        if next > self.current_window && (next - self.current_window) >= self.current_window / 4 {
            self.current_window = next;
            return BdpPingAck::WindowIncreased(next);
        }
        BdpPingAck::MatchedNoChange
    }
}
