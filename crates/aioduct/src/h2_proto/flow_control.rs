//! RFC 9113 §6.9 HTTP/2 flow-control windows and BDP adaptive receive window.

use std::time::{Duration, Instant};

use crate::http2::Http2Config;

use super::frame::Reason;
use super::settings::DEFAULT_INITIAL_WINDOW_SIZE;

/// Maximum RFC 9113 flow-control window size (`2^31 - 1`).
pub(crate) const MAX_WINDOW_SIZE: i64 = Http2Config::MAX_FLOW_CONTROL_WINDOW as i64;

/// Maximum BDP adaptive window ceiling (16 MiB).
const MAX_ADAPTIVE_WINDOW: u32 = 16 * 1024 * 1024;

/// Minimum elapsed time between BDP window adjustments (100 ms).
const BDP_MIN_INTERVAL: Duration = Duration::from_millis(100);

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

/// One directional receive flow-control window with lazy `WINDOW_UPDATE`
/// batching to avoid excessive tiny control frames.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RecvWindow {
    /// Bytes the peer is still permitted to send before violating flow control.
    remaining: u32,
    /// Bytes consumed by the local endpoint that have not yet been returned to
    /// the peer via `WINDOW_UPDATE`.
    unreleased: u32,
    /// Desired steady-state receive window size.
    target: u32,
}

impl RecvWindow {
    /// Create a receive window starting at `wire_initial` (what the peer
    /// currently believes our window is) with desired `target`.
    pub(crate) const fn new(wire_initial: u32, target: u32) -> Self {
        Self {
            remaining: wire_initial,
            unreleased: 0,
            target,
        }
    }

    #[inline]
    pub(crate) const fn target(&self) -> u32 {
        self.target
    }

    #[cfg(feature = "__fuzz")]
    #[inline]
    pub(crate) const fn remaining(&self) -> u32 {
        self.remaining
    }

    #[cfg(feature = "__fuzz")]
    #[inline]
    pub(crate) const fn unreleased(&self) -> u32 {
        self.unreleased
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
        self.unreleased = self.unreleased.saturating_add(bytes);
        self.take_window_update()
    }

    /// Raise or adjust the target window size (used by adaptive BDP estimation
    /// and initial connection window expansion above 65,535).
    pub(crate) fn set_target(&mut self, new_target: u32) -> Option<u32> {
        let clamped = new_target.min(Http2Config::MAX_FLOW_CONTROL_WINDOW);
        if clamped > self.target {
            let growth = clamped - self.target;
            self.target = clamped;
            self.unreleased = self.unreleased.saturating_add(growth);
            return self.take_window_update();
        }
        self.target = clamped;
        None
    }

    /// Account for a local `SETTINGS_INITIAL_WINDOW_SIZE` increase already
    /// queued on the wire (RFC 9113 §6.9.2).
    ///
    /// Per RFC 9113 §6.9.2, the remote peer adds `delta` to every open stream's
    /// send window upon processing our `SETTINGS` frame, so we grow both
    /// `remaining` and `target` without emitting a duplicate `WINDOW_UPDATE`.
    pub(crate) fn grow_from_local_settings(&mut self, delta: u32) {
        self.remaining = self
            .remaining
            .saturating_add(delta)
            .min(Http2Config::MAX_FLOW_CONTROL_WINDOW);
        self.target = self
            .target
            .saturating_add(delta)
            .min(Http2Config::MAX_FLOW_CONTROL_WINDOW);
    }

    /// Compute initial connection `WINDOW_UPDATE` increment needed right after
    /// the client preface when `target > DEFAULT_INITIAL_WINDOW_SIZE`.
    pub(crate) fn initial_connection_increment(&mut self) -> Option<u32> {
        if self.target <= DEFAULT_INITIAL_WINDOW_SIZE {
            return None;
        }
        let delta = self.target - self.remaining;
        if delta == 0 {
            return None;
        }
        self.remaining = self.remaining.saturating_add(delta);
        Some(delta)
    }

    fn take_window_update(&mut self) -> Option<u32> {
        if self.unreleased == 0 {
            return None;
        }
        // Emit once half of the target window has been consumed, or whenever
        // the window grew significantly via set_target.
        let threshold = (self.target / 2).max(1);
        let available_after = self.remaining.saturating_add(self.unreleased);
        let max_add = Http2Config::MAX_FLOW_CONTROL_WINDOW.saturating_sub(self.remaining);
        if self.unreleased >= threshold || available_after > self.target {
            let inc = self.unreleased.min(max_add);
            if inc > 0 {
                self.remaining = self.remaining.saturating_add(inc);
                self.unreleased -= inc;
                return Some(inc);
            }
        }
        None
    }
}

/// Lightweight PING-based Bandwidth-Delay Product (BDP) estimator for
/// `Http2Config::adaptive_window(true)`.
#[derive(Clone, Debug)]
pub(crate) struct BdpEstimator {
    enabled: bool,
    current_window: u32,
    bytes_since_ping: usize,
    ping_sent_at: Option<Instant>,
    ping_payload: [u8; 8],
    next_seq: u64,
    last_adjusted: Instant,
    smoothed_rtt: Option<Duration>,
}

impl BdpEstimator {
    pub(crate) fn new(enabled: bool, initial_window: u32, now: Instant) -> Self {
        Self {
            enabled,
            current_window: initial_window.max(DEFAULT_INITIAL_WINDOW_SIZE),
            bytes_since_ping: 0,
            ping_sent_at: None,
            ping_payload: [0; 8],
            next_seq: 1,
            last_adjusted: now,
            smoothed_rtt: None,
        }
    }

    /// Record incoming `DATA` bytes; returns a BDP `PING` payload to send when
    /// a new RTT sample should be started.
    pub(crate) fn record_data(&mut self, bytes: usize, now: Instant) -> Option<[u8; 8]> {
        if !self.enabled {
            return None;
        }
        self.bytes_since_ping = self.bytes_since_ping.saturating_add(bytes);
        if self.ping_sent_at.is_none()
            && self.bytes_since_ping >= (self.current_window as usize / 3).max(16_384)
            && now.saturating_duration_since(self.last_adjusted) >= BDP_MIN_INTERVAL
        {
            let mut payload = self.next_seq.to_be_bytes();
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

    /// Process a received `PING ACK`. Returns a new target receive window size
    /// if the estimate grew past the current window.
    pub(crate) fn on_ping_ack(&mut self, payload: [u8; 8], now: Instant) -> Option<u32> {
        if !self.enabled {
            return None;
        }
        let sent_at = self.ping_sent_at?;
        if payload != self.ping_payload {
            return None;
        }
        self.ping_sent_at = None;
        self.last_adjusted = now;

        let sample_rtt = now.saturating_duration_since(sent_at);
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

        if rtt.is_zero() || self.bytes_since_ping == 0 {
            return None;
        }
        // Estimated BDP ≈ bytes received during the RTT, doubled for headroom.
        let estimated = u64::try_from(self.bytes_since_ping)
            .unwrap_or(u64::MAX)
            .saturating_mul(2);
        let next = (estimated.min(u64::from(MAX_ADAPTIVE_WINDOW)) as u32).max(self.current_window);
        if next > self.current_window && (next - self.current_window) >= self.current_window / 4 {
            self.current_window = next;
            return Some(next);
        }
        None
    }
}
