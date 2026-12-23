//! Pluggable TCP congestion control algorithms: RFC 9438 [`Cubic`] (default),
//! RFC 8257 [`Dctcp`], and delay-based [`Swift`].

mod cubic;
mod dctcp;
mod swift;

pub use cubic::Cubic;
pub use dctcp::{Dctcp, DctcpConfig};
pub use swift::{Swift, SwiftConfig};

/// Per-ACK Explicit Congestion Notification (ECN) feedback passed to
/// [`CongestionControl::on_ecn`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcnAckFeedback {
    /// Cumulative payload bytes acknowledged by this ACK (`SEG.ACK - prior SND.UNA`),
    /// ignoring SACK blocks per RFC 8257 §3.3 step 1.
    pub cum_acked_bytes: u32,
    /// `true` if the incoming ACK carried the TCP `ECE` flag.
    pub ece: bool,
    /// `true` when `SEG.ACK` advanced strictly past the current ECN observation window end
    /// (`DCTCP.WindowEnd`, RFC 8257 §3.3 step 4).
    pub window_ended: bool,
    /// `true` when this connection is already inside an active loss or ECN recovery window
    /// so congestion window reduction MUST NOT fire a second time in the same RTT.
    pub in_recovery: bool,
    /// Measured RTT sample for this ACK in nanoseconds, if available.
    pub rtt_ns: Option<u64>,
    /// Monotonic timestamp in nanoseconds.
    pub now_ns: u64,
}

/// Pluggable TCP congestion control algorithm interface.
///
/// The default controller is RFC 9438 [`Cubic`]. Delay-based ([`Swift`]) and ECN-based
/// ([`Dctcp`]) controllers implement the same trait without altering the core TCB state
/// machine.
pub trait CongestionControl: Send + 'static {
    /// Current congestion window (`cwnd`) in bytes.
    fn cwnd(&self) -> u32;
    /// Current slow-start threshold (`ssthresh`) in bytes.
    fn ssthresh(&self) -> u32;
    /// Called when `acked_bytes` of newly acknowledged (un-SACKed + newly SACKed) payload arrive.
    fn on_ack(&mut self, acked_bytes: u32, rtt_ns: Option<u64>, now_ns: u64);
    /// Called once per loss recovery epoch (RACK/SACK/TLP loss).
    fn on_congestion_event(&mut self, now_ns: u64);
    /// Called on a Retransmission Timeout (RFC 6298 / RFC 9438 §4.8).
    fn on_rto(&mut self, now_ns: u64);
    /// Called when RFC 2883 D-SACK proves the last congestion reduction was spurious.
    fn on_spurious_retransmit(&mut self);
    /// Called when Path MTU Discovery or handshake negotiation updates the effective MSS.
    fn on_mss_change(&mut self, new_mss: u32);

    /// Called on acceptable ACKs carrying newly acknowledged payload or `ECE` for ECN-negotiated
    /// connections with RFC 3168 / RFC 8257 feedback.
    ///
    /// Returns `true` if the controller reduced `cwnd` in response to ECN congestion so the
    /// TCB marks `CWR` on the next new data segment (RFC 3168 §6.1.2) and tracks the
    /// per-window ECN reduction boundary.
    ///
    /// The default implementation treats `ECE` outside recovery identically to a packet-loss
    /// congestion event (`on_congestion_event`); [`Cubic`] overrides this to enforce the
    /// RFC 9438 §4.6 1-SMSS reduction floor without D-SACK undo.
    fn on_ecn(&mut self, feedback: EcnAckFeedback) -> bool {
        if feedback.ece && !feedback.in_recovery {
            self.on_congestion_event(feedback.now_ns);
            true
        } else {
            false
        }
    }

    /// Optional non-data RTT sample (e.g., handshake SYN-ACK completion) allowing delay-based
    /// controllers such as [`Swift`] to seed baseline `min_rtt` before the first data burst.
    fn on_rtt_sample(&mut self, _rtt_ns: u64, _now_ns: u64) {}

    /// Optional inter-segment pacing delay in nanoseconds after transmitting `seg_bytes`.
    ///
    /// Used by controllers such as [`Swift`] when operating below 1 MSS (`cwnd < 1` segment)
    /// to pace full-MSS packets smoothly instead of stalling or emitting runt segments.
    fn pacing_delay_ns(&self, _seg_bytes: u32) -> Option<u64> {
        None
    }

    /// Optional target pacing rate in bits per second for external telemetry or pacing layers.
    fn pacing_rate_bps(&self) -> Option<u64> {
        None
    }
}

/// RFC 6928 §2 initial congestion window: `min(10 * SMSS, max(2 * SMSS, 14600))`.
//= references/rfc/rfc6928.txt#section-2
//# More precisely, the upper bound for the initial window will be
//#
//#       min (10*MSS, max (2*MSS, 14600))                            (1)
pub(crate) fn initial_cwnd(mss: u32, max_cwnd: u32) -> u32 {
    mss.saturating_mul(10)
        .min(14_600u32.max(mss.saturating_mul(2)))
        .min(max_cwnd)
}

#[cfg(test)]
mod tests {
    use super::*;

    //= references/rfc/rfc6928.txt#section-2
    //= type=test
    //# More precisely, the upper bound for the initial window will be
    //#
    //#       min (10*MSS, max (2*MSS, 14600))                            (1)
    #[test]
    fn initial_cwnd_follows_rfc6928_formula_across_mss_ranges() {
        assert_eq!(initial_cwnd(536, usize::MAX as u32), 5_360);
        assert_eq!(initial_cwnd(1460, usize::MAX as u32), 14_600);
        assert_eq!(initial_cwnd(8960, usize::MAX as u32), 17_920);
        assert_eq!(initial_cwnd(1460, 4_000), 4_000);
    }
}
