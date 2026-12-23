use std::sync::Arc;

use crate::tcp::cc::{CongestionControl, EcnAckFeedback, initial_cwnd};
use crate::tcp::table::CcFactory;

/// Configuration for RFC 8257 Data Center TCP ([`Dctcp`]) congestion control.
#[derive(Clone, Copy, Debug, PartialEq)]
#[non_exhaustive]
pub struct DctcpConfig {
    /// EWMA estimation gain `g` in `(0.0, 1.0)` (RFC 8257 §4.2 default: `1.0 / 16.0`).
    pub gain: f64,
    /// Initial `DCTCP.Alpha` congestion estimate in `[0.0, 1.0]` (RFC 8257 §3.3 default: `1.0`).
    pub initial_alpha: f64,
    /// Minimum congestion window in MSS segments during ECN reduction (default: `2`).
    pub min_cwnd_segs: u32,
    /// Reset `DCTCP.Alpha` to `initial_alpha` upon packet-loss recovery (RFC 8257 §4.1 optional knob).
    pub reset_alpha_on_loss: bool,
}

impl Default for DctcpConfig {
    fn default() -> Self {
        Self {
            gain: 1.0 / 16.0,
            initial_alpha: 1.0,
            min_cwnd_segs: 2,
            reset_alpha_on_loss: false,
        }
    }
}

impl DctcpConfig {
    /// Set the EWMA gain `g` (sanitized into `[1e-4, 0.9999]` when constructed).
    #[must_use]
    pub const fn with_gain(mut self, gain: f64) -> Self {
        self.gain = gain;
        self
    }

    /// Set the initial `DCTCP.Alpha` value (sanitized into `[0.0, 1.0]` when constructed).
    #[must_use]
    pub const fn with_initial_alpha(mut self, alpha: f64) -> Self {
        self.initial_alpha = alpha;
        self
    }

    /// Set the minimum congestion window floor in MSS segments (`>= 1` when constructed).
    #[must_use]
    pub const fn with_min_cwnd_segs(mut self, segs: u32) -> Self {
        self.min_cwnd_segs = segs;
        self
    }

    /// Configure whether packet loss resets `DCTCP.Alpha` to `initial_alpha`.
    #[must_use]
    pub const fn with_reset_alpha_on_loss(mut self, reset: bool) -> Self {
        self.reset_alpha_on_loss = reset;
        self
    }

    fn sanitize(self) -> Self {
        Self {
            gain: sanitize_gain(self.gain),
            initial_alpha: sanitize_unit(self.initial_alpha, 1.0),
            min_cwnd_segs: self.min_cwnd_segs.max(1),
            reset_alpha_on_loss: self.reset_alpha_on_loss,
        }
    }
}

fn sanitize_gain(g: f64) -> f64 {
    if !g.is_finite() {
        1.0 / 16.0
    } else {
        g.clamp(1e-4, 0.9999)
    }
}

fn sanitize_unit(v: f64, fallback: f64) -> f64 {
    if !v.is_finite() {
        fallback
    } else {
        v.clamp(0.0, 1.0)
    }
}

/// Saved snapshot enabling RFC 2883 D-SACK undo after a spurious loss reduction.
#[derive(Clone, Copy, Debug)]
struct DctcpUndo {
    cwnd: u32,
    ssthresh: u32,
    alpha: f64,
}

/// RFC 8257 Data Center TCP (DCTCP) congestion controller.
///
/// Tracks the EWMA fraction of ECN-marked bytes `alpha` over each RTT observation window
/// (`alpha = (1 - g) * alpha + g * F`) and scales `cwnd` proportionally on ECN-Echo
/// (`cwnd = cwnd * (1 - alpha / 2)`), while falling back to standard RFC 5681 Reno loss
/// recovery and RTO behavior upon packet drops.
#[derive(Debug)]
pub struct Dctcp {
    config: DctcpConfig,
    mss: u32,
    max_cwnd: u32,
    cwnd: u32,
    ssthresh: u32,
    /// Fractional byte accumulator for Reno additive increase (+1 MSS per RTT).
    cwnd_cnt: u32,
    /// Running EWMA congestion estimate `DCTCP.Alpha` in `[0.0, 1.0]`.
    alpha: f64,
    /// Cumulative acknowledged bytes in the current observation window (`DCTCP.BytesAcked`).
    bytes_acked: u64,
    /// Cumulative ECN-marked bytes in the current observation window (`DCTCP.BytesMarked`).
    bytes_marked: u64,
    /// True once any ACK, ECN, or loss event has updated `cwnd` beyond IW10.
    had_ack_or_loss: bool,
    /// True after an RTO until a subsequent ACK or new congestion event clears it (RFC 5681 §3.1).
    rto_in_progress: bool,
    /// Undo snapshot captured before the most recent packet-loss reduction.
    undo: Option<DctcpUndo>,
}

impl Dctcp {
    /// Construct a new RFC 8257 [`Dctcp`] controller starting at RFC 6928 IW10.
    #[must_use]
    pub fn new(mss: u32, max_cwnd: u32, config: DctcpConfig) -> Self {
        let mss = mss.max(512);
        let max_cwnd = max_cwnd.max(mss.saturating_mul(4));
        let sanitized = config.sanitize();
        let iw = initial_cwnd(mss, max_cwnd);
        Self {
            config: sanitized,
            mss,
            max_cwnd,
            cwnd: iw,
            ssthresh: u32::MAX,
            cwnd_cnt: 0,
            alpha: sanitized.initial_alpha,
            bytes_acked: 0,
            bytes_marked: 0,
            had_ack_or_loss: false,
            rto_in_progress: false,
            undo: None,
        }
    }

    /// Return a [`CcFactory`] constructing [`Dctcp`] controllers with `config`.
    #[must_use]
    pub fn factory(config: DctcpConfig) -> CcFactory {
        Arc::new(move |mss, max_cwnd| Box::new(Self::new(mss, max_cwnd, config)))
    }

    /// Current EWMA congestion fraction estimate `DCTCP.Alpha` in `[0.0, 1.0]`.
    #[must_use]
    pub fn alpha(&self) -> f64 {
        self.alpha
    }

    /// Return the effective configuration for this controller.
    #[must_use]
    pub fn config(&self) -> DctcpConfig {
        self.config
    }

    fn min_cwnd_bytes(&self) -> u32 {
        self.mss
            .saturating_mul(self.config.min_cwnd_segs)
            .min(self.max_cwnd)
    }

    fn snapshot(&self) -> DctcpUndo {
        DctcpUndo {
            cwnd: self.cwnd,
            ssthresh: self.ssthresh,
            alpha: self.alpha,
        }
    }

    fn apply_loss(&mut self, reset_to_one_mss: bool) {
        self.undo = Some(self.snapshot());
        self.had_ack_or_loss = true;
        let half = self.cwnd / 2;
        self.ssthresh = half.max(self.mss.saturating_mul(2)).min(self.max_cwnd);
        // Never inflate cwnd during loss (e.g., loss while already at 1 SMSS after an RTO).
        self.cwnd = if reset_to_one_mss {
            self.mss.min(self.max_cwnd)
        } else {
            half.max(self.mss.saturating_mul(2).min(self.cwnd))
                .min(self.max_cwnd)
        };
        self.cwnd_cnt = 0;
        if self.config.reset_alpha_on_loss {
            self.alpha = self.config.initial_alpha;
        }
    }
}

impl CongestionControl for Dctcp {
    fn cwnd(&self) -> u32 {
        self.cwnd
    }

    fn ssthresh(&self) -> u32 {
        self.ssthresh
    }

    fn on_ack(&mut self, acked_bytes: u32, _rtt_ns: Option<u64>, _now_ns: u64) {
        if acked_bytes == 0 {
            return;
        }
        self.had_ack_or_loss = true;
        self.rto_in_progress = false;
        if self.undo.is_some_and(|snap| self.cwnd >= snap.cwnd) {
            self.undo = None;
        }

        // RFC 8257 §3.4: slow start and congestion avoidance follow RFC 5681.
        if self.cwnd < self.ssthresh {
            self.cwnd = self.cwnd.saturating_add(acked_bytes).min(self.max_cwnd);
            return;
        }

        self.cwnd_cnt = self.cwnd_cnt.saturating_add(acked_bytes);
        while self.cwnd_cnt >= self.cwnd.max(self.mss) && self.cwnd < self.max_cwnd {
            self.cwnd_cnt -= self.cwnd.max(self.mss);
            self.cwnd = self.cwnd.saturating_add(self.mss).min(self.max_cwnd);
        }
    }

    fn on_ecn(&mut self, feedback: EcnAckFeedback) -> bool {
        //= references/rfc/rfc8257.txt#section-3.3
        //# Compute the bytes acknowledged (TCP Selective Acknowledgment
        //# (SACK) options [RFC2018] are ignored for this computation):
        //#
        //#    BytesAcked = SEG.ACK - SND.UNA
        // RFC 8257 §3.3 steps 1–3: accumulate cumulative acknowledged & ECE-marked bytes.
        let acked = u64::from(feedback.cum_acked_bytes);
        if acked > 0 {
            self.bytes_acked = self.bytes_acked.saturating_add(acked);
            if feedback.ece {
                self.bytes_marked = self.bytes_marked.saturating_add(acked);
            }
        }

        // RFC 8257 §3.3 steps 4–8: update EWMA alpha at the end of each observation window.
        if feedback.window_ended && self.bytes_acked > 0 {
            let frac = (self.bytes_marked as f64) / (self.bytes_acked as f64);
            let g = self.config.gain;
            //= references/rfc/rfc8257.txt#section-3.3
            //# The current estimate is stored in a new TCP state
            //# variable, DCTCP.Alpha, which is initialized to 1 and SHOULD be
            //# updated as follows:
            //#
            //#    DCTCP.Alpha = DCTCP.Alpha * (1 - g) + g * M
            //= references/rfc/rfc8257.txt#section-4.2
            //# So, DCTCP.Alpha MUST be clamped after
            //# an update.
            self.alpha = ((1.0 - g) * self.alpha + g * frac).clamp(0.0, 1.0);
            // Allow alpha to decay cleanly to exact zero when no marks occur.
            if self.bytes_marked == 0 && self.alpha < 1e-4 {
                self.alpha = 0.0;
            }
            self.bytes_acked = 0;
            self.bytes_marked = 0;
        }

        // RFC 8257 §3.3 step 9: reduce cwnd at most once per window of data upon ECE.
        if feedback.ece && !feedback.in_recovery {
            self.undo = None;
            self.had_ack_or_loss = true;
            self.rto_in_progress = false;
            //= references/rfc/rfc8257.txt#section-3.3
            //# Rather than always halving the congestion window as described in
            //# [RFC3168], the sender SHOULD update cwnd as follows:
            //#
            //#    cwnd = cwnd * (1 - DCTCP.Alpha / 2)
            let factor = (1.0 - self.alpha * 0.5).clamp(0.5, 1.0);
            let cwnd_floor = self.min_cwnd_bytes().min(self.cwnd);
            let reduced = ((f64::from(self.cwnd) * factor) as u32)
                .max(cwnd_floor)
                .min(self.max_cwnd);
            self.cwnd = reduced;
            self.ssthresh = reduced.max(self.min_cwnd_bytes()).min(self.max_cwnd);
            self.cwnd_cnt = 0;
            true
        } else {
            false
        }
    }

    fn on_congestion_event(&mut self, _now_ns: u64) {
        //= references/rfc/rfc8257.txt#section-3.5
        //# A DCTCP sender MUST react to loss episodes in the same way as
        //# conventional TCP, including fast retransmit and fast recovery
        //# algorithms, as specified in [RFC5681].
        // RFC 8257 §3.5: packet loss falls back to conventional RFC 5681 halving.
        self.rto_in_progress = false;
        self.apply_loss(false);
    }

    fn on_rto(&mut self, _now_ns: u64) {
        // RFC 8257 §3.5 / RFC 5681 §3.1: RTO resets cwnd to 1 full-sized segment regardless of
        // prior ECN cuts; hold ssthresh (and undo snapshot) constant on repeated RTOs of the
        // same unacknowledged segment.
        if !self.rto_in_progress {
            self.apply_loss(true);
            self.rto_in_progress = true;
        } else {
            self.had_ack_or_loss = true;
            self.cwnd = self.mss.min(self.max_cwnd);
            self.cwnd_cnt = 0;
        }
    }

    fn on_spurious_retransmit(&mut self) {
        self.rto_in_progress = false;
        if let Some(snap) = self.undo.take()
            && snap.cwnd > self.cwnd
        {
            self.cwnd = snap.cwnd.min(self.max_cwnd);
            self.ssthresh = snap.ssthresh;
            if self.config.reset_alpha_on_loss {
                self.alpha = snap.alpha;
            }
            self.cwnd_cnt = 0;
        }
    }

    fn on_mss_change(&mut self, new_mss: u32) {
        let new_mss = new_mss.max(512);
        let old_mss = self.mss;
        self.mss = new_mss;
        self.max_cwnd = self.max_cwnd.max(new_mss.saturating_mul(4));
        if !self.had_ack_or_loss {
            self.cwnd = initial_cwnd(new_mss, self.max_cwnd);
        } else if new_mss < old_mss && self.cwnd > self.min_cwnd_bytes() {
            let segs = self.cwnd / old_mss;
            self.cwnd = segs
                .saturating_mul(new_mss)
                .max(self.min_cwnd_bytes())
                .min(self.max_cwnd);
        } else {
            self.cwnd = self.cwnd.max(new_mss).min(self.max_cwnd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dctcp_alpha_ewma_and_proportional_cwnd_reduction() {
        let mut cc = Dctcp::new(
            1460,
            4 * 1024 * 1024,
            DctcpConfig::default().with_initial_alpha(0.0),
        );
        assert_eq!(cc.alpha(), 0.0);
        // Grow cwnd to 100 MSS via slow start.
        cc.on_ack(146_000 - cc.cwnd(), Some(500_000), 1_000_000);
        assert_eq!(cc.cwnd(), 146_000);

        // Window 1: 50% of bytes carry ECE -> M = 0.5, alpha = 0 * 15/16 + 0.5/16 = 0.03125.
        let cut1 = cc.on_ecn(EcnAckFeedback {
            cum_acked_bytes: 73_000,
            ece: false,
            window_ended: false,
            in_recovery: false,
            rtt_ns: Some(500_000),
            now_ns: 2_000_000,
        });
        assert!(!cut1);
        let cut2 = cc.on_ecn(EcnAckFeedback {
            cum_acked_bytes: 73_000,
            ece: true,
            window_ended: true,
            in_recovery: false,
            rtt_ns: Some(500_000),
            now_ns: 2_500_000,
        });
        //= references/rfc/rfc8257.txt#section-3.3
        //= type=test
        //# Compute the bytes acknowledged (TCP Selective Acknowledgment
        //# (SACK) options [RFC2018] are ignored for this computation):
        //#
        //#    BytesAcked = SEG.ACK - SND.UNA
        //= references/rfc/rfc8257.txt#section-3.3
        //= type=test
        //# The current estimate is stored in a new TCP state
        //# variable, DCTCP.Alpha, which is initialized to 1 and SHOULD be
        //# updated as follows:
        //#
        //#    DCTCP.Alpha = DCTCP.Alpha * (1 - g) + g * M
        //= references/rfc/rfc8257.txt#section-3.3
        //= type=test
        //# Rather than always halving the congestion window as described in
        //# [RFC3168], the sender SHOULD update cwnd as follows:
        //#
        //#    cwnd = cwnd * (1 - DCTCP.Alpha / 2)
        assert!(cut2);
        assert!((cc.alpha() - 0.03125).abs() < 1e-9);
        // cwnd = 146_000 * (1 - 0.03125 / 2) = 143_718.75 -> 143_718.
        assert_eq!(cc.cwnd(), 143_718);
        assert_eq!(cc.ssthresh(), 143_718);

        // Second ECE inside same recovery window MUST NOT cut cwnd again, while still counting bytes.
        let cwnd_after_first = cc.cwnd();
        let cut_in_rec = cc.on_ecn(EcnAckFeedback {
            cum_acked_bytes: 14_600,
            ece: true,
            window_ended: false,
            in_recovery: true,
            rtt_ns: Some(500_000),
            now_ns: 2_600_000,
        });
        assert!(!cut_in_rec);
        assert_eq!(cc.cwnd(), cwnd_after_first);

        // Finish window with 100% marked -> alpha rises toward 1.0.
        let _ = cc.on_ecn(EcnAckFeedback {
            cum_acked_bytes: 14_600,
            ece: true,
            window_ended: true,
            in_recovery: true,
            rtt_ns: Some(500_000),
            now_ns: 3_000_000,
        });
        let expected_alpha = (1.0 - 1.0 / 16.0) * 0.03125 + (1.0 / 16.0) * 1.0;
        assert!((cc.alpha() - expected_alpha).abs() < 1e-9);
    }

    #[test]
    fn dctcp_alpha_decays_to_zero_and_falls_back_on_loss_and_rto() {
        let mut cc = Dctcp::new(1460, 4 * 1024 * 1024, DctcpConfig::default());
        assert_eq!(cc.alpha(), 1.0);

        // Repeated unmarked windows decay alpha down to exact zero.
        for i in 1..=200u64 {
            let cut = cc.on_ecn(EcnAckFeedback {
                cum_acked_bytes: 14_600,
                ece: false,
                window_ended: true,
                in_recovery: false,
                rtt_ns: Some(200_000),
                now_ns: i * 200_000,
            });
            assert!(!cut);
        }
        //= references/rfc/rfc8257.txt#section-4.2
        //= type=test
        //# So, DCTCP.Alpha MUST be clamped after
        //# an update.
        assert_eq!(cc.alpha(), 0.0);

        //= references/rfc/rfc8257.txt#section-3.5
        //= type=test
        //# A DCTCP sender MUST react to loss episodes in the same way as
        //# conventional TCP, including fast retransmit and fast recovery
        //# algorithms, as specified in [RFC5681].
        // Packet loss halves cwnd (RFC 8257 §3.5) and supports D-SACK undo.
        cc.on_ack(40_000, Some(200_000), 50_000_000);
        let pre_loss = cc.cwnd();
        cc.on_congestion_event(51_000_000);
        assert_eq!(cc.cwnd(), pre_loss / 2);
        cc.on_spurious_retransmit();
        assert_eq!(cc.cwnd(), pre_loss);

        // RTO drops cwnd to 1 MSS; repeated RTO must hold ssthresh constant (RFC 5681 §3.1),
        // and subsequent loss or ECE at 1 MSS must never inflate cwnd to 2 MSS.
        let expected_rto_ssthresh = (pre_loss / 2).max(2 * 1460);
        cc.on_rto(60_000_000);
        assert_eq!(cc.cwnd(), 1460);
        assert_eq!(cc.ssthresh(), expected_rto_ssthresh);
        cc.on_rto(60_500_000);
        assert_eq!(cc.cwnd(), 1460);
        assert_eq!(cc.ssthresh(), expected_rto_ssthresh);
        cc.on_congestion_event(61_000_000);
        assert_eq!(cc.cwnd(), 1460);
        assert!(cc.on_ecn(EcnAckFeedback {
            cum_acked_bytes: 1460,
            ece: true,
            window_ended: true,
            in_recovery: false,
            rtt_ns: Some(200_000),
            now_ns: 62_000_000,
        }));
        assert_eq!(cc.cwnd(), 1460);

        // Genuine ECN reduction clears any pending loss undo snapshot so a later D-SACK
        // cannot revert cwnd or clobber updated alpha.
        let mut cc2 = Dctcp::new(1460, 4 * 1024 * 1024, DctcpConfig::default());
        cc2.on_ack(40_000, Some(200_000), 1_000_000);
        cc2.on_congestion_event(2_000_000);
        assert!(cc2.on_ecn(EcnAckFeedback {
            cum_acked_bytes: 1460,
            ece: true,
            window_ended: true,
            in_recovery: false,
            rtt_ns: Some(200_000),
            now_ns: 3_000_000,
        }));
        let cwnd_after_ecn = cc2.cwnd();
        cc2.on_spurious_retransmit();
        assert_eq!(cc2.cwnd(), cwnd_after_ecn);
    }

    #[test]
    fn dctcp_sanitizes_invalid_config_parameters() {
        let cfg = DctcpConfig::default()
            .with_gain(f64::NAN)
            .with_initial_alpha(5.0)
            .with_min_cwnd_segs(0);
        let cc = Dctcp::new(1460, 1024 * 1024, cfg);
        assert!((cc.config().gain - 1.0 / 16.0).abs() < 1e-12);
        assert_eq!(cc.alpha(), 1.0);
        assert_eq!(cc.config().min_cwnd_segs, 1);
    }
}
