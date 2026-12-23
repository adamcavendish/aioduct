use std::sync::Arc;

use crate::tcp::cc::{CongestionControl, EcnAckFeedback, initial_cwnd};
use crate::tcp::table::CcFactory;

/// RFC 9438 CUBIC congestion control parameters.
const CUBIC_C: f64 = 0.4;
const CUBIC_BETA: f64 = 0.7;
const CUBIC_ALPHA: f64 = 3.0 * (1.0 - CUBIC_BETA) / (1.0 + CUBIC_BETA); // ~0.5294

/// Saved snapshot allowing RFC 2883 D-SACK congestion-window undo.
#[derive(Clone, Copy, Debug)]
struct UndoSnapshot {
    cwnd: u32,
    ssthresh: u32,
    w_max: f64,
    w_last_max: f64,
    epoch_start_ns: Option<u64>,
    k: f64,
    w_est: f64,
}

/// RFC 9438 CUBIC congestion controller with RFC 6928 IW10, fast convergence,
/// ACK-clocked Reno-friendly region, fractional byte accumulator, and RFC 2883 D-SACK undo.
#[derive(Debug)]
pub struct Cubic {
    mss: u32,
    max_cwnd: u32,
    cwnd: u32,
    ssthresh: u32,
    /// Fractional byte accumulator preventing integer-truncation stall at large `cwnd` (RFC 9438 §4.4).
    cwnd_cnt: u32,
    /// `W_max` in segments (RFC 9438 §4.1).
    w_max: f64,
    /// Previous `W_max` for fast convergence (RFC 9438 §4.7).
    w_last_max: f64,
    /// Timestamp (`t_epoch`) when the current congestion avoidance epoch started.
    epoch_start_ns: Option<u64>,
    /// Last ACK or congestion timestamp used to exclude app-limited idle gaps from `t` (RFC 9438 §4.2).
    last_ack_ns: u64,
    /// `K` in seconds (`cbrt(W_max * (1 - beta) / C)`).
    k: f64,
    /// ACK-clocked Reno-friendly window estimate `W_est` in segments (RFC 9438 §4.3).
    w_est: f64,
    /// Minimum observed RTT in seconds for `W_cubic(t + RTT)`.
    min_rtt_s: Option<f64>,
    /// True once any ACK or congestion event has updated `cwnd` beyond initial IW10.
    had_ack_or_loss: bool,
    /// True after an RTO until a subsequent ACK or new congestion event clears it (RFC 5681 §3.1).
    rto_in_progress: bool,
    /// Undo snapshot captured before the most recent reduction.
    undo: Option<UndoSnapshot>,
}

impl Cubic {
    /// Construct a new RFC 9438 CUBIC controller starting at RFC 6928 IW10 (`10 * mss`).
    #[must_use]
    pub fn new(mss: u32, max_cwnd: u32) -> Self {
        let mss = mss.max(512);
        let max_cwnd = max_cwnd.max(mss.saturating_mul(4));
        let iw = initial_cwnd(mss, max_cwnd);
        Self {
            mss,
            max_cwnd,
            cwnd: iw,
            //= references/rfc/rfc5681.txt#section-3.1
            //# The initial value of ssthresh SHOULD be set arbitrarily high (e.g.,
            //# to the size of the largest possible advertised window), but ssthresh
            //# MUST be reduced in response to congestion.
            ssthresh: u32::MAX,
            cwnd_cnt: 0,
            w_max: 0.0,
            w_last_max: 0.0,
            epoch_start_ns: None,
            last_ack_ns: 0,
            k: 0.0,
            w_est: 0.0,
            min_rtt_s: None,
            had_ack_or_loss: false,
            rto_in_progress: false,
            undo: None,
        }
    }

    /// Return a [`CcFactory`] constructing RFC 9438 [`Cubic`] instances.
    #[must_use]
    pub fn factory() -> CcFactory {
        Arc::new(|mss, max_cwnd| Box::new(Self::new(mss, max_cwnd)))
    }

    fn cubic_window_segs(&self, t_sec: f64) -> f64 {
        let dt = t_sec - self.k;
        CUBIC_C * dt * dt * dt + self.w_max
    }

    fn snapshot(&self) -> UndoSnapshot {
        UndoSnapshot {
            cwnd: self.cwnd,
            ssthresh: self.ssthresh,
            w_max: self.w_max,
            w_last_max: self.w_last_max,
            epoch_start_ns: self.epoch_start_ns,
            k: self.k,
            w_est: self.w_est,
        }
    }

    fn apply_multiplicative_decrease(&mut self, now_ns: u64, min_cwnd_bytes: u32, save_undo: bool) {
        if save_undo {
            self.undo = Some(self.snapshot());
        } else {
            self.undo = None;
        }
        self.had_ack_or_loss = true;
        self.rto_in_progress = false;
        self.last_ack_ns = now_ns;
        let mss_f = f64::from(self.mss);
        let cwnd_segs = f64::from(self.cwnd) / mss_f;

        //= references/rfc/rfc9438.txt#section-4.7
        //# To speed up this
        //# bandwidth release by existing flows, the following fast convergence
        //# mechanism SHOULD be implemented.
        // RFC 9438 §4.7 Fast Convergence.
        if cwnd_segs < self.w_last_max {
            self.w_last_max = cwnd_segs;
            self.w_max = cwnd_segs * (1.0 + CUBIC_BETA) / 2.0;
        } else {
            self.w_last_max = cwnd_segs;
            self.w_max = cwnd_segs;
        }

        //= references/rfc/rfc9438.txt#section-4.6
        //# The parameter β__cubic_ SHOULD be set to 0.7
        // Never inflate cwnd during a congestion event (e.g., loss while cwnd is already 1 SMSS).
        let cwnd_floor = min_cwnd_bytes.min(self.cwnd);
        let reduced = ((f64::from(self.cwnd) * CUBIC_BETA) as u32)
            .max(cwnd_floor)
            .min(self.max_cwnd);
        self.ssthresh = reduced.max(self.mss.saturating_mul(2)).min(self.max_cwnd);
        self.cwnd = reduced;
        self.w_est = f64::from(reduced) / mss_f;
        self.cwnd_cnt = 0;
        self.epoch_start_ns = None;
    }
}

impl CongestionControl for Cubic {
    fn cwnd(&self) -> u32 {
        self.cwnd
    }

    fn ssthresh(&self) -> u32 {
        self.ssthresh
    }

    fn on_ack(&mut self, acked_bytes: u32, rtt_ns: Option<u64>, now_ns: u64) {
        if acked_bytes == 0 {
            return;
        }
        if let Some(rtt) = rtt_ns {
            let rtt_s = ((rtt as f64) * 1e-9).max(0.000_02);
            self.min_rtt_s = Some(match self.min_rtt_s {
                Some(cur) => cur.min(rtt_s),
                None => rtt_s,
            });
        }
        self.had_ack_or_loss = true;
        self.rto_in_progress = false;
        if self.undo.is_some_and(|snap| self.cwnd >= snap.cwnd) {
            self.undo = None;
        }

        //= references/rfc/rfc9438.txt#section-4.2
        //# The elapsed time _t_ in Figure 1 MUST NOT include periods during
        //# which _cwnd_ has not been updated due to application-limited behavior
        //# (see Section 5.8).
        // RFC 9438 §4.2 / §5.8: exclude app-limited idle gaps from the CUBIC epoch clock `t`.
        if let Some(epoch_ns) = self.epoch_start_ns
            && self.last_ack_ns > 0
        {
            let gap_ns = now_ns.saturating_sub(self.last_ack_ns);
            let min_rtt_ns = (self.min_rtt_s.unwrap_or(0.001) * 1e9) as u64;
            let idle_thresh_ns = min_rtt_ns.saturating_mul(4).max(100_000_000);
            if gap_ns > idle_thresh_ns {
                self.epoch_start_ns = Some(epoch_ns.saturating_add(gap_ns));
            }
        }
        self.last_ack_ns = now_ns;

        // Slow Start (RFC 5681 §3.1): grow cwnd by newly acknowledged bytes.
        if self.cwnd < self.ssthresh {
            self.cwnd = self.cwnd.saturating_add(acked_bytes).min(self.max_cwnd);
            return;
        }

        // Congestion Avoidance (RFC 9438 §§4.2–4.5) with fractional byte accumulation.
        let mss_f = f64::from(self.mss);
        let cwnd_segs = f64::from(self.cwnd) / mss_f;

        let epoch_ns = match self.epoch_start_ns {
            Some(ts) => ts,
            None => {
                self.epoch_start_ns = Some(now_ns);
                self.w_est = cwnd_segs;
                if self.w_max <= cwnd_segs {
                    self.k = 0.0;
                    self.w_max = cwnd_segs;
                } else {
                    self.k = ((self.w_max - cwnd_segs) / CUBIC_C).cbrt();
                }
                now_ns
            }
        };

        //= references/rfc/rfc9438.txt#section-4.3
        //# Once _W_est_ has grown to reach the _cwnd_ at the time of most
        //# recently setting _ssthresh_ -- that is, _W_est_ >= _cwnd_prior_ --
        //# the sender SHOULD set α__cubic_ to 1
        // RFC 9438 §4.3 Figure 4: ACK-clocked Reno-friendly W_est estimate.
        let alpha = if self.w_est >= self.w_max {
            1.0
        } else {
            CUBIC_ALPHA
        };
        self.w_est += alpha * (f64::from(acked_bytes) / f64::from(self.cwnd.max(self.mss)));

        let t_sec = (now_ns.saturating_sub(epoch_ns) as f64) * 1e-9;
        let min_rtt = self.min_rtt_s.unwrap_or(0.001);
        let w_cubic_next = self.cubic_window_segs(t_sec + min_rtt);
        //= references/rfc/rfc9438.txt#section-4.2
        //# ⎨1.5 * cwnd      if  W     (t + RTT) > 1.5 * cwnd
        // RFC 9438 §4.2: target MUST NOT exceed 1.5 * cwnd.
        let target_segs = w_cubic_next.max(self.w_est).min(1.5 * cwnd_segs);

        // Compute `cnt` = number of MSS packets needed for +1 SMSS increase (RFC 9438 §4.4–4.5).
        // Because `target_segs <= 1.5 * cwnd_segs`, `cnt_segs >= 2.0` (at most +0.5 * cwnd / RTT).
        let cnt_segs = if target_segs > cwnd_segs {
            (cwnd_segs / (target_segs - cwnd_segs)).max(2.0)
        } else {
            (100.0 * cwnd_segs).max(2.0)
        };
        let threshold_bytes = ((cnt_segs * mss_f) as u64)
            .max(u64::from(self.mss).saturating_mul(2))
            .min(u64::from(u32::MAX)) as u32;

        self.cwnd_cnt = self.cwnd_cnt.saturating_add(acked_bytes);
        while self.cwnd_cnt >= threshold_bytes && self.cwnd < self.max_cwnd {
            self.cwnd_cnt -= threshold_bytes;
            self.cwnd = self.cwnd.saturating_add(self.mss).min(self.max_cwnd);
        }
    }

    fn on_congestion_event(&mut self, now_ns: u64) {
        self.apply_multiplicative_decrease(now_ns, self.mss.saturating_mul(2), true);
    }

    fn on_ecn(&mut self, feedback: EcnAckFeedback) -> bool {
        if feedback.ece && !feedback.in_recovery {
            //= references/rfc/rfc9438.txt#section-4.6
            //# Note that CUBIC MUST continue to reduce _cwnd_ in response to
            //# congestion events detected by ECN-Echo ACKs until it reaches a value
            //# of 1 SMSS.
            // RFC 9438 §4.6: CUBIC MUST reduce cwnd down to 1 SMSS on persistent ECN-Echo,
            // and genuine router ECN marks must not be undone by a later D-SACK.
            self.apply_multiplicative_decrease(feedback.now_ns, self.mss, false);
            true
        } else {
            false
        }
    }

    fn on_rto(&mut self, now_ns: u64) {
        self.had_ack_or_loss = true;
        self.last_ack_ns = now_ns;
        //= references/rfc/rfc5681.txt#section-3.1
        //# On the other hand, when a TCP sender detects segment loss using the
        //# retransmission timer and the given segment has already been
        //# retransmitted by way of the retransmission timer at least once, the
        //# value of ssthresh is held constant.
        if !self.rto_in_progress {
            self.undo = Some(self.snapshot());
            let reduced = ((f64::from(self.cwnd) * CUBIC_BETA) as u32)
                .max(self.mss.saturating_mul(2))
                .min(self.max_cwnd);
            self.ssthresh = reduced;
            //= references/rfc/rfc9438.txt#section-4.8
            //# _K_ is set to 0, and _W_max_ is set to the congestion window
            //# size at the beginning of the current congestion avoidance stage.
            // RFC 9438 §4.8: on RTO reset cwnd to 1 SMSS, K = 0, W_max = ssthresh / mss, epoch = None.
            self.w_max = f64::from(reduced) / f64::from(self.mss);
            self.w_last_max = self.w_max;
            self.k = 0.0;
            self.rto_in_progress = true;
        }
        //= references/rfc/rfc5681.txt#section-3.1
        //# Furthermore, upon a timeout (as specified in [RFC2988]) cwnd MUST be
        //# set to no more than the loss window, LW, which equals 1 full-sized
        //# segment (regardless of the value of IW).
        //= references/rfc/rfc6928.txt#section-2
        //# These changes do NOT
        //# change the loss window, which must remain 1 segment of MSS bytes (to
        //# permit the lowest possible window size in the case of severe
        //# congestion).
        self.cwnd = self.mss.min(self.max_cwnd);
        self.w_est = 1.0;
        self.cwnd_cnt = 0;
        self.epoch_start_ns = None;
    }

    fn on_spurious_retransmit(&mut self) {
        self.rto_in_progress = false;
        //= references/rfc/rfc9438.txt#section-4.9.2
        //# CUBIC MAY restore the original values of the above-mentioned
        //# variables as follows if the current _cwnd_ is lower than
        //# _cwnd_prior_.
        if let Some(snap) = self.undo.take()
            && snap.cwnd > self.cwnd
        {
            self.cwnd = snap.cwnd.min(self.max_cwnd);
            self.ssthresh = snap.ssthresh;
            self.w_max = snap.w_max;
            self.w_last_max = snap.w_last_max;
            self.epoch_start_ns = snap.epoch_start_ns;
            self.k = snap.k;
            self.w_est = snap.w_est;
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
        } else if new_mss < old_mss && self.cwnd > new_mss.saturating_mul(2) {
            let segs = self.cwnd / old_mss;
            self.cwnd = segs
                .saturating_mul(new_mss)
                .max(new_mss.saturating_mul(2))
                .min(self.max_cwnd);
        } else {
            self.cwnd = self.cwnd.max(new_mss).min(self.max_cwnd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    //= references/rfc/rfc6928.txt#section-2
    //= type=test
    //# These changes do NOT
    //# change the loss window, which must remain 1 segment of MSS bytes (to
    //# permit the lowest possible window size in the case of severe
    //# congestion).
    #[test]
    fn cubic_slow_start_decrease_recovery_and_dsack_undo() {
        let mut cc = Cubic::new(1460, 16 * 1024 * 1024);
        assert_eq!(cc.cwnd(), 14_600);
        //= references/rfc/rfc5681.txt#section-3.1
        //= type=test
        //# The initial value of ssthresh SHOULD be set arbitrarily high (e.g.,
        //# to the size of the largest possible advertised window), but ssthresh
        //# MUST be reduced in response to congestion.
        assert_eq!(cc.ssthresh(), u32::MAX);

        // Slow start grows cwnd linearly with acked bytes.
        cc.on_ack(14_600, Some(2_000_000), 10_000_000);
        assert_eq!(cc.cwnd(), 29_200);

        //= references/rfc/rfc9438.txt#section-4.6
        //= type=test
        //# The parameter β__cubic_ SHOULD be set to 0.7
        // Loss cuts cwnd by beta = 0.7 and records undo snapshot.
        let before_loss = cc.cwnd();
        cc.on_congestion_event(20_000_000);
        assert_eq!(cc.cwnd(), (f64::from(before_loss) * 0.7) as u32);
        assert_eq!(cc.ssthresh(), cc.cwnd());

        //= references/rfc/rfc9438.txt#section-4.9.2
        //= type=test
        //# CUBIC MAY restore the original values of the above-mentioned
        //# variables as follows if the current _cwnd_ is lower than
        //# _cwnd_prior_.
        // D-SACK undo restores pre-loss cwnd.
        cc.on_spurious_retransmit();
        assert_eq!(cc.cwnd(), before_loss);

        //= references/rfc/rfc9438.txt#section-4.7
        //= type=test
        //# To speed up this
        //# bandwidth release by existing flows, the following fast convergence
        //# mechanism SHOULD be implemented.
        cc.w_last_max = 100.0;
        cc.cwnd = 50 * 1460;
        cc.on_congestion_event(22_000_000);
        assert!((cc.w_max - 50.0 * (1.0 + 0.7) / 2.0).abs() < 1e-9);

        //= references/rfc/rfc9438.txt#section-4.3
        //= type=test
        //# Once _W_est_ has grown to reach the _cwnd_ at the time of most
        //# recently setting _ssthresh_ -- that is, _W_est_ >= _cwnd_prior_ --
        //# the sender SHOULD set α__cubic_ to 1
        // Congestion avoidance continues growing past 4 MiB without truncation stall.
        cc.on_congestion_event(25_000_000);
        cc.cwnd = 4 * 1024 * 1024;
        cc.ssthresh = 2 * 1024 * 1024;
        let large_before = cc.cwnd();
        for step in 1..=200u64 {
            cc.on_ack(1460 * 16, Some(2_000_000), 30_000_000 + step * 500_000);
        }
        assert!(
            cc.cwnd() > large_before,
            "CUBIC must keep growing above 4 MiB without integer truncation stall"
        );

        //= references/rfc/rfc5681.txt#section-3.1
        //= type=test
        //# Furthermore, upon a timeout (as specified in [RFC2988]) cwnd MUST be
        //# set to no more than the loss window, LW, which equals 1 full-sized
        //# segment (regardless of the value of IW).
        //= references/rfc/rfc9438.txt#section-4.8
        //= type=test
        //# _K_ is set to 0, and _W_max_ is set to the congestion window
        //# size at the beginning of the current congestion avoidance stage.
        // RTO drops cwnd to 1 SMSS with K = 0.
        let expected_rto_ssthresh = (f64::from(cc.cwnd()) * 0.7) as u32;
        cc.on_rto(500_000_000);
        assert_eq!(cc.cwnd(), 1460);
        assert_eq!(cc.ssthresh(), expected_rto_ssthresh);
        assert_eq!(cc.k, 0.0);
        assert!((cc.w_max - f64::from(expected_rto_ssthresh) / 1460.0).abs() < 1e-9);

        //= references/rfc/rfc5681.txt#section-3.1
        //= type=test
        //# On the other hand, when a TCP sender detects segment loss using the
        //# retransmission timer and the given segment has already been
        //# retransmitted by way of the retransmission timer at least once, the
        //# value of ssthresh is held constant.
        // Repeated RTO for the same segment must hold ssthresh and W_max constant.
        cc.on_rto(1_500_000_000);
        assert_eq!(cc.cwnd(), 1460);
        assert_eq!(cc.ssthresh(), expected_rto_ssthresh);
        assert!((cc.w_max - f64::from(expected_rto_ssthresh) / 1460.0).abs() < 1e-9);
    }

    #[test]
    fn cubic_caps_target_after_idle_gap_and_recomputes_iw10_on_handshake_mss() {
        // RFC 6928 IW10 on jumbo-MTU -> 1448-byte handshake negotiation.
        let mut cc = Cubic::new(8960, 16 * 1024 * 1024);
        cc.on_mss_change(1448);
        assert_eq!(cc.cwnd(), 14_480);

        //= references/rfc/rfc9438.txt#section-4.2
        //= type=test
        //# The elapsed time _t_ in Figure 1 MUST NOT include periods during
        //# which _cwnd_ has not been updated due to application-limited behavior
        //# (see Section 5.8).
        //= references/rfc/rfc9438.txt#section-4.2
        //= type=test
        //# ⎨1.5 * cwnd      if  W     (t + RTT) > 1.5 * cwnd
        // Enter congestion avoidance, pause 10 seconds idle, then acknowledge 1 cwnd:
        // growth MUST be bounded by RFC 9438 §4.2 (<= +0.5 * cwnd per RTT).
        cc.on_ack(14_480, Some(1_000_000), 10_000_000);
        cc.on_congestion_event(20_000_000);
        let post_loss = cc.cwnd();
        cc.on_ack(1448, Some(1_000_000), 25_000_000);
        let before_idle = cc.cwnd();
        cc.on_ack(before_idle, Some(1_000_000), 10_025_000_000);
        assert!(
            cc.cwnd() <= before_idle + before_idle / 2 + 1448,
            "idle gap must not cause slow-start-rate jump in CA (post_loss={post_loss}, before={before_idle}, after={})",
            cc.cwnd()
        );
    }

    #[test]
    fn cubic_on_ecn_reduces_to_one_mss_and_ignores_dsack_undo() {
        let mut cc = Cubic::new(1460, 16 * 1024 * 1024);
        let initial = cc.cwnd();
        for step in 1..=12u64 {
            assert!(cc.on_ecn(EcnAckFeedback {
                cum_acked_bytes: 1460,
                ece: true,
                window_ended: true,
                in_recovery: false,
                rtt_ns: Some(1_000_000),
                now_ns: step * 10_000_000,
            }));
        }
        //= references/rfc/rfc9438.txt#section-4.6
        //= type=test
        //# Note that CUBIC MUST continue to reduce _cwnd_ in response to
        //# congestion events detected by ECN-Echo ACKs until it reaches a value
        //# of 1 SMSS.
        // RFC 9438 §4.6: persistent ECE reduces CUBIC cwnd down to 1 SMSS.
        assert_eq!(cc.cwnd(), 1460);
        // Genuine ECN reduction must not be undone by a later D-SACK.
        cc.on_spurious_retransmit();
        assert_eq!(cc.cwnd(), 1460);
        assert!(cc.cwnd() < initial);

        // Loss while already at 1 SMSS must never inflate cwnd upward to 2 SMSS.
        cc.on_congestion_event(200_000_000);
        assert_eq!(cc.cwnd(), 1460);
        assert_eq!(cc.ssthresh(), 2920);

        // Extreme MSS values and MSS growth must never panic in clamp/on_ack/on_rto.
        let mut extreme = Cubic::new(u32::MAX, u32::MAX);
        extreme.on_congestion_event(1_000_000);
        extreme.on_ack(1460, Some(1_000_000), 2_000_000);
        extreme.on_rto(3_000_000);
        assert_eq!(extreme.cwnd(), u32::MAX);
    }
}
