use std::sync::Arc;

use crate::tcp::cc::{CongestionControl, EcnAckFeedback, initial_cwnd};
use crate::tcp::table::CcFactory;

/// Configuration for Swift-style delay-based congestion control ([`Swift`]).
///
/// Swift uses end-to-end RTT delay as its primary congestion signal rather than switch ECN
/// or PFC, making it well-suited for cross-AZ traffic and shallow-buffer many-to-one Incast
/// bursts.
///
/// The effective target RTT delay is:
///
/// ```text
/// target_delay = baseline + hop_count * per_hop_delay_ns + flow_scaling(cwnd)
/// ```
///
/// where `baseline` is `min_rtt_ns + base_target_delay_ns` when [`Self::track_min_rtt`] is
/// `true` (default, automatically adapting to cross-AZ propagation RTT) or
/// `base_target_delay_ns` directly when `false`.
#[derive(Clone, Copy, Debug, PartialEq)]
#[non_exhaustive]
pub struct SwiftConfig {
    /// Base target queueing delay (when `track_min_rtt == true`) or absolute base target RTT
    /// (when `track_min_rtt == false`), in nanoseconds (default: `250_000` ns = 250 µs).
    pub base_target_delay_ns: u64,
    /// When `true` (default), add a 10-second sliding-window minimum observed RTT to
    /// `base_target_delay_ns` so the same configuration adapts cleanly across intra-AZ,
    /// cross-AZ, and route-shifted paths.
    ///
    /// For long-lived saturated datacenter flows with a known fabric base RTT, set this to
    /// `false` and configure [`Self::base_target_delay_ns`] directly to avoid standing-queue
    /// baseline drift across window rotations.
    pub track_min_rtt: bool,
    /// Topology hop count `h` added to the target delay (default: `0`).
    pub hop_count: u32,
    /// Per-hop target delay scaling `h_delay` in nanoseconds (default: `20_000` ns = 20 µs).
    pub per_hop_delay_ns: u64,
    /// Maximum flow-scaling delay bonus range in nanoseconds (default: `500_000` ns = 500 µs;
    /// `0` disables flow scaling).
    pub fs_range_ns: u64,
    /// Lower congestion-window bound for flow scaling in MSS segments (default: `0.1`).
    pub fs_min_cwnd_segs: f64,
    /// Upper congestion-window bound for flow scaling in MSS segments (default: `100.0`).
    pub fs_max_cwnd_segs: f64,
    /// Additive increase parameter `ai` in MSS segments per RTT when `rtt < target_delay`
    /// (default: `1.0`).
    pub ai: f64,
    /// Multiplicative decrease slope `beta` in `(0.0, 1.0]` (default: `0.8`).
    pub beta: f64,
    /// Maximum multiplicative decrease fraction `max_mdf` per RTT in `(0.0, 0.9]`
    /// (default: `0.5`, capping reduction to at most 50% per RTT).
    pub max_mdf: f64,
    /// Minimum fractional congestion window in MSS segments (default: `0.1`).
    ///
    /// When `cwnd_segs < 1.0`, full-MSS segments are paced at `rtt / cwnd_segs`.
    pub min_cwnd_segs: f64,
    /// Number of consecutive RTOs before resetting `cwnd` to `min_cwnd_segs` (default: `5`).
    pub retransmit_reset_threshold: u32,
}

impl Default for SwiftConfig {
    fn default() -> Self {
        Self {
            base_target_delay_ns: 250_000,
            track_min_rtt: true,
            hop_count: 0,
            per_hop_delay_ns: 20_000,
            fs_range_ns: 500_000,
            fs_min_cwnd_segs: 0.1,
            fs_max_cwnd_segs: 100.0,
            ai: 1.0,
            beta: 0.8,
            max_mdf: 0.5,
            min_cwnd_segs: 0.1,
            retransmit_reset_threshold: 5,
        }
    }
}

impl SwiftConfig {
    /// Set `base_target_delay_ns` in nanoseconds.
    #[must_use]
    pub const fn with_base_target_delay_ns(mut self, delay_ns: u64) -> Self {
        self.base_target_delay_ns = delay_ns;
        self
    }

    /// Enable or disable adding observed `min_rtt` to `base_target_delay_ns`.
    #[must_use]
    pub const fn with_track_min_rtt(mut self, track_min_rtt: bool) -> Self {
        self.track_min_rtt = track_min_rtt;
        self
    }

    /// Set the topology hop count and per-hop scaling delay in nanoseconds.
    #[must_use]
    pub const fn with_hop_scaling(mut self, hop_count: u32, per_hop_delay_ns: u64) -> Self {
        self.hop_count = hop_count;
        self.per_hop_delay_ns = per_hop_delay_ns;
        self
    }

    /// Set the flow-scaling range and segment window bounds.
    #[must_use]
    pub const fn with_flow_scaling(
        mut self,
        fs_range_ns: u64,
        fs_min_cwnd_segs: f64,
        fs_max_cwnd_segs: f64,
    ) -> Self {
        self.fs_range_ns = fs_range_ns;
        self.fs_min_cwnd_segs = fs_min_cwnd_segs;
        self.fs_max_cwnd_segs = fs_max_cwnd_segs;
        self
    }

    /// Set the additive increase (`ai`), decrease slope (`beta`), and maximum decrease fraction (`max_mdf`).
    #[must_use]
    pub const fn with_aimd(mut self, ai: f64, beta: f64, max_mdf: f64) -> Self {
        self.ai = ai;
        self.beta = beta;
        self.max_mdf = max_mdf;
        self
    }

    /// Set the minimum fractional congestion window in MSS segments.
    #[must_use]
    pub const fn with_min_cwnd_segs(mut self, min_cwnd_segs: f64) -> Self {
        self.min_cwnd_segs = min_cwnd_segs;
        self
    }

    /// Set the number of consecutive RTOs before resetting `cwnd` to `min_cwnd_segs`.
    #[must_use]
    pub const fn with_retransmit_reset_threshold(mut self, threshold: u32) -> Self {
        self.retransmit_reset_threshold = threshold;
        self
    }

    fn sanitize(self) -> Self {
        let min_cwnd_segs = sanitize_positive(self.min_cwnd_segs, 0.1).clamp(0.01, 4.0);
        let fs_min = sanitize_positive(self.fs_min_cwnd_segs, 0.1).clamp(0.01, 1000.0);
        let fs_max = sanitize_positive(self.fs_max_cwnd_segs, 100.0).max(fs_min + 0.01);
        Self {
            base_target_delay_ns: self.base_target_delay_ns.max(1),
            track_min_rtt: self.track_min_rtt,
            hop_count: self.hop_count,
            per_hop_delay_ns: self.per_hop_delay_ns,
            fs_range_ns: self.fs_range_ns,
            fs_min_cwnd_segs: fs_min,
            fs_max_cwnd_segs: fs_max,
            ai: sanitize_positive(self.ai, 1.0).clamp(0.05, 16.0),
            beta: sanitize_positive(self.beta, 0.8).clamp(0.05, 1.0),
            max_mdf: sanitize_positive(self.max_mdf, 0.5).clamp(0.05, 0.9),
            min_cwnd_segs,
            retransmit_reset_threshold: self.retransmit_reset_threshold.max(1),
        }
    }
}

fn sanitize_positive(v: f64, fallback: f64) -> f64 {
    if !v.is_finite() || v <= 0.0 {
        fallback
    } else {
        v
    }
}

/// Sliding window duration before `Swift` refreshes its baseline `min_rtt_ns` (10 seconds),
/// preventing permanent congestion collapse after ECMP or cross-AZ route shifts.
const MIN_RTT_WINDOW_NS: u64 = 10_000_000_000;

/// Saved snapshot enabling RFC 2883 D-SACK undo after a spurious loss reduction.
#[derive(Clone, Copy, Debug)]
struct SwiftUndo {
    cwnd_segs: f64,
    ssthresh: u32,
    retransmit_cnt: u32,
}

/// Swift-style delay-based TCP congestion controller.
///
/// Maintains a fractional congestion window `cwnd_segs` updated via additive increase when
/// `rtt < target_delay` and bounded multiplicative decrease (`1 - beta * (rtt - target) / rtt`,
/// capped by `max_mdf` once per RTT) when `rtt >= target_delay`. Supports sub-MSS fractional
/// windows via [`CongestionControl::pacing_delay_ns`] and standard loss/RTO fallback.
#[derive(Debug)]
pub struct Swift {
    config: SwiftConfig,
    mss: u32,
    max_cwnd: u32,
    /// Fractional congestion window in MSS segments (`>= config.min_cwnd_segs`).
    cwnd_segs: f64,
    ssthresh: u32,
    /// Minimum observed RTT in nanoseconds within the current refresh window.
    min_rtt_ns: Option<u64>,
    /// Start timestamp of the current `MIN_RTT_WINDOW_NS` epoch.
    min_rtt_window_start_ns: u64,
    /// Minimum RTT observed during the current epoch, promoted on window expiry so a single
    /// congestion spike cannot immediately poison `min_rtt_ns`.
    next_window_min_rtt_ns: Option<u64>,
    /// Most recent observed RTT in nanoseconds.
    last_rtt_ns: Option<u64>,
    /// Earliest timestamp when the next multiplicative decrease is permitted (enforces at most
    /// one MD per RTT of the prior feedback epoch).
    next_decrease_allowed_ns: u64,
    /// Consecutive RTO counter (`retransmit_cnt`).
    retransmit_cnt: u32,
    /// True once any ACK or congestion event has updated `cwnd_segs` beyond IW10.
    had_ack_or_loss: bool,
    /// Undo snapshot captured before the most recent packet-loss reduction.
    undo: Option<SwiftUndo>,
}

impl Swift {
    /// Construct a new [`Swift`] delay-based controller starting at RFC 6928 IW10.
    #[must_use]
    pub fn new(mss: u32, max_cwnd: u32, config: SwiftConfig) -> Self {
        let mss = mss.max(512);
        let max_cwnd = max_cwnd.max(mss.saturating_mul(4));
        let sanitized = config.sanitize();
        let iw = initial_cwnd(mss, max_cwnd);
        let cwnd_segs = (f64::from(iw) / f64::from(mss)).max(sanitized.min_cwnd_segs);
        Self {
            config: sanitized,
            mss,
            max_cwnd,
            cwnd_segs,
            ssthresh: u32::MAX,
            min_rtt_ns: None,
            min_rtt_window_start_ns: 0,
            next_window_min_rtt_ns: None,
            last_rtt_ns: None,
            next_decrease_allowed_ns: 0,
            retransmit_cnt: 0,
            had_ack_or_loss: false,
            undo: None,
        }
    }

    /// Return a [`CcFactory`] constructing [`Swift`] controllers with `config`.
    #[must_use]
    pub fn factory(config: SwiftConfig) -> CcFactory {
        Arc::new(move |mss, max_cwnd| Box::new(Self::new(mss, max_cwnd, config)))
    }

    /// Current fractional congestion window in MSS segments.
    #[must_use]
    pub fn cwnd_segs(&self) -> f64 {
        self.cwnd_segs
    }

    /// Minimum observed RTT in nanoseconds, if any sample has arrived.
    #[must_use]
    pub fn min_rtt_ns(&self) -> Option<u64> {
        self.min_rtt_ns
    }

    /// Effective configuration for this controller.
    #[must_use]
    pub fn config(&self) -> SwiftConfig {
        self.config
    }

    /// Current flow-scaling delay bonus in nanoseconds.
    #[must_use]
    pub fn flow_scaling_ns(&self) -> u64 {
        if self.config.fs_range_ns == 0 {
            return 0;
        }
        let cwnd = self.cwnd_segs.max(self.config.fs_min_cwnd_segs);
        if cwnd >= self.config.fs_max_cwnd_segs {
            return 0;
        }
        let inv_min = 1.0 / self.config.fs_min_cwnd_segs.sqrt();
        let inv_max = 1.0 / self.config.fs_max_cwnd_segs.sqrt();
        let denom = inv_min - inv_max;
        if denom <= 0.0 {
            return 0;
        }
        let range_f = self.config.fs_range_ns as f64;
        let alpha_fs = range_f / denom;
        let beta_fs = -alpha_fs * inv_max;
        let delay = (alpha_fs / cwnd.sqrt() + beta_fs).clamp(0.0, range_f);
        delay as u64
    }

    /// Current target RTT delay in nanoseconds (`baseline + hop_scaling + flow_scaling`).
    #[must_use]
    pub fn target_delay_ns(&self) -> u64 {
        let base = if self.config.track_min_rtt {
            self.min_rtt_ns
                .unwrap_or(0)
                .saturating_add(self.config.base_target_delay_ns)
        } else {
            self.config.base_target_delay_ns
        };
        let hop = u64::from(self.config.hop_count).saturating_mul(self.config.per_hop_delay_ns);
        base.saturating_add(hop)
            .saturating_add(self.flow_scaling_ns())
            .max(1)
    }

    fn max_cwnd_segs(&self) -> f64 {
        (f64::from(self.max_cwnd) / f64::from(self.mss)).max(self.config.min_cwnd_segs)
    }

    fn clamp_cwnd_segs(&mut self) {
        self.cwnd_segs = self
            .cwnd_segs
            .clamp(self.config.min_cwnd_segs, self.max_cwnd_segs());
    }

    fn snapshot(&self) -> SwiftUndo {
        SwiftUndo {
            cwnd_segs: self.cwnd_segs,
            ssthresh: self.ssthresh,
            retransmit_cnt: self.retransmit_cnt,
        }
    }

    /// Update `last_rtt_ns` and immediately adopt lower `min_rtt_ns` samples; upward rotation
    /// is deferred to [`Self::maybe_rotate_min_rtt_window`] after `target_delay_ns` evaluation.
    fn record_rtt_downward(&mut self, rtt_ns: u64, now_ns: u64) {
        if rtt_ns == 0 {
            return;
        }
        self.last_rtt_ns = Some(rtt_ns);
        match self.min_rtt_ns {
            None => {
                self.min_rtt_ns = Some(rtt_ns);
                self.min_rtt_window_start_ns = now_ns;
                self.next_window_min_rtt_ns = None;
            }
            Some(cur) if rtt_ns <= cur => {
                self.min_rtt_ns = Some(rtt_ns);
                self.min_rtt_window_start_ns = now_ns;
                self.next_window_min_rtt_ns = None;
            }
            Some(_) => {}
        }
    }

    /// Track `rtt_ns` in the sliding candidate window and promote the previous epoch's minimum
    /// once `MIN_RTT_WINDOW_NS` elapses without letting a single spike immediately become the floor.
    fn maybe_rotate_min_rtt_window(&mut self, rtt_ns: u64, now_ns: u64) {
        if rtt_ns == 0 {
            return;
        }
        if self.min_rtt_ns.is_some_and(|cur| rtt_ns <= cur) {
            return;
        }
        if now_ns.saturating_sub(self.min_rtt_window_start_ns) >= MIN_RTT_WINDOW_NS {
            if let Some(window_min) = self.next_window_min_rtt_ns.take() {
                self.min_rtt_ns = Some(window_min.min(rtt_ns));
                self.min_rtt_window_start_ns = now_ns;
                self.next_window_min_rtt_ns = None;
            } else {
                // Keep `min_rtt_window_start_ns` expired until a second sample confirms a
                // persistent post-idle route shift instead of stalling for another 10 s window,
                // while a transient single spike followed by a normal RTT still resets downward.
                self.next_window_min_rtt_ns = Some(rtt_ns);
            }
        } else {
            self.next_window_min_rtt_ns = Some(
                self.next_window_min_rtt_ns
                    .map_or(rtt_ns, |cur| cur.min(rtt_ns)),
            );
        }
    }

    fn additive_increase(&mut self, acked_segs: f64) {
        if self.cwnd_segs >= 1.0 {
            self.cwnd_segs += self.config.ai * acked_segs / self.cwnd_segs;
        } else {
            self.cwnd_segs += self.config.ai * acked_segs;
        }
    }

    fn finish_decrease(&mut self, now_ns: u64, rtt_ns: u64) {
        self.clamp_cwnd_segs();
        self.next_decrease_allowed_ns = now_ns.saturating_add(rtt_ns);
        self.ssthresh = self.cwnd();
    }
}

impl CongestionControl for Swift {
    fn cwnd(&self) -> u32 {
        if self.cwnd_segs < 1.0 {
            // Sub-MSS fractional window transmits 1 full-MSS segment paced by `pacing_delay_ns`.
            self.mss.min(self.max_cwnd)
        } else {
            ((self.cwnd_segs * f64::from(self.mss)) as u32)
                .max(self.mss.min(self.max_cwnd))
                .min(self.max_cwnd)
        }
    }

    fn ssthresh(&self) -> u32 {
        self.ssthresh
    }

    fn on_ack(&mut self, acked_bytes: u32, rtt_ns: Option<u64>, now_ns: u64) {
        self.retransmit_cnt = 0;
        if acked_bytes == 0 {
            return;
        }
        self.had_ack_or_loss = true;
        if self
            .undo
            .is_some_and(|snap| self.cwnd_segs >= snap.cwnd_segs)
        {
            self.undo = None;
        }

        let acked_segs = f64::from(acked_bytes) / f64::from(self.mss);

        if let Some(rtt) = rtt_ns.filter(|&r| r > 0) {
            // Apply downward min-RTT updates immediately, evaluate target delay against the
            // active baseline, and only then rotate the sliding min-RTT window so a congestion
            // spike at epoch expiry cannot suppress its own multiplicative decrease.
            self.record_rtt_downward(rtt, now_ns);

            let target = self.target_delay_ns();
            if rtt < target {
                // Additive increase when below target delay.
                self.additive_increase(acked_segs);
                self.clamp_cwnd_segs();
            } else if now_ns >= self.next_decrease_allowed_ns {
                // Multiplicative decrease at most once per RTT; genuine delay congestion
                // invalidates any stale pre-loss D-SACK undo snapshot.
                self.undo = None;
                let excess_ratio = (rtt.saturating_sub(target) as f64) / (rtt as f64);
                let factor = (1.0 - self.config.beta * excess_ratio).max(1.0 - self.config.max_mdf);
                self.cwnd_segs *= factor;
                self.finish_decrease(now_ns, rtt);
            }
            self.maybe_rotate_min_rtt_window(rtt, now_ns);
        }
    }

    fn on_rtt_sample(&mut self, rtt_ns: u64, now_ns: u64) {
        self.record_rtt_downward(rtt_ns, now_ns);
        self.maybe_rotate_min_rtt_window(rtt_ns, now_ns);
    }

    fn on_ecn(&mut self, _feedback: EcnAckFeedback) -> bool {
        // Swift controls congestion directly via RTT delay and does not require switch ECN.
        false
    }

    fn on_congestion_event(&mut self, now_ns: u64) {
        self.retransmit_cnt = 0;
        self.had_ack_or_loss = true;
        // Swift Algorithm 1: gate fast-recovery loss reductions by the 1-RTT `can_decrease`
        // window so delay MD and tail loss from the same flight cannot double-cut cwnd.
        if now_ns < self.next_decrease_allowed_ns {
            return;
        }
        self.undo = Some(self.snapshot());
        self.cwnd_segs *= 1.0 - self.config.max_mdf;
        let rtt = self.last_rtt_ns.or(self.min_rtt_ns).unwrap_or(0);
        self.finish_decrease(now_ns, rtt);
    }

    fn on_rto(&mut self, now_ns: u64) {
        self.undo = Some(self.snapshot());
        self.had_ack_or_loss = true;
        self.retransmit_cnt = self.retransmit_cnt.saturating_add(1);
        if self.retransmit_cnt >= self.config.retransmit_reset_threshold {
            self.cwnd_segs = self.config.min_cwnd_segs;
        } else {
            self.cwnd_segs *= 1.0 - self.config.max_mdf;
        }
        let rtt = self.last_rtt_ns.or(self.min_rtt_ns).unwrap_or(0);
        self.finish_decrease(now_ns, rtt);
    }

    fn on_spurious_retransmit(&mut self) {
        if let Some(snap) = self.undo.take()
            && snap.cwnd_segs > self.cwnd_segs
        {
            self.cwnd_segs = snap.cwnd_segs;
            self.clamp_cwnd_segs();
            self.ssthresh = snap.ssthresh;
            self.retransmit_cnt = snap.retransmit_cnt;
        }
    }

    fn on_mss_change(&mut self, new_mss: u32) {
        let new_mss = new_mss.max(512);
        self.mss = new_mss;
        self.max_cwnd = self.max_cwnd.max(new_mss.saturating_mul(4));
        if !self.had_ack_or_loss {
            let iw = initial_cwnd(new_mss, self.max_cwnd);
            self.cwnd_segs = f64::from(iw) / f64::from(new_mss);
        }
        self.clamp_cwnd_segs();
    }

    fn pacing_delay_ns(&self, seg_bytes: u32) -> Option<u64> {
        if self.cwnd_segs >= 1.0 {
            return None;
        }
        let rtt = self
            .last_rtt_ns
            .or(self.min_rtt_ns)
            .unwrap_or(self.config.base_target_delay_ns)
            .max(1);
        let segs = (f64::from(seg_bytes.max(1)) / f64::from(self.mss)).max(1.0);
        let delay =
            ((rtt as f64) * segs / self.cwnd_segs.max(0.01)).clamp(0.0, u64::MAX as f64) as u64;
        Some(delay)
    }

    fn pacing_rate_bps(&self) -> Option<u64> {
        let rtt = self.last_rtt_ns.or(self.min_rtt_ns)?;
        if rtt == 0 {
            return None;
        }
        let bytes_per_sec = (self.cwnd_segs * f64::from(self.mss)) * (1e9 / (rtt as f64));
        Some((bytes_per_sec * 8.0).clamp(0.0, u64::MAX as f64) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swift_additive_increase_and_rtt_gated_multiplicative_decrease() {
        let cfg = SwiftConfig::default()
            .with_track_min_rtt(false)
            .with_base_target_delay_ns(500_000)
            .with_hop_scaling(2, 25_000)
            .with_flow_scaling(0, 0.1, 100.0)
            .with_aimd(1.0, 0.8, 0.5);
        let mut cc = Swift::new(1460, 4 * 1024 * 1024, cfg);
        assert_eq!(cc.target_delay_ns(), 550_000);
        assert!((cc.cwnd_segs() - 10.0).abs() < 1e-9);

        // Below target delay (400 us < 550 us): additive increase by ai * acked / cwnd.
        cc.on_ack(14_600, Some(400_000), 1_000_000);
        assert!((cc.cwnd_segs() - 11.0).abs() < 1e-9);

        // Above target delay (1100 us > 550 us): MD factor = max(1 - 0.8 * 0.5, 0.5) = 0.6.
        cc.on_ack(1460, Some(1_100_000), 2_000_000);
        assert!((cc.cwnd_segs() - 6.6).abs() < 1e-6);

        // Another congested ACK within 1 RTT (< 1100 us later) MUST NOT reduce a second time.
        let after_first_md = cc.cwnd_segs();
        cc.on_ack(1460, Some(1_100_000), 2_500_000);
        assert!((cc.cwnd_segs() - after_first_md).abs() < 1e-9);

        // Extreme delay spike (10 ms >> 550 us) is clamped by max_mdf = 0.5.
        cc.on_ack(1460, Some(10_000_000), 5_000_000);
        assert!((cc.cwnd_segs() - after_first_md * 0.5).abs() < 1e-6);
    }

    #[test]
    fn swift_flow_scaling_sub_mss_pacing_and_rto_reset() {
        let cfg = SwiftConfig::default()
            .with_track_min_rtt(true)
            .with_base_target_delay_ns(200_000)
            .with_flow_scaling(500_000, 0.1, 100.0)
            .with_min_cwnd_segs(0.1);
        let mut cc = Swift::new(1460, 4 * 1024 * 1024, cfg);

        // Seed min_rtt = 1 ms.
        cc.on_ack(1460, Some(1_000_000), 1_000_000);
        assert_eq!(cc.min_rtt_ns(), Some(1_000_000));
        let fs_at_10 = cc.flow_scaling_ns();
        assert!(fs_at_10 > 0 && fs_at_10 < 500_000);
        assert!(cc.pacing_delay_ns(1460).is_none());

        // Repeated RTOs hit retransmit_reset_threshold and clamp cwnd_segs to min_cwnd_segs (0.1).
        for step in 1..=5u64 {
            cc.on_rto(10_000_000 * step);
        }
        assert!((cc.cwnd_segs() - 0.1).abs() < 1e-9);
        assert_eq!(cc.flow_scaling_ns(), 500_000);
        // Wire cwnd floors at 1 MSS while pacing_delay_ns paces at rtt / 0.1 = 10 * rtt.
        assert_eq!(cc.cwnd(), 1460);
        assert_eq!(cc.pacing_delay_ns(1460), Some(10_000_000));
        assert!(cc.pacing_rate_bps().is_some());

        // D-SACK undo restores pre-RTO window.
        cc.on_spurious_retransmit();
        assert!(cc.cwnd_segs() > 0.1);
    }

    #[test]
    fn swift_ignores_ecn_and_sanitizes_bounds() {
        let cfg = SwiftConfig::default()
            .with_aimd(f64::NAN, -1.0, 2.0)
            .with_min_cwnd_segs(0.0);
        let mut cc = Swift::new(1460, 1024 * 1024, cfg);
        let before = cc.cwnd();
        assert!(!cc.on_ecn(EcnAckFeedback {
            cum_acked_bytes: 1460,
            ece: true,
            window_ended: true,
            in_recovery: false,
            rtt_ns: Some(1_000_000),
            now_ns: 1_000_000,
        }));
        assert_eq!(cc.cwnd(), before);
    }

    #[test]
    fn swift_refreshes_min_rtt_after_route_change_window() {
        let mut cc = Swift::new(1460, 1024 * 1024, SwiftConfig::default());
        cc.on_rtt_sample(200_000, 1_000_000);
        assert_eq!(cc.min_rtt_ns(), Some(200_000));

        // Within the 10 s window, higher RTTs populate the candidate window without raising min_rtt_ns.
        cc.on_ack(1460, Some(600_000), 5_000_000_000);
        assert_eq!(cc.min_rtt_ns(), Some(200_000));

        // Past the 10 s refresh window, a spike still triggers MD against the prior baseline,
        // and rotation promotes the epoch minimum (600 us), never the spike (4 ms).
        let before_spike = cc.cwnd_segs();
        cc.on_ack(1460, Some(4_000_000), 11_000_000_000);
        assert!(
            cc.cwnd_segs() < before_spike,
            "spike at window expiry must still trigger multiplicative decrease"
        );
        assert_eq!(cc.min_rtt_ns(), Some(600_000));

        // After a >10 s idle gap (empty candidate window) with a persistent route shift to 2 ms,
        // the first sample arms confirmation without immediate poisoning, and the second sample
        // promotes 2 ms promptly without waiting another 10 s.
        let mut idle_cc = Swift::new(1460, 1024 * 1024, SwiftConfig::default());
        idle_cc.on_rtt_sample(200_000, 1_000_000);
        idle_cc.on_ack(1460, Some(2_000_000), 12_000_000_000);
        assert_eq!(idle_cc.min_rtt_ns(), Some(200_000));
        idle_cc.on_ack(1460, Some(2_000_000), 12_002_000_000);
        assert_eq!(idle_cc.min_rtt_ns(), Some(2_000_000));
    }

    #[test]
    fn swift_gates_loss_by_rtt_window_and_handles_large_mss_change() {
        let cfg = SwiftConfig::default()
            .with_track_min_rtt(false)
            .with_base_target_delay_ns(500_000)
            .with_flow_scaling(0, 0.1, 100.0)
            .with_min_cwnd_segs(2.0)
            .with_retransmit_reset_threshold(3);
        let mut cc = Swift::new(512, 2048, cfg);
        cc.on_mss_change(8960);
        assert!(cc.cwnd() >= 8960);

        // Delay MD sets next_decrease_allowed_ns = 1ms + 2ms = 3ms; a loss event within that
        // same RTT must not double-cut cwnd.
        cc.on_ack(8960, Some(2_000_000), 1_000_000);
        let after_delay_md = cc.cwnd_segs();
        cc.on_congestion_event(2_000_000);
        assert!((cc.cwnd_segs() - after_delay_md).abs() < 1e-9);
    }
}
