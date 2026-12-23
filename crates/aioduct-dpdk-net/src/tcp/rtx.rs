use std::collections::VecDeque;

use crate::tcp::ring::ByteRing;
use crate::tcp::seq::SeqNum;

/// Default initial RTO per RFC 6298 §2.1 (1 second).
//= references/rfc/rfc6298.txt#section-2
//# (2.1) Until a round-trip time (RTT) measurement has been made for a
//#       segment sent between the sender and receiver, the sender SHOULD
//#       set RTO <- 1 second, though the "backing off" on repeated
//#       retransmission discussed in (5.5) still applies.
pub(crate) const INITIAL_RTO_NS: u64 = 1_000_000_000;
/// Fallback RTO per RFC 6298 §5.7 after a SYN retransmission timeout (3 seconds).
const SYN_FALLBACK_RTO_NS: u64 = 3_000_000_000;
/// Maximum RTO cap per RFC 6298 §2.5 (60 seconds).
//= references/rfc/rfc6298.txt#section-2
//# (2.5) A maximum value MAY be placed on RTO provided it is at least 60
//#       seconds.
pub(crate) const MAX_RTO_NS: u64 = 60_000_000_000;
/// RFC 8985 §7.2 worst-case delayed ACK allowance when `flight == 1` (200 ms).
const WC_DEL_ACK_NS: u64 = 200_000_000;
/// RFC 8985 §7.2 minimum TLP PTO floor (10 ms).
const MIN_TLP_PTO_NS: u64 = 10_000_000;

/// Whether a recorded transmit operation terminates the stream with `FIN`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecordFin {
    No,
    Yes,
}

/// Metadata for a single transmitted TCP segment (or one MSS slice of a TSO burst).
#[derive(Clone, Copy, Debug)]
pub(crate) struct SentSegment {
    pub(crate) seq: SeqNum,
    pub(crate) len: u32,
    pub(crate) xmit_ns: u64,
    pub(crate) retransmitted: bool,
    pub(crate) sacked: bool,
    pub(crate) lost: bool,
    pub(crate) is_syn: bool,
    pub(crate) is_fin: bool,
}

impl SentSegment {
    pub(crate) fn seq_span(&self) -> u32 {
        self.len + u32::from(self.is_syn) + u32::from(self.is_fin)
    }

    pub(crate) fn end_seq(&self) -> SeqNum {
        self.seq.wrapping_add(self.seq_span())
    }
}

/// Inputs describing an incoming ACK for [`RetransmitQueue::on_ack`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct AckInput<'a> {
    pub(crate) ack: SeqNum,
    pub(crate) sack_blocks: &'a [(u32, u32)],
    pub(crate) ts_rtt_ns: Option<u64>,
    pub(crate) now_ns: u64,
    /// True iff this segment meets the RFC 5681 §2 pure duplicate-ACK criteria
    /// (zero payload, no SYN/FIN, unchanged advertised window).
    pub(crate) is_pure_dupack: bool,
}

/// Summary returned by [`RetransmitQueue::on_ack`].
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct AckOutcome {
    /// Newly cumulatively acknowledged payload bytes (including previously SACKed bytes).
    pub(crate) newly_acked_payload: u32,
    /// Newly cumulatively acknowledged payload bytes that were NOT previously SACKed (RFC 5681 §3.1).
    pub(crate) newly_acked_unsacked: u32,
    /// Newly SACKed payload bytes on this ACK.
    pub(crate) newly_sacked_bytes: u32,
    /// Measured RTT sample in nanoseconds (if valid per Karn's algorithm / RFC 7323).
    pub(crate) rtt_sample_ns: Option<u64>,
    /// True if RFC 8985 RACK / SACK marked any segment as newly lost.
    pub(crate) newly_lost: bool,
    /// Earliest future nanosecond timestamp when a RACK reorder window will expire.
    pub(crate) rack_reorder_deadline_ns: Option<u64>,
    /// True if RFC 2883 D-SACK proved a recent retransmission was spurious.
    pub(crate) spurious_retransmit: bool,
    /// True if a Tail Loss Probe repaired a tail loss without D-SACK (RFC 8985 §7.4.2).
    pub(crate) tlp_loss_repaired: bool,
    /// True if our SYN was acknowledged by this ACK.
    pub(crate) syn_acked: bool,
    /// True if our FIN was acknowledged by this ACK.
    pub(crate) fin_acked: bool,
}

/// Unacknowledged TCP send window with RFC 6298 RTT/RTO and RFC 8985 RACK-TLP loss detection.
#[derive(Debug)]
pub(crate) struct RetransmitQueue {
    /// Sequence number of the oldest unacknowledged byte (`SND.UNA`).
    pub(crate) snd_una: SeqNum,
    /// Next sequence number to send (`SND.NXT`).
    pub(crate) snd_nxt: SeqNum,
    /// Unacknowledged payload bytes starting at `payload_base`.
    payload_base: SeqNum,
    payload: ByteRing,
    segments: VecDeque<SentSegment>,

    // RFC 6298 RTT/RTO state.
    srtt_ns: Option<u64>,
    rttvar_ns: u64,
    min_rtt_ns: u64,
    min_rto_ns: u64,
    rto_ns: u64,
    rto_backoff: u32,
    /// True if the retransmission timer expired while awaiting the ACK of a SYN segment (RFC 6298 §5.7).
    syn_rto_expired: bool,

    // RFC 8985 RACK-TLP state.
    rack_xmit_ts: u64,
    rack_end_seq: SeqNum,
    rack_rtt_ns: u64,
    /// Highest sequence number cumulatively ACKed or SACKed (`RACK.fack`, RFC 8985 §6.1).
    rack_fack: SeqNum,
    reordering_seen: bool,
    /// End-of-round sequence (`SND.NXT`) while a D-SACK reorder-window bump is active (RFC 8985 §6.2 Step 4).
    dsack_round_end: Option<SeqNum>,
    reo_wnd_mult: u32,
    reo_wnd_persist: u32,
    prior_retransmit_seq: Option<SeqNum>,
    /// `SND.NXT` when `prior_retransmit_seq` was emitted; bounds D-SACK undo eligibility.
    prior_retransmit_round_end: Option<SeqNum>,
    /// Active TLP episode marker (`tlp_high_rxt` per RFC 8985 §7.4.2).
    tlp_high_rxt: Option<SeqNum>,
    /// Starting sequence number of the active TLP probe (kept separate from `prior_retransmit_seq`).
    tlp_probe_seq: Option<SeqNum>,
    /// True when at least one fresh RTT sample has arrived since the last TLP probe (RFC 8985 §7.3).
    rtt_sampled_since_tlp: bool,
    /// Total SACKed bytes currently outstanding.
    sacked_bytes: u32,
    /// Number of SACKed segments currently outstanding.
    sacked_count: usize,
    /// Total lost (and not yet retransmitted) bytes currently outstanding.
    lost_bytes: u32,
    /// Number of lost (and not yet retransmitted) segments currently outstanding.
    lost_count: usize,
    /// Number of segments currently marked `retransmitted`.
    retransmitted_count: usize,
    /// Most recent transmission timestamp appended to `segments`.
    last_recorded_xmit_ns: u64,
    /// True while un-retransmitted entries in `segments` are in non-decreasing `xmit_ns` order.
    xmit_monotonic: bool,
}

impl RetransmitQueue {
    pub(crate) fn new(iss: SeqNum, min_rto_ns: u64) -> Self {
        Self {
            snd_una: iss,
            snd_nxt: iss,
            payload_base: iss,
            payload: ByteRing::new(usize::MAX),
            segments: VecDeque::new(),
            srtt_ns: None,
            rttvar_ns: 0,
            min_rtt_ns: u64::MAX,
            min_rto_ns: min_rto_ns.max(1_000_000),
            rto_ns: INITIAL_RTO_NS,
            rto_backoff: 0,
            syn_rto_expired: false,
            rack_xmit_ts: 0,
            rack_end_seq: iss,
            rack_rtt_ns: 0,
            rack_fack: iss,
            reordering_seen: false,
            dsack_round_end: None,
            reo_wnd_mult: 1,
            reo_wnd_persist: 0,
            prior_retransmit_seq: None,
            prior_retransmit_round_end: None,
            tlp_high_rxt: None,
            tlp_probe_seq: None,
            rtt_sampled_since_tlp: true,
            sacked_bytes: 0,
            sacked_count: 0,
            lost_bytes: 0,
            lost_count: 0,
            retransmitted_count: 0,
            last_recorded_xmit_ns: 0,
            xmit_monotonic: true,
        }
    }

    pub(crate) fn rto_ns(&self) -> u64 {
        self.rto_ns
    }

    pub(crate) fn srtt_ns(&self) -> Option<u64> {
        self.srtt_ns
    }

    pub(crate) fn min_rtt_ns(&self) -> Option<u64> {
        (self.min_rtt_ns != u64::MAX).then_some(self.min_rtt_ns)
    }

    #[cfg(test)]
    pub(crate) fn reordering_seen(&self) -> bool {
        self.reordering_seen
    }

    pub(crate) fn rto_backoff(&self) -> u32 {
        self.rto_backoff
    }

    pub(crate) fn has_unacked(&self) -> bool {
        self.snd_nxt.gt(self.snd_una)
    }

    /// Bytes currently in flight (`SetPipe()` per RFC 6675 §4).
    ///
    /// Every un-SACKed segment is in one of two states: `lost == true` (not in flight,
    /// awaiting retransmission) or `lost == false` (in flight — either original or
    /// retransmitted — counted exactly once).
    pub(crate) fn pipe_bytes(&self) -> u32 {
        //= references/rfc/rfc6675.txt#section-4
        //# This routine traverses the sequence space from HighACK to HighData
        //# and MUST set the "pipe" variable to an estimate of the number of
        //# octets that are currently in transit between the TCP sender and
        //# the TCP receiver.
        let total = self.snd_una.distance_to(self.snd_nxt);
        total
            .saturating_sub(self.sacked_bytes)
            .saturating_sub(self.lost_bytes)
    }

    /// Peek the next lost un-SACKed segment without marking it retransmitted yet.
    pub(crate) fn peek_next_lost_retransmit(&self) -> Option<SentSegment> {
        if self.lost_count == 0 {
            return None;
        }
        self.segments
            .iter()
            .find(|seg| seg.lost && !seg.sacked)
            .copied()
    }

    pub(crate) fn has_active_tlp(&self) -> bool {
        self.tlp_high_rxt.is_some()
    }

    /// Refresh the initial SYN segment's transmission timestamp when armed lazily on first poll.
    pub(crate) fn refresh_syn_xmit_ns(&mut self, now_ns: u64) {
        if let Some(front) = self.segments.front_mut()
            && front.is_syn
        {
            front.xmit_ns = now_ns;
            if self.segments.len() == 1 {
                self.last_recorded_xmit_ns = now_ns;
            } else if self
                .segments
                .get(1)
                .is_some_and(|next| now_ns > next.xmit_ns)
            {
                self.xmit_monotonic = false;
            }
        }
    }

    /// Called when a loss recovery episode exits so `reo_wnd_persist` decays per RFC 8985 §6.2 Step 4.
    pub(crate) fn on_recovery_exit(&mut self) {
        if self.reo_wnd_persist > 0 {
            self.reo_wnd_persist -= 1;
            if self.reo_wnd_persist == 0 {
                self.reo_wnd_mult = 1;
            }
        }
    }

    /// Split any unacknowledged segments larger than `max_seg_payload` after PMTU shrinkage so
    /// retransmissions and SACK blocks never truncate or drop segment tails (RFC 1191 / 6691).
    pub(crate) fn split_segments_for_mss(&mut self, max_seg_payload: usize) {
        let max_len = max_seg_payload.max(512) as u32;
        if !self.segments.iter().any(|s| s.len > max_len) {
            return;
        }
        let mut rebuilt = VecDeque::with_capacity(self.segments.len() + 4);
        while let Some(mut seg) = self.segments.pop_front() {
            while seg.len > max_len {
                rebuilt.push_back(SentSegment {
                    seq: seg.seq,
                    len: max_len,
                    xmit_ns: seg.xmit_ns,
                    retransmitted: seg.retransmitted,
                    sacked: seg.sacked,
                    lost: seg.lost,
                    is_syn: seg.is_syn,
                    is_fin: false,
                });
                seg.seq = seg.seq.wrapping_add(max_len);
                seg.len -= max_len;
                seg.is_syn = false;
            }
            rebuilt.push_back(seg);
        }
        self.segments = rebuilt;
        self.recompute_counters();
    }

    /// Compute RFC 8985 §7.2 Tail Loss Probe timeout (PTO) in nanoseconds.
    pub(crate) fn tlp_pto_ns(&self) -> u64 {
        let Some(srtt) = self.srtt_ns else {
            //= references/rfc/rfc8985.txt#section-7.2
            //# Second, when there is no SRTT estimate available, the PTO SHOULD be 1
            //# second.
            return INITIAL_RTO_NS;
        };
        //= references/rfc/rfc8985.txt#section-7.2
        //# First, the default PTO interval is 2*SRTT.
        let mut pto = srtt.saturating_mul(2).max(MIN_TLP_PTO_NS);
        if self
            .segments
            .iter()
            .filter(|s| s.len > 0 || s.is_syn)
            .take(2)
            .count()
            <= 1
        {
            pto = pto.saturating_add(WC_DEL_ACK_NS);
        }
        pto.min(self.rto_ns)
    }

    /// Record transmission of our initial SYN (consumes 1 sequence number, 0 payload bytes).
    pub(crate) fn record_syn(&mut self, iss: SeqNum, now_ns: u64) {
        self.snd_una = iss;
        self.snd_nxt = iss.wrapping_add(1);
        self.payload_base = self.snd_nxt;
        self.rack_fack = iss;
        self.rack_end_seq = iss;
        self.segments.clear();
        self.sacked_bytes = 0;
        self.sacked_count = 0;
        self.lost_bytes = 0;
        self.lost_count = 0;
        self.retransmitted_count = 0;
        self.syn_rto_expired = false;
        self.last_recorded_xmit_ns = now_ns;
        self.xmit_monotonic = true;
        self.segments.push_back(SentSegment {
            seq: iss,
            len: 0,
            xmit_ns: now_ns,
            retransmitted: false,
            sacked: false,
            lost: false,
            is_syn: true,
            is_fin: false,
        });
    }

    /// Append newly transmitted payload (and/or FIN) into the unacknowledged send window,
    /// recording per-MSS segment metadata so RACK/SACK track at MSS granularity even under TSO.
    pub(crate) fn record_data_sent(
        &mut self,
        data: &[u8],
        mss: usize,
        fin: RecordFin,
        now_ns: u64,
    ) {
        let is_fin = fin == RecordFin::Yes;
        let mss = mss.max(512);
        if self.segments.is_empty() {
            self.last_recorded_xmit_ns = now_ns;
            self.xmit_monotonic = true;
        } else if now_ns < self.last_recorded_xmit_ns {
            self.xmit_monotonic = false;
        } else {
            self.last_recorded_xmit_ns = now_ns;
        }
        if self.payload.is_empty() {
            self.payload_base = self.snd_nxt;
        }
        let written = self.payload.write(data);
        debug_assert_eq!(written, data.len());

        if data.is_empty() && is_fin {
            let seq = self.snd_nxt;
            self.snd_nxt = self.snd_nxt.wrapping_add(1);
            self.segments.push_back(SentSegment {
                seq,
                len: 0,
                xmit_ns: now_ns,
                retransmitted: false,
                sacked: false,
                lost: false,
                is_syn: false,
                is_fin: true,
            });
            return;
        }

        for chunk in data.chunks(mss) {
            let chunk_len = chunk.len() as u32;
            let seq = self.snd_nxt;
            self.snd_nxt = self.snd_nxt.wrapping_add(chunk_len);
            //= references/rfc/rfc8985.txt#section-6.1
            //# Upon transmitting a new segment or retransmitting an old segment,
            //# record the time in Segment.xmit_ts and set Segment.lost to FALSE.
            //# Upon retransmitting a segment, set Segment.retransmitted to TRUE.
            self.segments.push_back(SentSegment {
                seq,
                len: chunk_len,
                xmit_ns: now_ns,
                retransmitted: false,
                sacked: false,
                lost: false,
                is_syn: false,
                is_fin: false,
            });
        }
        // Record trailing FIN as its own 0-byte scoreboard entry so payload-only RFC 2018 SACK
        // blocks still match the final payload chunk even when FIN was piggybacked on the wire.
        if is_fin {
            let seq = self.snd_nxt;
            self.snd_nxt = self.snd_nxt.wrapping_add(1);
            self.segments.push_back(SentSegment {
                seq,
                len: 0,
                xmit_ns: now_ns,
                retransmitted: false,
                sacked: false,
                lost: false,
                is_syn: false,
                is_fin: true,
            });
        }
    }

    /// Copy `len` bytes starting at `seq` from the unacknowledged payload buffer into `out`.
    pub(crate) fn copy_payload(&self, seq: SeqNum, len: u32, out: &mut Vec<u8>) {
        if len == 0 {
            return;
        }
        let offset = self.payload_base.distance_to(seq) as usize;
        let count = len as usize;
        let (s1, s2) = self.payload.as_slices();
        let total = s1.len() + s2.len();
        if offset >= total {
            return;
        }
        let available = count.min(total - offset);
        if offset < s1.len() {
            let n1 = (s1.len() - offset).min(available);
            out.extend_from_slice(&s1[offset..offset + n1]);
            let rem = available - n1;
            if rem > 0 {
                out.extend_from_slice(&s2[..rem]);
            }
        } else {
            let off2 = offset - s1.len();
            out.extend_from_slice(&s2[off2..off2 + available]);
        }
    }

    /// Process an incoming ACK number, optional SACK/D-SACK blocks, and optional RFC 7323 RTT.
    pub(crate) fn on_ack(&mut self, input: AckInput<'_>) -> AckOutcome {
        let AckInput {
            ack,
            sack_blocks,
            ts_rtt_ns,
            now_ns,
            is_pure_dupack,
        } = input;
        let mut outcome = AckOutcome::default();

        // 1. Check RFC 2883 D-SACK in the first SACK block (valid non-empty range: dr > dl).
        if let Some(&(first_l, first_r)) = sack_blocks.first() {
            let dl = SeqNum(first_l);
            let dr = SeqNum(first_r);
            //= references/rfc/rfc2883.txt#section-5
            //# An implementation MUST NOT compare the
            //# sequence space in the SACK block to the TCP state variable snd.una
            //# (which carries the total cumulative ACK), as this may result in the
            //# wrong conclusion if ACK packets are reordered.
            let is_dsack = dr.gt(dl)
                && (dl.lt(ack)
                    || sack_blocks
                        .get(1)
                        .is_some_and(|&(b2l, b2r)| dl.ge(SeqNum(b2l)) && dr.le(SeqNum(b2r))));
            if is_dsack {
                self.reordering_seen = true;
                // RFC 8985 §6.2 Step 4: bump reo_wnd_mult at most once per round-trip.
                if self.dsack_round_end.is_none() {
                    self.dsack_round_end = Some(self.snd_nxt);
                    self.reo_wnd_mult = (self.reo_wnd_mult + 1).min(4);
                    self.reo_wnd_persist = 16;
                }
                if let Some(tlp_seq) = self.tlp_probe_seq
                    && dl.le(tlp_seq)
                    && dr.gt(tlp_seq)
                {
                    // RFC 8985 §7.4.2: D-SACK proves the TLP probe was redundant; cancel TLP
                    // loss inference without setting `spurious_retransmit` (TLP did not cut cwnd).
                    self.tlp_high_rxt = None;
                    self.tlp_probe_seq = None;
                } else if let Some(rtx_seq) = self.prior_retransmit_seq
                    && dl.le(rtx_seq)
                    && dr.gt(rtx_seq)
                {
                    outcome.spurious_retransmit = true;
                    self.prior_retransmit_seq = None;
                    self.prior_retransmit_round_end = None;
                }
            }
        }

        // RFC 8985 §7.4.2 Case 2: against a non-SACK peer, a pure DupAck (RFC 5681 §2:
        // empty payload, no SYN/FIN, unchanged window) at `tlp_high_rxt` proves the TLP
        // probe was redundant and cancels tail-loss inference.
        if is_pure_dupack
            && ack == self.snd_una
            && sack_blocks.is_empty()
            && self.tlp_high_rxt == Some(ack)
        {
            self.tlp_high_rxt = None;
            self.tlp_probe_seq = None;
        }

        // 2. Process cumulative ACK advancing SND.UNA (RFC 7323 Appendix C: only compute
        //    timestamp RTTM when SND.UNA < SEG.ACK <= SND.NXT).
        //    Prefer exact nanosecond `now_ns - seg.xmit_ns` from un-retransmitted segments so
        //    sub-millisecond delay-based CC (Swift) observes true RTT rather than 1 ms TSopt
        //    quantization, falling back to `ts_rtt_ns` when all acked segments were retransmitted.
        let mut rtt_sample: Option<u64> = None;
        if ack.gt(self.snd_una) && ack.le(self.snd_nxt) {
            self.rto_backoff = 0;
            let prev_una = self.snd_una;
            self.snd_una = ack;
            let mut exact_rtt_sample: Option<u64> = None;

            if self.dsack_round_end.is_some_and(|end| ack.ge(end)) {
                self.dsack_round_end = None;
            }
            // Clear stale D-SACK undo eligibility once ACK advances strictly past the
            // retransmit-time `SND.NXT` (allowing D-SACK arriving at or immediately past
            // recovery exit per RFC 2883 §5.2/§5.4 while preventing arbitrarily old undos).
            if self
                .prior_retransmit_round_end
                .is_some_and(|end| ack.gt(end))
            {
                self.prior_retransmit_seq = None;
                self.prior_retransmit_round_end = None;
            }
            //= references/rfc/rfc8985.txt#section-7.4.2
            //# If the TLP
            //# sender does not receive such an indication, then it MUST assume that
            //# the original data segment, the TLP retransmission, or a corresponding
            //# ACK was lost for congestion control purposes.
            // RFC 8985 §7.4.2: infer TLP-repaired loss only once ACK strictly advances past
            // `tlp_high_rxt` without D-SACK (`ack == hi` could still be followed by a D-SACK).
            if self.tlp_high_rxt.is_some_and(|hi| ack.gt(hi)) {
                self.tlp_high_rxt = None;
                self.tlp_probe_seq = None;
                outcome.tlp_loss_repaired = true;
            }

            //= references/rfc/rfc2018.txt#section-8
            //# Since the data receiver may later discard data reported in a SACK
            //# option, the sender MUST NOT discard data before it is acknowledged by
            //# the Acknowledgment Number field in the TCP header.
            //= references/rfc/rfc6675.txt#section-4
            //# Note: SACK information is advisory and therefore SACKed data MUST
            //# NOT be removed from the TCP's retransmission buffer until the data
            //# is cumulatively acknowledged [RFC2018].
            while let Some(front) = self.segments.front() {
                let end = front.end_seq();
                if end.le(ack) {
                    if let Some(seg) = self.segments.pop_front() {
                        let span = seg.seq_span();
                        if seg.sacked {
                            self.sacked_bytes = self.sacked_bytes.saturating_sub(span);
                            self.sacked_count = self.sacked_count.saturating_sub(1);
                        } else if seg.lost {
                            self.lost_bytes = self.lost_bytes.saturating_sub(span);
                            self.lost_count = self.lost_count.saturating_sub(1);
                        }
                        if seg.retransmitted {
                            self.retransmitted_count = self.retransmitted_count.saturating_sub(1);
                        }
                        if seg.is_syn {
                            outcome.syn_acked = true;
                        }
                        if seg.is_fin {
                            outcome.fin_acked = true;
                        }
                        if !seg.sacked {
                            outcome.newly_acked_unsacked =
                                outcome.newly_acked_unsacked.saturating_add(seg.len);
                            // RFC 8985 §6.2 Step 3: never-retransmitted segment below RACK.fack
                            // newly delivered proves packet reordering.
                            if !seg.retransmitted && end.lt(self.rack_fack) {
                                self.reordering_seen = true;
                            }
                            self.update_rack_for_seg(&seg, now_ns);
                            //= references/rfc/rfc6298.txt#section-3
                            //# TCP MUST use Karn's algorithm [KP87] for taking RTT samples.  That
                            //# is, RTT samples MUST NOT be made using segments that were
                            //# retransmitted (and thus for which it is ambiguous whether the reply
                            //# was for the first instance of the packet or a later instance).
                            if !seg.retransmitted {
                                let sample = now_ns.saturating_sub(seg.xmit_ns);
                                if sample > 0 {
                                    exact_rtt_sample = Some(sample);
                                }
                            }
                        }
                    }
                } else if front.seq.lt(ack) {
                    // Partial ACK inside a segment.
                    let trim = front.seq.distance_to(ack);
                    if let Some(seg) = self.segments.front_mut() {
                        let old_span = seg.seq_span();
                        if seg.is_syn && trim >= 1 {
                            seg.is_syn = false;
                            outcome.syn_acked = true;
                            seg.seq = seg.seq.wrapping_add(1);
                            let rem = trim - 1;
                            seg.seq = seg.seq.wrapping_add(rem);
                            let acked_part = rem.min(seg.len);
                            seg.len = seg.len.saturating_sub(rem);
                            if !seg.sacked {
                                outcome.newly_acked_unsacked =
                                    outcome.newly_acked_unsacked.saturating_add(acked_part);
                            }
                        } else {
                            let acked_part = trim.min(seg.len);
                            seg.seq = seg.seq.wrapping_add(trim);
                            seg.len = seg.len.saturating_sub(trim);
                            if !seg.sacked {
                                outcome.newly_acked_unsacked =
                                    outcome.newly_acked_unsacked.saturating_add(acked_part);
                            }
                        }
                        let delta = old_span.saturating_sub(seg.seq_span());
                        if seg.sacked {
                            self.sacked_bytes = self.sacked_bytes.saturating_sub(delta);
                        } else if seg.lost {
                            self.lost_bytes = self.lost_bytes.saturating_sub(delta);
                        }
                    }
                    break;
                } else {
                    break;
                }
            }
            if self.segments.is_empty() {
                self.last_recorded_xmit_ns = 0;
                self.xmit_monotonic = true;
            }

            if ack.gt(self.rack_fack) {
                self.rack_fack = ack;
            }

            // Drop acknowledged payload bytes from the front of `self.payload`.
            if ack.gt(self.payload_base) {
                let drop_bytes = self
                    .payload_base
                    .distance_to(ack)
                    .min(self.payload.len() as u32);
                self.payload.advance(drop_bytes as usize);
                self.payload_base = self.payload_base.wrapping_add(drop_bytes);
                outcome.newly_acked_payload = drop_bytes;
            } else {
                let raw = prev_una.distance_to(ack);
                let ctrl = u32::from(outcome.syn_acked) + u32::from(outcome.fin_acked);
                outcome.newly_acked_payload = raw.saturating_sub(ctrl);
            }
            rtt_sample = exact_rtt_sample.or(ts_rtt_ns);
        }

        // 3. Apply SACK blocks to outstanding segments (RFC 2018 / RFC 6675 / RFC 8985)
        //    with zero temporary heap allocation.
        let mut new_fack = self.rack_fack;
        for &(raw_l, raw_r) in sack_blocks {
            let sl = SeqNum(raw_l);
            let sr = SeqNum(raw_r);
            if sr.le(self.snd_una) || sr.le(sl) || sr.gt(self.snd_nxt) {
                continue;
            }
            if sr.gt(new_fack) {
                new_fack = sr;
            }
            let prev_fack = self.rack_fack;
            let min_rtt = self.min_rtt_ns;
            let mut best_rack: Option<(u64, SeqNum, u64)> = None;
            let mut saw_reorder = false;
            for seg in &mut self.segments {
                if seg.len == 0 && !seg.is_fin {
                    continue;
                }
                let seg_end = seg.end_seq();
                if seg.seq.ge(sl) && seg_end.le(sr) && !seg.sacked {
                    let span = seg.seq_span();
                    if seg.lost {
                        seg.lost = false;
                        self.lost_bytes = self.lost_bytes.saturating_sub(span);
                        self.lost_count = self.lost_count.saturating_sub(1);
                    }
                    seg.sacked = true;
                    self.sacked_bytes = self.sacked_bytes.saturating_add(span);
                    self.sacked_count += 1;
                    outcome.newly_sacked_bytes = outcome.newly_sacked_bytes.saturating_add(seg.len);
                    //= references/rfc/rfc8985.txt#section-6.2
                    //# If a never-retransmitted segment
                    //# that's below RACK.fack is (selectively or cumulatively) acknowledged,
                    //# it has been delivered out of order.  The sender sets
                    //# RACK.reordering_seen to TRUE if such a segment is identified.
                    // RFC 8985 §6.2 Step 3: never-retransmitted segment strictly below existing
                    // RACK.fack arriving via SACK proves reordering (not pure packet loss).
                    if !seg.retransmitted && seg_end.lt(prev_fack) {
                        saw_reorder = true;
                    }
                    let seg_rtt = now_ns.saturating_sub(seg.xmit_ns);
                    let valid_rack =
                        !(seg.retransmitted && min_rtt < u64::MAX && seg_rtt < min_rtt);
                    if valid_rack {
                        let replace = match best_rack {
                            None => true,
                            Some((ts, end, _)) => {
                                seg.xmit_ns > ts || (seg.xmit_ns == ts && seg_end.gt(end))
                            }
                        };
                        if replace {
                            best_rack = Some((seg.xmit_ns, seg_end, seg_rtt.max(1)));
                        }
                    }
                    if !seg.retransmitted && rtt_sample.is_none() && seg_rtt > 0 {
                        rtt_sample = Some(seg_rtt);
                    }
                }
            }
            if saw_reorder {
                self.reordering_seen = true;
            }
            if let Some((xmit_ts, end_seq, rtt)) = best_rack
                && (xmit_ts > self.rack_xmit_ts
                    || (xmit_ts == self.rack_xmit_ts && end_seq.gt(self.rack_end_seq)))
            {
                self.rack_xmit_ts = xmit_ts;
                self.rack_end_seq = end_seq;
                self.rack_rtt_ns = rtt;
            }
        }
        self.rack_fack = new_fack;

        // 4. Update RFC 6298 RTT/RTO estimator.
        if let Some(rtt) = rtt_sample {
            self.update_rtt(rtt);
            outcome.rtt_sample_ns = Some(rtt);
        }

        // RFC 6298 §5.7: if a SYN RTO expired while RTO < 3 s, re-initialize RTO to 3 s when
        // the three-way handshake completes and data transmission begins.
        //= references/rfc/rfc6298.txt#section-5
        //# (5.7) If the timer expires awaiting the ACK of a SYN segment and the
        //#       TCP implementation is using an RTO less than 3 seconds, the RTO
        //#       MUST be re-initialized to 3 seconds when data transmission
        //#       begins (i.e., after the three-way handshake completes).
        if outcome.syn_acked && self.syn_rto_expired {
            self.syn_rto_expired = false;
            if self.rto_ns < SYN_FALLBACK_RTO_NS {
                self.rto_ns = SYN_FALLBACK_RTO_NS;
            }
        }

        // 5. Run RFC 8985 RACK loss detection.
        let (newly_lost, deadline) = self.detect_rack_losses(now_ns);
        outcome.newly_lost = newly_lost;
        outcome.rack_reorder_deadline_ns = deadline;

        outcome
    }

    /// Run RFC 8985 §6.2 RACK loss detection on ACK or when the reorder timer expires.
    pub(crate) fn detect_rack_losses(&mut self, now_ns: u64) -> (bool, Option<u64>) {
        if self.rack_xmit_ts == 0 || self.segments.is_empty() {
            return (false, None);
        }

        let reo_wnd = self.rack_reo_wnd_ns();
        let monotonic = self.retransmitted_count == 0 && self.xmit_monotonic;
        let mut newly_lost = false;
        let mut earliest_deadline: Option<u64> = None;

        for seg in &mut self.segments {
            // RFC 8985 §6.2 Step 5: ONLY mark segments sent strictly before RACK.xmit_ts
            // (or same timestamp with lower end_seq) so newly retransmitted segments are never
            // re-marked lost on subsequent SACKs in the same flight. When no segment has been
            // retransmitted and timestamps are monotonic, the queue is strictly ordered in
            // `(xmit_ns, end_seq)`, so we can stop as soon as we reach or pass RACK.
            let sent_before_rack = seg.xmit_ns < self.rack_xmit_ts
                || (seg.xmit_ns == self.rack_xmit_ts && seg.end_seq().lt(self.rack_end_seq));
            if !sent_before_rack {
                if monotonic {
                    break;
                }
                continue;
            }
            if seg.sacked || seg.lost {
                continue;
            }

            let elapsed_since_xmit = now_ns.saturating_sub(seg.xmit_ns);
            let required_wait = self.rack_rtt_ns.saturating_add(reo_wnd);
            let rack_elapsed = self.rack_xmit_ts.saturating_sub(seg.xmit_ns);

            //= references/rfc/rfc8985.txt#section-6.2
            //# the sender can declare a segment lost when:
            //#
            //# now >= Segment.xmit_ts + RACK.reo_wnd + RACK.rtt
            if rack_elapsed >= reo_wnd || elapsed_since_xmit >= required_wait {
                seg.lost = true;
                self.lost_bytes = self.lost_bytes.saturating_add(seg.seq_span());
                self.lost_count += 1;
                newly_lost = true;
            } else {
                let remaining = required_wait.saturating_sub(elapsed_since_xmit);
                let dl = now_ns.saturating_add(remaining.max(100_000));
                earliest_deadline = Some(match earliest_deadline {
                    Some(cur) => cur.min(dl),
                    None => dl,
                });
            }
        }

        (newly_lost, earliest_deadline)
    }

    /// Return the next segment marked `lost` and mark it as retransmitted at `now_ns`.
    pub(crate) fn pop_next_lost_retransmit(&mut self, now_ns: u64) -> Option<SentSegment> {
        if self.lost_count == 0 {
            return None;
        }
        for seg in &mut self.segments {
            if seg.lost && !seg.sacked {
                let span = seg.seq_span();
                seg.lost = false;
                self.lost_bytes = self.lost_bytes.saturating_sub(span);
                self.lost_count = self.lost_count.saturating_sub(1);
                if !seg.retransmitted {
                    seg.retransmitted = true;
                    self.retransmitted_count += 1;
                }
                seg.xmit_ns = now_ns;
                self.prior_retransmit_seq = Some(seg.seq);
                self.prior_retransmit_round_end = Some(self.snd_nxt);
                return Some(*seg);
            }
        }
        None
    }

    /// Return the highest-sequence un-SACKed segment for an RFC 8985 §7.3 Tail Loss Probe.
    ///
    /// Prefers an un-SACKed payload segment (`len > 0`) over a separate trailing 0-byte `FIN`
    /// entry so the receiver can emit RFC 2018 SACK blocks to drive RACK loss detection.
    pub(crate) fn select_tlp_retransmit(&mut self, now_ns: u64) -> Option<SentSegment> {
        //= references/rfc/rfc8985.txt#section-7.3
        //# Second, the sender has obtained an RTT measurement since the last
        //# loss probe transmission or the start of the connection, whichever
        //# was later.
        // RFC 8985 §7.3 Condition 2: require a fresh RTT sample since the prior TLP probe.
        if !self.rtt_sampled_since_tlp {
            return None;
        }
        let target_idx = self
            .segments
            .iter()
            .rposition(|seg| !seg.sacked && seg.len > 0)
            .or_else(|| self.segments.iter().rposition(|seg| !seg.sacked))?;
        let seg = &mut self.segments[target_idx];
        if seg.lost {
            let span = seg.seq_span();
            seg.lost = false;
            self.lost_bytes = self.lost_bytes.saturating_sub(span);
            self.lost_count = self.lost_count.saturating_sub(1);
        }
        if !seg.retransmitted {
            seg.retransmitted = true;
            self.retransmitted_count += 1;
        }
        seg.xmit_ns = now_ns;
        self.tlp_probe_seq = Some(seg.seq);
        self.tlp_high_rxt = Some(self.snd_nxt);
        self.rtt_sampled_since_tlp = false;
        Some(*seg)
    }

    /// Handle an RTO expiration: back off RTO (RFC 6298 §5.5), clear SACK bits (RFC 2018 §5.1),
    /// mark unacked segments lost, and pop ONLY the oldest segment as retransmitted (`1 SMSS`
    /// in flight per RFC 6298 §5.4 / RFC 6675 §5).
    pub(crate) fn on_rto(&mut self, now_ns: u64) -> Option<SentSegment> {
        if self.segments.front().is_some_and(|seg| seg.is_syn) {
            self.syn_rto_expired = true;
        }
        self.rto_backoff = self.rto_backoff.saturating_add(1);
        //= references/rfc/rfc6298.txt#section-5
        //# (5.5) The host MUST set RTO <- RTO * 2 ("back off the timer").  The
        //#       maximum value discussed in (2.5) above may be used to provide
        //#       an upper bound to this doubling operation.
        self.rto_ns = self.rto_ns.saturating_mul(2).min(MAX_RTO_NS);
        self.tlp_high_rxt = None;
        self.tlp_probe_seq = None;
        self.rtt_sampled_since_tlp = true;
        //= references/rfc/rfc2018.txt#section-5.1
        //# Because the data receiver
        //# is allowed to discard SACKed data, when a retransmit timeout occurs
        //# the data sender MUST ignore prior SACK information in determining
        //# which data to retransmit.
        for seg in &mut self.segments {
            seg.sacked = false;
            seg.lost = true;
        }
        self.recompute_counters();
        //= references/rfc/rfc2018.txt#section-5
        //# The data sender MUST retransmit the segment at the left
        //# edge of the window after a retransmit timeout, whether or not the
        //# SACKed bit is on for that segment.
        //= references/rfc/rfc6298.txt#section-5
        //# (5.4) Retransmit the earliest segment that has not been acknowledged
        //#       by the TCP receiver.
        self.pop_next_lost_retransmit(now_ns)
    }

    fn update_rack_for_seg(&mut self, seg: &SentSegment, now_ns: u64) {
        let seg_rtt = now_ns.saturating_sub(seg.xmit_ns);
        //= references/rfc/rfc8985.txt#section-6.2
        //# The segment was last retransmitted less than RACK.min_rtt ago.
        // RFC 8985 §6.2 Step 2: skip ambiguously retransmitted segments unless
        // seg_rtt >= min_rtt (or timestamps disambiguated it).
        if seg.retransmitted && self.min_rtt_ns < u64::MAX && seg_rtt < self.min_rtt_ns {
            return;
        }
        let seg_end = seg.end_seq();
        if seg.xmit_ns > self.rack_xmit_ts
            || (seg.xmit_ns == self.rack_xmit_ts && seg_end.gt(self.rack_end_seq))
        {
            self.rack_xmit_ts = seg.xmit_ns;
            self.rack_end_seq = seg_end;
            self.rack_rtt_ns = seg_rtt.max(1);
        }
    }

    fn rack_reo_wnd_ns(&self) -> u64 {
        let min_rtt = if self.min_rtt_ns < u64::MAX {
            self.min_rtt_ns
        } else {
            self.srtt_ns.unwrap_or(1_000_000)
        };
        let srtt = self.srtt_ns.unwrap_or(min_rtt);
        if !self.reordering_seen && self.sacked_count >= 3 {
            return 0;
        }
        //= references/rfc/rfc8985.txt#section-6.2
        //# When the reordering window is not set to 0, it starts with a
        //# conservative RACK.reo_wnd of RACK.min_RTT/4.
        let base = (min_rtt / 4).saturating_mul(u64::from(self.reo_wnd_mult));
        base.min(srtt)
    }

    fn update_rtt(&mut self, rtt_ns: u64) {
        let rtt = rtt_ns.max(10_000); // floor at 10 us to avoid zero-division artifacts
        self.min_rtt_ns = self.min_rtt_ns.min(rtt);
        self.rtt_sampled_since_tlp = true;
        match self.srtt_ns {
            None => {
                //= references/rfc/rfc6298.txt#section-2
                //# (2.2) When the first RTT measurement R is made, the host MUST set
                //#
                //#          SRTT <- R
                //#          RTTVAR <- R/2
                //#          RTO <- SRTT + max (G, K*RTTVAR)
                //#
                //#       where K = 4.
                self.srtt_ns = Some(rtt);
                self.rttvar_ns = rtt / 2;
            }
            Some(srtt) => {
                //= references/rfc/rfc6298.txt#section-2
                //# (2.3) When a subsequent RTT measurement R' is made, a host MUST set
                //#
                //#          RTTVAR <- (1 - beta) * RTTVAR + beta * |SRTT - R'|
                //#          SRTT <- (1 - alpha) * SRTT + alpha * R'
                let diff = srtt.abs_diff(rtt);
                self.rttvar_ns = ((u128::from(self.rttvar_ns) * 3 + u128::from(diff)) / 4) as u64;
                self.srtt_ns = Some(((u128::from(srtt) * 7 + u128::from(rtt)) / 8) as u64);
            }
        }
        let srtt = self.srtt_ns.unwrap_or(rtt);
        //= references/rfc/rfc6298.txt#section-4
        //# However, if the K*RTTVAR term in the RTO calculation equals zero, the
        //# variance term MUST be rounded to G seconds (i.e., use the equation
        //# given in step 2.3).
        let rto = srtt.saturating_add(self.rttvar_ns.saturating_mul(4).max(1_000_000));
        self.rto_ns = rto.clamp(self.min_rto_ns, MAX_RTO_NS);
    }

    fn recompute_counters(&mut self) {
        let mut sacked = 0u32;
        let mut sacked_count = 0usize;
        let mut lost = 0u32;
        let mut lost_count = 0usize;
        let mut retransmitted_count = 0usize;
        for seg in &self.segments {
            let span = seg.seq_span();
            if seg.sacked {
                sacked = sacked.saturating_add(span);
                sacked_count += 1;
            } else if seg.lost {
                lost = lost.saturating_add(span);
                lost_count += 1;
            }
            if seg.retransmitted {
                retransmitted_count += 1;
            }
        }
        self.sacked_bytes = sacked;
        self.sacked_count = sacked_count;
        self.lost_bytes = lost;
        self.lost_count = lost_count;
        self.retransmitted_count = retransmitted_count;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ack_in<'a>(
        ack: u32,
        sack_blocks: &'a [(u32, u32)],
        ts_rtt_ns: Option<u64>,
        now_ns: u64,
    ) -> AckInput<'a> {
        AckInput {
            ack: SeqNum(ack),
            sack_blocks,
            ts_rtt_ns,
            now_ns,
            is_pure_dupack: true,
        }
    }

    #[test]
    fn rack_detects_loss_after_reorder_window_and_supports_tlp() {
        let mut rtx = RetransmitQueue::new(SeqNum(1000), 50_000_000);
        //= references/rfc/rfc8985.txt#section-7.2
        //= type=test
        //# Second, when there is no SRTT estimate available, the PTO SHOULD be 1
        //# second.
        assert_eq!(rtx.tlp_pto_ns(), INITIAL_RTO_NS);
        rtx.record_syn(SeqNum(1000), 0);
        let syn_ack = rtx.on_ack(ack_in(1001, &[], Some(2_000_000), 2_000_000));
        assert!(syn_ack.syn_acked);
        assert_eq!(rtx.srtt_ns(), Some(2_000_000));
        //= references/rfc/rfc8985.txt#section-7.2
        //= type=test
        //# First, the default PTO interval is 2*SRTT.
        // Single-segment flight adds WC_DEL_ACK_NS and clamps to rto_ns (50 ms).
        assert_eq!(rtx.tlp_pto_ns(), rtx.rto_ns());

        // Send 3 MSS segments at t=10ms, 10.2ms, 12ms.
        rtx.record_data_sent(&vec![1u8; 1460], 1460, RecordFin::No, 10_000_000);
        rtx.record_data_sent(&vec![2u8; 1460], 1460, RecordFin::No, 10_200_000);
        rtx.record_data_sent(&vec![3u8; 1460], 1460, RecordFin::No, 12_000_000);
        assert_eq!(rtx.tlp_pto_ns(), MIN_TLP_PTO_NS);
        //= references/rfc/rfc6675.txt#section-4
        //= type=test
        //# This routine traverses the sequence space from HighACK to HighData
        //# and MUST set the "pipe" variable to an estimate of the number of
        //# octets that are currently in transit between the TCP sender and
        //# the TCP receiver.
        assert_eq!(rtx.pipe_bytes(), 3 * 1460);

        //= references/rfc/rfc8985.txt#section-6.2
        //= type=test
        //# When the reordering window is not set to 0, it starts with a
        //# conservative RACK.reo_wnd of RACK.min_RTT/4.
        // SACK segment 2 only (gap of 0.2ms < min_rtt/4 = 0.5ms): RACK waits,
        // and pure SACK hole MUST NOT falsely set reordering_seen!
        let o1 = rtx.on_ack(ack_in(1001, &[(2461, 3921)], None, 12_200_000));
        assert!(!o1.newly_lost);
        assert!(!rtx.reordering_seen());
        assert!(o1.rack_reorder_deadline_ns.is_some());
        assert_eq!(rtx.pipe_bytes(), 2 * 1460);
        //= references/rfc/rfc2018.txt#section-8
        //= type=test
        //# Since the data receiver may later discard data reported in a SACK
        //# option, the sender MUST NOT discard data before it is acknowledged by
        //# the Acknowledgment Number field in the TCP header.
        //= references/rfc/rfc6675.txt#section-4
        //= type=test
        //# Note: SACK information is advisory and therefore SACKed data MUST
        //# NOT be removed from the TCP's retransmission buffer until the data
        //# is cumulatively acknowledged [RFC2018].
        assert_eq!(rtx.segments.len(), 3);

        //= references/rfc/rfc8985.txt#section-6.2
        //= type=test
        //# the sender can declare a segment lost when:
        //#
        //# now >= Segment.xmit_ts + RACK.reo_wnd + RACK.rtt
        // SACK segment 3 (sent 2ms later > reo_wnd 0.5ms): segment 1 is now declared lost by RACK!
        let o2 = rtx.on_ack(ack_in(
            1001,
            &[(3921, 5381), (2461, 3921)],
            None,
            14_000_000,
        ));
        assert!(o2.newly_lost);
        assert!(!rtx.reordering_seen());
        assert_eq!(rtx.pipe_bytes(), 0);

        //= references/rfc/rfc8985.txt#section-6.1
        //= type=test
        //# Upon transmitting a new segment or retransmitting an old segment,
        //# record the time in Segment.xmit_ts and set Segment.lost to FALSE.
        //# Upon retransmitting a segment, set Segment.retransmitted to TRUE.
        // Retransmitting segment 1 puts ONLY 1460 bytes back into pipe (no double counting!).
        let lost = rtx.pop_next_lost_retransmit(14_000_000).unwrap();
        assert_eq!(lost.seq, SeqNum(1001));
        assert_eq!(lost.len, 1460);
        assert!(lost.retransmitted);
        assert!(!lost.lost);
        assert_eq!(lost.xmit_ns, 14_000_000);
        assert_eq!(rtx.pipe_bytes(), 1460);

        // Tail Loss Probe prefers payload segment over separate trailing 0-byte FIN entry.
        let mut rtx2 = RetransmitQueue::new(SeqNum(5000), 50_000_000);
        rtx2.record_syn(SeqNum(5000), 0);
        let _ = rtx2.on_ack(ack_in(5001, &[], Some(4_000_000), 4_000_000));
        rtx2.record_data_sent(&vec![9u8; 1000], 1460, RecordFin::Yes, 5_000_000);
        let probe = rtx2.select_tlp_retransmit(20_000_000).unwrap();
        assert_eq!(probe.seq, SeqNum(5001));
        assert_eq!(probe.len, 1000);
        assert!(!probe.is_fin);
        assert_eq!(rtx2.pipe_bytes(), 1001);
        //= references/rfc/rfc8985.txt#section-7.3
        //= type=test
        //# Second, the sender has obtained an RTT measurement since the last
        //# loss probe transmission or the start of the connection, whichever
        //# was later.
        assert!(rtx2.select_tlp_retransmit(25_000_000).is_none());
    }

    #[test]
    fn non_advancing_ack_does_not_poison_timestamp_rtt_and_rto_keeps_one_smss_in_pipe() {
        let mut rtx = RetransmitQueue::new(SeqNum(100), 50_000_000);
        rtx.record_syn(SeqNum(100), 0);
        let _ = rtx.on_ack(ack_in(101, &[], Some(2_000_000), 2_000_000));
        assert_eq!(rtx.srtt_ns(), Some(2_000_000));

        rtx.record_data_sent(&vec![0xaa; 3000], 1000, RecordFin::Yes, 5_000_000);
        // Non-advancing ACK (ack == snd_una == 101) with huge stale TS sample MUST NOT update SRTT.
        let _ = rtx.on_ack(ack_in(101, &[], Some(500_000_000), 6_000_000));
        assert_eq!(rtx.srtt_ns(), Some(2_000_000));

        // SACK segment 1 itself before RTO: RTO MUST clear SACK bits and still retransmit left edge!
        let _ = rtx.on_ack(ack_in(101, &[(101, 1101)], None, 7_000_000));
        //= references/rfc/rfc2018.txt#section-5
        //= type=test
        //# The data sender MUST retransmit the segment at the left
        //# edge of the window after a retransmit timeout, whether or not the
        //# SACKed bit is on for that segment.
        //= references/rfc/rfc2018.txt#section-5.1
        //= type=test
        //# Because the data receiver
        //# is allowed to discard SACKed data, when a retransmit timeout occurs
        //# the data sender MUST ignore prior SACK information in determining
        //# which data to retransmit.
        // RTO marks all 3 segments + trailing FIN lost and pops only segment #1 -> pipe == 1000 (1 SMSS,
        // NOT 1001 with lost FIN sequence span).
        let first = rtx.on_rto(60_000_000).unwrap();
        assert_eq!(first.seq, SeqNum(101));
        assert_eq!(first.len, 1000);
        assert_eq!(rtx.pipe_bytes(), 1000);
    }

    #[test]
    fn dsack_flags_spurious_retransmit_and_reordering_seen_only_on_true_reorder() {
        let mut rtx = RetransmitQueue::new(SeqNum(100), 50_000_000);
        rtx.record_syn(SeqNum(100), 0);
        let _ = rtx.on_ack(ack_in(101, &[], Some(2_000_000), 2_000_000));
        rtx.record_data_sent(&vec![0xaa; 1000], 1460, RecordFin::No, 5_000_000);
        let _ = rtx.on_rto(60_000_000);
        // First cumulative ACK reaches recover (1101) without D-SACK, then duplicate arrives with D-SACK:
        // undo eligibility must survive until ACK advances strictly past recover.
        let o_cum = rtx.on_ack(ack_in(1101, &[], None, 61_000_000));
        assert!(!o_cum.spurious_retransmit);
        let out = rtx.on_ack(ack_in(1101, &[(101, 1101)], None, 62_000_000));
        assert!(out.spurious_retransmit);
        assert!(rtx.reordering_seen());

        //= references/rfc/rfc2883.txt#section-5
        //= type=test
        //# An implementation MUST NOT compare the
        //# sequence space in the SACK block to the TCP state variable snd.una
        //# (which carries the total cumulative ACK), as this may result in the
        //# wrong conclusion if ACK packets are reordered.
        // Reordered ACK with ack (101) < snd_una (1101) and SACK (101..1101) >= ack MUST NOT
        // be misclassified as a D-SACK!
        let mut rtx_reord = RetransmitQueue::new(SeqNum(100), 50_000_000);
        rtx_reord.record_syn(SeqNum(100), 0);
        let _ = rtx_reord.on_ack(ack_in(101, &[], Some(2_000_000), 2_000_000));
        rtx_reord.record_data_sent(&vec![0xaa; 2000], 1000, RecordFin::No, 5_000_000);
        let _ = rtx_reord.on_ack(ack_in(1101, &[], None, 6_000_000));
        let o_stale = rtx_reord.on_ack(ack_in(101, &[(101, 1101)], None, 6_500_000));
        assert!(!o_stale.spurious_retransmit);
        assert!(!rtx_reord.reordering_seen());

        // True reordering without loss: seg 2 SACKed first, then never-retransmitted seg 1 ACKed.
        let mut rtx2 = RetransmitQueue::new(SeqNum(100), 50_000_000);
        rtx2.record_syn(SeqNum(100), 0);
        let _ = rtx2.on_ack(ack_in(101, &[], Some(2_000_000), 2_000_000));
        rtx2.record_data_sent(&vec![1; 1000], 1000, RecordFin::No, 5_000_000);
        rtx2.record_data_sent(&vec![2; 1000], 1000, RecordFin::No, 5_100_000);
        let _ = rtx2.on_ack(ack_in(101, &[(1101, 2101)], None, 7_000_000));
        assert!(!rtx2.reordering_seen());
        //= references/rfc/rfc8985.txt#section-6.2
        //= type=test
        //# If a never-retransmitted segment
        //# that's below RACK.fack is (selectively or cumulatively) acknowledged,
        //# it has been delivered out of order.  The sender sets
        //# RACK.reordering_seen to TRUE if such a segment is identified.
        // Seg 1 arrives out-of-order and cumulatively ACKs both segments -> reordering_seen = true!
        let _ = rtx2.on_ack(ack_in(2101, &[], None, 7_200_000));
        assert!(rtx2.reordering_seen());
    }

    #[test]
    fn rack_does_not_remark_retransmitted_segment_lost_on_subsequent_sacks() {
        let mut rtx = RetransmitQueue::new(SeqNum(1000), 50_000_000);
        rtx.record_syn(SeqNum(1000), 0);
        let _ = rtx.on_ack(ack_in(1001, &[], Some(2_000_000), 2_000_000));

        for i in 0..5u64 {
            rtx.record_data_sent(
                &vec![1u8; 1000],
                1000,
                RecordFin::No,
                10_000_000 + i * 100_000,
            );
        }
        // SACK segments 2, 3, 4 -> segment 1 is marked lost.
        let o1 = rtx.on_ack(ack_in(1001, &[(2001, 5001)], None, 13_000_000));
        assert!(o1.newly_lost);
        let retrans = rtx.pop_next_lost_retransmit(13_000_000).unwrap();
        assert_eq!(retrans.seq, SeqNum(1001));
        assert!(rtx.peek_next_lost_retransmit().is_none());

        // SACK segment 5 (originally sent at 10.4ms < 13ms retransmit time): must NOT re-mark seg 1 lost!
        let o2 = rtx.on_ack(ack_in(1001, &[(2001, 6001)], None, 13_200_000));
        assert!(!o2.newly_lost);
        assert!(rtx.peek_next_lost_retransmit().is_none());

        //= references/rfc/rfc8985.txt#section-6.2
        //= type=test
        //# The segment was last retransmitted less than RACK.min_rtt ago.
        // Retransmitted segment 1 SACKed less than min_rtt (2ms) after retransmit MUST NOT
        // overwrite rack_rtt_ns with the spuriously tiny 0.3ms RTT.
        let prev_rack_rtt = rtx.rack_rtt_ns;
        let _ = rtx.on_ack(ack_in(1001, &[(1001, 2001)], None, 13_300_000));
        assert_eq!(rtx.rack_rtt_ns, prev_rack_rtt);
    }

    #[test]
    fn tlp_dsack_and_non_sack_dupack_cancel_loss_without_spurious_cc_undo() {
        // Case A: D-SACK cancels TLP loss inference without setting spurious_retransmit.
        let mut rtx = RetransmitQueue::new(SeqNum(100), 50_000_000);
        rtx.record_syn(SeqNum(100), 0);
        let _ = rtx.on_ack(ack_in(101, &[], Some(2_000_000), 2_000_000));
        rtx.record_data_sent(&vec![7u8; 1000], 1000, RecordFin::No, 5_000_000);
        let _ = rtx.select_tlp_retransmit(20_000_000).unwrap();
        let o_dsack = rtx.on_ack(ack_in(1101, &[(101, 1101)], None, 22_000_000));
        assert!(!o_dsack.spurious_retransmit);
        assert!(!o_dsack.tlp_loss_repaired);
        assert!(!rtx.has_active_tlp());

        // Case B (RFC 8985 §7.4.2 Case 2): bidirectional peer data packet (is_pure_dupack = false)
        // at tlp_high_rxt MUST NOT clear tlp_high_rxt, whereas a pure DupAck MUST clear it.
        let mut rtx2 = RetransmitQueue::new(SeqNum(100), 50_000_000);
        rtx2.record_syn(SeqNum(100), 0);
        let _ = rtx2.on_ack(ack_in(101, &[], Some(2_000_000), 2_000_000));
        rtx2.record_data_sent(&vec![7u8; 1000], 1000, RecordFin::No, 5_000_000);
        let _ = rtx2.select_tlp_retransmit(20_000_000).unwrap();
        let o_eq = rtx2.on_ack(ack_in(1101, &[], Some(2_000_000), 21_000_000));
        assert!(!o_eq.tlp_loss_repaired);
        assert!(rtx2.has_active_tlp());

        // Peer sends response data carrying ACK == 1101 (not a pure DupAck): keep tlp_high_rxt!
        let _ = rtx2.on_ack(AckInput {
            ack: SeqNum(1101),
            sack_blocks: &[],
            ts_rtt_ns: None,
            now_ns: 21_500_000,
            is_pure_dupack: false,
        });
        assert!(rtx2.has_active_tlp());

        // Pure non-SACK DupAck at 1101 clears tlp_high_rxt.
        let o_dup = rtx2.on_ack(ack_in(1101, &[], None, 22_000_000));
        assert!(!o_dup.tlp_loss_repaired);
        assert!(!rtx2.has_active_tlp());

        // Next flight advances past 1101 -> MUST NOT fire false tlp_loss_repaired.
        rtx2.record_data_sent(&vec![8u8; 1000], 1000, RecordFin::No, 23_000_000);
        let o_next = rtx2.on_ack(ack_in(2101, &[], Some(2_000_000), 25_000_000));
        assert!(!o_next.tlp_loss_repaired);

        //= references/rfc/rfc8985.txt#section-7.4.2
        //= type=test
        //# If the TLP
        //# sender does not receive such an indication, then it MUST assume that
        //# the original data segment, the TLP retransmission, or a corresponding
        //# ACK was lost for congestion control purposes.
        let mut rtx3 = RetransmitQueue::new(SeqNum(100), 50_000_000);
        rtx3.record_syn(SeqNum(100), 0);
        let _ = rtx3.on_ack(ack_in(101, &[], Some(2_000_000), 2_000_000));
        rtx3.record_data_sent(&vec![9u8; 1000], 1000, RecordFin::No, 5_000_000);
        let _ = rtx3.select_tlp_retransmit(20_000_000).unwrap();
        rtx3.record_data_sent(&vec![10u8; 1000], 1000, RecordFin::No, 21_000_000);
        let o_repaired = rtx3.on_ack(ack_in(2101, &[], Some(2_000_000), 23_000_000));
        assert!(o_repaired.tlp_loss_repaired);
    }

    fn assert_counters_match(rtx: &mut RetransmitQueue) {
        let before = (
            rtx.sacked_bytes,
            rtx.sacked_count,
            rtx.lost_bytes,
            rtx.lost_count,
            rtx.retransmitted_count,
        );
        rtx.recompute_counters();
        let after = (
            rtx.sacked_bytes,
            rtx.sacked_count,
            rtx.lost_bytes,
            rtx.lost_count,
            rtx.retransmitted_count,
        );
        assert_eq!(before, after, "incremental rtx counters diverged");
    }

    #[test]
    fn incremental_counters_match_recompute_across_sack_partial_ack_rack_tlp_and_rto() {
        let mut rtx = RetransmitQueue::new(SeqNum(1000), 50_000_000);
        rtx.record_syn(SeqNum(1000), 0);
        assert_counters_match(&mut rtx);
        let _ = rtx.on_ack(ack_in(1001, &[], Some(2_000_000), 2_000_000));
        assert_counters_match(&mut rtx);

        // Record a 32 KiB TSO burst sliced at 1448 B.
        rtx.record_data_sent(&vec![0x5a; 32 * 1024], 1448, RecordFin::No, 10_000_000);
        assert_counters_match(&mut rtx);

        // Partial ACK inside first MSS slice.
        let _ = rtx.on_ack(ack_in(1501, &[], None, 10_500_000));
        assert_counters_match(&mut rtx);

        // SACK blocks 3..6 -> triggers RACK loss on front partial + block 2.
        let _ = rtx.on_ack(ack_in(
            1501,
            &[(1001 + 2 * 1448, 1001 + 6 * 1448)],
            None,
            13_000_000,
        ));
        assert_counters_match(&mut rtx);

        // Partial ACK trimming a lost front segment.
        let _ = rtx.on_ack(ack_in(1701, &[], None, 13_100_000));
        assert_counters_match(&mut rtx);

        // Pop one lost retransmit.
        assert!(rtx.pop_next_lost_retransmit(13_200_000).is_some());
        assert_counters_match(&mut rtx);

        // SACK a previously lost segment.
        let _ = rtx.on_ack(ack_in(
            1701,
            &[(1001 + 1448, 1001 + 2 * 1448)],
            None,
            13_300_000,
        ));
        assert_counters_match(&mut rtx);

        // TLP retransmit + RTO + PMTU split + full drain.
        let _ = rtx.select_tlp_retransmit(20_000_000);
        assert_counters_match(&mut rtx);
        let _ = rtx.on_rto(80_000_000);
        assert_counters_match(&mut rtx);
        rtx.split_segments_for_mss(536);
        assert_counters_match(&mut rtx);
        let end = rtx.snd_nxt;
        let _ = rtx.on_ack(ack_in(end.0, &[], Some(2_000_000), 82_000_000));
        assert_counters_match(&mut rtx);
        assert_eq!(rtx.pipe_bytes(), 0);
        assert!(rtx.xmit_monotonic);
    }

    //= references/rfc/rfc6298.txt#section-2
    //= type=test
    //# (2.1) Until a round-trip time (RTT) measurement has been made for a
    //#       segment sent between the sender and receiver, the sender SHOULD
    //#       set RTO <- 1 second, though the "backing off" on repeated
    //#       retransmission discussed in (5.5) still applies.
    //
    //= references/rfc/rfc6298.txt#section-2
    //= type=test
    //# (2.2) When the first RTT measurement R is made, the host MUST set
    //#
    //#          SRTT <- R
    //#          RTTVAR <- R/2
    //#          RTO <- SRTT + max (G, K*RTTVAR)
    //#
    //#       where K = 4.
    //
    //= references/rfc/rfc6298.txt#section-2
    //= type=test
    //# (2.3) When a subsequent RTT measurement R' is made, a host MUST set
    //#
    //#          RTTVAR <- (1 - beta) * RTTVAR + beta * |SRTT - R'|
    //#          SRTT <- (1 - alpha) * SRTT + alpha * R'
    //
    //= references/rfc/rfc6298.txt#section-2
    //= type=test
    //# (2.5) A maximum value MAY be placed on RTO provided it is at least 60
    //#       seconds.
    //
    //= references/rfc/rfc6298.txt#section-3
    //= type=test
    //# TCP MUST use Karn's algorithm [KP87] for taking RTT samples.  That
    //# is, RTT samples MUST NOT be made using segments that were
    //# retransmitted (and thus for which it is ambiguous whether the reply
    //# was for the first instance of the packet or a later instance).
    //
    //= references/rfc/rfc6298.txt#section-4
    //= type=test
    //# However, if the K*RTTVAR term in the RTO calculation equals zero, the
    //# variance term MUST be rounded to G seconds (i.e., use the equation
    //# given in step 2.3).
    //
    //= references/rfc/rfc6298.txt#section-5
    //= type=test
    //# (5.4) Retransmit the earliest segment that has not been acknowledged
    //#       by the TCP receiver.
    //
    //= references/rfc/rfc6298.txt#section-5
    //= type=test
    //# (5.5) The host MUST set RTO <- RTO * 2 ("back off the timer").  The
    //#       maximum value discussed in (2.5) above may be used to provide
    //#       an upper bound to this doubling operation.
    //
    //= references/rfc/rfc6298.txt#section-5
    //= type=test
    //# (5.7) If the timer expires awaiting the ACK of a SYN segment and the
    //#       TCP implementation is using an RTO less than 3 seconds, the RTO
    //#       MUST be re-initialized to 3 seconds when data transmission
    //#       begins (i.e., after the three-way handshake completes).
    #[test]
    fn rfc6298_rto_estimator_backoff_karn_and_syn_fallback() {
        // Initial RTO is 1 second (2.1).
        let mut rtx = RetransmitQueue::new(SeqNum(10), 1_000_000);
        assert_eq!(rtx.rto_ns(), 1_000_000_000);

        // First RTT sample R = 100 ms -> SRTT = 100 ms, RTTVAR = 50 ms, RTO = 300 ms (2.2).
        rtx.record_syn(SeqNum(10), 0);
        let _ = rtx.on_ack(ack_in(11, &[], None, 100_000_000));
        assert_eq!(rtx.srtt_ns(), Some(100_000_000));
        assert_eq!(rtx.rto_ns(), 300_000_000);

        // Subsequent sample R' = 100 ms -> RTTVAR = 37.5 ms, SRTT = 100 ms, RTO = 250 ms (2.3).
        rtx.record_data_sent(&[1u8; 600], 600, RecordFin::No, 200_000_000);
        let _ = rtx.on_ack(ack_in(611, &[], None, 300_000_000));
        assert_eq!(rtx.srtt_ns(), Some(100_000_000));
        assert_eq!(rtx.rto_ns(), 250_000_000);

        // When RTTVAR decays to 0 (constant RTT), floor G = 1 ms applies (4).
        let mut flat = RetransmitQueue::new(SeqNum(0), 1_000_000);
        flat.srtt_ns = Some(50_000_000);
        flat.rttvar_ns = 0;
        flat.update_rtt(50_000_000);
        assert_eq!(flat.rto_ns(), 51_000_000);

        // Karn's algorithm: retransmitted segment without TSopt does not update SRTT (3).
        rtx.record_data_sent(&[2u8; 600], 600, RecordFin::No, 400_000_000);
        let seg = rtx.on_rto(700_000_000).unwrap();
        assert_eq!(seg.seq, SeqNum(611));
        assert_eq!(rtx.rto_ns(), 500_000_000);
        let _ = rtx.on_ack(ack_in(1211, &[], None, 900_000_000));
        assert_eq!(rtx.srtt_ns(), Some(100_000_000));

        // Exponential backoff caps at 60 s (2.5 & 5.5).
        rtx.record_data_sent(&[3u8; 600], 600, RecordFin::No, 1_000_000_000);
        for _ in 0..10 {
            let _ = rtx.on_rto(2_000_000_000);
        }
        assert_eq!(rtx.rto_ns(), MAX_RTO_NS);

        // RFC 6298 §5.7: SYN RTO timeout with RTO < 3 s re-initializes RTO to 3 s on handshake
        // completion, even if a fast TSopt RTT sample arrives on the SYN-ACK.
        let mut syn_rtx = RetransmitQueue::new(SeqNum(100), 50_000_000);
        syn_rtx.record_syn(SeqNum(100), 0);
        let _ = syn_rtx.on_rto(1_000_000_000);
        assert_eq!(syn_rtx.rto_ns(), 2_000_000_000);
        let ack = syn_rtx.on_ack(ack_in(101, &[], Some(5_000_000), 1_005_000_000));
        assert!(ack.syn_acked);
        assert_eq!(syn_rtx.rto_ns(), 3_000_000_000);

        // Once data transmission begins and a fresh non-SYN ACK arrives, normal RTTM resumes.
        syn_rtx.record_data_sent(&[4u8; 600], 600, RecordFin::No, 1_010_000_000);
        let _ = syn_rtx.on_ack(ack_in(701, &[], None, 1_015_000_000));
        assert!(syn_rtx.rto_ns() < 3_000_000_000);

        // Double SYN RTO (1 s -> 2 s -> 4 s >= 3 s) stays at 4 s without clamping down.
        let mut syn_rtx2 = RetransmitQueue::new(SeqNum(200), 50_000_000);
        syn_rtx2.record_syn(SeqNum(200), 0);
        let _ = syn_rtx2.on_rto(1_000_000_000);
        let _ = syn_rtx2.on_rto(3_000_000_000);
        assert_eq!(syn_rtx2.rto_ns(), 4_000_000_000);
        let ack2 = syn_rtx2.on_ack(ack_in(201, &[], None, 3_010_000_000));
        assert!(ack2.syn_acked);
        assert_eq!(syn_rtx2.rto_ns(), 4_000_000_000);
    }
}
