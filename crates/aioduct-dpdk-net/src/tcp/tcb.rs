use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;

use crate::device::OffloadCaps;
use crate::tcp::cc::{CongestionControl, EcnAckFeedback};
use crate::tcp::reass::ReassemblyQueue;
use crate::tcp::rtx::{AckInput, RecordFin, RetransmitQueue, SentSegment};
use crate::tcp::seq::{SeqNum, now_ns_to_ts_ms, ts_lt};
use crate::tcp::socket::{
    KeepaliveParams, ListenerShared, RxWindowState, TcpConnStats, TcpSocketShared, TxPullOutcome,
};
use crate::tcp::table::{EcnMode, TcpConfig, TcpTuple};
use crate::tcp::timer::{ConnTimers, TimerKind};
use crate::wire::{
    EcnCodepoint, IPV4_MIN_HDR_LEN, TCP_ACK, TCP_CWR, TCP_ECE, TCP_FIN, TCP_MAX_HDR_LEN,
    TCP_MIN_HDR_LEN, TCP_PSH, TCP_RST, TCP_SYN, TcpOptions, TcpSegment,
};

/// Maximum Persist zero-window probe interval (60 seconds).
const MAX_PERSIST_NS: u64 = 60_000_000_000;
/// Initial Persist zero-window probe interval (100 ms).
const INITIAL_PERSIST_NS: u64 = 100_000_000;
/// Maximum TSO payload that fits inside an IPv4 `u16` total-length field with max TCP options.
pub(crate) const MAX_SAFE_TSO_PAYLOAD: usize = 65_535 - IPV4_MIN_HDR_LEN - TCP_MAX_HDR_LEN;

/// Policy controlling whether SACK/D-SACK blocks may be included in an outbound segment's options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SackPolicy {
    Include,
    Omit,
}

/// Whether emitting an ACK-bearing segment satisfies pending delayed/immediate ACK state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AckClear {
    Clear,
    Keep,
}

#[derive(Clone, Copy, Debug)]
struct AckSegMeta {
    seq: SeqNum,
    flags: u8,
    ecn: Option<EcnCodepoint>,
    sack: SackPolicy,
    tso_segsz: u16,
    ack_clear: AckClear,
}

/// Active loss or ECN congestion-reduction episode state (RFC 6675 §5 / RFC 3168 §6.1.2 / RFC 9438 §4.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecoveryState {
    None,
    /// Fast recovery entered via RACK/SACK/TLP loss: `cwnd` stays frozen until `SEG.ACK >= recover`.
    Fast(SeqNum),
    /// ECN congestion window reduction window (CWR): further ECN reductions are suppressed
    /// until `SEG.ACK > recover` and ECE-bearing ACKs do not grow `cwnd` (RFC 3168 §6.1.2),
    /// while non-ECE ACKs resume normal growth (RFC 8257 §3.4) and TSO/TLP remain enabled.
    Ecn(SeqNum),
    /// RTO recovery: `recover` prevents re-entering fast recovery while `cwnd` slow-starts up to `ssthresh`.
    Rto(SeqNum),
}

impl RecoveryState {
    fn is_loss_recovery(self) -> bool {
        matches!(self, Self::Fast(_) | Self::Rto(_))
    }

    fn suppresses_cwnd_growth(self, has_ece: bool) -> bool {
        match self {
            Self::Fast(_) => true,
            Self::Ecn(_) => has_ece,
            Self::None | Self::Rto(_) => false,
        }
    }

    fn end_seq(self) -> Option<SeqNum> {
        match self {
            Self::None => None,
            Self::Fast(seq) | Self::Ecn(seq) | Self::Rto(seq) => Some(seq),
        }
    }
}

/// RFC 9293 §3.3.2 TCP connection states.
//= references/rfc/rfc9293.txt#section-3.3.2
//# The states are: LISTEN, SYN-SENT, SYN-RECEIVED,
//# ESTABLISHED, FIN-WAIT-1, FIN-WAIT-2, CLOSE-WAIT, CLOSING, LAST-ACK,
//# TIME-WAIT, and the fictional state CLOSED.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TcpState {
    /// No connection state exists.
    Closed,
    /// Passive open waiting for incoming SYN.
    Listen,
    /// Active open waiting for matching SYN-ACK.
    SynSent,
    /// Passive open waiting for final handshake ACK.
    SynReceived,
    /// Open bidirectional data transfer state.
    Established,
    /// Local write half closed (`SHUT_WR`); waiting for FIN ACK or peer FIN.
    FinWait1,
    /// Local FIN acknowledged; waiting for peer FIN while continuing to receive data.
    FinWait2,
    /// Peer sent FIN; waiting for local application to finish writing and close.
    CloseWait,
    /// Simultaneous close; waiting for peer ACK of our FIN.
    Closing,
    /// Peer FIN received and local FIN sent; waiting for final ACK.
    LastAck,
    /// Waiting 2MSL before port tuple reuse.
    TimeWait,
}

/// Maximum recycled TCP TX payload buffers kept per worker.
const MAX_TCP_PAYLOAD_POOL: usize = 64;

/// Return a cleared TCP TX payload buffer to the worker pool if capacity allows.
pub(crate) fn recycle_tcp_payload_buf(pool: &mut Vec<Vec<u8>>, mut buf: Vec<u8>) {
    if buf.capacity() > 0 && pool.len() < MAX_TCP_PAYLOAD_POOL {
        buf.clear();
        pool.push(buf);
    }
}

/// Initial quick-ACK segment budget matching Linux `ICSK_ACK_QUICK` so peer slow-start
/// grows `cwnd` promptly per RFC 5681 §4.2 before burst-coalesced ACKing takes over.
const INITIAL_QUICKACK_SEGS: u8 = 16;

/// Per-burst in-order RX staging buffer owned by [`crate::tcp::TcpTable`].
///
/// Coalesces consecutive in-order payload segments for one active connection across a single
/// `rx_burst` before committing them to `TcpSocketShared::rx` under a single mutex acquisition
/// and emitting one cumulative ACK for the burst.
pub(crate) struct RxBatchStage {
    buf: Vec<u8>,
    cached_free_wnd: Option<usize>,
}

impl RxBatchStage {
    pub(crate) fn new() -> Self {
        Self {
            buf: Vec::with_capacity(128 * 1024),
            cached_free_wnd: None,
        }
    }

    pub(crate) const fn empty() -> Self {
        Self {
            buf: Vec::new(),
            cached_free_wnd: None,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub(crate) fn clear(&mut self) {
        self.buf.clear();
        self.cached_free_wnd = None;
    }

    pub(crate) fn flush_data(&mut self, shared: &TcpSocketShared) {
        if !self.buf.is_empty() {
            let written = shared.deliver_staged_in_order(&self.buf);
            debug_assert_eq!(written, self.buf.len());
            self.buf.clear();
        }
        self.cached_free_wnd = None;
    }
}

/// Outbound TCP segment emitted by [`Tcb`] for L2/L3 framing by [`crate::NetStack`].
#[derive(Clone, Debug)]
pub(crate) struct OutboundTcpSegment {
    pub(crate) dst_ip: Ipv4Addr,
    pub(crate) src_port: u16,
    pub(crate) dst_port: u16,
    pub(crate) seq: u32,
    pub(crate) ack: u32,
    pub(crate) flags: u8,
    pub(crate) window: u16,
    pub(crate) ecn: Option<EcnCodepoint>,
    pub(crate) options: TcpOptions,
    pub(crate) payload: Vec<u8>,
    pub(crate) tso_segsz: u16,
}

/// Initialization identity bundled for constructing an active or passive [`Tcb`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct TcbStart {
    pub(crate) tuple: TcpTuple,
    pub(crate) iss: SeqNum,
    pub(crate) local_mtu: u16,
}

/// Pure safe Rust RFC 9293 / 7323 / 2018 / 2883 / 3168 / 8257 / 8985 / 9438 TCP Control Block.
pub(crate) struct Tcb {
    pub(crate) tuple: TcpTuple,
    pub(crate) state: TcpState,
    pub(crate) shared: Arc<TcpSocketShared>,
    pub(crate) listener: Option<Arc<ListenerShared>>,
    pub(crate) timers: ConnTimers,
    /// Deadline currently registered in the worker's timing wheel, if any.
    pub(crate) wheel_deadline_ns: Option<u64>,
    /// True when `connect_tcp` was invoked outside `poll_once` and the initial SYN RTO
    /// should be armed with the live monotonic clock on the next `poll_timers_and_tx`.
    pub(crate) syn_timer_needs_arm: bool,

    rx_buffer_bytes: usize,
    delayed_ack_ns: u64,
    fin_wait_2_ns: u64,
    max_syn_retries: u32,
    max_rto_retries: u32,
    max_tso_payload: usize,

    /// Negotiated RFC 6691 MSS (excluding IPv4 + fixed TCP header, before TCP options).
    pub(crate) eff_mss: u16,
    local_mss: u16,
    rcv_wscale: u8,
    snd_wscale: u8,
    wscale_enabled: bool,
    sack_enabled: bool,
    ts_enabled: bool,
    ts_recent: u32,
    last_ack_sent: SeqNum,

    /// Next expected receive sequence number (`RCV.NXT`).
    pub(crate) rcv_nxt: SeqNum,
    /// Sequence number of an out-of-order FIN waiting for missing bytes before `rcv_nxt`.
    pending_fin_seq: Option<SeqNum>,

    /// Peer's advertised send window in unscaled bytes (`SND.WND`).
    snd_wnd: u32,
    /// Maximum send window ever advertised by peer (RFC 9293 §3.8.6.2.1 sender SWS avoidance).
    max_snd_wnd: u32,
    snd_wl1: SeqNum,
    snd_wl2: SeqNum,

    /// True once our FIN has been queued into `rtx` (`FinWait1` / `LastAck`).
    fin_queued: bool,
    /// True when an immediate pure ACK should be transmitted on the next TX pass.
    ack_now: bool,
    /// True once the SWS override timer expires so a sub-MSS segment may be transmitted.
    sws_override: bool,
    /// Count of in-order full segments received since last ACK (RFC 9293 §3.8.6.3).
    in_order_unacked_segs: u8,
    /// Remaining initial slow-start segments using 2-segment quick-ACK cadence (RFC 5681 §4.2).
    quickack_remaining: u8,
    /// Active loss/ECN recovery state (`recover` per RFC 6675 / RFC 3168 / RFC 8985 / RFC 9438).
    recovery: RecoveryState,

    // RFC 3168 / RFC 8257 ECN state.
    ecn_mode: EcnMode,
    ecn_enabled: bool,
    /// RFC 3168 ECE latch or RFC 8257 §3.2 `DCTCP.CE` receive state.
    ecn_ce_echo: bool,
    /// RFC 3168 §6.1.2: set `CWR` on the next newly transmitted data segment.
    cwr_pending: bool,
    /// RFC 8257 §3.3 `DCTCP.WindowEnd` sequence boundary for EWMA `alpha` updates.
    ecn_window_end: Option<SeqNum>,
    /// RFC 3168 §6.1.2 / RFC 9438 §4.6 exponential backoff exponent for persistent ECE at 1 SMSS.
    ecn_backoff_shift: u8,

    /// Earliest monotonic timestamp at which the next paced data segment may leave the wire.
    pacing_next_tx_ns: u64,

    /// Retransmission queue + RTT/RTO + RACK-TLP tracker.
    pub(crate) rtx: RetransmitQueue,
    /// Out-of-order receive reassembly queue + SACK/D-SACK generator.
    reass: ReassemblyQueue,
    /// Pluggable congestion controller (RFC 9438 CUBIC default).
    cc: Box<dyn CongestionControl>,

    // Persist & Keepalive state.
    persist_backoff_ns: u64,
    keepalive: Option<KeepaliveParams>,
    keepalive_probes_sent: u32,
    last_rx_ns: u64,
}

fn compute_rcv_wscale(rx_cap: usize) -> u8 {
    let mut shift = 0u8;
    while shift < 14 && (rx_cap >> shift) > usize::from(u16::MAX) {
        shift += 1;
    }
    shift
}

impl Tcb {
    /// Construct an active-open TCB in `SynSent` and emit the initial `SYN` segment.
    ///
    /// When `defer_syn_timer` is `true` (dialed outside `poll_once`), the initial SYN RTO timer
    /// is armed with the live monotonic timestamp on the next `poll_timers_and_tx` tick instead
    /// of risking a stale idle `now_ns`.
    pub(crate) fn new_active(
        start: TcbStart,
        config: &TcpConfig,
        shared: Arc<TcpSocketShared>,
        now_ns: u64,
        defer_syn_timer: bool,
        out: &mut Vec<OutboundTcpSegment>,
    ) -> Self {
        //= references/rfc/rfc6691.txt#section-2
        //# When calculating the value to put in the TCP MSS option, the MTU
        //# value SHOULD be decreased by only the size of the fixed IP and TCP
        //# headers and SHOULD NOT be decreased to account for any possible IP or
        //# TCP options; conversely, the sender MUST reduce the TCP data length
        //# to account for any IP or TCP options that it is including in the
        //# packets that it sends.
        //
        //= references/rfc/rfc6691.txt#section-2
        //# The size of the fixed TCP header is 20 bytes [RFC793], the size of
        //# the fixed IPv4 header is 20 bytes [RFC791], and the size of the fixed
        //# IPv6 header is 40 bytes [RFC2460].
        let local_mss = start
            .local_mtu
            .saturating_sub((IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN) as u16)
            .max(536);
        let rcv_wscale = compute_rcv_wscale(config.rx_buffer_bytes);
        let max_cwnd = config.tx_buffer_bytes.min(u32::MAX as usize) as u32;
        let mut rtx = RetransmitQueue::new(start.iss, config.min_rto_ns);
        rtx.record_syn(start.iss, now_ns);
        shared.record_in_flight(rtx.pipe_bytes());

        let mut tcb = Self {
            tuple: start.tuple,
            state: TcpState::SynSent,
            shared,
            listener: None,
            timers: ConnTimers::default(),
            wheel_deadline_ns: None,
            syn_timer_needs_arm: defer_syn_timer,
            rx_buffer_bytes: config.rx_buffer_bytes,
            delayed_ack_ns: config.delayed_ack_ns,
            fin_wait_2_ns: config.time_wait_ns.max(1_000_000_000),
            max_syn_retries: config.max_syn_retries,
            max_rto_retries: config.max_rto_retries,
            max_tso_payload: config.max_tso_payload.min(MAX_SAFE_TSO_PAYLOAD),
            eff_mss: local_mss,
            local_mss,
            rcv_wscale,
            snd_wscale: 0,
            wscale_enabled: false,
            sack_enabled: false,
            ts_enabled: false,
            ts_recent: 0,
            last_ack_sent: SeqNum(0),
            rcv_nxt: SeqNum(0),
            pending_fin_seq: None,
            snd_wnd: 0,
            max_snd_wnd: 0,
            snd_wl1: SeqNum(0),
            snd_wl2: start.iss,
            fin_queued: false,
            ack_now: false,
            sws_override: false,
            in_order_unacked_segs: 0,
            quickack_remaining: INITIAL_QUICKACK_SEGS,
            recovery: RecoveryState::None,
            ecn_mode: config.ecn_mode,
            ecn_enabled: false,
            ecn_ce_echo: false,
            cwr_pending: false,
            ecn_window_end: None,
            ecn_backoff_shift: 0,
            pacing_next_tx_ns: 0,
            rtx,
            reass: ReassemblyQueue::new(config.max_ooo_bytes),
            cc: config.make_cc(u32::from(local_mss), max_cwnd),
            persist_backoff_ns: INITIAL_PERSIST_NS,
            keepalive: None,
            keepalive_probes_sent: 0,
            last_rx_ns: now_ns,
        };
        tcb.emit_syn(start.iss, now_ns, out);
        if !defer_syn_timer {
            tcb.timers.arm(
                TimerKind::Retransmit,
                now_ns.saturating_add(tcb.rtx.rto_ns()),
            );
        }
        tcb
    }

    /// Construct a passive-open TCB in `SynReceived` from an incoming `SYN` and emit `SYN|ACK`.
    pub(crate) fn new_passive(
        start: TcbStart,
        syn: &TcpSegment<'_>,
        config: &TcpConfig,
        shared: Arc<TcpSocketShared>,
        listener: Arc<ListenerShared>,
        now_ns: u64,
        out: &mut Vec<OutboundTcpSegment>,
    ) -> Self {
        let local_mss = start
            .local_mtu
            .saturating_sub((IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN) as u16)
            .max(536);
        let peer_mss = syn.options.mss.unwrap_or(536).max(536);
        //= references/rfc/rfc1122.txt
        //# If an MSS option is not received at connection setup, TCP
        //# MUST assume a default send MSS of 536 (576-40) [TCP:4].
        //= references/rfc/rfc1191.txt#section-6.4
        //# A TCP implementation must also store the MSS value received from its
        //# peer (which defaults to 536), and not send any segment larger than
        //# this MSS, regardless of the PMTU.
        let eff_mss = local_mss.min(peer_mss).max(536);
        let rcv_wscale = compute_rcv_wscale(config.rx_buffer_bytes);
        //= references/rfc/rfc7323.txt#section-2.2
        //# This option is an offer, not a promise; both sides MUST send Window
        //# Scale options in their <SYN> segments to enable window scaling in
        //# either direction.
        let (wscale_enabled, snd_wscale) = match syn.options.window_scale {
            Some(ws) => (true, ws.min(14)),
            None => (false, 0),
        };
        let sack_enabled = syn.options.sack_permitted;
        let (ts_enabled, ts_recent) = match syn.options.timestamps {
            Some((ts_val, _)) => (true, ts_val),
            None => (false, 0),
        };
        let peer_ecn_setup = (syn.flags & (TCP_ECE | TCP_CWR)) == (TCP_ECE | TCP_CWR);
        //= references/rfc/rfc3168.txt#section-6.1.1
        //# If a host has received an ECN-setup SYN packet, then it MAY send
        //# an ECN-setup SYN-ACK packet.  Otherwise, it MUST NOT send an
        //# ECN-setup SYN-ACK packet.
        let ecn_enabled = config.ecn_mode != EcnMode::Disabled && peer_ecn_setup;

        let max_cwnd = config.tx_buffer_bytes.min(u32::MAX as usize) as u32;
        let payload_mss = usize::from(eff_mss)
            .saturating_sub(if ts_enabled { 12 } else { 0 })
            .max(512) as u32;
        let mut rtx = RetransmitQueue::new(start.iss, config.min_rto_ns);
        rtx.record_syn(start.iss, now_ns);
        shared.record_in_flight(rtx.pipe_bytes());

        let rcv_nxt = SeqNum(syn.seq).wrapping_add(1);
        let init_snd_wnd = u32::from(syn.window);
        let mut tcb = Self {
            tuple: start.tuple,
            state: TcpState::SynReceived,
            shared,
            listener: Some(listener),
            timers: ConnTimers::default(),
            wheel_deadline_ns: None,
            syn_timer_needs_arm: false,
            rx_buffer_bytes: config.rx_buffer_bytes,
            delayed_ack_ns: config.delayed_ack_ns,
            fin_wait_2_ns: config.time_wait_ns.max(1_000_000_000),
            max_syn_retries: config.max_syn_retries,
            max_rto_retries: config.max_rto_retries,
            max_tso_payload: config.max_tso_payload.min(MAX_SAFE_TSO_PAYLOAD),
            eff_mss,
            local_mss,
            rcv_wscale,
            snd_wscale,
            wscale_enabled,
            sack_enabled,
            ts_enabled,
            ts_recent,
            last_ack_sent: rcv_nxt,
            rcv_nxt,
            pending_fin_seq: None,
            //= references/rfc/rfc7323.txt#section-2.2
            //# The window field in a segment where the SYN bit is set (i.e., a <SYN>
            //# or <SYN,ACK>) MUST NOT be scaled.
            snd_wnd: init_snd_wnd,
            max_snd_wnd: init_snd_wnd,
            snd_wl1: SeqNum(syn.seq),
            snd_wl2: start.iss,
            fin_queued: false,
            ack_now: false,
            sws_override: false,
            in_order_unacked_segs: 0,
            quickack_remaining: INITIAL_QUICKACK_SEGS,
            recovery: RecoveryState::None,
            ecn_mode: config.ecn_mode,
            ecn_enabled,
            ecn_ce_echo: false,
            cwr_pending: false,
            ecn_window_end: None,
            ecn_backoff_shift: 0,
            pacing_next_tx_ns: 0,
            rtx,
            reass: ReassemblyQueue::new(config.max_ooo_bytes),
            cc: config.make_cc(payload_mss, max_cwnd),
            persist_backoff_ns: INITIAL_PERSIST_NS,
            keepalive: None,
            keepalive_probes_sent: 0,
            last_rx_ns: now_ns,
        };
        tcb.sync_mss_hint();
        tcb.emit_syn_ack(start.iss, now_ns, out);
        tcb.timers.arm(
            TimerKind::Retransmit,
            now_ns.saturating_add(tcb.rtx.rto_ns()),
        );
        tcb
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.state == TcpState::Closed
    }

    pub(crate) fn is_time_wait(&self) -> bool {
        self.state == TcpState::TimeWait
    }

    pub(crate) fn ts_enabled(&self) -> bool {
        self.ts_enabled
    }

    pub(crate) fn ts_recent(&self) -> u32 {
        self.ts_recent
    }

    pub(crate) fn ooo_bytes(&self) -> usize {
        self.reass.buffered_bytes()
    }

    #[cfg(test)]
    pub(crate) fn ecn_enabled(&self) -> bool {
        self.ecn_enabled
    }

    /// Arm a deferred initial SYN RTO timer with the live monotonic timestamp.
    pub(crate) fn arm_deferred_syn_timer(&mut self, now_ns: u64) {
        if self.syn_timer_needs_arm {
            self.syn_timer_needs_arm = false;
            if self.state == TcpState::SynSent && self.rtx.has_unacked() {
                self.rtx.refresh_syn_xmit_ns(now_ns);
                self.timers.arm(
                    TimerKind::Retransmit,
                    now_ns.saturating_add(self.rtx.rto_ns()),
                );
            }
        }
    }

    /// Maximum TCP payload bytes per single wire segment (RFC 6691 §2: accounts for TCP options).
    pub(crate) fn max_seg_payload(&self) -> usize {
        let opt_bytes = if self.ts_enabled { 12usize } else { 0usize };
        usize::from(self.eff_mss).saturating_sub(opt_bytes).max(512)
    }

    /// Clamp effective MSS after a validated RFC 1191 ICMP Fragmentation Needed message,
    /// splitting oversized unacknowledged segments so retransmissions never drop tails.
    pub(crate) fn apply_pmtu(&mut self, next_hop_mtu: u16) {
        let new_mss = next_hop_mtu
            .saturating_sub((IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN) as u16)
            .max(536);
        if new_mss < self.eff_mss {
            self.eff_mss = new_mss;
            let max_payload = self.max_seg_payload();
            //= references/rfc/rfc1191.txt#section-6.4
            //# The
            //# datagram size used in the retransmission should, of course, be no
            //# larger than the new PMTU.
            self.rtx.split_segments_for_mss(max_payload);
            self.cc.on_mss_change(max_payload as u32);
            self.sync_mss_hint();
        }
    }

    fn sync_mss_hint(&self) {
        self.shared.update_mss_hint(self.max_seg_payload() as u32);
    }

    fn current_rcv_wnd(&self) -> u32 {
        self.shared.rx_free_space().min(u32::MAX as usize) as u32
    }

    fn rcv_wscale_shift(&self) -> u8 {
        if self.wscale_enabled {
            self.rcv_wscale
        } else {
            0
        }
    }

    /// Build RFC 6691 §2 MTU-safe TCP options that never exceed `eff_mss - payload_len`.
    fn base_options(&mut self, now_ns: u64, sack: SackPolicy, payload_len: usize) -> TcpOptions {
        let mut opts = TcpOptions::default();
        let mut remaining = usize::from(self.eff_mss)
            .saturating_sub(payload_len)
            .min(40);
        if self.ts_enabled && remaining >= 12 {
            opts.timestamps = Some((now_ns_to_ts_ms(now_ns), self.ts_recent));
            remaining -= 12;
        }
        //= references/rfc/rfc2018.txt#section-4
        //# If the data receiver has not received a
        //# SACK-Permitted option for a given connection, it MUST NOT send SACK
        //# options on that connection.
        if sack == SackPolicy::Include && self.sack_enabled && remaining >= 12 {
            // SACK option wire size is `4 + 8 * k` bytes (with 2 NOP padding bytes).
            let max_by_mtu = (remaining - 4) / 8;
            let max_blocks = max_by_mtu.min(if opts.timestamps.is_some() { 3 } else { 4 });
            if max_blocks > 0 {
                let n =
                    self.reass
                        .build_sack_blocks(self.rcv_nxt, max_blocks, &mut opts.sack_blocks);
                opts.sack_block_count = n;
            }
        }
        opts
    }

    /// Shared helper emitting any ACK-bearing segment (data, FIN, retransmit, pure ACK, or probe),
    /// using a precomputed `raw_wnd` when the caller already computed it under the socket lock.
    fn push_ack_segment_with_wnd(
        &mut self,
        meta: AckSegMeta,
        raw_wnd: u16,
        payload: Vec<u8>,
        now_ns: u64,
        out: &mut Vec<OutboundTcpSegment>,
    ) {
        self.last_ack_sent = self.rcv_nxt;
        let seg_payload_len = if meta.tso_segsz > 0 {
            usize::from(meta.tso_segsz)
        } else {
            payload.len()
        };
        let opts = self.base_options(now_ns, meta.sack, seg_payload_len);
        if meta.ack_clear == AckClear::Clear {
            self.ack_now = false;
            self.in_order_unacked_segs = 0;
            self.timers.cancel(TimerKind::DelayedAck);
        }
        let mut flags = meta.flags;
        if self.ecn_enabled && self.ecn_ce_echo && (flags & TCP_ACK) != 0 {
            flags |= TCP_ECE;
        }
        out.push(OutboundTcpSegment {
            dst_ip: *self.tuple.remote.ip(),
            src_port: self.tuple.local_port,
            dst_port: self.tuple.remote.port(),
            seq: meta.seq.0,
            ack: self.rcv_nxt.0,
            flags,
            window: raw_wnd,
            ecn: meta.ecn,
            options: opts,
            payload,
            tso_segsz: meta.tso_segsz,
        });
    }

    /// Returns `true` when at least two in-order data segments were staged during this RX batch
    /// and still need a cumulative ACK flushed at batch end.
    pub(crate) fn has_pending_rx_batch_ack(&self) -> bool {
        self.in_order_unacked_segs >= 2
    }

    fn rx_window_state(&self) -> RxWindowState {
        RxWindowState {
            wscale_shift: self.rcv_wscale_shift(),
            prev_rcv_nxt: self.last_ack_sent,
            cur_rcv_nxt: self.rcv_nxt,
        }
    }

    /// Shared helper emitting any ACK-bearing segment (data, FIN, retransmit, pure ACK, or probe),
    /// atomically computing and recording the advertised window under a single lock acquisition.
    fn push_ack_segment(
        &mut self,
        meta: AckSegMeta,
        payload: Vec<u8>,
        now_ns: u64,
        out: &mut Vec<OutboundTcpSegment>,
    ) {
        let raw_wnd = self
            .shared
            .compute_and_record_advertised_window(self.rx_window_state());
        self.push_ack_segment_with_wnd(meta, raw_wnd, payload, now_ns, out);
    }

    fn emit_syn(&mut self, seq: SeqNum, now_ns: u64, out: &mut Vec<OutboundTcpSegment>) {
        let raw_wnd = self.rx_buffer_bytes.min(usize::from(u16::MAX)) as u16;
        let opts = TcpOptions {
            mss: Some(self.local_mss),
            window_scale: Some(self.rcv_wscale),
            sack_permitted: true,
            //= references/rfc/rfc7323.txt#section-3.2
            //# If the ACK bit is not set in the outgoing TCP header, the sender of that
            //# segment SHOULD set the TSecr field to zero.
            timestamps: Some((now_ns_to_ts_ms(now_ns), 0)),
            ..TcpOptions::default()
        };
        //= references/rfc/rfc3168.txt#section-6.1.1
        //# A host MUST NOT set ECT on SYN or SYN-ACK packets.
        //= references/rfc/rfc8257.txt#section-3.6
        //# Hence, for DCTCP connections, the sender SHOULD set
        //# ECT for SYN, SYN-ACK, and RST packets.
        // RFC 3168 §6.1.1: ECN-setup SYN sets ECE + CWR.
        // RFC 8257 §3.6: DCTCP MAY/SHOULD set ECT(0) on SYN packets.
        let flags = TCP_SYN
            | if self.ecn_mode != EcnMode::Disabled {
                TCP_ECE | TCP_CWR
            } else {
                0
            };
        let ecn = (self.ecn_mode == EcnMode::Dctcp).then_some(EcnCodepoint::Ect0);
        out.push(OutboundTcpSegment {
            dst_ip: *self.tuple.remote.ip(),
            src_port: self.tuple.local_port,
            dst_port: self.tuple.remote.port(),
            seq: seq.0,
            ack: 0,
            flags,
            window: raw_wnd,
            ecn,
            options: opts,
            payload: Vec::new(),
            tso_segsz: 0,
        });
    }

    fn emit_syn_ack(&mut self, seq: SeqNum, now_ns: u64, out: &mut Vec<OutboundTcpSegment>) {
        let raw_wnd = self.rx_buffer_bytes.min(usize::from(u16::MAX)) as u16;
        let opts = TcpOptions {
            mss: Some(self.local_mss),
            window_scale: self.wscale_enabled.then_some(self.rcv_wscale),
            sack_permitted: self.sack_enabled,
            timestamps: self
                .ts_enabled
                .then_some((now_ns_to_ts_ms(now_ns), self.ts_recent)),
            ..TcpOptions::default()
        };
        self.last_ack_sent = self.rcv_nxt;
        // RFC 3168 §6.1.1 & §6.1.1.2: ECN-setup SYN-ACK sets ECE ONLY (never CWR).
        let flags = TCP_SYN | TCP_ACK | if self.ecn_enabled { TCP_ECE } else { 0 };
        let ecn =
            (self.ecn_enabled && self.ecn_mode == EcnMode::Dctcp).then_some(EcnCodepoint::Ect0);
        out.push(OutboundTcpSegment {
            dst_ip: *self.tuple.remote.ip(),
            src_port: self.tuple.local_port,
            dst_port: self.tuple.remote.port(),
            seq: seq.0,
            ack: self.rcv_nxt.0,
            flags,
            window: raw_wnd,
            ecn,
            options: opts,
            payload: Vec::new(),
            tso_segsz: 0,
        });
    }

    fn emit_ack(&mut self, now_ns: u64, out: &mut Vec<OutboundTcpSegment>) {
        //= references/rfc/rfc3168.txt#section-6.1.4
        //# For the current generation of TCP congestion control algorithms, pure
        //# acknowledgement packets (e.g., packets that do not contain any
        //# accompanying data) MUST be sent with the not-ECT codepoint.
        // RFC 3168 §6.1.4: pure ACKs MUST carry Not-ECT.
        self.push_ack_segment(
            AckSegMeta {
                seq: self.rtx.snd_nxt,
                flags: TCP_ACK,
                ecn: None,
                sack: SackPolicy::Include,
                tso_segsz: 0,
                ack_clear: AckClear::Clear,
            },
            Vec::new(),
            now_ns,
            out,
        );
    }

    pub(crate) fn stats(&self) -> TcpConnStats {
        self.shared.stats()
    }

    fn sync_stats_after_ack(&self, newly_acked_payload: u32) {
        self.shared.record_tx_acked(newly_acked_payload);
        if let Some(srtt) = self.rtx.srtt_ns() {
            let min_rtt = self.rtx.min_rtt_ns().unwrap_or(srtt);
            self.shared.record_rtt(srtt, min_rtt);
        }
        self.shared.record_cwnd(self.cc.cwnd());
        self.shared.record_in_flight(self.rtx.pipe_bytes());
    }

    fn emit_retransmit_segment(
        &mut self,
        seg: SentSegment,
        now_ns: u64,
        out: &mut Vec<OutboundTcpSegment>,
    ) {
        self.shared.record_retransmit();
        self.shared.record_in_flight(self.rtx.pipe_bytes());
        if seg.is_syn {
            if self.state == TcpState::SynSent {
                self.emit_syn(seg.seq, now_ns, out);
            } else {
                self.emit_syn_ack(seg.seq, now_ns, out);
            }
            return;
        }
        let mut payload = Vec::with_capacity(seg.len as usize);
        self.rtx.copy_payload(seg.seq, seg.len, &mut payload);
        let flags = TCP_ACK
            | if seg.is_fin { TCP_FIN } else { 0 }
            | if !payload.is_empty() { TCP_PSH } else { 0 };
        //= references/rfc/rfc3168.txt#section-6.1.5
        //# This document specifies ECN-capable TCP implementations MUST NOT set
        //# either ECT codepoint (ECT(0) or ECT(1)) in the IP header for
        //# retransmitted data packets
        // RFC 3168 §6.1.5: retransmitted packets MUST NOT set ECT or CWR.
        self.push_ack_segment(
            AckSegMeta {
                seq: seg.seq,
                flags,
                ecn: None,
                sack: SackPolicy::Include,
                tso_segsz: 0,
                ack_clear: AckClear::Clear,
            },
            payload,
            now_ns,
            out,
        );
    }

    /// Emit a 0-length probe at `SND.UNA - 1` (shared by Persist ZWP and Keepalive per RFC 9293).
    //= references/rfc/rfc1122.txt
    //# An implementation SHOULD send a keep-alive segment with no
    //# data;
    //= references/rfc/rfc9293.txt#section-3.8.4
    //# An implementation SHOULD send a keep-alive segment with no data
    //# (SHLD-12); however, it MAY be configurable to send a keep-alive
    //# segment containing one garbage octet (MAY-6), for compatibility with
    //# erroneous TCP implementations.
    fn emit_zero_window_probe(&mut self, now_ns: u64, out: &mut Vec<OutboundTcpSegment>) {
        //= references/rfc/rfc3168.txt#section-6.1.6
        //# Therefore, the TCP data sender MUST NOT set either an ECT codepoint
        //# or the CWR bit on window probe packets.
        // RFC 3168 §6.1.4/§6.1.5: probes carry Not-ECT.
        self.push_ack_segment(
            AckSegMeta {
                seq: self.rtx.snd_una.wrapping_sub(1),
                flags: TCP_ACK,
                ecn: None,
                sack: SackPolicy::Omit,
                tso_segsz: 0,
                ack_clear: AckClear::Keep,
            },
            Vec::new(),
            now_ns,
            out,
        );
    }

    fn emit_rst(&self, seq: SeqNum, ack: Option<SeqNum>, out: &mut Vec<OutboundTcpSegment>) {
        let (flags, ack_num) = match ack {
            Some(a) => (TCP_RST | TCP_ACK, a.0),
            None => (TCP_RST, 0),
        };
        out.push(OutboundTcpSegment {
            dst_ip: *self.tuple.remote.ip(),
            src_port: self.tuple.local_port,
            dst_port: self.tuple.remote.port(),
            seq: seq.0,
            ack: ack_num,
            flags,
            window: 0,
            // RFC 8257 §3.6: DCTCP marks ECT(0) on RST; RFC 3168 leaves RST Not-ECT.
            ecn: (self.ecn_enabled && self.ecn_mode == EcnMode::Dctcp)
                .then_some(EcnCodepoint::Ect0),
            options: TcpOptions::default(),
            payload: Vec::new(),
            tso_segsz: 0,
        });
    }

    /// Flush any coalesced in-order RX payload and emit one cumulative ACK for the burst if needed.
    pub(crate) fn flush_rx_batch(
        &mut self,
        stage: &mut RxBatchStage,
        now_ns: u64,
        out: &mut Vec<OutboundTcpSegment>,
    ) {
        stage.flush_data(&self.shared);
        if (self.in_order_unacked_segs >= 2 || self.ack_now)
            && !matches!(
                self.state,
                TcpState::Closed | TcpState::Listen | TcpState::TimeWait
            )
        {
            self.emit_ack(now_ns, out);
        }
    }

    /// Process an incoming TCP segment matching this connection's 4-tuple (RFC 9293 §3.10.7).
    ///
    /// Returns `true` if the connection now has follow-up TX work and should be scheduled for `poll_tx`.
    pub(crate) fn on_segment(
        &mut self,
        seg: &TcpSegment<'_>,
        ip_ecn: Option<EcnCodepoint>,
        now_ns: u64,
        worker_ooo_avail: usize,
        stage: &mut RxBatchStage,
        out: &mut Vec<OutboundTcpSegment>,
    ) -> bool {
        self.last_rx_ns = now_ns;
        self.keepalive_probes_sent = 0;
        if let Some(ka) = self.keepalive
            && self.state == TcpState::Established
        {
            self.timers
                .arm(TimerKind::Keepalive, now_ns.saturating_add(ka.idle_ns));
        }

        match self.state {
            TcpState::Closed | TcpState::Listen => {
                stage.flush_data(&self.shared);
                false
            }
            TcpState::SynSent => {
                stage.flush_data(&self.shared);
                self.on_segment_syn_sent(seg, now_ns, out)
            }
            TcpState::TimeWait => {
                stage.flush_data(&self.shared);
                if (seg.flags & TCP_RST) == 0 && (seg.flags & TCP_FIN) != 0 {
                    self.emit_ack(now_ns, out);
                }
                false
            }
            _ => self.on_segment_synchronized(seg, ip_ecn, now_ns, worker_ooo_avail, stage, out),
        }
    }

    fn on_segment_syn_sent(
        &mut self,
        seg: &TcpSegment<'_>,
        now_ns: u64,
        out: &mut Vec<OutboundTcpSegment>,
    ) -> bool {
        let has_ack = (seg.flags & TCP_ACK) != 0;
        let has_rst = (seg.flags & TCP_RST) != 0;
        let has_syn = (seg.flags & TCP_SYN) != 0;
        let seg_ack = SeqNum(seg.ack);

        //= references/rfc/rfc9293.txt#section-3.10.7.3
        //# If SEG.ACK =< ISS or SEG.ACK > SND.NXT, send a reset (unless
        //# the RST bit is set, if so drop the segment and return)
        //#
        //#    <SEQ=SEG.ACK><CTL=RST>
        if has_ack && (seg_ack.le(self.rtx.snd_una) || seg_ack.gt(self.rtx.snd_nxt)) {
            if !has_rst {
                self.emit_rst(seg_ack, None, out);
            }
            return false;
        }
        //= references/rfc/rfc9293.txt#section-3.10.7.3
        //# If the ACK was acceptable, then signal to the user "error:
        //# connection reset", drop the segment, enter CLOSED state,
        //# delete TCB, and return.  Otherwise (no ACK), drop the
        //# segment and return.
        //
        //= references/rfc/rfc5961.txt#section-3.2
        //# In the SYN-SENT state (a RST received in response to an initial SYN),
        //# the RST is acceptable if the ACK field acknowledges the SYN.  In all
        //# other cases the receiver MUST silently discard the segment.
        if has_rst {
            if has_ack {
                self.timers.cancel_all();
                self.state = TcpState::Closed;
                self.shared.fail_and_close(io::ErrorKind::ConnectionRefused);
            }
            return false;
        }
        if !has_syn {
            return false;
        }

        // Negotiate options from SYN or SYN-ACK.
        let peer_mss = seg.options.mss.unwrap_or(536).max(536);
        self.eff_mss = self.local_mss.min(peer_mss).max(536);
        if let Some(ws) = seg.options.window_scale {
            self.wscale_enabled = true;
            self.snd_wscale = ws.min(14);
        }
        self.sack_enabled = seg.options.sack_permitted;
        if let Some((ts_val, _)) = seg.options.timestamps {
            self.ts_enabled = true;
            self.ts_recent = ts_val;
        }
        self.cc.on_mss_change(self.max_seg_payload() as u32);
        self.sync_mss_hint();

        self.rcv_nxt = SeqNum(seg.seq).wrapping_add(1);
        self.last_ack_sent = self.rcv_nxt;
        // RFC 7323 §2.2: SYN / SYN-ACK window field is never scaled.
        self.snd_wnd = u32::from(seg.window);
        self.max_snd_wnd = self.max_snd_wnd.max(self.snd_wnd);
        self.snd_wl1 = SeqNum(seg.seq);
        self.snd_wl2 = seg_ack;
        self.syn_timer_needs_arm = false;
        self.recovery = RecoveryState::None;

        if has_ack {
            // RFC 3168 §6.1.1 & §6.1.1.2: ECN is negotiated iff SYN-ACK has ECE=1 and CWR=0.
            self.ecn_enabled = self.ecn_mode != EcnMode::Disabled
                && (seg.flags & TCP_ECE) != 0
                && (seg.flags & TCP_CWR) == 0;
            let ack_out = self.rtx.on_ack(AckInput {
                ack: seg_ack,
                sack_blocks: &[],
                ts_rtt_ns: None,
                now_ns,
                is_pure_dupack: false,
            });
            if let Some(rtt) = ack_out.rtt_sample_ns {
                self.cc.on_rtt_sample(rtt, now_ns);
            }
            //= references/rfc/rfc6928.txt#section-2
            //# Neither the SYN/ACK nor its ACK in the
            //# three-way handshake should increase the initial window size.
            self.sync_stats_after_ack(0);
            self.ecn_window_end = self.ecn_enabled.then_some(self.rtx.snd_nxt);
            self.timers.cancel(TimerKind::Retransmit);
            self.state = TcpState::Established;
            self.emit_ack(now_ns, out);
            self.shared.mark_connected();
            if let Some(ka) = self.keepalive {
                self.timers
                    .arm(TimerKind::Keepalive, now_ns.saturating_add(ka.idle_ns));
            }
            true
        } else {
            // Simultaneous open (RFC 9293 §3.10.7.3): peer SYN must carry ECE + CWR for ECN.
            self.ecn_enabled = self.ecn_mode != EcnMode::Disabled
                && (seg.flags & (TCP_ECE | TCP_CWR)) == (TCP_ECE | TCP_CWR);
            self.state = TcpState::SynReceived;
            self.emit_syn_ack(self.rtx.snd_una, now_ns, out);
            self.timers.arm(
                TimerKind::Retransmit,
                now_ns.saturating_add(self.rtx.rto_ns()),
            );
            false
        }
    }

    fn on_segment_synchronized(
        &mut self,
        seg: &TcpSegment<'_>,
        ip_ecn: Option<EcnCodepoint>,
        now_ns: u64,
        worker_ooo_avail: usize,
        stage: &mut RxBatchStage,
        out: &mut Vec<OutboundTcpSegment>,
    ) -> bool {
        let seg_seq = SeqNum(seg.seq);
        let seg_ack = SeqNum(seg.ack);
        let has_syn = (seg.flags & TCP_SYN) != 0;
        let has_rst = (seg.flags & TCP_RST) != 0;
        let has_ack = (seg.flags & TCP_ACK) != 0;
        let has_fin = (seg.flags & TCP_FIN) != 0;
        let seg_len = seg.payload.len() as u32 + u32::from(has_syn) + u32::from(has_fin);

        // Fast-path in-order data staging avoids per-packet mutex acquisitions and premature
        // reader wakeups while an RX burst is still draining.
        let mut can_stage = self.state == TcpState::Established
            && !has_rst
            && !has_syn
            && !has_fin
            && !seg.payload.is_empty()
            && self.reass.is_empty()
            && self.pending_fin_seq.is_none()
            && seg_seq == self.rcv_nxt
            && self.delayed_ack_ns > 0;
        let rcv_wnd = if can_stage {
            let mut avail = match stage.cached_free_wnd {
                Some(free) => free.saturating_sub(stage.buf.len()),
                None => {
                    let (free, app_dropped) = self.shared.rx_free_space_and_dropped();
                    if app_dropped {
                        can_stage = false;
                        free
                    } else {
                        stage.cached_free_wnd = Some(free);
                        free
                    }
                }
            };
            if can_stage && seg.payload.len() > avail {
                stage.flush_data(&self.shared);
                let (free, app_dropped) = self.shared.rx_free_space_and_dropped();
                if app_dropped || seg.payload.len() > free {
                    can_stage = false;
                    avail = free;
                } else {
                    stage.cached_free_wnd = Some(free);
                    avail = free;
                }
            }
            avail.min(u32::MAX as usize) as u32
        } else {
            stage.flush_data(&self.shared);
            self.current_rcv_wnd()
        };

        // 0. Simultaneous open SYN|ACK arriving in active-originated SynReceived (RFC 9293 §3.10.7.3/4):
        //    strictly requires `self.listener.is_none()` so passive server sockets reject forged SYN|ACK.
        if self.state == TcpState::SynReceived
            && self.listener.is_none()
            && has_syn
            && has_ack
            && !has_rst
            && seg_seq == self.rcv_nxt.wrapping_sub(1)
            && seg_ack.gt(self.rtx.snd_una)
            && seg_ack.le(self.rtx.snd_nxt)
        {
            if let Some((ts_val, _)) = seg.options.timestamps {
                self.ts_enabled = true;
                self.ts_recent = ts_val;
            }
            if (seg.flags & TCP_ECE) == 0 || (seg.flags & TCP_CWR) != 0 {
                self.ecn_enabled = false;
            }
            let ack_out = self.rtx.on_ack(AckInput {
                ack: seg_ack,
                sack_blocks: &[],
                ts_rtt_ns: None,
                now_ns,
                is_pure_dupack: false,
            });
            if let Some(rtt) = ack_out.rtt_sample_ns {
                self.cc.on_rtt_sample(rtt, now_ns);
            }
            //= references/rfc/rfc6928.txt#section-2
            //# Neither the SYN/ACK nor its ACK in the
            //# three-way handshake should increase the initial window size.
            self.sync_stats_after_ack(0);
            self.timers.cancel(TimerKind::Retransmit);
            self.state = TcpState::Established;
            self.ecn_window_end = self.ecn_enabled.then_some(self.rtx.snd_nxt);
            // RFC 7323 §2.2: SYN-ACK window is unscaled.
            self.snd_wnd = u32::from(seg.window);
            self.max_snd_wnd = self.max_snd_wnd.max(self.snd_wnd);
            self.snd_wl1 = seg_seq;
            self.snd_wl2 = seg_ack;
            self.recovery = RecoveryState::None;
            self.shared.mark_connected();
            self.emit_ack(now_ns, out);
            return true;
        }

        // 0b. Retransmitted pure SYN from peer in SynReceived (RFC 9293 §3.10.7.4):
        //     re-emit SYN|ACK instead of falling through to a bare ACK.
        if self.state == TcpState::SynReceived
            && has_syn
            && !has_ack
            && !has_rst
            && seg_seq == self.rcv_nxt.wrapping_sub(1)
        {
            // RFC 3168 §6.1.1.1: downgrade if peer falls back to a non-ECN-setup SYN.
            if (seg.flags & (TCP_ECE | TCP_CWR)) != (TCP_ECE | TCP_CWR) {
                self.ecn_enabled = false;
            }
            if self.ts_enabled
                && let Some((ts_val, _)) = seg.options.timestamps
                && !ts_lt(ts_val, self.ts_recent)
            {
                self.ts_recent = ts_val;
            }
            self.emit_syn_ack(self.rtx.snd_una, now_ns, out);
            return false;
        }

        // 1. RFC 7323 §3.2 & §5.2 PAWS check (skip for RST).
        //= references/rfc/rfc7323.txt#section-5.2
        //# When an <RST> segment is
        //# received, it MUST NOT be subjected to the PAWS check by verifying an
        //# acceptable value in SEG.TSval, and information from the Timestamps
        //# option MUST NOT be used to update connection state information.
        if self.ts_enabled && !has_rst {
            //= references/rfc/rfc7323.txt#section-3.2
            //# If a non-<RST> segment is received without a TSopt, a TCP SHOULD silently
            //# drop the segment.  A TCP MUST NOT abort a TCP connection because any
            //# segment lacks an expected TSopt.
            let Some((ts_val, _)) = seg.options.timestamps else {
                return false;
            };
            //= references/rfc/rfc7323.txt#section-5.3
            //# R1)  If there is a Timestamps option in the arriving segment,
            //#      SEG.TSval < TS.Recent, TS.Recent is valid (see later
            //#      discussion), and if the RST bit is not set, then treat the
            //#      arriving segment as not acceptable:
            //#
            //#         Send an acknowledgment in reply as specified in Section 3.9
            //#         of [RFC0793], page 69, and drop the segment.
            if ts_lt(ts_val, self.ts_recent) {
                stage.flush_data(&self.shared);
                self.emit_ack(now_ns, out);
                return false;
            }
        }

        // 2. RFC 9293 §3.10.7.4 sequence acceptability check (plus §3.8.6.1 / MUST-66:
        //    when RCV.WND == 0 and a 1-byte ZWP/data segment arrives at `RCV.NXT`,
        //    still accept its RST / ACK / window update before discarding unbufferable payload;
        //    a standalone 0-payload FIN at `RCV.NXT` is also accepted and processed normally).
        let rcv_end = self.rcv_nxt.wrapping_add(rcv_wnd);
        let zwp_at_zero_wnd = rcv_wnd == 0 && !seg.payload.is_empty() && seg_seq == self.rcv_nxt;
        let fin_at_zero_wnd =
            rcv_wnd == 0 && seg.payload.is_empty() && has_fin && seg_seq == self.rcv_nxt;
        let acceptable = if seg_len == 0 {
            if rcv_wnd == 0 {
                seg_seq == self.rcv_nxt
            } else {
                seg_seq.in_range(self.rcv_nxt, rcv_end)
            }
        } else if rcv_wnd == 0 {
            zwp_at_zero_wnd || fin_at_zero_wnd
        } else {
            let seg_last = seg_seq.wrapping_add(seg_len - 1);
            seg_seq.in_range(self.rcv_nxt, rcv_end)
                || seg_last.in_range(self.rcv_nxt, rcv_end)
                || (seg_seq.lt(self.rcv_nxt) && seg_last.ge(rcv_end))
        };

        if !acceptable {
            //= references/rfc/rfc5961.txt#section-3.2
            //# 1) If the RST bit is set and the sequence number is outside the
            //#    current receive window, silently drop the segment.
            if !has_rst {
                stage.flush_data(&self.shared);
                // RFC 5961 §4.2: a SYN in synchronized state only emits a challenge ACK and
                // must not update D-SACK or quick-ACK state.
                if !has_syn && !seg.payload.is_empty() && seg_seq.lt(self.rcv_nxt) {
                    let dup_end = seg_seq
                        .wrapping_add(seg.payload.len() as u32)
                        .min_seq(self.rcv_nxt);
                    self.reass.record_dsack(seg_seq, dup_end);
                    self.quickack_remaining = INITIAL_QUICKACK_SEGS;
                }
                self.emit_ack(now_ns, out);
            }
            return false;
        }

        // 3. RFC 9293 / RFC 5961 RST handling.
        if has_rst {
            //= references/rfc/rfc5961.txt#section-3.2
            //# 2) If the RST bit is set and the sequence number exactly matches the
            //#    next expected sequence number (RCV.NXT), then TCP MUST reset the
            //#    connection.
            if seg_seq == self.rcv_nxt {
                let err_kind = if self.state == TcpState::SynReceived && self.listener.is_none() {
                    io::ErrorKind::ConnectionRefused
                } else {
                    io::ErrorKind::ConnectionReset
                };
                self.timers.cancel_all();
                self.state = TcpState::Closed;
                self.reass.clear();
                self.shared.fail_and_close(err_kind);
            } else {
                //= references/rfc/rfc5961.txt#section-3.2
                //# 3) If the RST bit is set and the sequence number does not exactly
                //#    match the next expected sequence value, yet is within the current
                //#    receive window (RCV.NXT < SEG.SEQ < RCV.NXT+RCV.WND), TCP MUST
                //#    send an acknowledgment (challenge ACK):
                //#
                //#    <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>
                self.emit_ack(now_ns, out);
            }
            return false;
        }

        // 4. RFC 5961 §4.2: SYN inside synchronized state -> emit challenge ACK.
        //= references/rfc/rfc5961.txt#section-4.2
        //# 1) If the SYN bit is set, irrespective of the sequence number, TCP
        //#    MUST send an ACK (also referred to as challenge ACK) to the remote
        //#    peer:
        //#
        //#    <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>
        //#
        //#    After sending the acknowledgment, TCP MUST drop the unacceptable
        //#    segment and stop processing further.
        if has_syn {
            self.emit_ack(now_ns, out);
            return false;
        }

        // 5. Require ACK bit in synchronized states (RFC 9293 §3.10.7.4 Step 5).
        if !has_ack {
            return false;
        }

        // Update RFC 7323 TS.Recent when segment contains `Last.ACK.sent`.
        //= references/rfc/rfc7323.txt#section-4.3
        //# (2)  If:
        //#
        //#          SEG.TSval >= TS.Recent and SEG.SEQ <= Last.ACK.sent
        //#
        //#      then SEG.TSval is copied to TS.Recent; otherwise, it is ignored.
        if self.ts_enabled
            && let Some((ts_val, _)) = seg.options.timestamps
            && seg_seq.le(self.last_ack_sent)
            && seg_seq.wrapping_add(seg_len).ge(self.last_ack_sent)
        {
            self.ts_recent = ts_val;
        }

        // Validate SynReceived ACK before invoking the single `rtx.on_ack` call.
        let completing_syn_rcvd = self.state == TcpState::SynReceived;
        if completing_syn_rcvd && (seg_ack.le(self.rtx.snd_una) || seg_ack.gt(self.rtx.snd_nxt)) {
            self.emit_rst(seg_ack, None, out);
            return false;
        }

        if seg_ack.gt(self.rtx.snd_nxt) {
            stage.flush_data(&self.shared);
            self.emit_ack(now_ns, out);
            return false;
        }

        let mut schedule_tx = false;
        let mut window_changed = false;

        // Update send window per RFC 9293 §3.10.7.4 (ignore stale ACKs below SND.UNA).
        //= references/rfc/rfc9293.txt#section-3.10.7.4
        //# If SND.UNA =< SEG.ACK =< SND.NXT, the send window should
        //# be updated.  If (SND.WL1 < SEG.SEQ or (SND.WL1 = SEG.SEQ
        //# and SND.WL2 =< SEG.ACK)), set SND.WND <- SEG.WND, set
        //# SND.WL1 <- SEG.SEQ, and set SND.WL2 <- SEG.ACK.
        if completing_syn_rcvd
            || (seg_ack.ge(self.rtx.snd_una)
                && (self.snd_wl1.lt(seg_seq)
                    || (self.snd_wl1 == seg_seq && self.snd_wl2.le(seg_ack))))
        {
            let new_wnd = self.decode_peer_window(seg.window);
            let was_zero = self.snd_wnd == 0;
            window_changed = new_wnd != self.snd_wnd;
            self.max_snd_wnd = self.max_snd_wnd.max(new_wnd);
            if new_wnd > self.snd_wnd {
                schedule_tx = true;
            }
            self.snd_wnd = new_wnd;
            self.snd_wl1 = seg_seq;
            self.snd_wl2 = seg_ack;
            if was_zero && new_wnd > 0 {
                self.timers.cancel(TimerKind::Persist);
                self.persist_backoff_ns = INITIAL_PERSIST_NS;
                schedule_tx = true;
            }
        }

        // Optional RFC 7323 timestamp RTT sample (rtx.on_ack applies it ONLY when seg_ack > snd_una).
        let ts_rtt_ns = if self.ts_enabled
            && let Some((_, ts_ecr)) = seg.options.timestamps
            && ts_ecr != 0
        {
            let delta_ms = now_ns_to_ts_ms(now_ns).wrapping_sub(ts_ecr);
            if delta_ms > 0 && delta_ms < 60_000 {
                Some(u64::from(delta_ms) * 1_000_000)
            } else {
                None
            }
        } else {
            None
        };

        let is_pure_dupack = seg.payload.is_empty() && !has_fin && !has_syn && !window_changed;
        let ack_out = self.rtx.on_ack(AckInput {
            ack: seg_ack,
            sack_blocks: seg.options.sack_slice(),
            ts_rtt_ns,
            now_ns,
            is_pure_dupack,
        });

        if completing_syn_rcvd {
            if let Some(rtt) = ack_out.rtt_sample_ns {
                self.cc.on_rtt_sample(rtt, now_ns);
            }
            self.sync_stats_after_ack(0);
            self.timers.cancel(TimerKind::Retransmit);
            self.state = TcpState::Established;
            self.ecn_window_end = self.ecn_enabled.then_some(self.rtx.snd_nxt);
            self.shared.mark_connected();
            if let Some(listener) = self.listener.take()
                && !listener.push_accepted(Arc::clone(&self.shared))
            {
                self.emit_rst(self.rtx.snd_nxt, None, out);
                self.timers.cancel_all();
                self.state = TcpState::Closed;
                self.shared.fail_and_close(io::ErrorKind::ConnectionAborted);
                return false;
            }
            schedule_tx = true;
        }

        if ack_out.spurious_retransmit {
            self.cc.on_spurious_retransmit();
            schedule_tx = true;
        }

        if ack_out.tlp_loss_repaired {
            // RFC 8985 §7.4.2: TLP repaired a tail loss without D-SACK -> notify congestion control.
            self.enter_loss_recovery(now_ns);
        }

        // Exit recovery when an advancing ACK passes the recovery boundary:
        // - Loss recovery (`Fast`/`Rto`) exits on `SEG.ACK >= rec` and notifies RACK (RFC 8985 §6.2).
        //   When ECN is enabled and `SEG.ACK == rec`, retain an ECN suppression barrier at `rec` so
        //   pre-CWR `ECE=1` on the recovery-completing ACK (including TLP repair at `SEG.ACK == SND.NXT`)
        //   cannot trigger a second congestion cut in the same window (RFC 3168 §6.1.2).
        // - ECN recovery exits strictly on `SEG.ACK > rec` (RFC 3168 §6.1.2 / RFC 8257 §3.3 step 4)
        //   because the last pre-CWR ACK carries `SEG.ACK == rec` with `ECE=1`.
        match self.recovery {
            RecoveryState::None => {}
            RecoveryState::Fast(rec) | RecoveryState::Rto(rec) => {
                //= references/rfc/rfc6675.txt#section-5
                //# An incoming cumulative ACK for a sequence number greater than
                //# RecoveryPoint signals the end of loss recovery, and the loss
                //# recovery phase MUST be terminated.
                if seg_ack.ge(rec) {
                    self.rtx.on_recovery_exit();
                    self.recovery = if self.ecn_enabled && seg_ack == rec {
                        RecoveryState::Ecn(rec)
                    } else {
                        RecoveryState::None
                    };
                }
            }
            RecoveryState::Ecn(rec) => {
                if seg_ack.gt(rec) {
                    self.recovery = RecoveryState::None;
                }
            }
        }

        // Enter loss recovery BEFORE growing cwnd or re-arming TLP when this ACK detected new loss
        // (RFC 6675 §5 / RFC 5681 §3.1).
        if ack_out.newly_lost {
            self.enter_loss_recovery(now_ns);
            schedule_tx = true;
        }

        // RFC 3168 §6.1.2 / RFC 8257 §3.3: deliver per-ACK ECN feedback to congestion control
        // before regular `on_ack` growth so DCTCP updates `alpha` on every window and ECE
        // cuts cwnd at most once per window of data.
        let has_ece = (seg.flags & TCP_ECE) != 0;
        self.process_ecn_ack_feedback(
            seg_ack,
            has_ece,
            ack_out.newly_acked_payload,
            ack_out.rtt_sample_ns,
            now_ns,
        );

        // RFC 5681 §3.1 / RFC 3168 §6.1.2 / RFC 8257 §3.4: credit each newly delivered byte ONCE
        // (unsacked cumACK + newly SACKed). Fast recovery freezes cwnd until `recover` is ACKed;
        // ECN recovery suppresses growth only on ECE-bearing ACKs while non-ECE ACKs grow normally.
        let cc_progress_bytes = ack_out
            .newly_acked_unsacked
            .saturating_add(ack_out.newly_sacked_bytes);
        if ack_out.newly_acked_payload > 0 || ack_out.newly_sacked_bytes > 0 {
            schedule_tx = true;
            if !self.recovery.suppresses_cwnd_growth(has_ece) && cc_progress_bytes > 0 {
                self.cc
                    .on_ack(cc_progress_bytes, ack_out.rtt_sample_ns, now_ns);
            }
        }
        self.sync_stats_after_ack(ack_out.newly_acked_payload);

        // Rearm / cancel RTO & TLP based on remaining unacked flight.
        if !self.rtx.has_unacked() {
            //= references/rfc/rfc6298.txt#section-5
            //# (5.2) When all outstanding data has been acknowledged, turn off the
            //#       retransmission timer.
            self.timers.cancel(TimerKind::Retransmit);
            self.timers.cancel(TimerKind::RackReorder);
            self.timers.cancel(TimerKind::Tlp);
        } else if ack_out.newly_acked_payload > 0 || ack_out.syn_acked || ack_out.fin_acked {
            //= references/rfc/rfc6298.txt#section-5
            //# (5.3) When an ACK is received that acknowledges new data, restart the
            //#       retransmission timer so that it will expire after RTO seconds
            //#       (for the current value of RTO).
            self.timers.arm(
                TimerKind::Retransmit,
                now_ns.saturating_add(self.rtx.rto_ns()),
            );
            if !self.recovery.is_loss_recovery() && !self.rtx.has_active_tlp() {
                self.timers
                    .arm(TimerKind::Tlp, now_ns.saturating_add(self.rtx.tlp_pto_ns()));
            } else {
                self.timers.cancel(TimerKind::Tlp);
            }
        }

        if let Some(dl) = ack_out.rack_reorder_deadline_ns {
            self.timers.arm(TimerKind::RackReorder, dl);
        } else {
            self.timers.cancel(TimerKind::RackReorder);
        }

        // Handle ACK of our FIN (state transitions).
        if ack_out.fin_acked {
            match self.state {
                TcpState::FinWait1 => {
                    self.state = TcpState::FinWait2;
                    if self.shared.is_app_dropped() {
                        self.timers.arm(
                            TimerKind::FinWait2,
                            now_ns.saturating_add(self.fin_wait_2_ns),
                        );
                    }
                }
                TcpState::Closing => {
                    self.enter_time_wait();
                    return false;
                }
                TcpState::LastAck => {
                    self.timers.cancel_all();
                    self.state = TcpState::Closed;
                    self.shared.mark_worker_closed();
                    return false;
                }
                _ => {}
            }
        }

        // RFC 3168 §6.1.3, §6.1.6 & RFC 8257 §3.2: process receiver CWR/CE -> ECE BEFORE
        // the zero-window probe early return so CE-marked window probes echo ECE as required.
        self.process_rx_ecn(seg, ip_ecn, &mut can_stage, stage, now_ns, out);

        // If this was a 1-byte ZWP arriving at RCV.WND == 0, discard unbufferable payload
        // and immediately reply with ACK advertising the current window.
        //= references/rfc/rfc9293.txt#section-3.8.6.1
        //# When the receiving TCP peer has a zero window and a segment arrives,
        //# it must still send an acknowledgment showing its next expected
        //# sequence number and current window (zero).
        if zwp_at_zero_wnd {
            stage.flush_data(&self.shared);
            self.emit_ack(now_ns, out);
            return schedule_tx && !self.is_closed() && !self.is_time_wait();
        }

        // 6. Deliver payload data (batched in-order fast path, or direct / OOO reassembly).
        if !seg.payload.is_empty()
            && matches!(
                self.state,
                TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
            )
        {
            if can_stage && (rcv_wnd as usize) >= seg.payload.len() {
                stage.buf.extend_from_slice(seg.payload);
                self.rcv_nxt = self.rcv_nxt.wrapping_add(seg.payload.len() as u32);
                self.in_order_unacked_segs = self.in_order_unacked_segs.saturating_add(1);
                // During initial slow-start (`quickack_remaining > 0`), emit an ACK every 2
                // segments per RFC 5681 §4.2 / RFC 9293 §3.8.6.3; in steady-state streaming,
                // coalesce ACKs within a burst up to 32 segments (~46 KiB, matching Linux GRO)
                // and emit any remaining >= 2-segment ACK in `flush_rx_batch`.
                //= references/rfc/rfc9293.txt#section-3.8.6.3
                //# An ACK SHOULD be generated for at
                //# least every second full-sized segment or 2*RMSS bytes of new data
                let ack_threshold = if self.quickack_remaining > 0 {
                    self.quickack_remaining = self.quickack_remaining.saturating_sub(1);
                    2
                } else {
                    32
                };
                //= references/rfc/rfc5681.txt#section-4.2
                //# Specifically, an ACK SHOULD be
                //# generated for at least every second full-sized segment, and MUST be
                //# generated within 500 ms of the arrival of the first unacknowledged
                //# packet.
                if self.in_order_unacked_segs >= ack_threshold {
                    stage.flush_data(&self.shared);
                    self.ack_now = true;
                } else if !self.timers.is_armed(TimerKind::DelayedAck) {
                    //= references/rfc/rfc1122.txt
                    //# A TCP SHOULD implement a delayed ACK, but an ACK should not
                    //# be excessively delayed; in particular, the delay MUST be
                    //# less than 0.5 seconds, and in a stream of full-sized
                    //# segments there SHOULD be an ACK for at least every second
                    //# segment.
                    //= references/rfc/rfc9293.txt#section-3.8.6.3
                    //# A TCP endpoint SHOULD implement a delayed ACK (SHLD-18), but an ACK
                    //# should not be excessively delayed; in particular, the delay MUST be
                    //# less than 0.5 seconds (MUST-40).
                    self.timers.arm(
                        TimerKind::DelayedAck,
                        now_ns.saturating_add(self.delayed_ack_ns),
                    );
                }
            } else {
                stage.flush_data(&self.shared);
                if self.shared.is_app_dropped() {
                    //= references/rfc/rfc1122.txt
                    //# If such a host issues a
                    //# CLOSE call while received data is still pending in TCP, or
                    //# if new data is received after CLOSE is called, its TCP
                    //# SHOULD send a RST to show that data was lost.
                    //= references/rfc/rfc9293.txt#section-3.6.1
                    //# If such a host issues a CLOSE call while
                    //# received data is still pending in the TCP connection, or if new data
                    //# is received after CLOSE is called, its TCP implementation SHOULD send
                    //# a RST to show that data was lost (SHLD-3).
                    self.emit_rst(self.rtx.snd_nxt, None, out);
                    self.timers.cancel_all();
                    self.reass.clear();
                    self.state = TcpState::Closed;
                    self.shared.mark_worker_closed();
                    return false;
                }
                self.deliver_rx_payload(seg_seq, seg.payload, now_ns, worker_ooo_avail);
            }
        }

        // 7. Handle FIN (either immediately at rcv_nxt or parked behind OOO gap).
        if has_fin
            && matches!(
                self.state,
                TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
            )
        {
            let fin_seq = seg_seq.wrapping_add(seg.payload.len() as u32);
            if fin_seq == self.rcv_nxt {
                stage.flush_data(&self.shared);
                self.process_in_order_fin(now_ns, out);
            } else if fin_seq.gt(self.rcv_nxt) {
                self.pending_fin_seq = Some(fin_seq);
                // RFC 9293 §3.8.6.3: ACK immediately upon out-of-order FIN.
                self.ack_now = true;
            }
        } else if let Some(fin_seq) = self.pending_fin_seq
            && self.rcv_nxt == fin_seq
        {
            self.pending_fin_seq = None;
            stage.flush_data(&self.shared);
            self.process_in_order_fin(now_ns, out);
        }

        if self.ack_now && self.state != TcpState::Closed {
            stage.flush_data(&self.shared);
            self.emit_ack(now_ns, out);
        }

        schedule_tx && !self.is_closed() && !self.is_time_wait()
    }

    fn decode_peer_window(&self, raw: u16) -> u32 {
        //= references/rfc/rfc7323.txt#section-2.3
        //# The window field (SEG.WND) in the header of every incoming
        //# segment, with the exception of <SYN> segments, MUST be left-
        //# shifted by Snd.Wind.Shift bits before updating SND.WND:
        let shift = if self.wscale_enabled {
            self.snd_wscale
        } else {
            0
        };
        u32::from(raw) << shift
    }

    fn is_in_loss_window(&self) -> bool {
        self.recovery
            .end_seq()
            .is_some_and(|rec| self.rtx.snd_una.lt(rec))
    }

    fn is_in_ecn_recovery(&self, seg_ack: SeqNum) -> bool {
        match self.recovery {
            RecoveryState::None => false,
            RecoveryState::Fast(rec) | RecoveryState::Rto(rec) => self.rtx.snd_una.lt(rec),
            RecoveryState::Ecn(rec) => seg_ack.le(rec),
        }
    }

    fn process_ecn_ack_feedback(
        &mut self,
        seg_ack: SeqNum,
        has_ece: bool,
        newly_acked_payload: u32,
        rtt_sample_ns: Option<u64>,
        now_ns: u64,
    ) {
        if !self.ecn_enabled {
            return;
        }
        if newly_acked_payload > 0 && !has_ece && self.ecn_backoff_shift > 0 {
            self.ecn_backoff_shift = 0;
            if self
                .cc
                .pacing_delay_ns(self.max_seg_payload() as u32)
                .is_none()
            {
                self.pacing_next_tx_ns = 0;
                self.timers.cancel(TimerKind::Pacing);
            }
        }
        // RFC 3168 §6.1.2 / RFC 8257 §3.3: only acceptable ACKs (`SEG.ACK >= SND.UNA`) trigger ECN.
        if newly_acked_payload == 0
            && !(has_ece && seg_ack.ge(self.rtx.snd_una) && self.rtx.has_unacked())
        {
            return;
        }
        let window_ended = if newly_acked_payload > 0 {
            match self.ecn_window_end {
                Some(end) if seg_ack.gt(end) => {
                    self.ecn_window_end = Some(self.rtx.snd_nxt);
                    true
                }
                Some(_) => false,
                None => {
                    self.ecn_window_end = Some(self.rtx.snd_nxt);
                    false
                }
            }
        } else {
            false
        };
        let cwnd_before = self.cc.cwnd();
        let ecn_reduced = self.cc.on_ecn(EcnAckFeedback {
            cum_acked_bytes: newly_acked_payload,
            ece: has_ece,
            window_ended,
            in_recovery: self.is_in_ecn_recovery(seg_ack),
            rtt_ns: rtt_sample_ns,
            now_ns,
        });
        if ecn_reduced {
            self.shared.record_ecn_ce_event();
            self.cwr_pending = true;
            if !self.recovery.is_loss_recovery() {
                self.recovery = RecoveryState::Ecn(self.rtx.snd_nxt);
            }
            // RFC 3168 §6.1.2 / RFC 9438 §4.6: when congestion persists while cwnd was already
            // at or below 1 SMSS, reduce sending rate further using exponential RTO-scale backoff.
            let mss = self.max_seg_payload() as u32;
            if cwnd_before <= mss && self.cc.cwnd() <= mss {
                let shift = self.ecn_backoff_shift.min(6);
                let backoff_ns = self
                    .rtx
                    .rto_ns()
                    .saturating_mul(1u64 << shift)
                    .min(MAX_PERSIST_NS);
                self.ecn_backoff_shift = self.ecn_backoff_shift.saturating_add(1).min(6);
                self.pacing_next_tx_ns = self
                    .pacing_next_tx_ns
                    .max(now_ns.saturating_add(backoff_ns));
                self.timers.arm(TimerKind::Pacing, self.pacing_next_tx_ns);
            }
        }
    }

    fn process_rx_ecn(
        &mut self,
        seg: &TcpSegment<'_>,
        ip_ecn: Option<EcnCodepoint>,
        can_stage: &mut bool,
        stage: &mut RxBatchStage,
        now_ns: u64,
        out: &mut Vec<OutboundTcpSegment>,
    ) {
        if !self.ecn_enabled {
            return;
        }
        let has_cwr = (seg.flags & TCP_CWR) != 0;
        let is_ce = ip_ecn == Some(EcnCodepoint::Ce);
        // CWR is processed before CE per RFC 3168 Errata 3639.
        match self.ecn_mode {
            EcnMode::Disabled => {}
            EcnMode::Rfc3168 => {
                //= references/rfc/rfc3168.txt#section-6.1.3
                //# After a TCP receiver sends an ACK packet with the ECN-Echo bit set,
                //# that TCP receiver continues to set the ECN-Echo flag in all the ACK
                //# packets it sends (whether they acknowledge CE data packets or non-CE
                //# data packets) until it receives a CWR packet (a packet with the CWR
                //# flag set).
                if has_cwr {
                    // RFC 3168 §6.1.3: if previously buffered CE-marked segments await an ACK,
                    // flush them with ECE=1 before CWR clears the latch.
                    if self.ecn_ce_echo && self.in_order_unacked_segs > 0 {
                        stage.flush_data(&self.shared);
                        *can_stage = false;
                        self.emit_ack(now_ns, out);
                    }
                    self.ecn_ce_echo = false;
                }
                //= references/rfc/rfc3168.txt#section-6.1.6
                //# Therefore, if
                //# a window probe arrives with the CE codepoint set, then the receiver
                //# SHOULD respond to the ECN indications.
                if is_ce && !seg.payload.is_empty() {
                    self.ecn_ce_echo = true;
                }
            }
            EcnMode::Dctcp => {
                //= references/rfc/rfc8257.txt#section-3.2
                //# When sending an ACK,
                //# the ECE flag MUST be set if and only if DCTCP.CE is true.
                if !seg.payload.is_empty() {
                    if is_ce != self.ecn_ce_echo {
                        // Flush staged data and any pending delayed ACK for previously buffered
                        // packets under the old `DCTCP.CE` state before toggling (RFC 8257 §3.2).
                        stage.flush_data(&self.shared);
                        *can_stage = false;
                        if self.in_order_unacked_segs > 0 {
                            self.emit_ack(now_ns, out);
                        }
                        self.ecn_ce_echo = is_ce;
                        self.ack_now = true;
                    }
                } else if has_cwr && !is_ce && self.in_order_unacked_segs == 0 {
                    self.ecn_ce_echo = false;
                }
            }
        }
    }

    fn enter_loss_recovery(&mut self, now_ns: u64) {
        self.timers.cancel(TimerKind::Tlp);
        self.quickack_remaining = INITIAL_QUICKACK_SEGS;
        if !self.is_in_loss_window() {
            self.recovery = RecoveryState::Fast(self.rtx.snd_nxt);
            self.cc.on_congestion_event(now_ns);
            if self.ecn_enabled {
                self.cwr_pending = true;
            }
        } else if let RecoveryState::Ecn(rec) = self.recovery {
            // Upgrade an active ECN reduction window to Fast recovery without cutting cwnd twice
            // in the same window of data (RFC 3168 §6.1.2 / RFC 8257 §3.5).
            self.recovery = RecoveryState::Fast(rec);
        }
        self.shared.record_cwnd(self.cc.cwnd());
        self.shared.record_in_flight(self.rtx.pipe_bytes());
    }

    fn deliver_rx_payload(
        &mut self,
        mut seq: SeqNum,
        mut payload: &[u8],
        now_ns: u64,
        worker_ooo_avail: usize,
    ) {
        if seq.lt(self.rcv_nxt) {
            let skip = seq.distance_to(self.rcv_nxt) as usize;
            let dup_len = skip.min(payload.len()) as u32;
            self.reass.record_dsack(seq, seq.wrapping_add(dup_len));
            self.quickack_remaining = INITIAL_QUICKACK_SEGS;
            self.ack_now = true;
            if skip >= payload.len() {
                return;
            }
            payload = &payload[skip..];
            seq = self.rcv_nxt;
        }

        let free_wnd = self.current_rcv_wnd() as usize;
        if free_wnd == 0 {
            self.ack_now = true;
            return;
        }

        if seq == self.rcv_nxt {
            self.shared
                .deliver_in_order_and_reass(payload, &mut self.rcv_nxt, &mut self.reass);

            if !self.reass.is_empty() || self.delayed_ack_ns == 0 {
                self.ack_now = true;
            } else {
                self.in_order_unacked_segs = self.in_order_unacked_segs.saturating_add(1);
                if self.in_order_unacked_segs >= 2 {
                    self.ack_now = true;
                } else if !self.timers.is_armed(TimerKind::DelayedAck) {
                    self.timers.arm(
                        TimerKind::DelayedAck,
                        now_ns.saturating_add(self.delayed_ack_ns),
                    );
                }
            }
        } else {
            //= references/rfc/rfc5681.txt#section-3.2
            //# A TCP receiver SHOULD send an immediate duplicate ACK when an out-
            //# of-order segment arrives.
            // Out-of-order segment: trim to receive window, buffer, and ACK immediately with SACK.
            // Re-arm quick-ACK mode so subsequent recovery segments keep RFC 5681 §4.2 cadence.
            self.quickack_remaining = INITIAL_QUICKACK_SEGS;
            let offset = self.rcv_nxt.distance_to(seq) as usize;
            if offset < free_wnd {
                let take = payload.len().min(free_wnd - offset);
                let _ = self
                    .reass
                    .insert(self.rcv_nxt, seq, &payload[..take], worker_ooo_avail);
            }
            self.ack_now = true;
        }
    }

    fn process_in_order_fin(&mut self, now_ns: u64, out: &mut Vec<OutboundTcpSegment>) {
        self.pending_fin_seq = None;
        self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
        self.shared.mark_rx_eof();
        match self.state {
            TcpState::Established => {
                self.state = TcpState::CloseWait;
                self.emit_ack(now_ns, out);
            }
            TcpState::FinWait1 => {
                self.state = TcpState::Closing;
                self.emit_ack(now_ns, out);
            }
            TcpState::FinWait2 => {
                self.emit_ack(now_ns, out);
                self.enter_time_wait();
            }
            _ => {
                self.emit_ack(now_ns, out);
            }
        }
    }

    //= references/rfc/rfc9293.txt#section-3.6.1
    //# When a connection is closed actively, it MUST linger in the TIME-WAIT
    //# state for a time 2xMSL (Maximum Segment Lifetime) (MUST-13).
    fn enter_time_wait(&mut self) {
        self.timers.cancel_all();
        self.state = TcpState::TimeWait;
        self.reass.clear();
        self.shared.mark_worker_closed();
    }

    /// Check application state changes (drop, `SHUT_WR`, window update, keepalive) and emit
    /// outbound TCP segments (cwnd/pipe/snd_wnd-gated retransmits, TSO or MSS data, FIN, ACKs).
    ///
    /// Returns `true` if the per-tick segment budget was reached while more ready TX work remains.
    pub(crate) fn poll_tx(
        &mut self,
        now_ns: u64,
        max_segments: usize,
        offloads: OffloadCaps,
        payload_pool: &mut Vec<Vec<u8>>,
        out: &mut Vec<OutboundTcpSegment>,
    ) -> bool {
        if matches!(
            self.state,
            TcpState::Closed | TcpState::Listen | TcpState::TimeWait
        ) {
            return false;
        }

        let app = self.shared.take_app_poll_state();

        if let Some(ka) = app.keepalive_update {
            self.keepalive = ka;
            if let Some(params) = ka
                && self.state == TcpState::Established
            {
                self.timers.arm(
                    TimerKind::Keepalive,
                    self.last_rx_ns.saturating_add(params.idle_ns),
                );
            } else {
                self.timers.cancel(TimerKind::Keepalive);
            }
        }

        // Handle application drop (abortive RST on handshake/unread data per RFC 1122 §4.2.2.13,
        // FinWait2 orphan timeout, or graceful FIN otherwise).
        if app.app_dropped {
            match self.state {
                TcpState::SynSent => {
                    self.timers.cancel_all();
                    self.state = TcpState::Closed;
                    self.shared.mark_worker_closed();
                    return false;
                }
                TcpState::SynReceived => {
                    self.emit_rst(self.rtx.snd_nxt, None, out);
                    self.timers.cancel_all();
                    self.state = TcpState::Closed;
                    self.shared.mark_worker_closed();
                    return false;
                }
                TcpState::Established
                | TcpState::CloseWait
                | TcpState::FinWait1
                | TcpState::FinWait2
                    if app.has_unread_rx =>
                {
                    self.emit_rst(self.rtx.snd_nxt, Some(self.rcv_nxt), out);
                    self.timers.cancel_all();
                    self.state = TcpState::Closed;
                    self.reass.clear();
                    self.shared.mark_worker_closed();
                    return false;
                }
                TcpState::FinWait2 if !self.timers.is_armed(TimerKind::FinWait2) => {
                    self.timers.arm(
                        TimerKind::FinWait2,
                        now_ns.saturating_add(self.fin_wait_2_ns),
                    );
                }
                _ => {}
            }
        }

        // 1. Immediate window update ACK if application freed receive buffer space.
        if app.window_update_needed
            && matches!(
                self.state,
                TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
            )
        {
            self.ack_now = true;
        }

        // 2. Retransmit segments marked lost by RACK/SACK/RTO, strictly gated by cwnd,
        //    RFC 6675 §4 `pipe`, and `snd_wnd` (RFC 6298 §5.4 / RFC 6675 §5).
        let mut emitted = 0usize;
        let mut hit_budget_with_work = false;
        while emitted < max_segments {
            let Some(peek) = self.rtx.peek_next_lost_retransmit() else {
                break;
            };
            if !peek.is_syn {
                let pipe = self.rtx.pipe_bytes();
                let cwnd_room = self.cc.cwnd().saturating_sub(pipe);
                let seg_span = peek.len.max(1);
                let within_cwnd = cwnd_room >= seg_span || (pipe == 0 && cwnd_room > 0);
                let dist = self.rtx.snd_una.distance_to(peek.end_seq());
                // RFC 7323 §2.4 Rule 4: allow up to 1 window-scale unit of retraction on first retransmit.
                //= references/rfc/rfc7323.txt#section-2.4
                //# 4)  On first retransmission, or if the sequence number is out of
                //#     window by less than 2^Rcv.Wind.Shift, then do normal
                //#     retransmission(s) without regard to the receiver window as long
                //#     as the original segment was in window when it was sent.
                let wscale_slack = if self.wscale_enabled {
                    1u32 << self.snd_wscale
                } else {
                    0
                };
                let within_wnd =
                    !peek.retransmitted || dist <= self.snd_wnd.saturating_add(wscale_slack);
                if !within_cwnd || !within_wnd {
                    break;
                }
            }
            let Some(seg) = self.rtx.pop_next_lost_retransmit(now_ns) else {
                break;
            };
            self.emit_retransmit_segment(seg, now_ns, out);
            emitted += 1;
        }
        if emitted >= max_segments && self.rtx.peek_next_lost_retransmit().is_some() {
            hit_budget_with_work = true;
        }

        // 3. Transmit new payload bytes (and/or FIN) in Established or CloseWait.
        let want_fin = (app.tx_shutdown || app.app_dropped)
            && !self.fin_queued
            && matches!(self.state, TcpState::Established | TcpState::CloseWait);

        if matches!(self.state, TcpState::Established | TcpState::CloseWait)
            && (app.has_tx_bytes || want_fin)
        {
            let mss = self.max_seg_payload();
            let in_flight_total = self.rtx.snd_una.distance_to(self.rtx.snd_nxt);
            let peer_wnd_rem = self.snd_wnd.saturating_sub(in_flight_total);
            let cwnd_rem = self.cc.cwnd().saturating_sub(self.rtx.pipe_bytes());
            let mut budget = peer_wnd_rem.min(cwnd_rem) as usize;

            if (app.has_tx_bytes || want_fin)
                && self.snd_wnd == 0
                && !self.timers.is_armed(TimerKind::Persist)
            {
                self.timers.arm(
                    TimerKind::Persist,
                    now_ns.saturating_add(self.persist_backoff_ns),
                );
            }

            let use_tso = offloads.tx_tcp_tso
                && !self.recovery.is_loss_recovery()
                && self.rtx.peek_next_lost_retransmit().is_none()
                && self.pacing_next_tx_ns <= now_ns;
            let max_tso = if offloads.max_tso_payload > 0 {
                (offloads.max_tso_payload as usize).min(self.max_tso_payload)
            } else {
                self.max_tso_payload
            }
            .min(MAX_SAFE_TSO_PAYLOAD)
            .max(mss);

            let mut tx_empty = !app.has_tx_bytes;
            while emitted < max_segments && budget > 0 && !tx_empty {
                if self.pacing_next_tx_ns > now_ns {
                    if self.cc.pacing_delay_ns(mss as u32).is_some() || self.ecn_backoff_shift > 0 {
                        self.timers.arm(TimerKind::Pacing, self.pacing_next_tx_ns);
                        break;
                    }
                    self.pacing_next_tx_ns = 0;
                    self.timers.cancel(TimerKind::Pacing);
                }
                // RFC 9293 §3.8.6.2.1 (MUST-38): sender SWS avoidance for sub-MSS windows.
                //= references/rfc/rfc9293.txt#section-3.8.6.2.1
                //# A TCP implementation MUST include a SWS avoidance algorithm in the
                //# sender (MUST-38).
                let in_flight_now = self.rtx.snd_una.distance_to(self.rtx.snd_nxt);
                if !self.sws_override
                    && budget < mss
                    && (self.max_snd_wnd == 0 || budget < (self.max_snd_wnd / 2) as usize)
                {
                    let tx_queued = self.shared.tx_buffered_bytes();
                    if in_flight_now > 0 || tx_queued > budget {
                        if in_flight_now == 0 && !self.timers.is_armed(TimerKind::Persist) {
                            self.timers.arm(
                                TimerKind::Persist,
                                now_ns.saturating_add(self.persist_backoff_ns),
                            );
                        }
                        break;
                    }
                }

                // Force a single-MSS segment when `TCP_CWR` is pending so NICs lacking TSO-ECN
                // CWR clearing never replicate CWR onto later packets in a TSO super-segment.
                let seg_use_tso = use_tso && !(self.ecn_enabled && self.cwr_pending);
                let chunk_cap = if seg_use_tso && budget >= mss * 2 {
                    let raw = budget.min(max_tso);
                    // Align TSO super-segments to whole MSS multiples so hardware TSO never
                    // emits unnecessary runt tail segments mid-stream.
                    (raw / mss) * mss
                } else {
                    budget.min(mss)
                };

                let mut payload = payload_pool.pop().unwrap_or_default();
                payload.clear();
                let TxPullOutcome {
                    taken,
                    tx_empty: now_empty,
                    raw_wnd,
                } = self.shared.take_tx_chunk_with_window(
                    chunk_cap,
                    &mut payload,
                    self.rx_window_state(),
                );
                tx_empty = now_empty;
                if taken == 0 {
                    recycle_tcp_payload_buf(payload_pool, payload);
                    break;
                }
                self.sws_override = false;
                if self.snd_wnd > 0 {
                    self.timers.cancel(TimerKind::Persist);
                }

                // Piggyback FIN only if at least 1 byte of window remains beyond `taken`.
                let send_fin = want_fin && tx_empty && !self.fin_queued && budget > taken;
                let seq = self.rtx.snd_nxt;
                let is_tso_super = seg_use_tso && taken > mss;
                let fin_flag = if send_fin {
                    RecordFin::Yes
                } else {
                    RecordFin::No
                };
                self.rtx.record_data_sent(&payload, mss, fin_flag, now_ns);
                self.shared.record_in_flight(self.rtx.pipe_bytes());
                if send_fin {
                    self.fin_queued = true;
                    self.transition_on_fin_sent();
                }

                let set_cwr = self.ecn_enabled && self.cwr_pending;
                if set_cwr {
                    //= references/rfc/rfc3168.txt#section-6.1.2
                    //# When the TCP data sender is ready to set the CWR bit after reducing
                    //# the congestion window, it SHOULD set the CWR bit only on the first
                    //# new data packet that it transmits.
                    self.cwr_pending = false;
                }
                let flags = TCP_ACK
                    | if tx_empty { TCP_PSH } else { 0 }
                    | if send_fin { TCP_FIN } else { 0 }
                    | if set_cwr { TCP_CWR } else { 0 };
                //= references/rfc/rfc3168.txt#section-6.1.2
                //# When only one ECT codepoint is needed by a sender for all packets sent on a TCP connection,
                //# ECT(0) SHOULD be used.
                let ecn = self.ecn_enabled.then_some(EcnCodepoint::Ect0);
                let tso_segsz = if is_tso_super { mss as u16 } else { 0 };
                self.push_ack_segment_with_wnd(
                    AckSegMeta {
                        seq,
                        flags,
                        ecn,
                        sack: SackPolicy::Omit,
                        tso_segsz,
                        ack_clear: AckClear::Clear,
                    },
                    raw_wnd,
                    payload,
                    now_ns,
                    out,
                );

                if let Some(delay_ns) = self.cc.pacing_delay_ns(taken as u32)
                    && delay_ns > 0
                {
                    self.pacing_next_tx_ns = now_ns.saturating_add(delay_ns);
                    self.timers.arm(TimerKind::Pacing, self.pacing_next_tx_ns);
                } else {
                    self.pacing_next_tx_ns = 0;
                    self.timers.cancel(TimerKind::Pacing);
                }

                budget = budget.saturating_sub(taken + usize::from(send_fin));
                emitted += 1;
            }

            if emitted >= max_segments && budget > 0 && !tx_empty {
                hit_budget_with_work = true;
            }

            // Emit standalone FIN only when TX ring is drained AND >= 1 byte of window & budget remain.
            let in_flight_now = self.rtx.snd_una.distance_to(self.rtx.snd_nxt);
            let fin_wnd_ok = self.snd_wnd > in_flight_now;
            if want_fin && !self.fin_queued && tx_empty && fin_wnd_ok && emitted < max_segments {
                let seq = self.rtx.snd_nxt;
                self.rtx.record_data_sent(&[], mss, RecordFin::Yes, now_ns);
                self.shared.record_in_flight(self.rtx.pipe_bytes());
                self.fin_queued = true;
                self.transition_on_fin_sent();
                self.push_ack_segment(
                    AckSegMeta {
                        seq,
                        flags: TCP_FIN | TCP_ACK,
                        ecn: None,
                        sack: SackPolicy::Include,
                        tso_segsz: 0,
                        ack_clear: AckClear::Clear,
                    },
                    Vec::new(),
                    now_ns,
                    out,
                );
                emitted += 1;
            } else if want_fin && !self.fin_queued && tx_empty && fin_wnd_ok {
                hit_budget_with_work = true;
            }
        }

        // Only arm/re-arm RTO & TLP when segments were actually emitted (prevents TLP starvation
        // when `poll_tx` runs with `budget == 0`).
        if emitted > 0 && self.rtx.has_unacked() {
            if !self.timers.is_armed(TimerKind::Retransmit) {
                //= references/rfc/rfc6298.txt#section-5
                //# (5.1) Every time a packet containing data is sent (including a
                //#       retransmission), if the timer is not running, start it running
                //#       so that it will expire after RTO seconds (for the current value
                //#       of RTO).
                self.timers.arm(
                    TimerKind::Retransmit,
                    now_ns.saturating_add(self.rtx.rto_ns()),
                );
            }
            if !self.recovery.is_loss_recovery() && !self.rtx.has_active_tlp() {
                self.timers
                    .arm(TimerKind::Tlp, now_ns.saturating_add(self.rtx.tlp_pto_ns()));
            }
        }

        // 4. Emit standalone ACK if still needed (e.g. window update with no piggybacked data).
        if self.ack_now {
            self.emit_ack(now_ns, out);
        }

        hit_budget_with_work
    }

    fn transition_on_fin_sent(&mut self) {
        self.state = match self.state {
            TcpState::Established => TcpState::FinWait1,
            TcpState::CloseWait => TcpState::LastAck,
            other => other,
        };
    }

    /// Drive all expired per-connection timers at `now_ns`.
    ///
    /// Returns `true` if timer handling created follow-up TX work (e.g. RACK marked segments lost).
    pub(crate) fn poll_timers(&mut self, now_ns: u64, out: &mut Vec<OutboundTcpSegment>) -> bool {
        if matches!(
            self.state,
            TcpState::Closed | TcpState::Listen | TcpState::TimeWait
        ) {
            return false;
        }

        let mut schedule_tx = false;

        // 1. Delayed ACK expiry.
        if self.timers.take_expired(TimerKind::DelayedAck, now_ns) {
            self.emit_ack(now_ns, out);
        }

        // 2. RACK reorder timer expiry (RFC 8985 §6.2).
        if self.timers.take_expired(TimerKind::RackReorder, now_ns) {
            let (newly_lost, next_dl) = self.rtx.detect_rack_losses(now_ns);
            if let Some(dl) = next_dl {
                self.timers.arm(TimerKind::RackReorder, dl);
            }
            if newly_lost {
                self.enter_loss_recovery(now_ns);
                schedule_tx = true;
            } else {
                self.shared.record_in_flight(self.rtx.pipe_bytes());
            }
        }

        // 3. Retransmission Timeout (RTO, RFC 6298 §5.4–5.6): takes precedence over TLP when
        //    both have elapsed; retransmit ONLY the oldest segment (`1 SMSS`, matching `cwnd`).
        if self.timers.take_expired(TimerKind::Retransmit, now_ns) && self.rtx.has_unacked() {
            self.timers.cancel(TimerKind::Tlp);
            self.shared.record_rto_timeout();
            let max_retries = match self.state {
                TcpState::SynSent | TcpState::SynReceived => self.max_syn_retries,
                _ => self.max_rto_retries,
            };
            if self.rtx.rto_backoff() >= max_retries {
                self.timers.cancel_all();
                self.state = TcpState::Closed;
                self.reass.clear();
                self.shared.record_in_flight(0);
                self.shared.fail_and_close(io::ErrorKind::TimedOut);
                return false;
            }
            self.cc.on_rto(now_ns);
            self.shared.record_cwnd(self.cc.cwnd());
            self.quickack_remaining = INITIAL_QUICKACK_SEGS;
            if !matches!(self.state, TcpState::SynSent | TcpState::SynReceived) {
                //= references/rfc/rfc6675.txt#section-5.1
                //# If an RTO occurs during loss recovery as specified in this document,
                //# RecoveryPoint MUST be set to HighData.  Further, the new value of
                //# RecoveryPoint MUST be preserved and the loss recovery algorithm
                //# outlined in this document MUST be terminated.  In addition, a new
                //# recovery phase (as described in Section 5) MUST NOT be initiated
                //# until HighACK is greater than or equal to the new value of
                //# RecoveryPoint.
                self.recovery = RecoveryState::Rto(self.rtx.snd_nxt);
                if self.ecn_enabled {
                    self.cwr_pending = true;
                }
            }
            let first_seg = self.rtx.on_rto(now_ns);
            self.shared.record_in_flight(self.rtx.pipe_bytes());
            //= references/rfc/rfc6298.txt#section-5
            //# (5.6) Start the retransmission timer, such that it expires after RTO
            //#       seconds (for the value of RTO after the doubling operation
            //#       outlined in 5.5).
            self.timers.arm(
                TimerKind::Retransmit,
                now_ns.saturating_add(self.rtx.rto_ns()),
            );
            if let Some(seg) = first_seg {
                self.emit_retransmit_segment(seg, now_ns, out);
            }
        }

        // 4. Tail Loss Probe expiry (RFC 8985 §7.2–7.3): emit probe only outside loss
        //    recovery with no active TLP episode, and ensure RTO is armed.
        if self.timers.take_expired(TimerKind::Tlp, now_ns)
            && !self.recovery.is_loss_recovery()
            && !self.rtx.has_active_tlp()
            && self.rtx.has_unacked()
            && self.rtx.peek_next_lost_retransmit().is_none()
            && matches!(
                self.state,
                TcpState::Established
                    | TcpState::FinWait1
                    | TcpState::CloseWait
                    | TcpState::LastAck
            )
            && let Some(seg) = self.rtx.select_tlp_retransmit(now_ns)
        {
            self.emit_retransmit_segment(seg, now_ns, out);
            //= references/rfc/rfc8985.txt#section-7.3
            //# After attempting to send a loss probe, regardless of whether a loss
            //# probe was sent, the sender MUST re-arm the RTO timer, not the PTO
            //# timer, if the FlightSize is not zero.
            if !self.timers.is_armed(TimerKind::Retransmit) {
                //= references/rfc/rfc6298.txt#section-5
                //# (5.1) Every time a packet containing data is sent (including a
                //#       retransmission), if the timer is not running, start it running
                //#       so that it will expire after RTO seconds (for the current value
                //#       of RTO).
                self.timers.arm(
                    TimerKind::Retransmit,
                    now_ns.saturating_add(self.rtx.rto_ns()),
                );
            }
        }

        // 5. Persist Zero-Window Probe (RFC 9293 §3.8.6.1) or Sender SWS override (§3.8.6.2.1).
        if self.timers.take_expired(TimerKind::Persist, now_ns) && self.shared.has_tx_or_shutdown()
        {
            //= references/rfc/rfc9293.txt#section-3.8.6.1
            //# Probing of zero (offered) windows MUST be supported (MUST-36).
            if self.snd_wnd == 0 {
                self.emit_zero_window_probe(now_ns, out);
                //= references/rfc/rfc9293.txt#section-3.8.6.1
                //# and SHOULD increase exponentially the interval
                //# between successive probes (SHLD-30).
                self.persist_backoff_ns = self
                    .persist_backoff_ns
                    .saturating_mul(2)
                    .min(MAX_PERSIST_NS);
                self.timers.arm(
                    TimerKind::Persist,
                    now_ns.saturating_add(self.persist_backoff_ns),
                );
            } else {
                self.sws_override = true;
                schedule_tx = true;
            }
        }

        // 6. Keepalive probe (RFC 9293 §3.8.4).
        if self.timers.take_expired(TimerKind::Keepalive, now_ns)
            && self.state == TcpState::Established
            && let Some(ka) = self.keepalive
        {
            if self.keepalive_probes_sent >= ka.retries {
                self.emit_rst(self.rtx.snd_nxt, Some(self.rcv_nxt), out);
                self.timers.cancel_all();
                self.state = TcpState::Closed;
                self.reass.clear();
                self.shared.fail_and_close(io::ErrorKind::TimedOut);
                return false;
            }
            self.keepalive_probes_sent += 1;
            self.emit_zero_window_probe(now_ns, out);
            self.timers
                .arm(TimerKind::Keepalive, now_ns.saturating_add(ka.interval_ns));
        }

        // 7. Orphaned FIN_WAIT_2 timeout (prevents permanent TCB leaks after app drop).
        if self.timers.take_expired(TimerKind::FinWait2, now_ns)
            && self.state == TcpState::FinWait2
            && self.shared.is_app_dropped()
        {
            self.timers.cancel_all();
            self.state = TcpState::Closed;
            self.reass.clear();
            self.shared.mark_worker_closed();
            return false;
        }

        // 8. Pacing gate expiry (Swift sub-MSS pacing and RFC 3168 persistent-ECE 1-SMSS backoff).
        if self.timers.take_expired(TimerKind::Pacing, now_ns) {
            schedule_tx = true;
        }

        schedule_tx
    }
}
