use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io;
use std::mem;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use atomic_waker::AtomicWaker;

use crate::checksum::ipv4_header_checksum;
use crate::device::OffloadCaps;
use crate::error::AioductDpdkNetError;
use crate::tcp::cc::{CongestionControl, Cubic, Dctcp, DctcpConfig, Swift, SwiftConfig};
use crate::tcp::seq::{SeqNum, now_ns_to_ts_ms, ts_lt};
use crate::tcp::socket::{
    DirtyQueue, DpdkTcpConnect, DpdkTcpListener, ListenerShared, TcpConnStats, TcpSocketShared,
    TcpWorkerStats,
};
use crate::tcp::tcb::{OutboundTcpSegment, RxBatchStage, Tcb, TcbStart, TcpState};
use crate::tcp::timer::TimerWheel;
use crate::wire::{
    EcnCodepoint, IP_PROTO_TCP, IPV4_MIN_HDR_LEN, TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN, TcpOptions,
    TcpSegment,
};

/// Maximum compact `TIME_WAIT` entries retained per worker.
const MAX_TIME_WAIT_ENTRIES: usize = 4096;

/// Factory constructing a per-connection [`CongestionControl`] instance from `(initial_mss, max_cwnd)`.
pub type CcFactory = Arc<dyn Fn(u32, u32) -> Box<dyn CongestionControl> + Send + Sync>;

/// Outcome returned by [`TcpTable::on_rx`] for one incoming TCP segment.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TcpRxOutcome {
    /// `true` if the segment matched a live connection, `TIME_WAIT` entry, or listener.
    pub(crate) handled: bool,
    /// Index in the TX scratch vector after any prior connection's staged RX batch was flushed.
    pub(crate) emitted_start: usize,
}

/// Explicit Congestion Notification (ECN) operating mode for TCP connections (RFC 3168 / RFC 8257).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum EcnMode {
    /// Do not negotiate or emit ECN codepoints (default).
    #[default]
    Disabled,
    /// RFC 3168 classic ECN negotiation, `ECT(0)` marking on new data segments, and `ECE`/`CWR` signaling.
    Rfc3168,
    /// RFC 8257 Data Center TCP ECN mode: negotiates RFC 3168 ECN, uses RFC 8257 §3.2
    /// CE-state-transition immediate ACKs on receive, and marks `ECT(0)` on data/SYN/SYN-ACK/RST packets.
    Dctcp,
}

/// Configuration for the pure-Rust per-worker TCP engine ([`TcpTable`]).
#[derive(Clone)]
#[non_exhaustive]
pub struct TcpConfig {
    /// Per-connection receive buffer capacity in bytes (default: 4 MiB).
    pub rx_buffer_bytes: usize,
    /// Per-connection transmit buffer capacity in bytes (default: 4 MiB).
    pub tx_buffer_bytes: usize,
    /// Per-connection out-of-order reassembly buffer cap in bytes (default: 4 MiB).
    pub max_ooo_bytes: usize,
    /// Aggregate per-worker out-of-order reassembly buffer cap in bytes (default: 64 MiB).
    pub worker_max_ooo_bytes: usize,
    /// Delayed ACK timer in nanoseconds (`0` disables delayed ACK; default: 40 ms).
    pub delayed_ack_ns: u64,
    /// Minimum RTO in nanoseconds (default: 200 ms).
    pub min_rto_ns: u64,
    /// `TIME_WAIT` 2MSL duration in nanoseconds (default: 60 s).
    pub time_wait_ns: u64,
    /// Maximum SYN / SYN-ACK retransmission retries before failing with `TimedOut`.
    pub max_syn_retries: u32,
    /// Maximum established-state RTO retries before failing with `TimedOut`.
    pub max_rto_retries: u32,
    /// Default incoming accept backlog capacity per [`DpdkTcpListener`].
    pub listen_backlog: usize,
    /// Maximum payload bytes packed into a single hardware TSO super-segment (default: 32 KiB).
    pub max_tso_payload: usize,
    /// Explicit Congestion Notification (ECN) operating mode (default: [`EcnMode::Disabled`]).
    pub ecn_mode: EcnMode,
    /// Optional pluggable congestion-control factory (defaults to RFC 9438 [`Cubic`]).
    pub cc_factory: Option<CcFactory>,
    /// Initial offset within the worker's ephemeral port slice (modulo slice length; default: `0`).
    ///
    /// Staggering this offset across workers balances initial source-port parities and low bits
    /// across LACP and ECMP hash buckets even when `split_port_range` produces aligned boundaries.
    pub ephemeral_port_offset: u16,
    /// Step between consecutive ephemeral port allocations within the worker's slice (default: `1`).
    ///
    /// Values `> 1` are rounded up to the nearest odd stride coprime to the slice length so every
    /// port in the slice is visited once per cycle while consecutive dials flip LACP/ECMP buckets.
    pub ephemeral_port_stride: u16,
}

impl fmt::Debug for TcpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpConfig")
            .field("rx_buffer_bytes", &self.rx_buffer_bytes)
            .field("tx_buffer_bytes", &self.tx_buffer_bytes)
            .field("max_ooo_bytes", &self.max_ooo_bytes)
            .field("worker_max_ooo_bytes", &self.worker_max_ooo_bytes)
            .field("delayed_ack_ns", &self.delayed_ack_ns)
            .field("min_rto_ns", &self.min_rto_ns)
            .field("time_wait_ns", &self.time_wait_ns)
            .field("max_syn_retries", &self.max_syn_retries)
            .field("max_rto_retries", &self.max_rto_retries)
            .field("listen_backlog", &self.listen_backlog)
            .field("max_tso_payload", &self.max_tso_payload)
            .field("ecn_mode", &self.ecn_mode)
            .field("cc_factory", &self.cc_factory.is_some())
            .field("ephemeral_port_offset", &self.ephemeral_port_offset)
            .field("ephemeral_port_stride", &self.ephemeral_port_stride)
            .finish()
    }
}

impl Default for TcpConfig {
    fn default() -> Self {
        Self {
            rx_buffer_bytes: 4 * 1024 * 1024,
            tx_buffer_bytes: 4 * 1024 * 1024,
            max_ooo_bytes: 4 * 1024 * 1024,
            worker_max_ooo_bytes: 64 * 1024 * 1024,
            delayed_ack_ns: 40_000_000,
            min_rto_ns: 200_000_000,
            time_wait_ns: 60_000_000_000,
            max_syn_retries: 5,
            max_rto_retries: 10,
            listen_backlog: 1024,
            max_tso_payload: 32 * 1024,
            ecn_mode: EcnMode::Disabled,
            cc_factory: None,
            ephemeral_port_offset: 0,
            ephemeral_port_stride: 1,
        }
    }
}

impl TcpConfig {
    /// Configure LACP/ECMP ephemeral source-port spreading within this worker's port slice.
    #[must_use]
    pub const fn with_ephemeral_port_spread(mut self, offset: u16, stride: u16) -> Self {
        self.ephemeral_port_offset = offset;
        self.ephemeral_port_stride = stride;
        self
    }
    /// Configure the Explicit Congestion Notification (ECN) mode for TCP connections.
    #[must_use]
    pub const fn with_ecn_mode(mut self, mode: EcnMode) -> Self {
        self.ecn_mode = mode;
        self
    }

    /// Configure a custom per-connection [`CongestionControl`] factory.
    #[must_use]
    pub fn with_cc_factory(mut self, factory: CcFactory) -> Self {
        self.cc_factory = Some(factory);
        self
    }

    /// Select RFC 9438 [`Cubic`] congestion control (the default).
    #[must_use]
    pub fn with_cubic(mut self) -> Self {
        self.cc_factory = Some(Cubic::factory());
        self
    }

    /// Select RFC 8257 [`Dctcp`] congestion control and enable [`EcnMode::Dctcp`].
    #[must_use]
    pub fn with_dctcp(mut self, config: DctcpConfig) -> Self {
        self.ecn_mode = EcnMode::Dctcp;
        self.cc_factory = Some(Dctcp::factory(config));
        self
    }

    /// Select Swift-style delay-based [`Swift`] congestion control.
    #[must_use]
    pub fn with_swift(mut self, config: SwiftConfig) -> Self {
        self.cc_factory = Some(Swift::factory(config));
        self
    }

    pub(crate) fn make_cc(&self, initial_mss: u32, max_cwnd: u32) -> Box<dyn CongestionControl> {
        match &self.cc_factory {
            Some(factory) => factory(initial_mss, max_cwnd),
            None => Box::new(Cubic::new(initial_mss, max_cwnd)),
        }
    }
}

/// 4-tuple identifying a TCP connection on a worker owning a single local IPv4 address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TcpTuple {
    /// Local TCP port.
    pub local_port: u16,
    /// Remote IPv4 address and TCP port.
    pub remote: SocketAddrV4,
}

/// Events emitted when TCP listeners or connections are bound or released on a worker.
///
/// Mirrors [`crate::UdpPortEvent`] so NIC flow-steering layers (`rte_flow`) can install
/// or remove hardware queue rules dynamically.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TcpPortEvent {
    /// A passive TCP listener was bound on `local_port`.
    ListenerBound(u16),
    /// A passive TCP listener on `local_port` was dropped and released.
    ListenerReleased(u16),
    /// An active or accepted TCP connection tuple was registered on this worker.
    ConnectionBound {
        /// Local TCP port.
        local_port: u16,
        /// Remote IPv4 socket address.
        remote: SocketAddrV4,
    },
    /// A TCP connection tuple left active state and released its local port/flow.
    ConnectionReleased {
        /// Local TCP port.
        local_port: u16,
        /// Remote IPv4 socket address.
        remote: SocketAddrV4,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum WheelKey {
    Conn(TcpTuple),
    TimeWait(TcpTuple),
}

/// Compact `TIME_WAIT` record (~32 bytes) preserving 2MSL protection without holding socket rings.
#[derive(Clone, Copy, Debug)]
struct TimeWaitEntry {
    rcv_nxt: SeqNum,
    snd_nxt: SeqNum,
    ts_enabled: bool,
    ts_recent: u32,
    expires_ns: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct RetiredConnCounters {
    tx_bytes: u64,
    rx_bytes: u64,
    retransmits: u64,
    ecn_ce_events: u64,
    rto_timeouts: u64,
}

impl RetiredConnCounters {
    fn fold(&mut self, st: TcpConnStats) {
        self.tx_bytes = self.tx_bytes.saturating_add(st.tx_bytes);
        self.rx_bytes = self.rx_bytes.saturating_add(st.rx_bytes);
        self.retransmits = self.retransmits.saturating_add(st.retransmits);
        self.ecn_ce_events = self.ecn_ce_events.saturating_add(st.ecn_ce_events);
        self.rto_timeouts = self.rto_timeouts.saturating_add(st.rto_timeouts);
    }
}

/// Per-worker pure-Rust TCP listener, connection, timing wheel, and `TIME_WAIT` table.
pub struct TcpTable {
    local_ip: Ipv4Addr,
    local_mtu: u16,
    ephemeral_start: u16,
    ephemeral_end: u16,
    ephemeral_stride: usize,
    next_ephemeral: u16,
    config: TcpConfig,
    driver_waker: Arc<AtomicWaker>,
    dirty_queue: Arc<DirtyQueue>,
    listeners_dirty: Arc<AtomicBool>,
    listeners: HashMap<u16, Arc<ListenerShared>>,
    conns: HashMap<TcpTuple, Tcb>,
    time_wait: HashMap<TcpTuple, TimeWaitEntry>,
    wheel: TimerWheel<WheelKey>,
    ready_tx: VecDeque<TcpTuple>,
    ready_tx_set: HashSet<TcpTuple>,
    deferred_syn_timers: Vec<TcpTuple>,
    dirty_scratch: Vec<TcpTuple>,
    expired_scratch: Vec<WheelKey>,
    rx_stage_tuple: Option<TcpTuple>,
    rx_stage: RxBatchStage,
    worker_ooo_bytes: usize,
    retired_stats: RetiredConnCounters,
    events: VecDeque<TcpPortEvent>,
    pending_reincarnated_tw: Vec<(TcpTuple, TimeWaitEntry)>,
    isn_counter: u64,
    shutdown: bool,
}

impl TcpTable {
    /// Create a new per-worker TCP table.
    #[must_use]
    pub fn new(
        local_ip: Ipv4Addr,
        local_mtu: u16,
        ephemeral_ports: RangeInclusive<u16>,
        config: TcpConfig,
        driver_waker: Arc<AtomicWaker>,
    ) -> Self {
        let start = (*ephemeral_ports.start()).max(1);
        let end = (*ephemeral_ports.end()).max(start);
        let span = usize::from(end - start) + 1;
        let offset = usize::from(config.ephemeral_port_offset) % span;
        let ephemeral_stride = coprime_port_stride(span, usize::from(config.ephemeral_port_stride));
        Self {
            local_ip,
            local_mtu,
            ephemeral_start: start,
            ephemeral_end: end,
            ephemeral_stride,
            next_ephemeral: start + (offset as u16),
            config,
            driver_waker,
            dirty_queue: Arc::new(DirtyQueue::new()),
            listeners_dirty: Arc::new(AtomicBool::new(false)),
            listeners: HashMap::new(),
            conns: HashMap::new(),
            time_wait: HashMap::new(),
            wheel: TimerWheel::new(),
            ready_tx: VecDeque::with_capacity(64),
            ready_tx_set: HashSet::with_capacity(64),
            deferred_syn_timers: Vec::new(),
            dirty_scratch: Vec::with_capacity(64),
            expired_scratch: Vec::with_capacity(64),
            rx_stage_tuple: None,
            rx_stage: RxBatchStage::new(),
            worker_ooo_bytes: 0,
            retired_stats: RetiredConnCounters::default(),
            events: VecDeque::new(),
            pending_reincarnated_tw: Vec::new(),
            isn_counter: 1,
            shutdown: false,
        }
    }

    /// Return `true` when there are no active listeners, connections, or `TIME_WAIT` entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.listeners.is_empty() && self.conns.is_empty() && self.time_wait.is_empty()
    }

    /// Return `true` if connections still have queued TX work waiting for the next poll budget.
    #[must_use]
    pub fn has_ready_tx(&self) -> bool {
        !self.ready_tx.is_empty() || !self.deferred_syn_timers.is_empty()
    }

    /// Return the number of currently active TCP connections (excluding `TIME_WAIT`).
    #[must_use]
    pub fn active_connection_count(&self) -> usize {
        self.conns.len()
    }

    /// Return the number of currently active TCP listeners.
    #[must_use]
    pub fn active_listener_count(&self) -> usize {
        self.listeners.len()
    }

    /// Return the number of compact `TIME_WAIT` entries currently tracked.
    #[must_use]
    pub fn time_wait_count(&self) -> usize {
        self.time_wait.len()
    }

    /// Return the aggregate out-of-order reassembly bytes currently buffered across this worker.
    #[must_use]
    pub fn worker_ooo_bytes(&self) -> usize {
        self.worker_ooo_bytes
    }

    /// Return the local ports of all currently bound TCP listeners.
    #[must_use]
    pub fn active_listener_ports(&self) -> Vec<u16> {
        self.listeners.keys().copied().collect()
    }

    /// Return all active TCP connection tuples.
    #[must_use]
    pub fn active_connections(&self) -> Vec<TcpTuple> {
        self.conns.keys().copied().collect()
    }

    /// Return a lock-free health and traffic snapshot for an active connection `tuple`.
    #[must_use]
    pub fn conn_stats(&self, tuple: TcpTuple) -> Option<TcpConnStats> {
        self.conns.get(&tuple).map(Tcb::stats)
    }

    /// Return aggregated health and traffic statistics across active and closed connections on this worker.
    #[must_use]
    pub fn worker_stats(&self) -> TcpWorkerStats {
        let mut agg = TcpWorkerStats {
            active_connections: self.conns.len(),
            total_tx_bytes: self.retired_stats.tx_bytes,
            total_rx_bytes: self.retired_stats.rx_bytes,
            total_retransmits: self.retired_stats.retransmits,
            total_ecn_ce_events: self.retired_stats.ecn_ce_events,
            total_rto_timeouts: self.retired_stats.rto_timeouts,
            ..TcpWorkerStats::default()
        };
        let mut srtt_sum: u128 = 0;
        let mut min_srtt = u64::MAX;
        for tcb in self.conns.values() {
            let st = tcb.stats();
            if st.srtt_ns > 0 {
                agg.rtt_sampled_connections = agg.rtt_sampled_connections.saturating_add(1);
                srtt_sum = srtt_sum.saturating_add(u128::from(st.srtt_ns));
                min_srtt = min_srtt.min(st.srtt_ns);
                agg.max_srtt_ns = agg.max_srtt_ns.max(st.srtt_ns);
            }
            agg.total_tx_bytes = agg.total_tx_bytes.saturating_add(st.tx_bytes);
            agg.total_rx_bytes = agg.total_rx_bytes.saturating_add(st.rx_bytes);
            agg.total_retransmits = agg.total_retransmits.saturating_add(st.retransmits);
            agg.total_ecn_ce_events = agg.total_ecn_ce_events.saturating_add(st.ecn_ce_events);
            agg.total_rto_timeouts = agg.total_rto_timeouts.saturating_add(st.rto_timeouts);
        }
        if agg.rtt_sampled_connections > 0 {
            agg.min_srtt_ns = min_srtt;
            agg.avg_srtt_ns =
                (srtt_sum / (agg.rtt_sampled_connections as u128)).min(u128::from(u64::MAX)) as u64;
        }
        agg
    }

    /// Return `true` if there are queued TCP port bind/release events.
    #[must_use]
    pub fn has_events(&self) -> bool {
        !self.events.is_empty()
    }

    /// Drain pending TCP listener/connection bind and release events.
    pub fn drain_events(&mut self, out: &mut Vec<TcpPortEvent>) -> usize {
        let count = self.events.len();
        out.extend(self.events.drain(..));
        count
    }

    /// Bind a passive TCP listener on `requested_port` (or an ephemeral port when `None`/`Some(0)`).
    pub fn listen(
        &mut self,
        requested_port: Option<u16>,
    ) -> Result<DpdkTcpListener, AioductDpdkNetError> {
        if self.shutdown {
            return Err(AioductDpdkNetError::InvalidConfig(
                "TCP table has been shut down",
            ));
        }
        self.reap_dropped_listeners();
        let port = match requested_port {
            Some(0) | None => self.alloc_ephemeral_port(None)?,
            Some(p) => {
                if self.listeners.contains_key(&p) {
                    return Err(AioductDpdkNetError::PortInUse { port: p });
                }
                p
            }
        };
        let shared = Arc::new(ListenerShared::new(
            SocketAddrV4::new(self.local_ip, port),
            self.config.listen_backlog,
            Arc::clone(&self.driver_waker),
            Arc::clone(&self.listeners_dirty),
        ));
        self.listeners.insert(port, Arc::clone(&shared));
        self.events.push_back(TcpPortEvent::ListenerBound(port));
        Ok(DpdkTcpListener::new(shared))
    }

    /// Initiate an active TCP connection to `remote`, allocating a local port immediately
    /// and emitting the initial `SYN` into `out`.
    pub(crate) fn connect(
        &mut self,
        remote: SocketAddrV4,
        requested_port: Option<u16>,
        now_ns: u64,
        defer_syn_timer: bool,
        out: &mut Vec<OutboundTcpSegment>,
    ) -> Result<DpdkTcpConnect, AioductDpdkNetError> {
        if self.shutdown {
            return Err(AioductDpdkNetError::InvalidConfig(
                "TCP table has been shut down",
            ));
        }
        let local_port = match requested_port {
            Some(0) | None => self.alloc_ephemeral_port(Some(remote))?,
            Some(p) => {
                let candidate = TcpTuple {
                    local_port: p,
                    remote,
                };
                if self.conns.contains_key(&candidate) || self.time_wait.contains_key(&candidate) {
                    return Err(AioductDpdkNetError::PortInUse { port: p });
                }
                p
            }
        };
        let tuple = TcpTuple { local_port, remote };
        let iss = self.generate_isn(local_port, remote, now_ns);
        let mss_hint = u32::from(self.local_mtu.saturating_sub(40).max(536));
        let shared = Arc::new(TcpSocketShared::new(
            SocketAddrV4::new(self.local_ip, local_port),
            remote,
            self.config.rx_buffer_bytes,
            self.config.tx_buffer_bytes,
            mss_hint,
            Arc::clone(&self.driver_waker),
            Arc::clone(&self.dirty_queue),
        ));
        let mut tcb = Tcb::new_active(
            TcbStart {
                tuple,
                iss,
                local_mtu: self.local_mtu,
            },
            &self.config,
            Arc::clone(&shared),
            now_ns,
            defer_syn_timer,
            out,
        );
        sync_tcb_wheel(&mut self.wheel, tuple, &mut tcb);
        self.conns.insert(tuple, tcb);
        if defer_syn_timer {
            self.deferred_syn_timers.push(tuple);
        }
        self.events
            .push_back(TcpPortEvent::ConnectionBound { local_port, remote });
        Ok(DpdkTcpConnect::new(shared))
    }

    fn abort_conn_tcb(&mut self, tuple: TcpTuple) {
        if self.rx_stage_tuple == Some(tuple) {
            self.rx_stage_tuple = None;
            self.rx_stage.clear();
        }
        if let Some(tcb) = self.conns.remove(&tuple) {
            self.retired_stats.fold(tcb.stats());
            self.worker_ooo_bytes = self.worker_ooo_bytes.saturating_sub(tcb.ooo_bytes());
            self.wheel.cancel(WheelKey::Conn(tuple));
            self.ready_tx_set.remove(&tuple);
            self.deferred_syn_timers.retain(|&t| t != tuple);
            tcb.shared.fail_and_close(io::ErrorKind::ConnectionAborted);
        }
    }

    /// Abort a newly created TCB before its initial `SYN` or `SYN-ACK` leaves the wire
    /// (for example when a hardware `rte_flow` installation hook fails), removing its
    /// pending [`TcpPortEvent::ConnectionBound`] event so no orphaned rule is tracked.
    pub(crate) fn abort_untransmitted(&mut self, tuple: TcpTuple) {
        self.abort_conn_tcb(tuple);
        if let Some(pos) = self.events.iter().rposition(|ev| {
            matches!(
                *ev,
                TcpPortEvent::ConnectionBound { local_port, remote }
                    if local_port == tuple.local_port && remote == tuple.remote
            )
        }) {
            let _ = self.events.remove(pos);
        }
    }

    /// Drain pending RX-phase [`TcpPortEvent`]s emitted by a single packet in exact FIFO order
    /// and invoke `on_event` before any `SYN-ACK` from that packet leaves the wire.
    ///
    /// Returns `true` if a [`TcpPortEvent::ConnectionBound`] event was rejected by `on_event`
    /// (in which case its TCB has been aborted, any reincarnated `TIME_WAIT` entry has been
    /// restored per RFC 9293 §3.10.7.4, and the caller must discard segments emitted by that
    /// packet).
    pub(crate) fn process_rx_events(
        &mut self,
        mut on_event: impl FnMut(TcpPortEvent) -> bool,
    ) -> bool {
        let mut rejected = false;
        while let Some(ev) = self.events.pop_front() {
            let keep = on_event(ev);
            if !keep && let TcpPortEvent::ConnectionBound { local_port, remote } = ev {
                let tuple = TcpTuple { local_port, remote };
                self.abort_conn_tcb(tuple);
                if let Some(pos) = self
                    .pending_reincarnated_tw
                    .iter()
                    .rposition(|(t, _)| *t == tuple)
                {
                    let (_, tw) = self.pending_reincarnated_tw.swap_remove(pos);
                    self.time_wait.insert(tuple, tw);
                    self.wheel
                        .schedule(WheelKey::TimeWait(tuple), tw.expires_ns);
                }
                rejected = true;
            }
        }
        self.pending_reincarnated_tw.clear();
        rejected
    }

    /// Clear stashed `TIME_WAIT` reincarnation rollback entries when no event hook runs.
    pub(crate) fn clear_pending_reincarnations(&mut self) {
        self.pending_reincarnated_tw.clear();
    }

    /// Commit any staged in-order RX payload and emit a burst-ending cumulative ACK if needed.
    pub(crate) fn finish_rx_batch(&mut self, now_ns: u64, out: &mut Vec<OutboundTcpSegment>) {
        let Some(tuple) = self.rx_stage_tuple.take() else {
            return;
        };
        let mut stage = mem::replace(&mut self.rx_stage, RxBatchStage::empty());
        let _ = self.mutate_tcb(tuple, now_ns, |tcb| {
            tcb.flush_rx_batch(&mut stage, now_ns, out);
            false
        });
        stage.clear();
        self.rx_stage = stage;
    }

    /// Process an incoming IPv4 TCP segment addressed to `self.local_ip`.
    pub(crate) fn on_rx(
        &mut self,
        src_ip: Ipv4Addr,
        ip_ecn: Option<EcnCodepoint>,
        seg: &TcpSegment<'_>,
        now_ns: u64,
        out: &mut Vec<OutboundTcpSegment>,
    ) -> TcpRxOutcome {
        let remote = SocketAddrV4::new(src_ip, seg.src_port);
        let tuple = TcpTuple {
            local_port: seg.dst_port,
            remote,
        };

        if self.rx_stage_tuple.is_some() && self.rx_stage_tuple != Some(tuple) {
            self.finish_rx_batch(now_ns, out);
        }
        let emitted_start = out.len();

        // 1. Existing active connection fast path.
        if self.conns.contains_key(&tuple) {
            let worker_avail = self
                .config
                .worker_max_ooo_bytes
                .saturating_sub(self.worker_ooo_bytes);
            let mut stage = mem::replace(&mut self.rx_stage, RxBatchStage::empty());
            let schedule_tx = self.mutate_tcb(tuple, now_ns, |tcb| {
                tcb.on_segment(seg, ip_ecn, now_ns, worker_avail, &mut stage, out)
            });
            let needs_batch_flush = self
                .conns
                .get(&tuple)
                .is_some_and(|tcb| !stage.is_empty() || tcb.has_pending_rx_batch_ack());
            if needs_batch_flush {
                self.rx_stage_tuple = Some(tuple);
            } else {
                stage.clear();
                self.rx_stage_tuple = None;
            }
            self.rx_stage = stage;
            if schedule_tx {
                self.enqueue_ready_tx(tuple);
            }
            return TcpRxOutcome {
                handled: true,
                emitted_start,
            };
        }

        // 2. Compact TIME_WAIT table handling (RFC 9293 §3.10.7.4 + RFC 7323 PAWS & §3.2).
        let mut reincarnate_min_iss: Option<SeqNum> = None;
        if let Some(tw) = self.time_wait.get(&tuple).copied() {
            let has_rst = (seg.flags & TCP_RST) != 0;
            if has_rst {
                return TcpRxOutcome {
                    handled: true,
                    emitted_start,
                };
            }
            let has_syn = (seg.flags & TCP_SYN) != 0;
            let has_ack = (seg.flags & TCP_ACK) != 0;
            let has_fin = (seg.flags & TCP_FIN) != 0;

            let is_pure_syn = has_syn && !has_ack;
            let syn_fresh = if tw.ts_enabled {
                seg.options.timestamps.is_some_and(|(tv, _)| {
                    ts_lt(tw.ts_recent, tv)
                        || (tv == tw.ts_recent && SeqNum(seg.seq).gt(tw.rcv_nxt))
                })
            } else {
                SeqNum(seg.seq).gt(tw.rcv_nxt)
            };
            if is_pure_syn && self.listeners.contains_key(&seg.dst_port) && syn_fresh {
                if let Some(removed) = self.time_wait.remove(&tuple) {
                    self.pending_reincarnated_tw.push((tuple, removed));
                }
                self.wheel.cancel(WheelKey::TimeWait(tuple));
                reincarnate_min_iss = Some(tw.snd_nxt);
            } else {
                // Only reply with ACK to retransmitted FINs or non-empty old segments;
                // never ACK a bare empty ACK (prevents simultaneous-close ACK storms).
                if has_fin && let Some(entry) = self.time_wait.get_mut(&tuple) {
                    entry.expires_ns = now_ns.saturating_add(self.config.time_wait_ns);
                    self.wheel
                        .schedule(WheelKey::TimeWait(tuple), entry.expires_ns);
                }
                if has_fin || !seg.payload.is_empty() || has_syn {
                    // RFC 7323 §3.2: include Timestamps option if negotiated on the prior connection.
                    let options = if tw.ts_enabled {
                        TcpOptions {
                            timestamps: Some((now_ns_to_ts_ms(now_ns), tw.ts_recent)),
                            ..TcpOptions::default()
                        }
                    } else {
                        TcpOptions::default()
                    };
                    out.push(OutboundTcpSegment {
                        dst_ip: src_ip,
                        src_port: seg.dst_port,
                        dst_port: seg.src_port,
                        seq: tw.snd_nxt.0,
                        ack: tw.rcv_nxt.0,
                        flags: TCP_ACK,
                        window: 0,
                        ecn: None,
                        options,
                        payload: Vec::new(),
                        tso_segsz: 0,
                    });
                }
                return TcpRxOutcome {
                    handled: true,
                    emitted_start,
                };
            }
        }

        // 3. Passive listener matching incoming SYN.
        if let Some(listener) = self.listeners.get(&seg.dst_port).cloned() {
            if (seg.flags & TCP_RST) != 0 {
                //= references/rfc/rfc9293.txt#section-3.10.7.2
                //# An incoming RST should be ignored.  Return.
                return TcpRxOutcome {
                    handled: true,
                    emitted_start,
                };
            }
            if (seg.flags & TCP_ACK) != 0 {
                //= references/rfc/rfc9293.txt#section-3.10.7.2
                //# An acceptable reset segment should be
                //# formed for any arriving ACK-bearing segment.  The RST should be
                //# formatted as follows:
                //#
                //#    <SEQ=SEG.ACK><CTL=RST>
                out.push(OutboundTcpSegment {
                    dst_ip: src_ip,
                    src_port: seg.dst_port,
                    dst_port: seg.src_port,
                    seq: seg.ack,
                    ack: 0,
                    flags: TCP_RST,
                    window: 0,
                    ecn: None,
                    options: TcpOptions::default(),
                    payload: Vec::new(),
                    tso_segsz: 0,
                });
                return TcpRxOutcome {
                    handled: true,
                    emitted_start,
                };
            }
            if (seg.flags & TCP_SYN) != 0 {
                if listener.is_app_dropped() {
                    self.emit_closed_rst(src_ip, seg, out);
                    return TcpRxOutcome {
                        handled: false,
                        emitted_start,
                    };
                }
                let mut iss = self.generate_isn(seg.dst_port, remote, now_ns);
                //= references/rfc/rfc1122.txt
                //# assigns its initial sequence number for the new
                //# connection to be larger than the largest sequence
                //# number it used on the previous connection incarnation,
                if let Some(prev_snd_nxt) = reincarnate_min_iss
                    && iss.le(prev_snd_nxt)
                {
                    iss = prev_snd_nxt.wrapping_add(65_536);
                }
                let mss_hint = u32::from(self.local_mtu.saturating_sub(40).max(536));
                let shared = Arc::new(TcpSocketShared::new(
                    SocketAddrV4::new(self.local_ip, seg.dst_port),
                    remote,
                    self.config.rx_buffer_bytes,
                    self.config.tx_buffer_bytes,
                    mss_hint,
                    Arc::clone(&self.driver_waker),
                    Arc::clone(&self.dirty_queue),
                ));
                let mut tcb = Tcb::new_passive(
                    TcbStart {
                        tuple,
                        iss,
                        local_mtu: self.local_mtu,
                    },
                    seg,
                    &self.config,
                    shared,
                    listener,
                    now_ns,
                    out,
                );
                sync_tcb_wheel(&mut self.wheel, tuple, &mut tcb);
                self.conns.insert(tuple, tcb);
                self.events.push_back(TcpPortEvent::ConnectionBound {
                    local_port: seg.dst_port,
                    remote,
                });
                return TcpRxOutcome {
                    handled: true,
                    emitted_start,
                };
            }
            return TcpRxOutcome {
                handled: true,
                emitted_start,
            };
        }

        // 4. Closed port: emit RFC 9293 §3.10.7.1 RST (never reply to RST).
        self.emit_closed_rst(src_ip, seg, out);
        TcpRxOutcome {
            handled: false,
            emitted_start,
        }
    }

    /// Apply a validated RFC 1191 ICMP Fragmentation Needed quote to a matching TCP connection.
    pub(crate) fn on_icmp_frag_needed(&mut self, quoted_ip: &[u8], next_hop_mtu: u16) {
        if quoted_ip.len() < IPV4_MIN_HDR_LEN + 8 {
            return;
        }
        //= references/rfc/rfc1191.txt#section-3
        //# Hosts MUST be able to deal with Datagram Too Big messages that do not
        //# include the next-hop MTU, since it is not feasible to upgrade all the
        //# routers in the Internet in any finite time.  A Datagram Too Big
        //# message from an unmodified router can be recognized by the presence
        //# of a zero in the (newly-defined) Next-Hop MTU field.
        let effective_mtu = if next_hop_mtu == 0 {
            // RFC 1191 §5: fall back to the conservative 576-octet PMTU (MSS 536).
            576
        } else if next_hop_mtu < 576 {
            return;
        } else {
            next_hop_mtu
        };
        if (quoted_ip[0] >> 4) != 4 {
            return;
        }
        let ihl = usize::from(quoted_ip[0] & 0x0f) * 4;
        if ihl < IPV4_MIN_HDR_LEN || quoted_ip.len() < ihl + 8 {
            return;
        }
        if ipv4_header_checksum(&quoted_ip[..ihl]) != 0 {
            return;
        }
        if quoted_ip[9] != IP_PROTO_TCP {
            return;
        }
        let src_ip = Ipv4Addr::new(quoted_ip[12], quoted_ip[13], quoted_ip[14], quoted_ip[15]);
        if src_ip != self.local_ip {
            return;
        }
        let dst_ip = Ipv4Addr::new(quoted_ip[16], quoted_ip[17], quoted_ip[18], quoted_ip[19]);
        let tcp_hdr = &quoted_ip[ihl..];
        let local_port = u16::from_be_bytes([tcp_hdr[0], tcp_hdr[1]]);
        let remote_port = u16::from_be_bytes([tcp_hdr[2], tcp_hdr[3]]);
        let quoted_seq = SeqNum(u32::from_be_bytes([
            tcp_hdr[4], tcp_hdr[5], tcp_hdr[6], tcp_hdr[7],
        ]));

        let tuple = TcpTuple {
            local_port,
            remote: SocketAddrV4::new(dst_ip, remote_port),
        };
        if let Some(tcb) = self.conns.get_mut(&tuple) {
            // RFC 5961 / RFC 1191 validation: quoted sequence number must lie inside `[SND.UNA, SND.NXT)`.
            if quoted_seq.ge(tcb.rtx.snd_una) && quoted_seq.lt(tcb.rtx.snd_nxt) {
                tcb.apply_pmtu(effective_mtu);
            }
        }
    }

    /// Advance expired timers via the hierarchical [`TimerWheel`] and drain outbound segments
    /// only for active/dirty connections (`O(expired + active)`, zero idle-connection scans).
    pub(crate) fn poll_timers_and_tx(
        &mut self,
        now_ns: u64,
        max_segments: usize,
        offloads: OffloadCaps,
        payload_pool: &mut Vec<Vec<u8>>,
        out: &mut Vec<OutboundTcpSegment>,
    ) {
        if self.listeners_dirty.swap(false, Ordering::AcqRel) {
            self.reap_dropped_listeners();
        }

        // 0. Arm any initial SYN timers deferred from `connect_tcp` calls outside `poll_once`.
        if !self.deferred_syn_timers.is_empty() {
            let pending = mem::take(&mut self.deferred_syn_timers);
            for tuple in pending {
                if let Some(tcb) = self.conns.get_mut(&tuple) {
                    tcb.arm_deferred_syn_timer(now_ns);
                    sync_tcb_wheel(&mut self.wheel, tuple, tcb);
                }
            }
        }

        // 1. Drain expired entries from the O(1) hierarchical timing wheel.
        self.expired_scratch.clear();
        let mut expired = mem::take(&mut self.expired_scratch);
        self.wheel.poll_expired(now_ns, &mut expired);
        for key in expired.drain(..) {
            match key {
                WheelKey::TimeWait(tuple) => {
                    self.time_wait.remove(&tuple);
                }
                WheelKey::Conn(tuple) => {
                    let schedule_tx = self.mutate_tcb(tuple, now_ns, |tcb| {
                        tcb.wheel_deadline_ns = None;
                        tcb.poll_timers(now_ns, out)
                    });
                    if schedule_tx {
                        self.enqueue_ready_tx(tuple);
                    }
                }
            }
        }
        self.expired_scratch = expired;

        // 2. Fold application-signaled dirty tuples into `ready_tx` in O(dirty).
        self.dirty_scratch.clear();
        let mut dirty = mem::take(&mut self.dirty_scratch);
        self.dirty_queue.drain_into(&mut dirty);
        for tuple in dirty.drain(..) {
            if let Some(tcb) = self.conns.get(&tuple) {
                tcb.shared.clear_dirty();
                self.enqueue_ready_tx(tuple);
            }
        }
        self.dirty_scratch = dirty;

        // 3. Service only ready connections up to `max_segments`, rotating fairly when budgeted.
        let before = out.len();
        let initial_ready = self.ready_tx.len();
        for _ in 0..initial_ready {
            let emitted_so_far = out.len().saturating_sub(before);
            let remaining = max_segments.saturating_sub(emitted_so_far);
            if remaining == 0 {
                break;
            }
            let Some(tuple) = self.ready_tx.pop_front() else {
                break;
            };
            self.ready_tx_set.remove(&tuple);

            let requeue = self.mutate_tcb(tuple, now_ns, |tcb| {
                tcb.poll_tx(now_ns, remaining, offloads, payload_pool, out)
            });
            if requeue && self.conns.contains_key(&tuple) {
                self.enqueue_ready_tx(tuple);
            }
        }

        // Wake the driver if budgeted TX work remains so callers never sleep with queued sends.
        if !self.ready_tx.is_empty() {
            self.driver_waker.wake();
        }
    }

    /// Return the exact earliest armed timer deadline across all connections and `TIME_WAIT` entries in `O(1)`.
    #[must_use]
    pub fn next_timer_deadline_ns(&self) -> Option<u64> {
        self.wheel.next_deadline_ns()
    }

    /// Inspect current [`TcpState`] for a connection tuple (primarily for diagnostics and tests).
    #[must_use]
    pub fn connection_state(&self, tuple: TcpTuple) -> Option<TcpState> {
        if let Some(tcb) = self.conns.get(&tuple) {
            Some(tcb.state)
        } else if self.time_wait.contains_key(&tuple) {
            Some(TcpState::TimeWait)
        } else {
            None
        }
    }

    #[cfg(test)]
    pub(crate) fn connection_mss_and_una(&self, tuple: TcpTuple) -> Option<(u16, u32)> {
        self.conns
            .get(&tuple)
            .map(|tcb| (tcb.eff_mss, tcb.rtx.snd_una.0))
    }

    #[cfg(test)]
    pub(crate) fn connection_ecn_enabled(&self, tuple: TcpTuple) -> Option<bool> {
        self.conns.get(&tuple).map(|tcb| tcb.ecn_enabled())
    }

    /// Shut down all active listeners and connections, waking all pending tasks with `BrokenPipe`.
    pub fn shutdown_all(&mut self) {
        self.shutdown = true;
        for (port, listener) in self.listeners.drain() {
            listener.close_from_worker();
            self.events.push_back(TcpPortEvent::ListenerReleased(port));
        }
        for (tuple, tcb) in self.conns.drain() {
            self.retired_stats.fold(tcb.stats());
            self.worker_ooo_bytes = self.worker_ooo_bytes.saturating_sub(tcb.ooo_bytes());
            tcb.shared.fail_and_close(io::ErrorKind::BrokenPipe);
            self.events.push_back(TcpPortEvent::ConnectionReleased {
                local_port: tuple.local_port,
                remote: tuple.remote,
            });
        }
        self.time_wait.clear();
        self.wheel.clear();
        self.ready_tx.clear();
        self.ready_tx_set.clear();
        self.deferred_syn_timers.clear();
        self.pending_reincarnated_tw.clear();
        self.rx_stage_tuple = None;
        self.rx_stage.clear();
        self.worker_ooo_bytes = 0;
    }

    /// Shared helper updating worker OOO accounting, timing wheel registration, and terminal cleanup.
    fn mutate_tcb(
        &mut self,
        tuple: TcpTuple,
        now_ns: u64,
        op: impl FnOnce(&mut Tcb) -> bool,
    ) -> bool {
        let mut result = false;
        if let Some(tcb) = self.conns.get_mut(&tuple) {
            let before_ooo = tcb.ooo_bytes();
            result = op(tcb);
            let after_ooo = tcb.ooo_bytes();
            self.worker_ooo_bytes = self
                .worker_ooo_bytes
                .saturating_sub(before_ooo)
                .saturating_add(after_ooo);
            sync_tcb_wheel(&mut self.wheel, tuple, tcb);
        }
        self.finish_conn_if_terminal(tuple, now_ns);
        result
    }

    fn enqueue_ready_tx(&mut self, tuple: TcpTuple) {
        if self.ready_tx_set.insert(tuple) {
            self.ready_tx.push_back(tuple);
        }
    }

    fn retire_removed_tcb(&mut self, tuple: TcpTuple, tcb: &Tcb) {
        self.retired_stats.fold(tcb.stats());
        self.worker_ooo_bytes = self.worker_ooo_bytes.saturating_sub(tcb.ooo_bytes());
        self.wheel.cancel(WheelKey::Conn(tuple));
        tcb.shared.mark_worker_closed();
        self.events.push_back(TcpPortEvent::ConnectionReleased {
            local_port: tuple.local_port,
            remote: tuple.remote,
        });
    }

    fn finish_conn_if_terminal(&mut self, tuple: TcpTuple, now_ns: u64) {
        let status = self
            .conns
            .get(&tuple)
            .map(|t| (t.is_closed(), t.is_time_wait()));
        match status {
            Some((true, _)) => {
                if let Some(tcb) = self.conns.remove(&tuple) {
                    self.retire_removed_tcb(tuple, &tcb);
                }
            }
            Some((_, true)) => {
                if let Some(tcb) = self.conns.remove(&tuple) {
                    self.retire_removed_tcb(tuple, &tcb);
                    if self.config.time_wait_ns > 0 {
                        if self.time_wait.len() >= MAX_TIME_WAIT_ENTRIES
                            && let Some((&oldest_key, _)) = self
                                .time_wait
                                .iter()
                                .min_by_key(|(_, entry)| entry.expires_ns)
                        {
                            self.time_wait.remove(&oldest_key);
                            self.wheel.cancel(WheelKey::TimeWait(oldest_key));
                        }
                        let expires_ns = now_ns.saturating_add(self.config.time_wait_ns);
                        self.time_wait.insert(
                            tuple,
                            TimeWaitEntry {
                                rcv_nxt: tcb.rcv_nxt,
                                snd_nxt: tcb.rtx.snd_nxt,
                                ts_enabled: tcb.ts_enabled(),
                                ts_recent: tcb.ts_recent(),
                                expires_ns,
                            },
                        );
                        self.wheel.schedule(WheelKey::TimeWait(tuple), expires_ns);
                    }
                }
            }
            _ => {}
        }
    }

    fn reap_dropped_listeners(&mut self) {
        let dropped: Vec<u16> = self
            .listeners
            .iter()
            .filter_map(|(&port, l)| l.is_app_dropped().then_some(port))
            .collect();
        for port in dropped {
            self.listeners.remove(&port);
            self.events.push_back(TcpPortEvent::ListenerReleased(port));
            let orphan_syn_rcvd: Vec<TcpTuple> = self
                .conns
                .iter()
                .filter_map(|(&tuple, tcb)| {
                    (tuple.local_port == port
                        && tcb.state == TcpState::SynReceived
                        && tcb.listener.as_ref().is_some_and(|l| l.is_app_dropped()))
                    .then_some(tuple)
                })
                .collect();
            for tuple in orphan_syn_rcvd {
                if let Some(tcb) = self.conns.remove(&tuple) {
                    self.retire_removed_tcb(tuple, &tcb);
                }
            }
        }
    }

    fn emit_closed_rst(
        &self,
        src_ip: Ipv4Addr,
        seg: &TcpSegment<'_>,
        out: &mut Vec<OutboundTcpSegment>,
    ) {
        //= references/rfc/rfc9293.txt#section-3.10.7.1
        //# An incoming
        //# segment containing a RST is discarded.  An incoming segment not
        //# containing a RST causes a RST to be sent in response.
        if (seg.flags & TCP_RST) != 0 {
            return;
        }
        //= references/rfc/rfc9293.txt#section-3.10.7.1
        //# If the ACK bit is off, sequence number zero is used,
        //#
        //#    <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>
        //#
        //# If the ACK bit is on,
        //#
        //#    <SEQ=SEG.ACK><CTL=RST>
        let (seq, ack, flags) = if (seg.flags & TCP_ACK) != 0 {
            (seg.ack, 0, TCP_RST)
        } else {
            let seg_len = seg.payload.len() as u32
                + u32::from((seg.flags & TCP_SYN) != 0)
                + u32::from((seg.flags & TCP_FIN) != 0);
            (0, seg.seq.wrapping_add(seg_len), TCP_RST | TCP_ACK)
        };
        out.push(OutboundTcpSegment {
            dst_ip: src_ip,
            src_port: seg.dst_port,
            dst_port: seg.src_port,
            seq,
            ack,
            flags,
            window: 0,
            ecn: None,
            options: TcpOptions::default(),
            payload: Vec::new(),
            tso_segsz: 0,
        });
    }

    fn alloc_ephemeral_port(
        &mut self,
        remote: Option<SocketAddrV4>,
    ) -> Result<u16, AioductDpdkNetError> {
        let span = usize::from(self.ephemeral_end.saturating_sub(self.ephemeral_start)) + 1;
        let stride = self.ephemeral_stride;
        for _ in 0..span {
            let candidate = self.next_ephemeral;
            let rel = usize::from(candidate.saturating_sub(self.ephemeral_start));
            let next_rel = (rel + stride) % span;
            self.next_ephemeral = self.ephemeral_start + (next_rel as u16);
            let busy = if let Some(remote) = remote {
                let tuple = TcpTuple {
                    local_port: candidate,
                    remote,
                };
                self.conns.contains_key(&tuple)
                    || self.time_wait.contains_key(&tuple)
                    || self.listeners.contains_key(&candidate)
            } else {
                self.listeners.contains_key(&candidate)
                    || self.conns.keys().any(|t| t.local_port == candidate)
            };
            if !busy {
                return Ok(candidate);
            }
        }
        Err(AioductDpdkNetError::EphemeralPortsExhausted)
    }

    fn generate_isn(&mut self, local_port: u16, remote: SocketAddrV4, now_ns: u64) -> SeqNum {
        // RFC 9293 §3.4.1: 4-microsecond clock + deterministic per-tuple hash.
        self.isn_counter = self.isn_counter.wrapping_add(1);
        let clock = (now_ns / 4_000) as u32;
        let mut h: u64 = 0x517c_c1b7_2722_0a95;
        h ^= u64::from(u32::from(self.local_ip));
        h = h.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        h ^= u64::from(u32::from(*remote.ip()));
        h = h.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        h ^= (u64::from(local_port) << 16) | u64::from(remote.port());
        h ^= self.isn_counter.wrapping_mul(0x2545_f491_4f6c_dd1d);
        SeqNum(clock.wrapping_add((h ^ (h >> 32)) as u32))
    }
}

impl Drop for TcpTable {
    fn drop(&mut self) {
        if !self.shutdown {
            self.shutdown_all();
        }
    }
}

fn gcd_usize(mut a: usize, mut b: usize) -> usize {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Select an allocation stride coprime to `span` so every port in the slice is visited once per
/// cycle. Prefers odd strides when `desired > 1` so sequential allocations flip LACP/ECMP parity.
fn coprime_port_stride(span: usize, desired: usize) -> usize {
    if span <= 1 || desired <= 1 {
        return 1;
    }
    let mut cand = desired % span;
    if cand == 0 {
        cand = 1;
    }
    if cand.is_multiple_of(2) {
        cand = (cand + 1) % span;
        if cand == 0 {
            cand = 1;
        }
    }
    for _ in 0..span {
        if gcd_usize(cand, span) == 1 {
            return cand;
        }
        cand = (cand + 2) % span;
        if cand == 0 {
            cand = 1;
        }
    }
    1
}

fn sync_tcb_wheel(wheel: &mut TimerWheel<WheelKey>, tuple: TcpTuple, tcb: &mut Tcb) {
    let desired = tcb.timers.earliest();
    if desired != tcb.wheel_deadline_ns {
        tcb.wheel_deadline_ns = desired;
        match desired {
            Some(dl) => wheel.schedule(WheelKey::Conn(tuple), dl),
            None => wheel.cancel(WheelKey::Conn(tuple)),
        }
    }
}
