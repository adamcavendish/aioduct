use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::io::{self, IoSlice};
use std::mem;
use std::net::SocketAddrV4;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use aioduct::io::{PollRead, PollWrite, ReadStatus};
use atomic_waker::AtomicWaker;
use parking_lot::Mutex;

use crate::tcp::reass::ReassemblyQueue;
use crate::tcp::ring::ByteRing;
use crate::tcp::seq::SeqNum;
use crate::tcp::table::TcpTuple;

/// TCP keepalive parameters configured on a [`DpdkTcpStream`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct KeepaliveParams {
    pub(crate) idle_ns: u64,
    pub(crate) interval_ns: u64,
    pub(crate) retries: u32,
}

/// Snapshot of application-side stream state consumed by the worker's `Tcb::poll_tx`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AppPollState {
    pub(crate) app_dropped: bool,
    pub(crate) tx_shutdown: bool,
    pub(crate) has_unread_rx: bool,
    pub(crate) window_update_needed: bool,
    pub(crate) has_tx_bytes: bool,
    pub(crate) keepalive_update: Option<Option<KeepaliveParams>>,
}

/// Bounded lock-encapsulated queue of connections with pending application-side activity.
pub(crate) struct DirtyQueue {
    tuples: Mutex<VecDeque<TcpTuple>>,
}

impl DirtyQueue {
    pub(crate) fn new() -> Self {
        Self {
            tuples: Mutex::new(VecDeque::with_capacity(64)),
        }
    }

    pub(crate) fn push(&self, tuple: TcpTuple) {
        self.tuples.lock().push_back(tuple);
    }

    pub(crate) fn drain_into(&self, out: &mut Vec<TcpTuple>) {
        let mut q = self.tuples.lock();
        out.extend(q.drain(..));
    }
}

struct StreamIoState {
    rx: ByteRing,
    tx: ByteRing,
    rx_eof: bool,
    tx_shutdown: bool,
    connected: bool,
    app_dropped: bool,
    worker_closed: bool,
    error: Option<io::ErrorKind>,
    connect_waker: Option<Waker>,
    rx_waker: Option<Waker>,
    tx_waker: Option<Waker>,
    last_adv_wnd: u32,
    max_adv_wnd: u32,
    window_update_needed: bool,
    mss_hint: u32,
    keepalive: Option<KeepaliveParams>,
    keepalive_dirty: bool,
}

/// Receive-window snapshot bundled for computing and recording the advertised window.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RxWindowState {
    pub(crate) wscale_shift: u8,
    pub(crate) prev_rcv_nxt: SeqNum,
    pub(crate) cur_rcv_nxt: SeqNum,
}

/// Result of pulling a TX chunk alongside the updated advertised receive window.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TxPullOutcome {
    pub(crate) taken: usize,
    pub(crate) tx_empty: bool,
    pub(crate) raw_wnd: u16,
}

/// Point-in-time health and traffic statistics for a single [`DpdkTcpStream`].
///
/// Updated lock-free from the worker poll loop on ACK, RX delivery, retransmission,
/// and ECN congestion events so higher-level schedulers can monitor per-connection
/// SRTT and loss without blocking the data plane.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpConnStats {
    /// Smoothed round-trip time in nanoseconds (`0` until the first RTT sample arrives).
    pub srtt_ns: u64,
    /// Minimum observed round-trip time in nanoseconds (`0` until the first RTT sample arrives).
    pub min_rtt_ns: u64,
    /// Cumulative acknowledged transmit payload bytes.
    pub tx_bytes: u64,
    /// Cumulative in-order delivered receive payload bytes.
    pub rx_bytes: u64,
    /// Cumulative retransmitted segments (RACK/SACK/RTO/TLP).
    pub retransmits: u64,
    /// Cumulative ECN congestion reduction events triggered by peer `ECE`.
    pub ecn_ce_events: u64,
    /// Cumulative retransmission timeout (RTO) expirations.
    pub rto_timeouts: u64,
    /// Current congestion window in bytes.
    pub cwnd_bytes: u32,
    /// Current estimated bytes in flight (`pipe`).
    pub in_flight_bytes: u32,
}

/// Aggregated TCP health and traffic snapshot across one worker.
///
/// RTT fields (`min_srtt_ns`, `avg_srtt_ns`, `max_srtt_ns`) summarize currently active
/// connections with measured RTT samples; cumulative traffic, retransmit, ECN, and RTO
/// counters are strictly monotonic across both active and closed connections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpWorkerStats {
    /// Total active non-`TIME_WAIT` TCP connections currently tracked on this worker.
    pub active_connections: usize,
    /// Number of active connections with at least one measured RTT sample (`srtt_ns > 0`).
    pub rtt_sampled_connections: usize,
    /// Minimum smoothed RTT across active RTT-sampled connections in nanoseconds (`0` if none).
    pub min_srtt_ns: u64,
    /// Mean smoothed RTT across active RTT-sampled connections in nanoseconds (`0` if none).
    pub avg_srtt_ns: u64,
    /// Maximum smoothed RTT across active RTT-sampled connections in nanoseconds (`0` if none).
    pub max_srtt_ns: u64,
    /// Cumulative acknowledged transmit payload bytes across active and closed connections.
    pub total_tx_bytes: u64,
    /// Cumulative delivered receive payload bytes across active and closed connections.
    pub total_rx_bytes: u64,
    /// Cumulative retransmitted segments across active and closed connections.
    pub total_retransmits: u64,
    /// Cumulative ECN congestion reduction events across active and closed connections.
    pub total_ecn_ce_events: u64,
    /// Cumulative retransmission timeout (RTO) expirations across active and closed connections.
    pub total_rto_timeouts: u64,
}

struct ConnStatsAtomics {
    srtt_ns: AtomicU64,
    min_rtt_ns: AtomicU64,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    retransmits: AtomicU64,
    ecn_ce_events: AtomicU64,
    rto_timeouts: AtomicU64,
    cwnd_bytes: AtomicU32,
    in_flight_bytes: AtomicU32,
}

impl ConnStatsAtomics {
    fn new(initial_cwnd: u32) -> Self {
        Self {
            srtt_ns: AtomicU64::new(0),
            min_rtt_ns: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            retransmits: AtomicU64::new(0),
            ecn_ce_events: AtomicU64::new(0),
            rto_timeouts: AtomicU64::new(0),
            cwnd_bytes: AtomicU32::new(initial_cwnd),
            in_flight_bytes: AtomicU32::new(0),
        }
    }

    fn snapshot(&self) -> TcpConnStats {
        TcpConnStats {
            srtt_ns: self.srtt_ns.load(Ordering::Relaxed),
            min_rtt_ns: self.min_rtt_ns.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            retransmits: self.retransmits.load(Ordering::Relaxed),
            ecn_ce_events: self.ecn_ce_events.load(Ordering::Relaxed),
            rto_timeouts: self.rto_timeouts.load(Ordering::Relaxed),
            cwnd_bytes: self.cwnd_bytes.load(Ordering::Relaxed),
            in_flight_bytes: self.in_flight_bytes.load(Ordering::Relaxed),
        }
    }
}

pub(crate) struct TcpTableShared {
    pub(crate) driver_waker: Arc<AtomicWaker>,
    pub(crate) dirty_queue: DirtyQueue,
    pub(crate) listeners_dirty: AtomicBool,
}

impl TcpTableShared {
    pub(crate) fn mark_listeners_dirty(&self) {
        self.listeners_dirty.store(true, Ordering::Release);
        self.driver_waker.wake();
    }
}

pub(crate) struct TcpSocketShared {
    local_addr: SocketAddrV4,
    peer_addr: SocketAddrV4,
    tuple: TcpTuple,
    table: Arc<TcpTableShared>,
    queued_dirty: AtomicBool,
    stats: ConnStatsAtomics,
    state: Mutex<StreamIoState>,
}

impl TcpSocketShared {
    pub(crate) fn new(
        local_addr: SocketAddrV4,
        peer_addr: SocketAddrV4,
        rx_cap: usize,
        tx_cap: usize,
        mss_hint: u32,
        table: Arc<TcpTableShared>,
    ) -> Self {
        let initial_wnd = rx_cap.min(u32::MAX as usize) as u32;
        Self {
            local_addr,
            peer_addr,
            tuple: TcpTuple {
                local_port: local_addr.port(),
                remote: peer_addr,
            },
            table,
            queued_dirty: AtomicBool::new(false),
            stats: ConnStatsAtomics::new(mss_hint.max(536).saturating_mul(10)),
            state: Mutex::new(StreamIoState {
                rx: ByteRing::new(rx_cap),
                tx: ByteRing::new(tx_cap),
                rx_eof: false,
                tx_shutdown: false,
                connected: false,
                app_dropped: false,
                worker_closed: false,
                error: None,
                connect_waker: None,
                rx_waker: None,
                tx_waker: None,
                last_adv_wnd: initial_wnd,
                max_adv_wnd: u32::from(u16::MAX),
                window_update_needed: false,
                mss_hint: mss_hint.max(536),
                keepalive: None,
                keepalive_dirty: false,
            }),
        }
    }

    pub(crate) fn stats(&self) -> TcpConnStats {
        self.stats.snapshot()
    }

    pub(crate) fn record_rtt(&self, srtt_ns: u64, min_rtt_ns: u64) {
        self.stats.srtt_ns.store(srtt_ns, Ordering::Relaxed);
        self.stats.min_rtt_ns.store(min_rtt_ns, Ordering::Relaxed);
    }

    pub(crate) fn record_tx_acked(&self, bytes: u32) {
        if bytes > 0 {
            self.stats
                .tx_bytes
                .fetch_add(u64::from(bytes), Ordering::Relaxed);
        }
    }

    pub(crate) fn record_rx_delivered(&self, bytes: usize) {
        if bytes > 0 {
            self.stats
                .rx_bytes
                .fetch_add(bytes as u64, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_retransmit(&self) {
        self.stats.retransmits.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_ecn_ce_event(&self) {
        self.stats.ecn_ce_events.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_rto_timeout(&self) {
        self.stats.rto_timeouts.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_cwnd(&self, cwnd_bytes: u32) {
        self.stats.cwnd_bytes.store(cwnd_bytes, Ordering::Relaxed);
    }

    pub(crate) fn record_in_flight(&self, in_flight_bytes: u32) {
        self.stats
            .in_flight_bytes
            .store(in_flight_bytes, Ordering::Relaxed);
    }

    pub(crate) fn notify_worker(&self) {
        if !self.queued_dirty.swap(true, Ordering::AcqRel) {
            self.table.dirty_queue.push(self.tuple);
        }
        self.table.driver_waker.wake();
    }

    /// Clear the dedup dirty bit before polling this connection so concurrent app writes re-queue.
    pub(crate) fn clear_dirty(&self) {
        let _ = self.queued_dirty.swap(false, Ordering::AcqRel);
    }

    pub(crate) fn tx_buffered_bytes(&self) -> usize {
        self.state.lock().tx.len()
    }

    pub(crate) fn update_mss_hint(&self, mss: u32) {
        self.state.lock().mss_hint = mss.max(536);
    }

    pub(crate) fn is_app_dropped(&self) -> bool {
        self.state.lock().app_dropped
    }

    pub(crate) fn rx_free_space(&self) -> usize {
        self.state.lock().rx.free_space()
    }

    pub(crate) fn rx_free_space_and_dropped(&self) -> (usize, bool) {
        let st = self.state.lock();
        (st.rx.free_space(), st.app_dropped)
    }

    /// Append a burst of already-validated in-order payload bytes into the RX ring under one lock
    /// and wake any waiting reader once.
    ///
    /// Returns the number of bytes written (equal to `payload.len()` whenever the caller bounded
    /// the staged batch by the free space observed before staging).
    pub(crate) fn deliver_staged_in_order(&self, payload: &[u8]) -> usize {
        if payload.is_empty() {
            return 0;
        }
        let (written, rx_waker) = {
            let mut st = self.state.lock();
            let n = st.rx.write(payload);
            let waker = if n > 0 { st.rx_waker.take() } else { None };
            (n, waker)
        };
        if written > 0 {
            self.record_rx_delivered(written);
        }
        if let Some(w) = rx_waker {
            w.wake();
        }
        written
    }

    fn compute_and_record_advertised_window_locked(
        st: &mut StreamIoState,
        wnd: RxWindowState,
    ) -> u16 {
        let free = st.rx.free_space().min(u32::MAX as usize) as u32;
        let mss = st.mss_hint.max(536);
        let half_cap = (st.rx.capacity().min(u32::MAX as usize) as u32) / 2;
        // RFC 9293 §3.8.6.2.2 (MUST-39) & RFC 7323 §2.4: suppress tiny window increases below
        // min(MSS, cap/2), while never shrinking the right window edge (`rcv_nxt + adv_wnd`).
        //= references/rfc/rfc9293.txt#section-3.8.6.2.2
        //# A TCP implementation MUST include a SWS avoidance algorithm in the
        //# receiver (MUST-39).
        let consumed = wnd.prev_rcv_nxt.distance_to(wnd.cur_rcv_nxt);
        let min_right_edge = st.last_adv_wnd.saturating_sub(consumed);
        let increment = free.saturating_sub(min_right_edge);
        let target = if increment < mss.min(half_cap.max(1)) {
            min_right_edge
        } else {
            free.max(min_right_edge)
        };
        //= references/rfc/rfc7323.txt#section-2.3
        //# The window field (SEG.WND) of every outgoing segment, with the
        //# exception of <SYN> segments, MUST be right-shifted by
        //# Rcv.Wind.Shift bits:
        let raw = (target >> wnd.wscale_shift).min(u32::from(u16::MAX)) as u16;
        let adv = u32::from(raw) << wnd.wscale_shift;
        st.last_adv_wnd = adv;
        st.max_adv_wnd = u32::from(u16::MAX) << wnd.wscale_shift;
        st.window_update_needed = false;
        raw
    }

    /// Atomically compute the scaled receive window with RFC 9293 §3.8.6.2.2 (MUST-39) receiver SWS
    /// avoidance and record `last_adv_wnd` while clearing `window_update_needed` under the SAME
    /// lock, preventing concurrent `poll_read` window-reopen notifications from being lost and
    /// never shrinking the advertised right window edge.
    pub(crate) fn compute_and_record_advertised_window(&self, wnd: RxWindowState) -> u16 {
        let mut st = self.state.lock();
        Self::compute_and_record_advertised_window_locked(&mut st, wnd)
    }

    /// Deliver in-order payload bytes and drain newly contiguous OOO segments into the RX ring.
    ///
    /// Because OOO segments are trimmed to `[rcv_nxt, rcv_nxt + rx.free_space())`, contiguous
    /// blocks fit inside the RX ring without overflowing or re-inserting into `reass` (RFC 2018).
    pub(crate) fn deliver_in_order_and_reass(
        &self,
        payload: &[u8],
        rcv_nxt: &mut SeqNum,
        reass: &mut ReassemblyQueue,
    ) {
        let (total_written, rx_waker) = {
            let mut st = self.state.lock();
            let mut total_written = 0usize;
            let n = st.rx.write(payload);
            if n > 0 {
                *rcv_nxt = rcv_nxt.wrapping_add(n as u32);
                total_written = total_written.saturating_add(n);
            }
            while let Some((blk_start, blk_data)) = reass.pop_contiguous(*rcv_nxt) {
                let trim = blk_start.distance_to(*rcv_nxt) as usize;
                if trim < blk_data.len() {
                    let slice = &blk_data[trim..];
                    let written = st.rx.write(slice);
                    *rcv_nxt = rcv_nxt.wrapping_add(written as u32);
                    total_written = total_written.saturating_add(written);
                    if written < slice.len() {
                        break;
                    }
                }
            }
            let waker = if total_written > 0 {
                st.rx_waker.take()
            } else {
                None
            };
            (total_written, waker)
        };
        if total_written > 0 {
            self.record_rx_delivered(total_written);
        }
        if let Some(w) = rx_waker {
            w.wake();
        }
    }

    /// Read and clear one-shot application poll flags (window update, keepalive change) under one lock.
    pub(crate) fn take_app_poll_state(&self) -> AppPollState {
        let mut st = self.state.lock();
        let window_update_needed = st.window_update_needed;
        st.window_update_needed = false;
        let keepalive_update = if st.keepalive_dirty {
            st.keepalive_dirty = false;
            Some(st.keepalive)
        } else {
            None
        };
        AppPollState {
            app_dropped: st.app_dropped,
            tx_shutdown: st.tx_shutdown,
            has_unread_rx: !st.rx.is_empty(),
            window_update_needed,
            has_tx_bytes: !st.tx.is_empty(),
            keepalive_update,
        }
    }

    pub(crate) fn has_tx_or_shutdown(&self) -> bool {
        let st = self.state.lock();
        !st.tx.is_empty() || st.tx_shutdown || st.app_dropped
    }

    /// Take up to `max_bytes` from the TX ring into `out` and compute the current advertised
    /// receive window under the same lock.
    pub(crate) fn take_tx_chunk_with_window(
        &self,
        max_bytes: usize,
        out: &mut Vec<u8>,
        wnd: RxWindowState,
    ) -> TxPullOutcome {
        let (outcome, tx_waker) = {
            let mut st = self.state.lock();
            let taken = st.tx.drain_into_vec(out, max_bytes);
            let tx_empty = st.tx.is_empty();
            let raw_wnd = if taken > 0 {
                Self::compute_and_record_advertised_window_locked(&mut st, wnd)
            } else {
                0
            };
            // Wake blocked writers once the TX ring is empty or has a meaningful batch of free
            // space so streaming producers avoid 1-TSO-chunk wake thrashing.
            let wake_floor = (st.tx.capacity() / 8).min(256 * 1024);
            let waker = if taken > 0 && (tx_empty || st.tx.free_space() >= wake_floor) {
                st.tx_waker.take()
            } else {
                None
            };
            (
                TxPullOutcome {
                    taken,
                    tx_empty,
                    raw_wnd,
                },
                waker,
            )
        };
        if let Some(w) = tx_waker {
            w.wake();
        }
        outcome
    }

    pub(crate) fn mark_connected(&self) {
        let waker = {
            let mut st = self.state.lock();
            st.connected = true;
            st.connect_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    pub(crate) fn mark_rx_eof(&self) {
        let rw = {
            let mut st = self.state.lock();
            st.rx_eof = true;
            st.rx_waker.take()
        };
        if let Some(w) = rw {
            w.wake();
        }
    }

    pub(crate) fn fail_and_close(&self, kind: io::ErrorKind) {
        self.close_and_wake_all(Some(kind));
    }

    pub(crate) fn mark_worker_closed(&self) {
        self.close_and_wake_all(None);
    }

    fn close_and_wake_all(&self, error: Option<io::ErrorKind>) {
        self.record_in_flight(0);
        let (cw, rw, tw) = {
            let mut st = self.state.lock();
            if let Some(kind) = error
                && st.error.is_none()
            {
                st.error = Some(kind);
            }
            st.worker_closed = true;
            (
                st.connect_waker.take(),
                st.rx_waker.take(),
                st.tx_waker.take(),
            )
        };
        for waker in [cw, rw, tw].into_iter().flatten() {
            waker.wake();
        }
    }

    fn mark_app_dropped(&self) {
        {
            let mut st = self.state.lock();
            st.app_dropped = true;
            st.connect_waker = None;
            st.rx_waker = None;
            st.tx_waker = None;
        }
        self.notify_worker();
    }
}

/// Safe user-space TCP stream implementing [`PollRead`] and [`PollWrite`].
///
/// Separates write half-close (`poll_shutdown` -> `SHUT_WR` FIN) from the read half so
/// HTTP/1.1 graceful drain and WebSocket upgrades work per RFC 9293.
pub struct DpdkTcpStream {
    shared: Arc<TcpSocketShared>,
}

impl fmt::Debug for DpdkTcpStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpdkTcpStream")
            .field("local_addr", &self.shared.local_addr)
            .field("peer_addr", &self.shared.peer_addr)
            .finish()
    }
}

impl DpdkTcpStream {
    pub(crate) fn new(shared: Arc<TcpSocketShared>) -> Self {
        Self { shared }
    }

    /// Return the local IPv4 address and TCP port of this stream.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddrV4 {
        self.shared.local_addr
    }

    /// Return the remote IPv4 address and TCP port of this stream.
    #[must_use]
    pub fn peer_addr(&self) -> SocketAddrV4 {
        self.shared.peer_addr
    }

    /// Return a lock-free snapshot of connection RTT, throughput, retransmit, and ECN statistics.
    #[must_use]
    pub fn stats(&self) -> TcpConnStats {
        self.shared.stats()
    }

    /// Configure TCP keepalive probes on this stream.
    pub fn set_keepalive(
        &self,
        idle: Duration,
        interval: Option<Duration>,
        retries: Option<u32>,
    ) -> io::Result<()> {
        let mut st = self.shared.state.lock();
        if st.worker_closed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let idle_ns = u64::try_from(idle.as_nanos())
            .unwrap_or(u64::MAX)
            .max(1_000_000);
        let interval_ns = interval
            .map(|d| {
                u64::try_from(d.as_nanos())
                    .unwrap_or(u64::MAX)
                    .max(1_000_000)
            })
            .unwrap_or(idle_ns);
        let retries = retries.unwrap_or(9).max(1);
        st.keepalive = Some(KeepaliveParams {
            idle_ns,
            interval_ns,
            retries,
        });
        st.keepalive_dirty = true;
        drop(st);
        self.shared.notify_worker();
        Ok(())
    }
}

impl Drop for DpdkTcpStream {
    fn drop(&mut self) {
        self.shared.mark_app_dropped();
    }
}

impl PollRead for DpdkTcpStream {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "PollRead::poll_read requires a non-empty buffer",
            )));
        }
        let mut wake_worker = false;
        let result = {
            let mut st = self.shared.state.lock();
            if !st.rx.is_empty() {
                let want = buf.len();
                let (s1, s2) = st.rx.as_slices();
                let n1 = s1.len().min(want);
                buf[..n1].copy_from_slice(&s1[..n1]);
                let rem = want - n1;
                let n2 = s2.len().min(rem);
                if n2 > 0 {
                    buf[n1..n1 + n2].copy_from_slice(&s2[..n2]);
                }
                let copied = n1 + n2;
                st.rx.advance(copied);

                // Structurally prevent zero-window deadlocks without spamming unsolicited ACKs when
                // the receive window is already wide open (>= half capacity): wake the worker
                // immediately whenever the window reopens from < MSS to >= MSS, grows by >= half
                // capacity, or grows by >= min(rx_cap / 2, 2 * MSS) while below half capacity
                // (RFC 1122 §4.2.3.3 / RFC 9293 §3.8.6.2.2).
                let eff_free =
                    (st.rx.free_space().min(u32::MAX as usize) as u32).min(st.max_adv_wnd);
                let mss = st.mss_hint.max(536);
                let half_cap = (st.rx.capacity().min(u32::MAX as usize) as u32) / 2;
                let threshold = half_cap.min(mss.saturating_mul(2));
                let reopened = st.last_adv_wnd < mss && eff_free >= mss;
                let freed_since_ack = eff_free.saturating_sub(st.last_adv_wnd);
                let significant = freed_since_ack >= half_cap.max(1)
                    || (st.last_adv_wnd < half_cap && freed_since_ack >= threshold.max(1));
                if reopened || significant {
                    st.window_update_needed = true;
                    wake_worker = true;
                }
                Poll::Ready(Ok(ReadStatus::Bytes(copied)))
            } else if st.rx_eof {
                Poll::Ready(Ok(ReadStatus::Eof))
            } else if let Some(kind) = st.error {
                Poll::Ready(Err(kind.into()))
            } else if st.worker_closed {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            } else {
                st.rx_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        };
        if wake_worker {
            self.shared.notify_worker();
        }
        result
    }
}

impl PollWrite for DpdkTcpStream {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut wake_worker = false;
        let result = {
            let mut st = self.shared.state.lock();
            if st.tx_shutdown {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            } else if let Some(kind) = st.error {
                Poll::Ready(Err(kind.into()))
            } else if st.worker_closed {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            } else {
                let n = st.tx.write(buf);
                if n > 0 {
                    wake_worker = true;
                    Poll::Ready(Ok(n))
                } else {
                    st.tx_waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        };
        if wake_worker {
            self.shared.notify_worker();
        }
        result
    }

    fn poll_write_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if bufs.iter().all(|s| s.is_empty()) {
            return Poll::Ready(Ok(0));
        }
        let mut wake_worker = false;
        let result = {
            let mut st = self.shared.state.lock();
            if st.tx_shutdown {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            } else if let Some(kind) = st.error {
                Poll::Ready(Err(kind.into()))
            } else if st.worker_closed {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            } else {
                let mut total = 0usize;
                for slice in bufs {
                    if slice.is_empty() {
                        continue;
                    }
                    let n = st.tx.write(slice);
                    total += n;
                    if n < slice.len() {
                        break;
                    }
                }
                if total > 0 {
                    wake_worker = true;
                    Poll::Ready(Ok(total))
                } else {
                    st.tx_waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        };
        if wake_worker {
            self.shared.notify_worker();
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let st = self.shared.state.lock();
        if let Some(kind) = st.error {
            return Poll::Ready(Err(kind.into()));
        }
        if st.worker_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut wake_worker = false;
        let result = {
            let mut st = self.shared.state.lock();
            if let Some(kind) = st.error
                && !st.tx_shutdown
            {
                Poll::Ready(Err(kind.into()))
            } else if st.worker_closed && !st.tx_shutdown {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            } else {
                if !st.tx_shutdown {
                    st.tx_shutdown = true;
                    wake_worker = true;
                }
                Poll::Ready(Ok(()))
            }
        };
        if wake_worker {
            self.shared.notify_worker();
        }
        result
    }
}

/// Future resolving to an established [`DpdkTcpStream`] after the TCP 3-way handshake.
///
/// Dropping this future before completion aborts the `SYN_SENT` connection and releases
/// its local port on the owning worker.
#[must_use = "futures do nothing unless polled or awaited"]
pub struct DpdkTcpConnect {
    shared: Option<Arc<TcpSocketShared>>,
}

impl fmt::Debug for DpdkTcpConnect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpdkTcpConnect")
            .field("local_addr", &self.shared.as_ref().map(|s| s.local_addr))
            .field("peer_addr", &self.shared.as_ref().map(|s| s.peer_addr))
            .finish()
    }
}

impl DpdkTcpConnect {
    pub(crate) fn new(shared: Arc<TcpSocketShared>) -> Self {
        Self {
            shared: Some(shared),
        }
    }

    /// Return the local IPv4 address and TCP port allocated for this dial attempt.
    #[must_use]
    pub fn local_addr(&self) -> Option<SocketAddrV4> {
        self.shared.as_ref().map(|s| s.local_addr)
    }

    /// Return the remote IPv4 address and TCP port being dialed.
    #[must_use]
    pub fn peer_addr(&self) -> Option<SocketAddrV4> {
        self.shared.as_ref().map(|s| s.peer_addr)
    }
}

impl Future for DpdkTcpConnect {
    type Output = io::Result<DpdkTcpStream>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Some(shared) = self.shared.as_ref() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let ready = {
            let mut st = shared.state.lock();
            if st.connected {
                Ok(true)
            } else if let Some(kind) = st.error {
                Err(io::Error::from(kind))
            } else if st.worker_closed {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            } else {
                st.connect_waker = Some(cx.waker().clone());
                Ok(false)
            }
        };
        match ready {
            Ok(true) => {
                if let Some(owned) = self.shared.take() {
                    Poll::Ready(Ok(DpdkTcpStream::new(owned)))
                } else {
                    Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
                }
            }
            Ok(false) => Poll::Pending,
            Err(err) => {
                self.shared = None;
                Poll::Ready(Err(err))
            }
        }
    }
}

impl Drop for DpdkTcpConnect {
    fn drop(&mut self) {
        if let Some(shared) = self.shared.take() {
            shared.mark_app_dropped();
        }
    }
}

pub(crate) struct ListenerShared {
    local_addr: SocketAddrV4,
    backlog_cap: usize,
    accept_queue: Mutex<VecDeque<Arc<TcpSocketShared>>>,
    accept_waker: AtomicWaker,
    app_dropped: AtomicBool,
    worker_closed: AtomicBool,
    table: Arc<TcpTableShared>,
}

impl ListenerShared {
    pub(crate) fn new(
        local_addr: SocketAddrV4,
        backlog_cap: usize,
        table: Arc<TcpTableShared>,
    ) -> Self {
        Self {
            local_addr,
            backlog_cap: backlog_cap.max(1),
            accept_queue: Mutex::new(VecDeque::new()),
            accept_waker: AtomicWaker::new(),
            app_dropped: AtomicBool::new(false),
            worker_closed: AtomicBool::new(false),
            table,
        }
    }

    pub(crate) fn is_app_dropped(&self) -> bool {
        self.app_dropped.load(Ordering::Acquire)
    }

    pub(crate) fn push_accepted(&self, conn: Arc<TcpSocketShared>) -> bool {
        let mut q = self.accept_queue.lock();
        if q.len() >= self.backlog_cap || self.app_dropped.load(Ordering::Acquire) {
            return false;
        }
        q.push_back(conn);
        drop(q);
        self.accept_waker.wake();
        true
    }

    pub(crate) fn close_from_worker(&self) {
        self.worker_closed.store(true, Ordering::Release);
        self.accept_queue.lock().clear();
        self.accept_waker.wake();
    }
}

/// Passive user-space TCP listener accepting established [`DpdkTcpStream`] connections.
pub struct DpdkTcpListener {
    shared: Arc<ListenerShared>,
}

impl fmt::Debug for DpdkTcpListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpdkTcpListener")
            .field("local_addr", &self.shared.local_addr)
            .finish()
    }
}

impl DpdkTcpListener {
    pub(crate) fn new(shared: Arc<ListenerShared>) -> Self {
        Self { shared }
    }

    /// Return the local IPv4 address and TCP port bound by this listener.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddrV4 {
        self.shared.local_addr
    }

    /// Poll for the next established incoming TCP connection.
    pub fn poll_accept(
        &self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<(DpdkTcpStream, SocketAddrV4)>> {
        let mut q = self.shared.accept_queue.lock();
        if let Some(conn) = q.pop_front() {
            let peer = conn.peer_addr;
            return Poll::Ready(Ok((DpdkTcpStream::new(conn), peer)));
        }
        if self.shared.worker_closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        self.shared.accept_waker.register(cx.waker());
        if self.shared.worker_closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Poll::Pending
    }

    /// Asynchronously accept the next established incoming TCP connection.
    #[must_use = "futures do nothing unless polled or awaited"]
    pub fn accept(&self) -> AcceptFuture<'_> {
        AcceptFuture { listener: self }
    }
}

impl Drop for DpdkTcpListener {
    fn drop(&mut self) {
        self.shared.app_dropped.store(true, Ordering::Release);
        let dropped = mem::take(&mut *self.shared.accept_queue.lock());
        for conn in dropped {
            conn.mark_app_dropped();
        }
        self.shared.table.mark_listeners_dirty();
    }
}

/// Future returned by [`DpdkTcpListener::accept`].
#[must_use = "futures do nothing unless polled or awaited"]
pub struct AcceptFuture<'a> {
    listener: &'a DpdkTcpListener,
}

impl Future for AcceptFuture<'_> {
    type Output = io::Result<(DpdkTcpStream, SocketAddrV4)>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.listener.poll_accept(cx)
    }
}
