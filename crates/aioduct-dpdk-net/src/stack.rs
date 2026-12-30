use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::mem;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::ops::RangeInclusive;
use std::sync::Arc;

use aioduct::EcnCodepoint;
use atomic_waker::AtomicWaker;
use parking_lot::RwLock;

use crate::arp::{ArpLookup, ArpTable, PendingUdp};
use crate::checksum::ipv4_header_checksum;
use crate::device::{MacAddr, OffloadCaps, PacketDevice, RxPacket, TxPacket};
use crate::error::AioductDpdkNetError;
use crate::tcp::tcb::{MAX_SAFE_TSO_PAYLOAD, OutboundTcpSegment, recycle_tcp_payload_buf};
use crate::tcp::{
    DpdkTcpConnect, DpdkTcpListener, TcpConfig, TcpConnStats, TcpPortEvent, TcpState, TcpTable,
    TcpTuple, TcpWorkerStats,
};
use crate::udp::{
    DpdkUdpSocket, UdpPortEvent, UdpPortTable, UdpPortTableConfig, UdpRxDatagram, UdpTxDatagram,
};
use crate::wire::{
    ARP_OP_REPLY, ARP_OP_REQUEST, ArpPacket, ETHERTYPE_ARP, ETHERTYPE_IPV4, EtherFrame,
    ICMP_HDR_LEN, IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP, IPV4_MIN_HDR_LEN, IcmpEchoReplyParams,
    IcmpMessage, Ipv4Packet, TCP_MIN_HDR_LEN, TcpFrameParams, TcpSegment, UDP_HDR_LEN, UdpDatagram,
    UdpFrameParams, build_arp_frame, build_icmp_echo_reply_frame, build_tcp_frame, build_udp_frame,
};

/// Configuration for a per-worker [`NetStack`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct NetConfig {
    /// Interface IPv4 address.
    pub local_ip: Ipv4Addr,
    /// IPv4 subnet prefix length (`0..=32`).
    pub prefix_len: u8,
    /// Default IPv4 gateway for destinations outside `local_ip/prefix_len`.
    pub gateway: Ipv4Addr,
    /// Optional 802.1Q VLAN identifier.
    pub vlan_id: Option<u16>,
    /// Worker-owned ephemeral UDP port slice.
    pub ephemeral_ports: RangeInclusive<u16>,
    /// Static ARP neighbors. Required for each next hop on a device
    /// that does not receive ARP replies, including isolated shared ports.
    pub static_neighbors: Vec<(Ipv4Addr, MacAddr)>,
    /// Per-socket RX ring capacity in datagrams.
    pub rx_ring_capacity: usize,
    /// Per-socket TX ring capacity in datagrams.
    pub tx_ring_capacity: usize,
    /// Maximum GSO transmit segments advertised by `max_transmit_segments`.
    pub max_transmit_segments: usize,
    /// Maximum software GRO receive segments coalesced per buffer (`max_receive_segments`).
    pub max_receive_segments: usize,
    /// Maximum RX packets drained per `poll_once` iteration.
    pub rx_burst_size: usize,
    /// Maximum TX datagrams drained per `poll_once` iteration.
    pub tx_burst_size: usize,
    /// Per-worker TCP engine configuration.
    pub tcp: TcpConfig,
}

impl NetConfig {
    /// Create a sensible default configuration for a single-subnet IPv4 interface.
    #[must_use]
    pub fn new(local_ip: Ipv4Addr, prefix_len: u8, gateway: Ipv4Addr) -> Self {
        Self {
            local_ip,
            prefix_len,
            gateway,
            vlan_id: None,
            ephemeral_ports: 20000..=60000,
            static_neighbors: Vec::new(),
            rx_ring_capacity: 2048,
            tx_ring_capacity: 2048,
            max_transmit_segments: 16,
            max_receive_segments: 16,
            rx_burst_size: 64,
            tx_burst_size: 64,
            tcp: TcpConfig::default(),
        }
    }

    /// Validate configuration invariants.
    pub fn validate(&self) -> Result<(), AioductDpdkNetError> {
        if self.prefix_len > 32 {
            return Err(AioductDpdkNetError::InvalidConfig(
                "IPv4 prefix_len must be <= 32",
            ));
        }
        if *self.ephemeral_ports.start() == 0
            || self.ephemeral_ports.start() > self.ephemeral_ports.end()
        {
            return Err(AioductDpdkNetError::InvalidConfig(
                "invalid ephemeral port range",
            ));
        }
        if let Some(vid) = self.vlan_id
            && vid > 4095
        {
            return Err(AioductDpdkNetError::InvalidConfig(
                "802.1Q VLAN ID must be <= 4095",
            ));
        }
        if self.tcp.rx_buffer_bytes == 0 || self.tcp.tx_buffer_bytes == 0 {
            return Err(AioductDpdkNetError::InvalidConfig(
                "TCP buffer sizes must be greater than zero",
            ));
        }
        if self.tcp.listen_backlog == 0 {
            return Err(AioductDpdkNetError::InvalidConfig(
                "TCP listen backlog must be greater than zero",
            ));
        }
        if self.tcp.max_tso_payload > MAX_SAFE_TSO_PAYLOAD {
            return Err(AioductDpdkNetError::InvalidConfig(
                "TCP max_tso_payload exceeds IPv4 u16 frame length limit",
            ));
        }
        Ok(())
    }
}

/// Counters returned by a single [`NetStack::poll_once`] cycle.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PollStats {
    /// Ethernet frames pulled from `PacketDevice::rx_burst`.
    pub rx_frames: usize,
    /// UDP datagrams delivered into socket RX rings.
    pub udp_rx_delivered: usize,
    /// Incoming UDP datagrams dropped because no socket was bound or RX ring was full.
    pub udp_rx_dropped: usize,
    /// Incoming valid TCP segments processed by the TCP engine.
    pub tcp_rx_segments: usize,
    /// Incoming TCP segments that did not match an active connection or listener.
    pub tcp_rx_dropped: usize,
    /// Malformed or bad-checksum frames dropped on RX.
    pub rx_malformed: usize,
    /// Ethernet frames submitted to `PacketDevice::tx_burst`.
    pub tx_frames: usize,
    /// ARP packets processed on RX.
    pub arp_rx: usize,
    /// ICMP packets processed on RX.
    pub icmp_rx: usize,
}

// RFC 9000 §14.2.1: an ICMP quote must identify a recent transmission on
// this exact path. The worker has one local IPv4 address. Keep only a bounded
// history of packets large enough to lower the PMTU. The prefix covers the
// longest QUIC destination CID, including a long header's version and length.
const QUOTE_PREFIX: usize = 26;
const MIN_QUIC_MTU: u16 = 1200 + (IPV4_MIN_HDR_LEN + UDP_HDR_LEN) as u16;
// RFC 1191 §3: increase probes MUST NOT occur less than 5 minutes after a
// Datagram Too Big message; 10 minutes is the recommended interval.
const PMTU_INCREASE_INTERVAL_NS: u64 = 600_000_000_000;
type UdpPath = (u16, SocketAddrV4);

struct SentPacket {
    path: UdpPath,
    ip_id: u16,
    len: u16,
    prefix: [u8; QUOTE_PREFIX],
    sent_ns: u64,
}

#[derive(Default)]
struct PathMtus {
    recent: VecDeque<SentPacket>,
    limits: HashMap<UdpPath, (u16, u64)>,
}

impl PathMtus {
    fn permit(&mut self, path: UdpPath, ip_id: u16, payload: &[u8], now: u64) -> bool {
        let len = payload.len() + IPV4_MIN_HDR_LEN + UDP_HDR_LEN;
        if len <= usize::from(MIN_QUIC_MTU) {
            return true;
        }
        //= references/rfc/rfc1191.txt#section-3
        //# We do require that after receiving a Datagram Too Big message, a host
        //# MUST attempt to avoid eliciting more such messages in the near
        //# future.
        if !self.limits.is_empty()
            && self
                .limits
                .get(&path)
                .is_some_and(|&(mtu, expires)| now < expires && len > usize::from(mtu))
        {
            return false;
        }
        if self.recent.len() == 256 {
            self.recent.pop_front();
        }
        let mut prefix = [0; QUOTE_PREFIX];
        prefix.copy_from_slice(&payload[..QUOTE_PREFIX]);
        self.recent.push_back(SentPacket {
            path,
            ip_id,
            len: len as u16,
            prefix,
            sent_ns: now,
        });
        true
    }

    fn feedback(&mut self, local: Ipv4Addr, quote: &[u8], mtu: u16, now: u64) {
        // We only emit 20-byte IPv4 headers with DF set. A router may
        // truncate the quoted payload or change TTL and the IP checksum.
        //= references/rfc/rfc9000.txt#section-14.2.1
        //# An endpoint MUST ignore an ICMP message that claims the PMTU has
        //# decreased below QUIC's smallest allowed maximum datagram size.
        if mtu < MIN_QUIC_MTU
            || quote.len() < 28
            || quote[0] != 0x45
            || quote[6..8] != [0x40, 0]
            || quote[9] != IP_PROTO_UDP
            || quote[12..16] != local.octets()
            || ipv4_header_checksum(&quote[..20]) != 0
        {
            return;
        }
        let word = |i: usize| u16::from_be_bytes([quote[i], quote[i + 1]]);
        let len = word(2);
        //= references/rfc/rfc9000.txt#section-14.2.1
        //# An endpoint MUST NOT increase the PMTU based on ICMP messages; see
        //# Item 6 in Section 3 of [DPLPMTUD].
        if len <= mtu || word(24) != len - 20 {
            return;
        }
        let peer = Ipv4Addr::new(quote[16], quote[17], quote[18], quote[19]);
        let path = (word(20), SocketAddrV4::new(peer, word(22)));
        let quoted = &quote[28..quote.len().min(28 + QUOTE_PREFIX)];
        //= references/rfc/rfc9000.txt#section-14.2.1
        //# ICMP message validation MUST include matching IP addresses and UDP
        //# ports [RFC8085] and, when possible, connection IDs to an active QUIC
        //# session.
        if !self.recent.iter().rev().any(|sent| {
            sent.path == path
                && sent.ip_id == word(4)
                && sent.len == len
                && now.saturating_sub(sent.sent_ns) < 10_000_000_000
                && sent.prefix.starts_with(quoted)
        }) {
            return;
        }
        self.limits.retain(|_, (_, expires)| now < *expires);
        //= references/rfc/rfc1191.txt#section-3
        //# When a host receives a Datagram Too Big message, it MUST reduce its
        //# estimate of the PMTU for the relevant path, based on the value of the
        //# Next-Hop MTU field in the message (see section 4).
        //= references/rfc/rfc1191.txt#section-3
        //# An attempt to detect an increase (by sending a datagram larger than the current
        //# estimate) MUST NOT be done less than 5 minutes after a Datagram Too
        //# Big message has been received for the given destination, or less than
        //# 1 minute after a previous, successful attempted increase.
        let expires = now.saturating_add(PMTU_INCREASE_INTERVAL_NS);
        //= references/rfc/rfc1191.txt#section-3
        //# A host MUST not increase its estimate of the Path MTU in response to
        //# the contents of a Datagram Too Big message.
        if let Some(limit) = self.limits.get_mut(&path) {
            if mtu <= limit.0 {
                limit.0 = mtu;
                limit.1 = expires;
            }
        } else if self.limits.len() < 256 {
            self.limits.insert(path, (mtu, expires));
        }
    }
}

/// Maximum pending outbound TCP frames parked per unresolved ARP neighbor.
const MAX_PENDING_TCP_PER_NEIGHBOR: usize = 32;
/// Maximum distinct unresolved ARP neighbors with parked outbound TCP frames.
const MAX_PENDING_TCP_NEIGHBORS: usize = 64;

/// Pure safe Rust L2/L3/ARP/ICMP/UDP/TCP packet engine driving one [`PacketDevice`].
pub struct NetStack<D: PacketDevice> {
    device: D,
    config: NetConfig,
    arp: ArpTable,
    udp: UdpPortTable,
    tcp: TcpTable,
    driver_waker: Arc<AtomicWaker>,
    ip_id: u16,
    paths: PathMtus,
    now_ns: u64,
    rx_scratch: Vec<RxPacket>,
    rx_udp_batch: Vec<UdpRxDatagram>,
    rx_recycle_scratch: Vec<Vec<u8>>,
    tx_udp_scratch: Vec<UdpTxDatagram>,
    tx_tcp_scratch: Vec<OutboundTcpSegment>,
    tcp_payload_pool: Vec<Vec<u8>>,
    pending_tcp: HashMap<Ipv4Addr, VecDeque<TxPacket>>,
    tx_recycle_bufs: Vec<Vec<u8>>,
    tx_queue: Vec<TxPacket>,
}

impl<D: PacketDevice> NetStack<D> {
    /// Create a new [`NetStack`] owning `device`.
    pub fn new(device: D, config: NetConfig) -> Result<Self, AioductDpdkNetError> {
        config.validate()?;
        let mtu = device.mtu();
        let min_ip_len = (IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN) as u16;
        if mtu <= min_ip_len {
            return Err(AioductDpdkNetError::InvalidConfig(
                "device MTU too small for IPv4/UDP/TCP",
            ));
        }
        let max_payload_len = usize::from(mtu - (IPV4_MIN_HDR_LEN + UDP_HDR_LEN) as u16);
        let mut arp = ArpTable::new(config.local_ip, config.prefix_len, config.gateway);
        for &(ip, mac) in &config.static_neighbors {
            arp.insert_static(ip, mac);
        }
        let driver_waker = Arc::new(AtomicWaker::new());
        let mut udp = UdpPortTable::new(
            UdpPortTableConfig {
                local_ip: config.local_ip,
                ephemeral_ports: config.ephemeral_ports.clone(),
                rx_ring_capacity: config.rx_ring_capacity,
                tx_ring_capacity: config.tx_ring_capacity,
                max_payload_len,
                max_transmit_segments: config.max_transmit_segments,
                max_receive_segments: config.max_receive_segments,
            },
            Arc::clone(&driver_waker),
        );
        let tcp = TcpTable::new(
            config.local_ip,
            mtu,
            config.ephemeral_ports.clone(),
            config.tcp.clone(),
            Arc::clone(&driver_waker),
        );
        if !device.receives_arp() {
            // Publish only pinned routes to socket senders. Passive learning
            // in the worker must not mask a missing shared-port neighbor.
            let mut routes = ArpTable::new(config.local_ip, config.prefix_len, config.gateway);
            for &(ip, mac) in &config.static_neighbors {
                if mac == MacAddr::ZERO || mac.is_broadcast() {
                    return Err(AioductDpdkNetError::InvalidConfig(
                        "invalid static next-hop MAC",
                    ));
                }
                routes.insert_static(ip, mac);
            }
            udp.static_routes = Some(Arc::new(RwLock::new(routes)));
        }
        Ok(Self {
            device,
            paths: PathMtus::default(),
            now_ns: 0,
            config,
            arp,
            udp,
            tcp,
            driver_waker,
            ip_id: 1,
            rx_scratch: Vec::with_capacity(64),
            rx_udp_batch: Vec::with_capacity(64),
            rx_recycle_scratch: Vec::with_capacity(128),
            tx_udp_scratch: Vec::with_capacity(64),
            tx_tcp_scratch: Vec::with_capacity(64),
            tcp_payload_pool: Vec::with_capacity(64),
            pending_tcp: HashMap::new(),
            tx_recycle_bufs: Vec::with_capacity(64),
            tx_queue: Vec::with_capacity(128),
        })
    }

    /// Return the waker signaled whenever a socket enqueues outbound packets or drops.
    #[must_use]
    pub fn driver_waker(&self) -> Arc<AtomicWaker> {
        Arc::clone(&self.driver_waker)
    }

    /// Borrow the underlying [`PacketDevice`].
    #[must_use]
    pub fn device(&self) -> &D {
        &self.device
    }

    /// Mutably borrow the underlying [`PacketDevice`].
    pub fn device_mut(&mut self) -> &mut D {
        &mut self.device
    }

    /// Return the smallest unexpired IPv4 PMTU estimate across active paths.
    /// Each limit applies only to its own UDP source port and remote address.
    #[must_use]
    pub fn path_mtu(&self) -> u16 {
        self.paths
            .limits
            .iter()
            .filter_map(|(&(port, _), &(mtu, until))| {
                (until > self.now_ns && self.udp.has_active_port(port)).then_some(mtu)
            })
            .min()
            .unwrap_or_else(|| self.device.mtu())
    }

    /// Bind a local UDP socket (`Some(port)` for fixed port, `None` for ephemeral port).
    pub fn bind_udp(&mut self, port: Option<u16>) -> Result<DpdkUdpSocket, AioductDpdkNetError> {
        let socket = self.udp.bind(port)?;
        let bound = socket.bound_addr().port();
        self.paths.recent.retain(|sent| sent.path.0 != bound);
        self.paths.limits.retain(|&(src, _), _| src != bound);
        Ok(socket)
    }

    /// Drain pending UDP port bind/release events.
    pub fn drain_port_events(&mut self, out: &mut Vec<UdpPortEvent>) -> usize {
        self.udp.drain_events(out)
    }

    /// Return `true` if there are queued UDP port bind/release events.
    #[must_use]
    pub fn has_port_events(&self) -> bool {
        self.udp.has_events()
    }

    /// Return all UDP ports currently bound on this stack.
    #[must_use]
    pub fn active_udp_ports(&self) -> Vec<u16> {
        self.udp.active_ports()
    }

    /// Bind a passive TCP listener (`Some(port)` for fixed port, `None` for ephemeral port).
    pub fn listen_tcp(
        &mut self,
        port: Option<u16>,
    ) -> Result<DpdkTcpListener, AioductDpdkNetError> {
        self.tcp.listen(port)
    }

    /// Initiate an active TCP connection to `remote`, emitting the initial `SYN` segment.
    pub fn connect_tcp(
        &mut self,
        remote: SocketAddrV4,
        local_port: Option<u16>,
    ) -> Result<DpdkTcpConnect, AioductDpdkNetError> {
        match self.connect_tcp_with_hook(remote, local_port, |_| Ok::<(), Infallible>(()))? {
            Ok(conn) => Ok(conn),
            Err(never) => match never {},
        }
    }

    /// Initiate an active TCP connection to `remote`, invoking `install_flow` with the allocated
    /// 4-tuple *before* the initial `SYN` segment is enqueued for transmission.
    ///
    /// If `install_flow` returns `Err(err)`, the TCB and its pending `SYN` are aborted cleanly
    /// so no unsteered `SYN` ever leaves the wire.
    pub fn connect_tcp_with_hook<E>(
        &mut self,
        remote: SocketAddrV4,
        local_port: Option<u16>,
        install_flow: impl FnOnce(TcpTuple) -> Result<(), E>,
    ) -> Result<Result<DpdkTcpConnect, E>, AioductDpdkNetError> {
        if !self.device.receives_arp() {
            let next_hop = self.arp.next_hop(*remote.ip());
            if self.arp.lookup_pinned(next_hop).is_none() {
                return Err(AioductDpdkNetError::NeighborUnreachable { next_hop });
            }
        }
        let mut scratch = mem::take(&mut self.tx_tcp_scratch);
        scratch.clear();
        let conn = match self
            .tcp
            .connect(remote, local_port, self.now_ns, true, &mut scratch)
        {
            Ok(conn) => conn,
            Err(err) => {
                scratch.clear();
                self.tx_tcp_scratch = scratch;
                return Err(err);
            }
        };
        let Some(local_addr) = conn.local_addr() else {
            scratch.clear();
            self.tx_tcp_scratch = scratch;
            return Err(AioductDpdkNetError::InvalidConfig(
                "active TCP connect future missing local address",
            ));
        };
        let tuple = TcpTuple {
            local_port: local_addr.port(),
            remote,
        };
        if let Err(err) = install_flow(tuple) {
            drop(conn);
            self.tcp.abort_untransmitted(tuple);
            scratch.clear();
            self.tx_tcp_scratch = scratch;
            return Ok(Err(err));
        }
        let max_ctrl_tx_queue = self.max_ctrl_tx_queue();
        for seg in scratch.drain(..) {
            self.enqueue_tcp_tx(seg, self.now_ns, max_ctrl_tx_queue);
        }
        self.tx_tcp_scratch = scratch;
        Ok(Ok(conn))
    }

    /// Return `true` if the TCP engine still has ready outbound work queued for the next poll.
    #[must_use]
    pub fn has_pending_tcp_tx(&self) -> bool {
        self.tcp.has_ready_tx()
    }

    /// Drain pending TCP listener and connection bind/release events.
    pub fn drain_tcp_events(&mut self, out: &mut Vec<TcpPortEvent>) -> usize {
        self.tcp.drain_events(out)
    }

    /// Return `true` if there are queued TCP bind/release events.
    #[must_use]
    pub fn has_tcp_events(&self) -> bool {
        self.tcp.has_events()
    }

    /// Return all TCP listener ports currently bound on this stack.
    #[must_use]
    pub fn active_tcp_listeners(&self) -> Vec<u16> {
        self.tcp.active_listener_ports()
    }

    /// Return all active TCP connection tuples currently tracked on this stack.
    #[must_use]
    pub fn active_tcp_connections(&self) -> Vec<TcpTuple> {
        self.tcp.active_connections()
    }

    /// Inspect current [`TcpState`] for `tuple` (including compact `TIME_WAIT`).
    #[must_use]
    pub fn tcp_state(&self, tuple: TcpTuple) -> Option<TcpState> {
        self.tcp.connection_state(tuple)
    }

    /// Return lock-free health and traffic statistics for an active TCP connection `tuple`.
    #[must_use]
    pub fn tcp_conn_stats(&self, tuple: TcpTuple) -> Option<TcpConnStats> {
        self.tcp.conn_stats(tuple)
    }

    /// Return aggregated TCP health and traffic statistics across all active connections.
    #[must_use]
    pub fn tcp_worker_stats(&self) -> TcpWorkerStats {
        self.tcp.worker_stats()
    }

    /// Return the aggregate TCP out-of-order reassembly bytes currently buffered on this stack.
    #[must_use]
    pub fn tcp_worker_ooo_bytes(&self) -> usize {
        self.tcp.worker_ooo_bytes()
    }

    #[cfg(test)]
    pub(crate) fn tcp_mss_and_una(&self, tuple: TcpTuple) -> Option<(u16, u32)> {
        self.tcp.connection_mss_and_una(tuple)
    }

    #[cfg(test)]
    pub(crate) fn tcp_ecn_enabled(&self, tuple: TcpTuple) -> Option<bool> {
        self.tcp.connection_ecn_enabled(tuple)
    }

    /// Return the earliest armed TCP timer deadline in nanoseconds, if any.
    #[must_use]
    pub fn next_tcp_timer_deadline_ns(&self) -> Option<u64> {
        self.tcp.next_timer_deadline_ns()
    }

    /// Shut down all active TCP listeners and connections, waking blocked futures with `BrokenPipe`.
    pub fn shutdown_tcp(&mut self) {
        self.tcp.shutdown_all();
    }

    /// Seed or update a static ARP neighbor mapping.
    pub fn insert_static_neighbor(&mut self, ip: Ipv4Addr, mac: MacAddr) {
        if mac != MacAddr::ZERO && !mac.is_broadcast() {
            self.arp.insert_static(ip, mac);
            if let Some(routes) = &self.udp.static_routes {
                routes.write().insert_static(ip, mac);
            }
            let max_ctrl_tx_queue = self.max_ctrl_tx_queue();
            self.flush_pending_tcp(ip, mac, max_ctrl_tx_queue);
        }
    }

    /// Drive one non-blocking RX → protocol → timer → TX cycle using monotonic timestamp `now_ns`.
    pub fn poll_once(&mut self, now_ns: u64) -> PollStats {
        self.poll_once_inner(now_ns, None)
    }

    /// Drive one non-blocking RX → protocol → timer → TX cycle using monotonic timestamp `now_ns`,
    /// delivering RX-phase [`TcpPortEvent`]s in exact FIFO order *before* any `SYN-ACK` leaves
    /// the wire.
    ///
    /// Returning `false` for a [`TcpPortEvent::ConnectionBound`] event drops the pending
    /// `SYN-ACK`, aborts the passive TCB, and restores any reincarnated `TIME_WAIT` entry.
    pub fn poll_once_with_tcp_event_hook(
        &mut self,
        now_ns: u64,
        mut on_tcp_event: impl FnMut(TcpPortEvent) -> bool,
    ) -> PollStats {
        self.poll_once_inner(now_ns, Some(&mut on_tcp_event))
    }

    fn poll_once_inner(
        &mut self,
        now_ns: u64,
        mut on_tcp_event: Option<&mut dyn FnMut(TcpPortEvent) -> bool>,
    ) -> PollStats {
        self.now_ns = now_ns;
        let mut stats = PollStats::default();
        self.udp.reap_closed();

        // 0. Return consumed RX frame buffers from sockets back to the packet device pool.
        self.rx_recycle_scratch.clear();
        if self
            .udp
            .drain_rx_recycled(&mut self.rx_recycle_scratch, 128)
            > 0
        {
            for buf in self.rx_recycle_scratch.drain(..) {
                self.device.recycle_rx_buf(buf);
            }
        }

        // 1. Receive and demultiplex incoming Ethernet frames.
        self.rx_scratch.clear();
        let rx_count = self
            .device
            .rx_burst(&mut self.rx_scratch, self.config.rx_burst_size);
        stats.rx_frames = rx_count;
        let local_mac = self.device.mac_addr();
        let offloads = self.device.offloads();

        let max_tx_queue = self.config.tx_burst_size.max(1).saturating_mul(4);
        let max_ctrl_tx_queue = self.max_ctrl_tx_queue();

        // Drain rx_scratch by taking ownership so we can call self.device methods freely.
        let mut rx_batch = mem::take(&mut self.rx_scratch);
        let mut rx_udp_port: Option<u16> = None;
        let mut rx_udp_batch = mem::take(&mut self.rx_udp_batch);
        rx_udp_batch.clear();
        let mut tcp_tx_scratch = mem::take(&mut self.tx_tcp_scratch);
        tcp_tx_scratch.clear();

        for pkt in rx_batch.drain(..) {
            let mut moved_to_udp: Option<(
                u16,
                SocketAddr,
                Ipv4Addr,
                Option<EcnCodepoint>,
                usize,
                usize,
            )> = None;
            {
                let parsed_eth = EtherFrame::parse(&pkt.data);
                let eth = match parsed_eth {
                    Ok(e) => e,
                    Err(_) => {
                        stats.rx_malformed += 1;
                        self.device.recycle_rx_buf(pkt.data);
                        continue;
                    }
                };
                if eth.vlan_id != self.config.vlan_id {
                    self.device.recycle_rx_buf(pkt.data);
                    continue;
                }
                if eth.dst_mac != local_mac && !eth.dst_mac.is_broadcast() {
                    self.device.recycle_rx_buf(pkt.data);
                    continue;
                }

                match eth.ethertype {
                    ETHERTYPE_ARP => {
                        stats.arp_rx += 1;
                        match ArpPacket::parse(eth.payload) {
                            Ok(arp) => {
                                if !self.handle_arp(arp, now_ns, max_ctrl_tx_queue) {
                                    stats.rx_malformed += 1;
                                }
                            }
                            Err(_) => stats.rx_malformed += 1,
                        }
                    }
                    ETHERTYPE_IPV4 => match Ipv4Packet::parse(eth.payload, pkt.meta) {
                        Ok(ip) if ip.dst == self.config.local_ip => {
                            if self.arp.is_local_subnet(ip.src) {
                                let flushed = self.arp.touch(ip.src, eth.src_mac, now_ns);
                                if !flushed.is_empty() {
                                    self.flush_pending_udp(
                                        eth.src_mac,
                                        flushed,
                                        local_mac,
                                        offloads,
                                        max_ctrl_tx_queue,
                                    );
                                }
                                if !self.pending_tcp.is_empty()
                                    && let Some(mac) = self.arp.lookup(ip.src, now_ns)
                                {
                                    self.flush_pending_tcp(ip.src, mac, max_ctrl_tx_queue);
                                }
                            }
                            match ip.proto {
                                IP_PROTO_UDP => {
                                    match UdpDatagram::parse(ip.src, ip.dst, ip.payload, pkt.meta) {
                                        Ok(udp) => {
                                            if !self.udp.has_active_port(udp.dst_port) {
                                                stats.udp_rx_dropped += 1;
                                            } else {
                                                let payload_offset =
                                                    eth.header_len + ip.header_len + UDP_HDR_LEN;
                                                moved_to_udp = Some((
                                                    udp.dst_port,
                                                    SocketAddr::from((ip.src, udp.src_port)),
                                                    ip.dst,
                                                    ip.ecn,
                                                    payload_offset,
                                                    udp.payload.len(),
                                                ));
                                            }
                                        }
                                        Err(_) => stats.rx_malformed += 1,
                                    }
                                }
                                IP_PROTO_TCP => {
                                    match TcpSegment::parse(ip.src, ip.dst, ip.payload, pkt.meta) {
                                        Ok(tcp_seg) => {
                                            stats.tcp_rx_segments += 1;
                                            let rx = self.tcp.on_rx(
                                                ip.src,
                                                ip.ecn,
                                                &tcp_seg,
                                                now_ns,
                                                &mut tcp_tx_scratch,
                                            );
                                            if !rx.handled {
                                                stats.tcp_rx_dropped += 1;
                                            }
                                            // Deliver any TCP lifecycle events emitted by THIS
                                            // packet immediately so a rejected passive SYN only
                                            // truncates its own SYN-ACK (preserving any prior
                                            // connection's flushed cumulative ACK) and restores
                                            // TIME_WAIT before subsequent packets in this batch.
                                            if let Some(on_event) = on_tcp_event.as_deref_mut() {
                                                if self.tcp.has_events()
                                                    && self.tcp.process_rx_events(on_event)
                                                {
                                                    tcp_tx_scratch.truncate(rx.emitted_start);
                                                }
                                            } else {
                                                self.tcp.clear_pending_reincarnations();
                                            }
                                        }
                                        Err(_) => stats.rx_malformed += 1,
                                    }
                                }
                                IP_PROTO_ICMP => {
                                    stats.icmp_rx += 1;
                                    match IcmpMessage::parse(ip.payload) {
                                        Ok(IcmpMessage::EchoRequest {
                                            identifier,
                                            sequence,
                                            payload,
                                        }) => {
                                            //= references/rfc/rfc1122.txt
                                            //# Every host MUST implement an ICMP Echo server function that
                                            //# receives Echo Requests and sends corresponding Echo Replies.
                                            if self.tx_queue.len() < max_ctrl_tx_queue {
                                                let buf =
                                                    self.device.alloc_tx_buf(64 + payload.len());
                                                let ip_id = self.next_ip_id();
                                                let reply = build_icmp_echo_reply_frame(
                                                    buf,
                                                    IcmpEchoReplyParams {
                                                        dst_mac: eth.src_mac,
                                                        src_mac: local_mac,
                                                        vlan_id: self.config.vlan_id,
                                                        src_ip: self.config.local_ip,
                                                        dst_ip: ip.src,
                                                        ip_id,
                                                        identifier,
                                                        sequence,
                                                    },
                                                    payload,
                                                    offloads,
                                                );
                                                self.tx_queue.push(reply);
                                            }
                                        }
                                        Ok(IcmpMessage::FragmentationNeeded { next_hop_mtu }) => {
                                            let quote = &ip.payload[ICMP_HDR_LEN..];
                                            self.paths.feedback(
                                                self.config.local_ip,
                                                quote,
                                                next_hop_mtu,
                                                now_ns,
                                            );
                                            self.tcp.on_icmp_frag_needed(quote, next_hop_mtu);
                                        }
                                        Ok(IcmpMessage::Other { .. }) => {
                                            //= references/rfc/rfc1122.txt
                                            //# If an ICMP message of unknown type is received, it MUST be
                                            //# silently discarded.
                                        }
                                        Err(_) => stats.rx_malformed += 1,
                                    }
                                }
                                _ => {}
                            }
                        }
                        Ok(_) => {}
                        Err(_) => stats.rx_malformed += 1,
                    },
                    _ => {}
                }
            }
            if let Some((dst_port, src, dst_ip, ecn, payload_offset, payload_len)) = moved_to_udp {
                if let Some(prev_port) = rx_udp_port
                    && prev_port != dst_port
                {
                    let (deliv, drop_n) = self.udp.deliver_rx_batch(prev_port, &mut rx_udp_batch);
                    stats.udp_rx_delivered += deliv;
                    stats.udp_rx_dropped += drop_n;
                }
                rx_udp_port = Some(dst_port);
                rx_udp_batch.push(UdpRxDatagram {
                    src,
                    dst_ip,
                    ecn,
                    buffer: pkt.data,
                    payload_offset,
                    payload_len,
                });
            } else {
                self.device.recycle_rx_buf(pkt.data);
            }
        }
        if let Some(port) = rx_udp_port
            && !rx_udp_batch.is_empty()
        {
            let (deliv, drop_n) = self.udp.deliver_rx_batch(port, &mut rx_udp_batch);
            stats.udp_rx_delivered += deliv;
            stats.udp_rx_dropped += drop_n;
        }
        self.rx_udp_batch = rx_udp_batch;
        self.rx_scratch = rx_batch;

        // Flush any coalesced in-order TCP RX burst and its cumulative ACK before TX framing.
        self.tcp.finish_rx_batch(now_ns, &mut tcp_tx_scratch);

        // Frame immediate RX-triggered TCP responses (SYN-ACKs, immediate ACKs, RSTs).
        for seg in tcp_tx_scratch.drain(..) {
            self.enqueue_tcp_tx(seg, now_ns, max_ctrl_tx_queue);
        }

        // 2. Drain outbound UDP datagrams from bound sockets while respecting tx_queue capacity.
        let tx_budget = max_tx_queue
            .saturating_sub(self.tx_queue.len())
            .min(self.config.tx_burst_size);
        if tx_budget > 0 {
            self.tx_udp_scratch.clear();
            self.udp.drain_tx(&mut self.tx_udp_scratch, tx_budget);
            let mut udp_batch = mem::take(&mut self.tx_udp_scratch);
            let mut tx_recycle = mem::take(&mut self.tx_recycle_bufs);
            tx_recycle.clear();
            let mut tx_recycle_port: Option<u16> = None;
            for dgram in udp_batch.drain(..) {
                let src_port = dgram.src_port;
                if let Some(mut used) = self.enqueue_udp_tx(dgram, now_ns, max_ctrl_tx_queue) {
                    used.clear();
                    if let Some(prev) = tx_recycle_port
                        && prev != src_port
                    {
                        self.udp.recycle_tx_payloads(prev, &mut tx_recycle);
                    }
                    tx_recycle_port = Some(src_port);
                    tx_recycle.push(used);
                }
            }
            if let Some(port) = tx_recycle_port
                && !tx_recycle.is_empty()
            {
                self.udp.recycle_tx_payloads(port, &mut tx_recycle);
            }
            self.tx_recycle_bufs = tx_recycle;
            self.tx_udp_scratch = udp_batch;
        }

        // 3. Advance TCP timers and drain outbound TCP segments (fairly budgeted alongside UDP).
        let tcp_tx_budget = max_tx_queue
            .saturating_sub(self.tx_queue.len())
            .min(self.config.tx_burst_size);
        let mut payload_pool = mem::take(&mut self.tcp_payload_pool);
        self.tcp.poll_timers_and_tx(
            now_ns,
            tcp_tx_budget,
            offloads,
            &mut payload_pool,
            &mut tcp_tx_scratch,
        );
        self.tcp_payload_pool = payload_pool;
        for seg in tcp_tx_scratch.drain(..) {
            self.enqueue_tcp_tx(seg, now_ns, max_ctrl_tx_queue);
        }
        self.tx_tcp_scratch = tcp_tx_scratch;

        // 4. Advance ARP timers and retransmit unresolved requests.
        let resend = self.arp.poll_timers(now_ns);
        for target_ip in resend {
            self.enqueue_arp_request(target_ip, max_ctrl_tx_queue);
        }
        if !self.pending_tcp.is_empty() {
            self.pending_tcp.retain(|ip, _| self.arp.has_entry(*ip));
        }

        // 5. Flush pending Ethernet frames to the packet device.
        if !self.tx_queue.is_empty() {
            stats.tx_frames = self.device.tx_burst(&mut self.tx_queue);
        }

        stats
    }

    fn flush_pending_udp(
        &mut self,
        dst_mac: MacAddr,
        flushed: Vec<PendingUdp>,
        local_mac: MacAddr,
        offloads: OffloadCaps,
        max_tx_queue: usize,
    ) {
        for pending in flushed {
            if self.tx_queue.len() >= max_tx_queue {
                break;
            }
            let ip_id = self.next_ip_id();
            let path = (
                pending.src_port,
                SocketAddrV4::new(pending.dst_ip, pending.dst_port),
            );
            if !self
                .paths
                .permit(path, ip_id, &pending.payload, self.now_ns)
            {
                continue;
            }
            let buf = self.device.alloc_tx_buf(64 + pending.payload.len());
            let frame = build_udp_frame(
                buf,
                UdpFrameParams {
                    dst_mac,
                    src_mac: local_mac,
                    vlan_id: self.config.vlan_id,
                    src_ip: self.config.local_ip,
                    dst_ip: pending.dst_ip,
                    src_port: pending.src_port,
                    dst_port: pending.dst_port,
                    ip_id,
                    ecn: pending.ecn,
                    dont_fragment: true,
                },
                &pending.payload,
                offloads,
            );
            self.tx_queue.push(frame);
        }
    }

    fn handle_arp(&mut self, arp: ArpPacket, now_ns: u64, max_tx_queue: usize) -> bool {
        if arp.opcode != ARP_OP_REQUEST && arp.opcode != ARP_OP_REPLY {
            return false;
        }
        if arp.sender_ip.is_unspecified() || arp.sender_ip == self.config.local_ip {
            return true;
        }
        let local_mac = self.device.mac_addr();
        let offloads = self.device.offloads();
        //= references/rfc/rfc826.txt
        //# If the pair <protocol type, sender protocol address> is
        //#     already in my translation table, update the sender
        //# 	hardware address field of the entry with the new
        //# 	information in the packet and set Merge_flag to true.
        //= references/rfc/rfc826.txt
        //# ?Am I the target protocol address?
        //# Yes:
        //#   If Merge_flag is false, add the triplet <protocol type,
        //#       sender protocol address, sender hardware address> to
        //# 	  the translation table.
        let should_learn =
            arp.target_ip == self.config.local_ip || self.arp.has_entry(arp.sender_ip);
        if should_learn {
            let flushed = self.arp.learn(arp.sender_ip, arp.sender_mac, now_ns);
            if !flushed.is_empty() {
                self.flush_pending_udp(arp.sender_mac, flushed, local_mac, offloads, max_tx_queue);
            }
            if !self.pending_tcp.is_empty()
                && let Some(mac) = self.arp.lookup(arp.sender_ip, now_ns)
            {
                self.flush_pending_tcp(arp.sender_ip, mac, max_tx_queue);
            }
        }
        //= references/rfc/rfc826.txt
        //# ?Is the opcode ares_op$REQUEST?  (NOW look at the opcode!!)
        //# Yes:
        //#   Swap hardware and protocol fields, putting the local
        //#       hardware and protocol addresses in the sender fields.
        //#   Set the ar$op field to ares_op$REPLY
        //#   Send the packet to the (new) target hardware address on
        //#       the same hardware on which the request was received.
        if arp.opcode == ARP_OP_REQUEST
            && arp.target_ip == self.config.local_ip
            && self.tx_queue.len() < max_tx_queue
        {
            let buf = self.device.alloc_tx_buf(64);
            let reply = build_arp_frame(
                buf,
                arp.sender_mac,
                local_mac,
                self.config.vlan_id,
                ArpPacket {
                    opcode: ARP_OP_REPLY,
                    sender_mac: local_mac,
                    sender_ip: self.config.local_ip,
                    target_mac: arp.sender_mac,
                    target_ip: arp.sender_ip,
                },
            );
            self.tx_queue.push(reply);
        }
        true
    }

    fn enqueue_udp_tx(
        &mut self,
        dgram: UdpTxDatagram,
        now_ns: u64,
        max_ctrl_tx_queue: usize,
    ) -> Option<Vec<u8>> {
        let dst_ip = *dgram.dst.ip();
        let next_hop = self.arp.next_hop(dst_ip);
        let dst_mac = match self.arp.resolve(next_hop, now_ns) {
            ArpLookup::Resolved(mac) => mac,
            ArpLookup::Stale { mac, send_probe } => {
                if send_probe {
                    self.enqueue_arp_request(next_hop, max_ctrl_tx_queue);
                }
                mac
            }
            ArpLookup::Pending { send_request } => {
                self.arp.enqueue_pending(
                    next_hop,
                    PendingUdp {
                        dst_ip,
                        src_port: dgram.src_port,
                        dst_port: dgram.dst.port(),
                        ecn: dgram.ecn,
                        payload: dgram.payload,
                    },
                );
                if send_request {
                    self.enqueue_arp_request(next_hop, max_ctrl_tx_queue);
                }
                return None;
            }
        };
        let local_mac = self.device.mac_addr();
        let offloads = self.device.offloads();
        let ip_id = self.next_ip_id();
        if !self
            .paths
            .permit((dgram.src_port, dgram.dst), ip_id, &dgram.payload, now_ns)
        {
            return Some(dgram.payload);
        }
        let buf = self.device.alloc_tx_buf(64 + dgram.payload.len());
        let frame = build_udp_frame(
            buf,
            UdpFrameParams {
                dst_mac,
                src_mac: local_mac,
                vlan_id: self.config.vlan_id,
                src_ip: self.config.local_ip,
                dst_ip,
                src_port: dgram.src_port,
                dst_port: dgram.dst.port(),
                ip_id,
                ecn: dgram.ecn,
                dont_fragment: true,
            },
            &dgram.payload,
            offloads,
        );
        self.tx_queue.push(frame);
        Some(dgram.payload)
    }

    fn flush_pending_tcp(&mut self, ip: Ipv4Addr, dst_mac: MacAddr, max_tx_queue: usize) {
        if self.pending_tcp.is_empty() {
            return;
        }
        if let Some(mut parked) = self.pending_tcp.remove(&ip) {
            while let Some(mut frame) = parked.pop_front() {
                if self.tx_queue.len() >= max_tx_queue {
                    break;
                }
                if frame.data.len() >= 6 {
                    frame.data[0..6].copy_from_slice(dst_mac.as_bytes());
                    self.tx_queue.push(frame);
                }
            }
        }
    }

    fn enqueue_tcp_tx(&mut self, seg: OutboundTcpSegment, now_ns: u64, max_ctrl_tx_queue: usize) {
        if self.tx_queue.len() >= max_ctrl_tx_queue {
            recycle_tcp_payload_buf(&mut self.tcp_payload_pool, seg.payload);
            return;
        }
        let next_hop = self.arp.next_hop(seg.dst_ip);
        let (dst_mac, is_pending) = if !self.device.receives_arp() {
            let Some(mac) = self.arp.lookup_pinned(next_hop) else {
                recycle_tcp_payload_buf(&mut self.tcp_payload_pool, seg.payload);
                return;
            };
            (mac, false)
        } else {
            match self.arp.resolve(next_hop, now_ns) {
                ArpLookup::Resolved(mac) => (mac, false),
                ArpLookup::Stale { mac, send_probe } => {
                    if send_probe {
                        self.enqueue_arp_request(next_hop, max_ctrl_tx_queue);
                    }
                    (mac, false)
                }
                ArpLookup::Pending { send_request } => {
                    if send_request {
                        self.enqueue_arp_request(next_hop, max_ctrl_tx_queue);
                    }
                    (MacAddr::ZERO, true)
                }
            }
        };

        let local_mac = self.device.mac_addr();
        let offloads = self.device.offloads();
        let ip_id = self.next_ip_id();
        if seg.tso_segsz > 0 && seg.payload.len() > usize::from(seg.tso_segsz) {
            let extra = seg
                .payload
                .len()
                .div_ceil(usize::from(seg.tso_segsz))
                .saturating_sub(1);
            self.ip_id = self.ip_id.wrapping_add(extra as u16);
        }

        let buf = self.device.alloc_tx_buf(96 + seg.payload.len());
        let frame = build_tcp_frame(
            buf,
            TcpFrameParams {
                dst_mac,
                src_mac: local_mac,
                vlan_id: self.config.vlan_id,
                src_ip: self.config.local_ip,
                dst_ip: seg.dst_ip,
                src_port: seg.src_port,
                dst_port: seg.dst_port,
                ip_id,
                ecn: seg.ecn,
                dont_fragment: true,
                seq: seg.seq,
                ack: seg.ack,
                flags: seg.flags,
                window: seg.window,
                options: seg.options,
                tso_segsz: seg.tso_segsz,
            },
            &seg.payload,
            offloads,
        );
        recycle_tcp_payload_buf(&mut self.tcp_payload_pool, seg.payload);

        if is_pending {
            if !self.pending_tcp.contains_key(&next_hop)
                && self.pending_tcp.len() >= MAX_PENDING_TCP_NEIGHBORS
            {
                return;
            }
            let queue = self
                .pending_tcp
                .entry(next_hop)
                .or_insert_with(|| VecDeque::with_capacity(4));
            if queue.len() >= MAX_PENDING_TCP_PER_NEIGHBOR {
                queue.pop_front();
            }
            queue.push_back(frame);
        } else {
            self.tx_queue.push(frame);
        }
    }

    fn enqueue_arp_request(&mut self, target_ip: Ipv4Addr, max_tx_queue: usize) {
        if self.tx_queue.len() >= max_tx_queue {
            return;
        }
        let local_mac = self.device.mac_addr();
        let buf = self.device.alloc_tx_buf(64);
        //= references/rfc/rfc826.txt
        //# The Address Resolution module then sets the ar$hrd field to
        //# ares_hrd$Ethernet, ar$pro to the protocol type that is being
        //# resolved, ar$hln to 6 (the number of bytes in a 48.bit Ethernet
        //# address), ar$pln to the length of an address in that protocol,
        //# ar$op to ares_op$REQUEST, ar$sha with the 48.bit ethernet address
        //# of itself, ar$spa with the protocol address of itself, and ar$tpa
        //# with the protocol address of the machine that is trying to be
        //# accessed.
        //= references/rfc/rfc826.txt
        //# It then causes
        //# this packet to be broadcast to all stations on the Ethernet cable
        //# originally determined by the routing mechanism.
        let frame = build_arp_frame(
            buf,
            MacAddr::BROADCAST,
            local_mac,
            self.config.vlan_id,
            ArpPacket {
                opcode: ARP_OP_REQUEST,
                sender_mac: local_mac,
                sender_ip: self.config.local_ip,
                target_mac: MacAddr::ZERO,
                target_ip,
            },
        );
        self.tx_queue.push(frame);
    }

    fn max_ctrl_tx_queue(&self) -> usize {
        self.config
            .tx_burst_size
            .max(1)
            .saturating_mul(4)
            .saturating_add(16)
    }

    fn next_ip_id(&mut self) -> u16 {
        let id = self.ip_id;
        self.ip_id = self.ip_id.wrapping_add(1);
        id
    }
}

#[cfg(test)]
mod tests {
    use std::io::IoSliceMut;
    use std::net::SocketAddrV4;
    use std::task::{Context, Poll, Waker};

    use aioduct::{
        EcnCodepoint, H3UdpSocket as _, UdpRecvMeta as RecvMeta, UdpTransmit as Transmit,
    };

    use super::*;
    use crate::checksum::ipv4_header_checksum;
    use crate::device::{RxFrameMeta, TxFrameMeta};
    use crate::sim::{LinkProfile, SimNetwork};
    use crate::wire::{ICMP_CODE_FRAG_NEEDED, ICMP_TYPE_DEST_UNREACH, ICMP_TYPE_ECHO_REQUEST};

    #[test]
    fn stack_arp_resolution_and_udp_delivery_roundtrip() {
        //= references/rfc/rfc826.txt
        //= type=test
        //# The Address Resolution module then sets the ar$hrd field to
        //# ares_hrd$Ethernet, ar$pro to the protocol type that is being
        //# resolved, ar$hln to 6 (the number of bytes in a 48.bit Ethernet
        //# address), ar$pln to the length of an address in that protocol,
        //# ar$op to ares_op$REQUEST, ar$sha with the 48.bit ethernet address
        //# of itself, ar$spa with the protocol address of itself, and ar$tpa
        //# with the protocol address of the machine that is trying to be
        //# accessed.
        //= references/rfc/rfc826.txt
        //= type=test
        //# It then causes
        //# this packet to be broadcast to all stations on the Ethernet cable
        //# originally determined by the routing mechanism.
        //= references/rfc/rfc826.txt
        //= type=test
        //# ?Am I the target protocol address?
        //# Yes:
        //#   If Merge_flag is false, add the triplet <protocol type,
        //#       sender protocol address, sender hardware address> to
        //# 	  the translation table.
        //= references/rfc/rfc826.txt
        //= type=test
        //# ?Is the opcode ares_op$REQUEST?  (NOW look at the opcode!!)
        //# Yes:
        //#   Swap hardware and protocol fields, putting the local
        //#       hardware and protocol addresses in the sender fields.
        //#   Set the ar$op field to ares_op$REPLY
        //#   Send the packet to the (new) target hardware address on
        //#       the same hardware on which the request was received.
        //= references/rfc/rfc768.txt
        //= type=test
        //# receive  operations  on the receive  ports that return the data octets
        //# and an indication of source port and source address,
        let net = SimNetwork::new(LinkProfile::default());
        let w1 = Arc::new(AtomicWaker::new());
        let w2 = Arc::new(AtomicWaker::new());
        let dev1 = net.attach_port(MacAddr::new([0x02, 0, 0, 0, 0, 1]), w1);
        let dev2 = net.attach_port(MacAddr::new([0x02, 0, 0, 0, 0, 2]), w2);

        let ip1 = Ipv4Addr::new(10, 0, 0, 1);
        let ip2 = Ipv4Addr::new(10, 0, 0, 2);
        let mut s1 = NetStack::new(dev1, NetConfig::new(ip1, 24, ip1)).unwrap();
        let mut s2 = NetStack::new(dev2, NetConfig::new(ip2, 24, ip2)).unwrap();

        let sock1 = s1.bind_udp(Some(40001)).unwrap();
        let sock2 = s2.bind_udp(Some(4433)).unwrap();

        let tx = Transmit {
            destination: SocketAddr::V4(SocketAddrV4::new(ip2, 4433)),
            ecn: Some(EcnCodepoint::Ect1),
            contents: b"hello-via-arp",
            segment_size: None,
            src_ip: None,
        };
        sock1.try_send(&tx).unwrap();

        // Tick 1: s1 sends ARP Request and parks UDP packet.
        assert_eq!(s1.poll_once(1_000).tx_frames, 1);
        // Tick 2: s2 receives ARP Request and emits ARP Reply.
        let r2 = s2.poll_once(2_000);
        assert_eq!(r2.arp_rx, 1);
        assert_eq!(r2.tx_frames, 1);
        // Tick 3: s1 receives ARP Reply and flushes parked UDP packet.
        let r1 = s1.poll_once(3_000);
        assert_eq!(r1.arp_rx, 1);
        assert_eq!(r1.tx_frames, 1);
        // Tick 4: s2 receives UDP datagram.
        let r2 = s2.poll_once(4_000);
        assert_eq!(r2.udp_rx_delivered, 1);

        let mut buf = [0u8; 64];
        let mut bufs = [IoSliceMut::new(&mut buf)];
        let mut meta = [RecvMeta::default()];
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let count = match sock2.poll_recv(&mut cx, &mut bufs, &mut meta) {
            Poll::Ready(Ok(n)) => n,
            other => panic!("expected Ready(Ok(1)), got {other:?}"),
        };
        assert_eq!(count, 1);
        assert_eq!(&buf[..meta[0].len], b"hello-via-arp");
        assert_eq!(meta[0].addr, SocketAddr::V4(SocketAddrV4::new(ip1, 40001)));
        assert_eq!(meta[0].ecn, Some(EcnCodepoint::Ect1));
    }

    #[test]
    fn stack_arp_merges_existing_sender_entry_for_other_target() {
        //= references/rfc/rfc826.txt
        //= type=test
        //# If the pair <protocol type, sender protocol address> is
        //#     already in my translation table, update the sender
        //# 	hardware address field of the entry with the new
        //# 	information in the packet and set Merge_flag to true.
        let net = SimNetwork::new(LinkProfile::default());
        let local_mac = MacAddr::new([0x02, 0, 0, 0, 0, 1]);
        let old_mac = MacAddr::new([0x02, 0, 0, 0, 0, 2]);
        let new_mac = MacAddr::new([0x02, 0, 0, 0, 0, 3]);
        let local_ip = Ipv4Addr::new(10, 0, 0, 1);
        let peer_ip = Ipv4Addr::new(10, 0, 0, 2);
        let other_ip = Ipv4Addr::new(10, 0, 0, 99);
        let dev = net.attach_port(local_mac, Arc::new(AtomicWaker::new()));
        let mut peer_dev = net.attach_port(new_mac, Arc::new(AtomicWaker::new()));
        let mut stack = NetStack::new(dev, NetConfig::new(local_ip, 24, local_ip)).unwrap();
        stack.arp.learn(peer_ip, old_mac, 1_000);

        let arp_frame = build_arp_frame(
            Vec::new(),
            MacAddr::BROADCAST,
            new_mac,
            None,
            ArpPacket {
                opcode: ARP_OP_REQUEST,
                sender_mac: new_mac,
                sender_ip: peer_ip,
                target_mac: MacAddr::ZERO,
                target_ip: other_ip,
            },
        );
        peer_dev.tx_burst(&mut vec![arp_frame]);
        let stats = stack.poll_once(2_000);
        assert_eq!(stats.arp_rx, 1);
        assert_eq!(stats.tx_frames, 0);
        assert_eq!(stack.arp.lookup(peer_ip, 2_000), Some(new_mac));
    }

    #[test]
    fn stack_handles_icmp_echo_and_frag_needed_pmtu() {
        //= references/rfc/rfc1122.txt
        //= type=test
        //# If an ICMP message of unknown type is received, it MUST be
        //# silently discarded.
        //= references/rfc/rfc1122.txt
        //= type=test
        //# Every host MUST implement an ICMP Echo server function that
        //# receives Echo Requests and sends corresponding Echo Replies.
        //= references/rfc/rfc9000.txt#section-14.2.1
        //= type=test
        //# An endpoint MUST ignore an ICMP message that claims the PMTU has
        //# decreased below QUIC's smallest allowed maximum datagram size.
        //= references/rfc/rfc9000.txt#section-14.2.1
        //= type=test
        //# ICMP message validation MUST include matching IP addresses and UDP
        //# ports [RFC8085] and, when possible, connection IDs to an active QUIC
        //# session.
        //= references/rfc/rfc9000.txt#section-14.2.1
        //= type=test
        //# An endpoint MUST NOT increase the PMTU based on ICMP messages; see
        //# Item 6 in Section 3 of [DPLPMTUD].
        //= references/rfc/rfc792.txt
        //= type=test
        //# The address of the source in an echo message will be the
        //# destination of the echo reply message.  To form an echo reply
        //# message, the source and destination addresses are simply reversed,
        //# the type code changed to 0, and the checksum recomputed.
        //= references/rfc/rfc792.txt
        //= type=test
        //# The data received in the echo message must be returned in the echo
        //# reply message.
        //= references/rfc/rfc792.txt
        //= type=test
        //# The echoer returns these same values
        //# in the echo reply.
        //= references/rfc/rfc1191.txt#section-3
        //= type=test
        //# When a host receives a Datagram Too Big message, it MUST reduce its
        //# estimate of the PMTU for the relevant path, based on the value of the
        //# Next-Hop MTU field in the message (see section 4).
        //= references/rfc/rfc1191.txt#section-3
        //= type=test
        //# We do require that after receiving a Datagram Too Big message, a host
        //# MUST attempt to avoid eliciting more such messages in the near
        //# future.
        //= references/rfc/rfc1191.txt#section-3
        //= type=test
        //# An attempt to detect an increase (by sending a datagram larger than the current
        //# estimate) MUST NOT be done less than 5 minutes after a Datagram Too
        //# Big message has been received for the given destination, or less than
        //# 1 minute after a previous, successful attempted increase.
        //= references/rfc/rfc1191.txt#section-3
        //= type=test
        //# A host MUST not increase its estimate of the Path MTU in response to
        //# the contents of a Datagram Too Big message.
        let net = SimNetwork::new(LinkProfile {
            mtu: 9000,
            ..LinkProfile::default()
        });
        let w1 = Arc::new(AtomicWaker::new());
        let w2 = Arc::new(AtomicWaker::new());
        let mac1 = MacAddr::new([0x02, 0, 0, 0, 0, 10]);
        let mac2 = MacAddr::new([0x02, 0, 0, 0, 0, 20]);
        let mut dev1 = net.attach_port(mac1, w1);
        let dev2 = net.attach_port(mac2, w2);

        let ip1 = Ipv4Addr::new(10, 0, 0, 10);
        let ip2 = Ipv4Addr::new(10, 0, 0, 20);
        let mut s2 = NetStack::new(dev2, NetConfig::new(ip2, 24, ip2)).unwrap();
        s2.insert_static_neighbor(ip1, mac1);
        let sock2 = s2.bind_udp(Some(4433)).unwrap();
        assert_eq!(s2.path_mtu(), 9000);

        // Craft ICMP Echo Request from dev1 -> s2.
        let mut frame = Vec::new();
        frame.extend_from_slice(mac2.as_bytes());
        frame.extend_from_slice(mac1.as_bytes());
        frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        let ip_start = frame.len();
        frame.extend_from_slice(&[
            0x45,
            0x00,
            0x00,
            0x20,
            0x00,
            0x01,
            0x40,
            0x00,
            64,
            IP_PROTO_ICMP,
            0x00,
            0x00,
        ]);
        frame.extend_from_slice(&ip1.octets());
        frame.extend_from_slice(&ip2.octets());
        let ip_ck = ipv4_header_checksum(&frame[ip_start..ip_start + 20]);
        frame[ip_start + 10..ip_start + 12].copy_from_slice(&ip_ck.to_be_bytes());
        let icmp_start = frame.len();
        frame.extend_from_slice(&[
            ICMP_TYPE_ECHO_REQUEST,
            0,
            0,
            0,
            0xaa,
            0xbb,
            0x00,
            0x01,
            b'o',
            b'k',
            b'!',
            b'!',
        ]);
        let icmp_ck = ipv4_header_checksum(&frame[icmp_start..]);
        frame[icmp_start + 2..icmp_start + 4].copy_from_slice(&icmp_ck.to_be_bytes());

        let mut tx = vec![TxPacket {
            data: frame,
            meta: TxFrameMeta::default(),
        }];
        dev1.tx_burst(&mut tx);
        let stats = s2.poll_once(1_000);
        assert_eq!(stats.icmp_rx, 1);
        assert_eq!(stats.tx_frames, 1);

        let mut rx = Vec::new();
        assert_eq!(dev1.rx_burst(&mut rx, 8), 1);
        let eth = EtherFrame::parse(&rx[0].data).unwrap();
        let ip = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()).unwrap();
        assert_eq!(ip.proto, IP_PROTO_ICMP);
        assert_eq!(ip.src, ip2);
        assert_eq!(ip.dst, ip1);
        assert_eq!(ip.payload[0], 0); // Echo Reply
        assert_eq!(&ip.payload[4..8], &[0xaa, 0xbb, 0x00, 0x01]);
        assert_eq!(&ip.payload[8..], b"ok!!");

        // Craft RFC 792 ICMP Fragmentation Needed (8B ICMP + 20B IPv4 + 8B data) reporting MTU 1500.
        let mut frag = Vec::new();
        frag.extend_from_slice(mac2.as_bytes());
        frag.extend_from_slice(mac1.as_bytes());
        frag.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        let ip_start = frag.len();
        let total_ip_len: u16 = 20 + 36;
        frag.extend_from_slice(&[
            0x45,
            0x00,
            (total_ip_len >> 8) as u8,
            total_ip_len as u8,
            0x00,
            0x02,
            0x40,
            0x00,
            64,
            IP_PROTO_ICMP,
            0x00,
            0x00,
        ]);
        frag.extend_from_slice(&ip1.octets());
        frag.extend_from_slice(&ip2.octets());
        let ip_ck = ipv4_header_checksum(&frag[ip_start..ip_start + 20]);
        frag[ip_start + 10..ip_start + 12].copy_from_slice(&ip_ck.to_be_bytes());
        let icmp_start = frag.len();
        frag.extend_from_slice(&[
            ICMP_TYPE_DEST_UNREACH,
            ICMP_CODE_FRAG_NEEDED,
            0,
            0,
            0,
            0,
            (1500u16 >> 8) as u8,
            1500u16 as u8,
        ]);
        // Append 28 bytes of quoted original IPv4 header + 8 bytes of UDP header.
        frag.extend_from_slice(&[0u8; 28]);
        frag[icmp_start + 8] = 0x45;
        let icmp_ck = ipv4_header_checksum(&frag[icmp_start..]);
        frag[icmp_start + 2..icmp_start + 4].copy_from_slice(&icmp_ck.to_be_bytes());

        let send_feedback = |dev: &mut crate::sim::SimPacketDevice, data| {
            dev.tx_burst(&mut vec![TxPacket {
                data,
                meta: TxFrameMeta::default(),
            }]);
        };
        send_feedback(&mut dev1, frag.clone());
        s2.poll_once(2_000);
        assert_eq!(s2.path_mtu(), 9000);

        let oversized = vec![0xaa; 2000];
        let mut tx = Transmit {
            destination: SocketAddr::V4(SocketAddrV4::new(ip1, 4433)),
            ecn: None,
            contents: &oversized,
            segment_size: None,
            src_ip: None,
        };
        sock2.try_send(&tx).unwrap();
        assert_eq!(s2.poll_once(3_000).tx_frames, 1);
        rx.clear();
        assert_eq!(dev1.rx_burst(&mut rx, 1), 1);
        let packet = EtherFrame::parse(&rx[0].data).unwrap().payload;
        // A longer quote has to match the QUIC prefix as well as the tuple.
        let mut quote = packet[..28 + QUOTE_PREFIX].to_vec();
        quote[29] ^= 1;
        s2.paths.feedback(ip2, &quote, 1500, 3_100);
        assert_eq!(s2.path_mtu(), 9000);
        // RFC 9000 §14.2.1: ignore ICMP reporting PMTU below MIN_QUIC_MTU (1228B IPv4).
        s2.paths.feedback(ip2, packet, 1200, 3_200);
        assert_eq!(s2.path_mtu(), 9000);
        // RFC 1122 §3.2.2: unknown ICMP message type is silently discarded.
        let mut unknown_icmp = vec![0u8; 14 + 20 + 8];
        unknown_icmp[0..6].copy_from_slice(mac2.as_bytes());
        unknown_icmp[6..12].copy_from_slice(mac1.as_bytes());
        unknown_icmp[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        unknown_icmp[14..26].copy_from_slice(&[
            0x45,
            0x00,
            0x00,
            28,
            0x00,
            0x03,
            0x40,
            0x00,
            64,
            IP_PROTO_ICMP,
            0x00,
            0x00,
        ]);
        unknown_icmp[26..30].copy_from_slice(&ip1.octets());
        unknown_icmp[30..34].copy_from_slice(&ip2.octets());
        let ip_ck = ipv4_header_checksum(&unknown_icmp[14..34]);
        unknown_icmp[24..26].copy_from_slice(&ip_ck.to_be_bytes());
        unknown_icmp[34] = 99;
        let icmp_ck = ipv4_header_checksum(&unknown_icmp[34..]);
        unknown_icmp[36..38].copy_from_slice(&icmp_ck.to_be_bytes());
        send_feedback(&mut dev1, unknown_icmp);
        let unknown_stats = s2.poll_once(3_300);
        assert_eq!(unknown_stats.icmp_rx, 1);
        assert_eq!(unknown_stats.tx_frames, 0);
        assert_eq!(unknown_stats.rx_malformed, 0);
        frag[icmp_start + 8..].copy_from_slice(&packet[..28]);
        frag[icmp_start + 2..icmp_start + 4].fill(0);
        let sum = ipv4_header_checksum(&frag[icmp_start..]);
        frag[icmp_start + 2..icmp_start + 4].copy_from_slice(&sum.to_be_bytes());
        send_feedback(&mut dev1, frag);
        s2.poll_once(4_000);
        assert_eq!(s2.path_mtu(), 1500);
        // A higher-MTU Datagram Too Big message MUST NOT raise the cached PMTU.
        s2.paths.feedback(ip2, packet, 1600, 4_500);
        assert_eq!(s2.path_mtu(), 1500);
        sock2.try_send(&tx).unwrap();
        assert_eq!(s2.poll_once(5_000).tx_frames, 0);
        tx.destination.set_port(4434);
        sock2.try_send(&tx).unwrap();
        assert_eq!(s2.poll_once(6_000).tx_frames, 1);
        // Before 5 minutes (RFC 1191 §3), the reduced PMTU must remain enforced.
        // A subsequent PTB within the 10s quote window refreshes the expiry timer.
        s2.paths.feedback(ip2, packet, 1500, 5_000_000_000);
        let after_refresh = 5_000_000_000 + PMTU_INCREASE_INTERVAL_NS;
        sock2.try_send(&tx).unwrap();
        tx.destination.set_port(4433);
        sock2.try_send(&tx).unwrap();
        assert_eq!(s2.poll_once(299_000_000_000).tx_frames, 1);
        assert_eq!(s2.path_mtu(), 1500);
        // After the original 10-minute deadline but before the refreshed one, still capped.
        sock2.try_send(&tx).unwrap();
        assert_eq!(s2.poll_once(601_000_000_000).tx_frames, 0);
        assert_eq!(s2.path_mtu(), 1500);
        // After the refreshed interval elapses, probes may resume.
        sock2.try_send(&tx).unwrap();
        assert_eq!(s2.poll_once(after_refresh).tx_frames, 1);
        assert_eq!(s2.path_mtu(), 9000);

        // Even recent, byte-for-byte valid feedback belongs to the old bind.
        rx.clear();
        let n = dev1.rx_burst(&mut rx, 8);
        assert!(n >= 1);
        let packet = EtherFrame::parse(&rx[n - 1].data).unwrap().payload;
        s2.paths.feedback(ip2, packet, 1500, after_refresh + 1);
        assert_eq!(s2.path_mtu(), 1500);
        drop(sock2);
        let _rebound = s2.bind_udp(Some(4433)).unwrap();
        s2.paths.feedback(ip2, packet, 1500, after_refresh + 2);
        assert_eq!(s2.path_mtu(), 9000);
    }
}
