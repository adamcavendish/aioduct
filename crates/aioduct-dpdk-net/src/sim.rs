use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::sync::Arc;

use atomic_waker::AtomicWaker;
use parking_lot::Mutex;

use crate::checksum::{ipv4_header_checksum, ipv4_tcp_checksum};
use crate::device::{MacAddr, OffloadCaps, PacketDevice, RxFrameMeta, RxPacket, TxPacket};
use crate::wire::{TCP_FIN, TCP_PSH};

/// Deterministic link impairment profile for [`SimNetwork`].
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct LinkProfile {
    /// Interface IP MTU in bytes (default: 1500).
    pub mtu: u16,
    /// One-way propagation delay in nanoseconds.
    pub latency_ns: u64,
    /// Packet drop probability in parts-per-million (`0..=1_000_000`).
    pub loss_ppm: u32,
    /// Packet reorder probability in parts-per-million (`0..=1_000_000`).
    pub reorder_ppm: u32,
    /// Packet duplication probability in parts-per-million (`0..=1_000_000`).
    pub duplicate_ppm: u32,
    /// Deterministic PRNG seed.
    pub seed: u64,
    /// Simulated hardware offload capabilities.
    pub offloads: OffloadCaps,
}

impl LinkProfile {
    /// Set the simulated interface IP MTU in bytes.
    #[must_use]
    pub const fn with_mtu(mut self, mtu: u16) -> Self {
        self.mtu = mtu;
        self
    }

    /// Set the one-way propagation delay in nanoseconds.
    #[must_use]
    pub const fn with_latency_ns(mut self, latency_ns: u64) -> Self {
        self.latency_ns = latency_ns;
        self
    }

    /// Set the packet drop probability in parts-per-million (`0..=1_000_000`).
    #[must_use]
    pub const fn with_loss_ppm(mut self, loss_ppm: u32) -> Self {
        self.loss_ppm = loss_ppm;
        self
    }

    /// Set the packet reorder probability in parts-per-million (`0..=1_000_000`).
    #[must_use]
    pub const fn with_reorder_ppm(mut self, reorder_ppm: u32) -> Self {
        self.reorder_ppm = reorder_ppm;
        self
    }

    /// Set the packet duplication probability in parts-per-million (`0..=1_000_000`).
    #[must_use]
    pub const fn with_duplicate_ppm(mut self, duplicate_ppm: u32) -> Self {
        self.duplicate_ppm = duplicate_ppm;
        self
    }

    /// Set the deterministic PRNG seed.
    #[must_use]
    pub const fn with_seed(mut self, seed: u64) -> Self {
        self.seed = seed;
        self
    }

    /// Set the simulated hardware offload capabilities.
    #[must_use]
    pub const fn with_offloads(mut self, offloads: OffloadCaps) -> Self {
        self.offloads = offloads;
        self
    }
}

impl Default for LinkProfile {
    fn default() -> Self {
        Self {
            mtu: 1500,
            latency_ns: 0,
            loss_ppm: 0,
            reorder_ppm: 0,
            duplicate_ppm: 0,
            seed: 0x5EED_1234_5678_9ABC,
            offloads: OffloadCaps::default(),
        }
    }
}

#[derive(Clone, Debug)]
struct InFlightFrame {
    deliver_at_ns: u64,
    src_port: usize,
    data: Vec<u8>,
}

struct SimPortState {
    mac: MacAddr,
    rx_queue: VecDeque<RxPacket>,
    waker: Arc<AtomicWaker>,
}

struct SimSwitchInner {
    profile: LinkProfile,
    rng_state: u64,
    now_ns: u64,
    ports: Vec<SimPortState>,
    in_flight: VecDeque<InFlightFrame>,
}

impl SimSwitchInner {
    fn next_rand(&mut self) -> u64 {
        // xorshift64* deterministic PRNG.
        let mut x = if self.rng_state == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            self.rng_state
        };
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng_state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn roll_ppm(&mut self, ppm: u32) -> bool {
        if ppm == 0 {
            return false;
        }
        (self.next_rand() % 1_000_000) < u64::from(ppm)
    }

    fn deliver_ready(&mut self, now_ns: u64) -> Vec<Arc<AtomicWaker>> {
        self.now_ns = self.now_ns.max(now_ns);
        let mut remaining = VecDeque::with_capacity(self.in_flight.len());
        let mut wake_ports = Vec::new();
        while let Some(frame) = self.in_flight.pop_front() {
            if frame.deliver_at_ns > self.now_ns {
                remaining.push_back(frame);
                continue;
            }
            let dst_mac = if frame.data.len() >= 6 {
                Some(MacAddr::new([
                    frame.data[0],
                    frame.data[1],
                    frame.data[2],
                    frame.data[3],
                    frame.data[4],
                    frame.data[5],
                ]))
            } else {
                None
            };
            for (idx, port) in self.ports.iter_mut().enumerate() {
                if idx == frame.src_port {
                    continue;
                }
                let matches = match dst_mac {
                    Some(mac) => mac.is_broadcast() || mac == port.mac,
                    None => false,
                };
                if matches {
                    port.rx_queue.push_back(RxPacket {
                        data: frame.data.clone(),
                        meta: RxFrameMeta::default(),
                    });
                    wake_ports.push(Arc::clone(&port.waker));
                }
            }
        }
        self.in_flight = remaining;
        wake_ports
    }
}

/// Deterministic in-memory L2 virtual switch connecting multiple [`SimPacketDevice`] ports.
#[derive(Clone)]
pub struct SimNetwork {
    inner: Arc<Mutex<SimSwitchInner>>,
}

impl SimNetwork {
    /// Create a new virtual L2 switch with the given impairment `profile`.
    #[must_use]
    pub fn new(profile: LinkProfile) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SimSwitchInner {
                rng_state: profile.seed,
                profile,
                now_ns: 0,
                ports: Vec::new(),
                in_flight: VecDeque::new(),
            })),
        }
    }

    /// Attach a new virtual NIC port with `mac` and optional peer wakeup notifier.
    #[must_use]
    pub fn attach_port(&self, mac: MacAddr, waker: Arc<AtomicWaker>) -> SimPacketDevice {
        let mut guard = self.inner.lock();
        let port_id = guard.ports.len();
        let mtu = guard.profile.mtu;
        let offloads = guard.profile.offloads;
        guard.ports.push(SimPortState {
            mac,
            rx_queue: VecDeque::new(),
            waker,
        });
        drop(guard);
        SimPacketDevice {
            port_id,
            mac,
            mtu,
            offloads,
            switch: Arc::clone(&self.inner),
        }
    }

    /// Advance the virtual switch clock to `now_ns` and deliver due frames to recipient ports.
    pub fn advance(&self, now_ns: u64) {
        let wakers = self.inner.lock().deliver_ready(now_ns);
        for waker in wakers {
            waker.wake();
        }
    }

    /// Update the virtual switch impairment profile dynamically (e.g., to simulate burst loss).
    pub fn set_profile(&self, profile: LinkProfile) {
        self.inner.lock().profile = profile;
    }

    /// Return the number of frames currently in flight inside the virtual switch.
    #[must_use]
    pub fn in_flight_count(&self) -> usize {
        self.inner.lock().in_flight.len()
    }
}

/// Virtual NIC attached to a [`SimNetwork`] implementing [`PacketDevice`].
pub struct SimPacketDevice {
    port_id: usize,
    mac: MacAddr,
    mtu: u16,
    offloads: OffloadCaps,
    switch: Arc<Mutex<SimSwitchInner>>,
}

impl SimPacketDevice {
    /// Update the waker notified when frames arrive on this virtual port.
    pub fn set_rx_waker(&self, waker: Arc<AtomicWaker>) {
        let mut guard = self.switch.lock();
        if let Some(port) = guard.ports.get_mut(self.port_id) {
            port.waker = waker;
        }
    }
}

// Complete hardware checksum offloads and expand simulated hardware TSO
// super-segments into wire-sized Ethernet frames matching DPDK NIC semantics.
fn expand_and_complete_tx(mut tx: TxPacket, out: &mut Vec<Vec<u8>>) -> Option<()> {
    let l2 = usize::from(tx.meta.l2_len);
    let l3 = usize::from(tx.meta.l3_len);

    if tx.meta.tx_tcp_tso && tx.meta.tso_segsz > 0 {
        let l4 = usize::from(tx.meta.l4_len);
        let hdr_end = l2.checked_add(l3)?.checked_add(l4)?;
        if l3 < 20 || l4 < 20 || hdr_end > tx.data.len() {
            return None;
        }
        let segsz = usize::from(tx.meta.tso_segsz);
        let hdr_template = &tx.data[..hdr_end];
        let payload = &tx.data[hdr_end..];
        if payload.is_empty() {
            return None;
        }
        let src_ip = Ipv4Addr::new(
            hdr_template[l2 + 12],
            hdr_template[l2 + 13],
            hdr_template[l2 + 14],
            hdr_template[l2 + 15],
        );
        let dst_ip = Ipv4Addr::new(
            hdr_template[l2 + 16],
            hdr_template[l2 + 17],
            hdr_template[l2 + 18],
            hdr_template[l2 + 19],
        );
        let base_ip_id = u16::from_be_bytes([hdr_template[l2 + 4], hdr_template[l2 + 5]]);
        let base_seq = u32::from_be_bytes([
            hdr_template[l2 + l3 + 4],
            hdr_template[l2 + l3 + 5],
            hdr_template[l2 + l3 + 6],
            hdr_template[l2 + l3 + 7],
        ]);
        let base_flags = hdr_template[l2 + l3 + 13];
        let total_chunks = payload.len().div_ceil(segsz);

        for (idx, chunk) in payload.chunks(segsz).enumerate() {
            let is_last = idx + 1 == total_chunks;
            let mut seg = Vec::with_capacity(hdr_end + chunk.len());
            seg.extend_from_slice(hdr_template);
            seg.extend_from_slice(chunk);

            // Update IPv4 total_len, ip_id, and checksum.
            let ip_total = u16::try_from(l3 + l4 + chunk.len()).ok()?;
            seg[l2 + 2..l2 + 4].copy_from_slice(&ip_total.to_be_bytes());
            let ip_id = base_ip_id.wrapping_add(idx as u16);
            seg[l2 + 4..l2 + 6].copy_from_slice(&ip_id.to_be_bytes());
            seg[l2 + 10..l2 + 12].fill(0);
            let ip_sum = ipv4_header_checksum(&seg[l2..l2 + l3]);
            seg[l2 + 10..l2 + 12].copy_from_slice(&ip_sum.to_be_bytes());

            // Update TCP seq, FIN/PSH flags (final segment only), and checksum.
            let seq = base_seq.wrapping_add((idx * segsz) as u32);
            seg[l2 + l3 + 4..l2 + l3 + 8].copy_from_slice(&seq.to_be_bytes());
            seg[l2 + l3 + 13] = if is_last {
                base_flags
            } else {
                base_flags & !(TCP_FIN | TCP_PSH)
            };
            seg[l2 + l3 + 16..l2 + l3 + 18].fill(0);
            let tcp_sum =
                ipv4_tcp_checksum(src_ip, dst_ip, &seg[l2 + l3..hdr_end], &seg[hdr_end..]);
            seg[l2 + l3 + 16..l2 + l3 + 18].copy_from_slice(&tcp_sum.to_be_bytes());
            out.push(seg);
        }
        return Some(());
    }

    if tx.meta.tx_ipv4_cksum {
        let ip = tx.data.get_mut(l2..l2 + l3)?;
        let sum = ipv4_header_checksum(ip);
        ip.get_mut(10..12)?.copy_from_slice(&sum.to_be_bytes());
    }
    if tx.meta.tx_udp_cksum {
        let udp = tx.data.get_mut(l2 + l3..)?;
        let len = usize::from(u16::from_be_bytes([*udp.get(4)?, *udp.get(5)?]));
        let udp = udp.get_mut(..len)?;
        let sum = ipv4_header_checksum(udp);
        let sum = if sum == 0 { u16::MAX } else { sum };
        udp.get_mut(6..8)?.copy_from_slice(&sum.to_be_bytes());
    }
    if tx.meta.tx_tcp_cksum {
        let ip_total = usize::from(u16::from_be_bytes([
            *tx.data.get(l2 + 2)?,
            *tx.data.get(l2 + 3)?,
        ]));
        let tcp_len = ip_total.checked_sub(l3)?;
        let tcp = tx.data.get_mut(l2 + l3..l2 + l3 + tcp_len)?;
        let sum = ipv4_header_checksum(tcp);
        tcp.get_mut(16..18)?.copy_from_slice(&sum.to_be_bytes());
    }
    out.push(tx.data);
    Some(())
}

impl PacketDevice for SimPacketDevice {
    fn mac_addr(&self) -> MacAddr {
        self.mac
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }

    fn offloads(&self) -> OffloadCaps {
        self.offloads
    }

    fn rx_burst(&mut self, out: &mut Vec<RxPacket>, max: usize) -> usize {
        let (take, wakers) = {
            let mut guard = self.switch.lock();
            let now = guard.now_ns;
            let wakers = guard.deliver_ready(now);
            let take = match guard.ports.get_mut(self.port_id) {
                Some(port) => {
                    let take = port.rx_queue.len().min(max);
                    out.extend(port.rx_queue.drain(..take));
                    take
                }
                None => 0,
            };
            (take, wakers)
        };
        for waker in wakers {
            waker.wake();
        }
        take
    }

    fn tx_burst(&mut self, frames: &mut Vec<TxPacket>) -> usize {
        let count = frames.len();
        if count == 0 {
            return 0;
        }
        let mut guard = self.switch.lock();
        let profile = guard.profile;
        let now = guard.now_ns;
        let mut expanded = Vec::with_capacity(count);
        for tx in frames.drain(..) {
            expanded.clear();
            if expand_and_complete_tx(tx, &mut expanded).is_none() {
                continue;
            }
            for wire_frame in expanded.drain(..) {
                if guard.roll_ppm(profile.loss_ppm) {
                    continue;
                }
                let extra_delay = if guard.roll_ppm(profile.reorder_ppm) {
                    // Delay reordered packet by an extra jitter window to cross subsequent frames.
                    profile.latency_ns.max(100_000) + (guard.next_rand() % 500_000)
                } else {
                    0
                };
                let deliver_at_ns = now
                    .saturating_add(profile.latency_ns)
                    .saturating_add(extra_delay);
                let dup = guard.roll_ppm(profile.duplicate_ppm);
                if dup {
                    guard.in_flight.push_back(InFlightFrame {
                        deliver_at_ns,
                        src_port: self.port_id,
                        data: wire_frame.clone(),
                    });
                }
                guard.in_flight.push_back(InFlightFrame {
                    deliver_at_ns,
                    src_port: self.port_id,
                    data: wire_frame,
                });
            }
        }
        let wakers = if profile.latency_ns == 0 && profile.reorder_ppm == 0 {
            guard.deliver_ready(now)
        } else {
            Vec::new()
        };
        drop(guard);
        for waker in wakers {
            waker.wake();
        }
        count
    }
}
