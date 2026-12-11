use std::collections::VecDeque;
use std::sync::Arc;

use atomic_waker::AtomicWaker;
use parking_lot::Mutex;

use crate::checksum::ipv4_header_checksum;
use crate::device::{MacAddr, OffloadCaps, PacketDevice, RxFrameMeta, RxPacket, TxPacket};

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

    fn deliver_ready(&mut self, now_ns: u64) {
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
        for waker in wake_ports {
            waker.wake();
        }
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
        self.inner.lock().deliver_ready(now_ns);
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

// Complete the same partial checksum fields consumed by a hardware PMD.
// UDP length excludes Ethernet padding. Its checksum field already contains
// the pseudo-header sum, so it participates in the final ones' complement.
fn complete_checksums(tx: &mut TxPacket) -> Option<()> {
    let l2 = usize::from(tx.meta.l2_len);
    let l3 = usize::from(tx.meta.l3_len);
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
        let mut guard = self.switch.lock();
        let now = guard.now_ns;
        guard.deliver_ready(now);
        let Some(port) = guard.ports.get_mut(self.port_id) else {
            return 0;
        };
        let take = port.rx_queue.len().min(max);
        out.extend(port.rx_queue.drain(..take));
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
        for mut tx in frames.drain(..) {
            if complete_checksums(&mut tx).is_none() || guard.roll_ppm(profile.loss_ppm) {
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
                    data: tx.data.clone(),
                });
            }
            guard.in_flight.push_back(InFlightFrame {
                deliver_at_ns,
                src_port: self.port_id,
                data: tx.data,
            });
        }
        if profile.latency_ns == 0 && profile.reorder_ppm == 0 {
            guard.deliver_ready(now);
        }
        count
    }
}
