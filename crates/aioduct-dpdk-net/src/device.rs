use std::fmt;
use std::str::FromStr;

/// IEEE 802.3 6-byte Ethernet MAC address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    /// Ethernet broadcast MAC address (`ff:ff:ff:ff:ff:ff`).
    pub const BROADCAST: Self = Self([0xff; 6]);

    /// Zero MAC address (`00:00:00:00:00:00`).
    pub const ZERO: Self = Self([0x00; 6]);

    /// Create a MAC address from raw bytes.
    #[must_use]
    pub const fn new(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    /// Return the underlying 6-byte array.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 6] {
        &self.0
    }

    /// Return `true` if this address is the Ethernet broadcast address.
    #[must_use]
    pub const fn is_broadcast(&self) -> bool {
        matches!(self.0, [0xff, 0xff, 0xff, 0xff, 0xff, 0xff])
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

/// Error returned when parsing a [`MacAddr`] from text.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid MAC address format")]
pub struct ParseMacError;

impl FromStr for MacAddr {
    type Err = ParseMacError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut out = [0u8; 6];
        let mut count = 0usize;
        for part in s.split(':') {
            if count >= 6 || part.len() != 2 {
                return Err(ParseMacError);
            }
            out[count] = u8::from_str_radix(part, 16).map_err(|_| ParseMacError)?;
            count += 1;
        }
        if count != 6 {
            return Err(ParseMacError);
        }
        Ok(Self(out))
    }
}

/// Hardware offload capabilities advertised by a [`PacketDevice`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct OffloadCaps {
    /// Device validates incoming IPv4 header checksums in hardware.
    pub rx_ipv4_cksum: bool,
    /// Device computes outgoing IPv4 header checksums in hardware.
    pub tx_ipv4_cksum: bool,
    /// Device validates incoming UDP checksums in hardware.
    pub rx_udp_cksum: bool,
    /// Device computes outgoing UDP checksums in hardware (expects IPv4 pseudo-header sum).
    pub tx_udp_cksum: bool,
    /// Device validates incoming TCP checksums in hardware.
    pub rx_tcp_cksum: bool,
    /// Device computes outgoing TCP checksums in hardware (expects IPv4 pseudo-header sum).
    pub tx_tcp_cksum: bool,
    /// Device supports hardware TCP Segmentation Offload (TSO).
    pub tx_tcp_tso: bool,
    /// Maximum TCP payload bytes per single TSO super-segment (`0` defaults to `32 * 1024`).
    pub max_tso_payload: u32,
    /// Device supports multi-segment scatter-gather TX descriptors.
    pub tx_multi_segs: bool,
    /// Maximum supported receive Ethernet frame size in bytes (excluding FCS).
    pub max_rx_pktlen: u16,
}

/// Per-frame metadata observed on an incoming packet from a [`PacketDevice`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RxFrameMeta {
    /// Hardware verified the IPv4 header checksum as valid.
    pub rx_ipv4_cksum_good: bool,
    /// Hardware flagged the IPv4 header checksum as invalid.
    pub rx_ipv4_cksum_bad: bool,
    /// Hardware verified the L4 UDP checksum as valid.
    pub rx_udp_cksum_good: bool,
    /// Hardware flagged the L4 UDP checksum as invalid.
    pub rx_udp_cksum_bad: bool,
    /// Hardware verified the L4 TCP checksum as valid.
    pub rx_tcp_cksum_good: bool,
    /// Hardware flagged the L4 TCP checksum as invalid.
    pub rx_tcp_cksum_bad: bool,
}

/// Per-frame transmit offload metadata passed to a [`PacketDevice`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TxFrameMeta {
    /// Request hardware IPv4 header checksum insertion.
    pub tx_ipv4_cksum: bool,
    /// Request hardware UDP checksum insertion (pseudo-header sum pre-filled).
    pub tx_udp_cksum: bool,
    /// Request hardware TCP checksum insertion (pseudo-header sum pre-filled).
    pub tx_tcp_cksum: bool,
    /// Request hardware TCP Segmentation Offload (TSO) using `tso_segsz`.
    pub tx_tcp_tso: bool,
    /// Length of the L2 header in bytes (14 for Ethernet II, 18 with 802.1Q VLAN).
    pub l2_len: u8,
    /// Length of the L3 IPv4 header in bytes (20 without options).
    pub l3_len: u8,
    /// Length of the L4 TCP header in bytes (20..=60) when TCP offload or TSO is requested.
    pub l4_len: u8,
    /// Maximum segment payload size (MSS) for TSO super-segments (`0` when TSO is unused).
    pub tso_segsz: u16,
}

/// An incoming Ethernet frame delivered by a [`PacketDevice`].
#[derive(Clone, Debug)]
pub struct RxPacket {
    /// Raw Ethernet frame bytes (without FCS).
    pub data: Vec<u8>,
    /// Hardware RX metadata flags.
    pub meta: RxFrameMeta,
}

/// An outgoing Ethernet frame submitted to a [`PacketDevice`].
#[derive(Clone, Debug)]
pub struct TxPacket {
    /// Raw Ethernet frame bytes (without FCS).
    pub data: Vec<u8>,
    /// Hardware TX offload metadata.
    pub meta: TxFrameMeta,
}

/// Abstract L2 packet I/O interface implemented by both DPDK PMDs and in-memory simulators.
pub trait PacketDevice {
    /// Return the interface's Ethernet MAC address.
    fn mac_addr(&self) -> MacAddr;

    /// Return the interface IP MTU in bytes (typically 1500 or 9000).
    fn mtu(&self) -> u16;

    /// Return the active hardware offload capabilities for this device.
    fn offloads(&self) -> OffloadCaps;

    /// Whether ARP replies reach this device. Isolated queues that receive
    /// only UDP must use a preconfigured next-hop neighbor for every send.
    fn receives_arp(&self) -> bool {
        true
    }

    /// Receive up to `max` frames into `out`, returning the number of frames pushed.
    fn rx_burst(&mut self, out: &mut Vec<RxPacket>, max: usize) -> usize;

    /// Transmit frames from the front of `frames`, removing transmitted packets
    /// and returning how many were accepted by the device.
    fn tx_burst(&mut self, frames: &mut Vec<TxPacket>) -> usize;

    /// Allocate or reuse a scratch buffer with at least `min_cap` bytes of capacity.
    fn alloc_tx_buf(&mut self, min_cap: usize) -> Vec<u8> {
        Vec::with_capacity(min_cap)
    }

    /// Return a consumed RX buffer for optional reuse by the device.
    fn recycle_rx_buf(&mut self, _buf: Vec<u8>) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_addr_roundtrip_and_invalid_inputs() {
        let mac: MacAddr = "02:ab:cd:ef:12:34".parse().unwrap();
        assert_eq!(mac.as_bytes(), &[0x02, 0xab, 0xcd, 0xef, 0x12, 0x34]);
        assert_eq!(mac.to_string(), "02:ab:cd:ef:12:34");
        assert!("02:ab:cd:ef:12".parse::<MacAddr>().is_err());
        assert!("02:ab:cd:ef:12:34:56".parse::<MacAddr>().is_err());
        assert!("02:zz:cd:ef:12:34".parse::<MacAddr>().is_err());
    }
}
