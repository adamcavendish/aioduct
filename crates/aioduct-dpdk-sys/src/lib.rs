//! Minimal FFI layer for DPDK 24.11.2 and later.
//!
//! Native C compilation and `libdpdk` linking are gated behind the Linux-only
//! `dpdk` Cargo feature so workspace checks stay portable on macOS, Windows,
//! and CI environments without DPDK headers installed.

#![deny(missing_docs)]
#![deny(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::ffi::c_char;
#[cfg(all(target_os = "linux", feature = "dpdk"))]
use std::ffi::{c_int, c_void};

/// Dedicated VF/PF port ownership mode (`PortOwnershipMode::DedicatedVf`).
pub const AIODUCT_DPDK_MODE_DEDICATED_VF: u8 = 0;
/// Shared bifurcated port mode (`PortOwnershipMode::SharedBifurcated`, calls `rte_flow_isolate`).
pub const AIODUCT_DPDK_MODE_SHARED_BIFURCATED: u8 = 1;

/// RX descriptor flag: hardware validated the IPv4 header checksum as good.
pub const AIODUCT_RX_FLAG_IPV4_CKSUM_GOOD: u32 = 1 << 0;
/// RX descriptor flag: hardware reported a bad IPv4 header checksum.
pub const AIODUCT_RX_FLAG_IPV4_CKSUM_BAD: u32 = 1 << 1;
/// RX descriptor flag: hardware validated the L4 UDP checksum as good.
pub const AIODUCT_RX_FLAG_UDP_CKSUM_GOOD: u32 = 1 << 2;
/// RX descriptor flag: hardware reported a bad L4 UDP checksum.
pub const AIODUCT_RX_FLAG_UDP_CKSUM_BAD: u32 = 1 << 3;
/// RX descriptor flag: hardware validated the L4 TCP checksum as good.
pub const AIODUCT_RX_FLAG_TCP_CKSUM_GOOD: u32 = 1 << 4;
/// RX descriptor flag: hardware reported a bad L4 TCP checksum.
pub const AIODUCT_RX_FLAG_TCP_CKSUM_BAD: u32 = 1 << 5;

/// TX descriptor flag: request hardware IPv4 header checksum insertion.
pub const AIODUCT_TX_FLAG_IPV4_CKSUM: u32 = 1 << 0;
/// TX descriptor flag: request hardware UDP checksum insertion.
pub const AIODUCT_TX_FLAG_UDP_CKSUM: u32 = 1 << 1;
/// TX descriptor flag: request hardware TCP checksum insertion.
pub const AIODUCT_TX_FLAG_TCP_CKSUM: u32 = 1 << 2;
/// TX descriptor flag: request hardware TCP Segmentation Offload (TSO).
pub const AIODUCT_TX_FLAG_TCP_TSO: u32 = 1 << 3;

/// Opaque handle to an initialized DPDK Ethernet port and its mbuf mempool.
#[repr(C)]
pub struct AioductDpdkPortHandle {
    _private: [u8; 0],
}

/// Capabilities and properties probed from `rte_eth_dev_info_get`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AioductDpdkPortInfo {
    /// NUL-terminated PMD driver name.
    pub driver_name: [c_char; 64],
    /// Ethernet MAC address of the port.
    pub mac: [u8; 6],
    /// Current port MTU.
    pub mtu: u16,
    /// NUMA socket ID (`-1` if unspecified).
    pub socket_id: i32,
    /// Maximum supported RX queues.
    pub max_rx_queues: u16,
    /// Maximum supported TX queues.
    pub max_tx_queues: u16,
    /// Maximum supported RX frame length.
    pub max_rx_pktlen: u32,
    /// Raw DPDK RX offload capability bitmask.
    pub rx_offload_capa: u64,
    /// Raw DPDK TX offload capability bitmask.
    pub tx_offload_capa: u64,
    /// Raw DPDK RSS offload capability bitmask.
    pub flow_type_rss_offloads: u64,
    /// Non-zero if hardware IPv4 RX checksum offload is supported.
    pub has_rx_ipv4_cksum: u8,
    /// Non-zero if hardware UDP RX checksum offload is supported.
    pub has_rx_udp_cksum: u8,
    /// Non-zero if hardware TCP RX checksum offload is supported.
    pub has_rx_tcp_cksum: u8,
    /// Non-zero if hardware IPv4 TX checksum offload is supported.
    pub has_tx_ipv4_cksum: u8,
    /// Non-zero if hardware UDP TX checksum offload is supported.
    pub has_tx_udp_cksum: u8,
    /// Non-zero if hardware TCP TX checksum offload is supported.
    pub has_tx_tcp_cksum: u8,
    /// Non-zero if hardware TCP TSO offload is supported.
    pub has_tx_tcp_tso: u8,
    /// Non-zero if multi-segment TX descriptors are supported.
    pub has_tx_multi_segs: u8,
}

impl Default for AioductDpdkPortInfo {
    fn default() -> Self {
        Self {
            driver_name: [0; 64],
            mac: [0; 6],
            mtu: 0,
            socket_id: -1,
            max_rx_queues: 0,
            max_tx_queues: 0,
            max_rx_pktlen: 0,
            rx_offload_capa: 0,
            tx_offload_capa: 0,
            flow_type_rss_offloads: 0,
            has_rx_ipv4_cksum: 0,
            has_rx_udp_cksum: 0,
            has_rx_tcp_cksum: 0,
            has_tx_ipv4_cksum: 0,
            has_tx_udp_cksum: 0,
            has_tx_tcp_cksum: 0,
            has_tx_tcp_tso: 0,
            has_tx_multi_segs: 0,
        }
    }
}

/// Configuration struct passed to `aioduct_dpdk_port_setup`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AioductDpdkPortCfg {
    /// DPDK Ethernet port ID.
    pub port_id: u16,
    /// Number of RX and TX queues (arbitrary `1..=max_queues`).
    pub num_queues: u16,
    /// RX ring descriptors per queue.
    pub rx_desc: u16,
    /// TX ring descriptors per queue.
    pub tx_desc: u16,
    /// Requested IP MTU (`0` keeps default 1500).
    pub mtu: u16,
    /// Mbuf count budgeted per queue.
    pub mbufs_per_queue: u32,
    /// Per-lcore mempool cache size.
    pub mempool_cache_size: u32,
    /// Port ownership mode (`AIODUCT_DPDK_MODE_*`).
    pub ownership_mode: u8,
    /// Force software RX checksum verification even when PMD advertises hardware offload.
    pub disable_hw_rx_cksum: u8,
    /// Force software TX checksum computation even when PMD advertises hardware offload.
    pub disable_hw_tx_cksum: u8,
    /// Force software MSS segmentation even when PMD advertises hardware TCP TSO.
    pub disable_hw_tso: u8,
    /// Force linear single-segment TX even when PMD advertises multi-segment support.
    pub disable_hw_multi_segs: u8,
    /// Enable promiscuous mode in DedicatedVf mode.
    pub promiscuous: u8,
}

/// Effective negotiated port capabilities returned by `aioduct_dpdk_port_setup`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AioductDpdkActiveCaps {
    /// Port Ethernet MAC address.
    pub mac: [u8; 6],
    /// Active port IP MTU.
    pub mtu: u16,
    /// Effective maximum RX Ethernet frame length.
    pub max_rx_pktlen: u16,
    /// Maximum TCP payload bytes per single hardware TSO super-segment (`0` if TSO disabled).
    pub max_tso_payload: u32,
    /// Active hardware RX IPv4 checksum offload (`0` or `1`).
    pub rx_ipv4_cksum: u8,
    /// Active hardware TX IPv4 checksum offload (`0` or `1`).
    pub tx_ipv4_cksum: u8,
    /// Active hardware RX UDP checksum offload (`0` or `1`).
    pub rx_udp_cksum: u8,
    /// Active hardware TX UDP checksum offload (`0` or `1`).
    pub tx_udp_cksum: u8,
    /// Active hardware RX TCP checksum offload (`0` or `1`).
    pub rx_tcp_cksum: u8,
    /// Active hardware TX TCP checksum offload (`0` or `1`).
    pub tx_tcp_cksum: u8,
    /// Active hardware TCP TSO offload (`0` or `1`).
    pub tx_tcp_tso: u8,
    /// Active hardware multi-segment TX offload (`0` or `1`).
    pub tx_multi_segs: u8,
    /// Non-zero if RSS multi-queue distribution is enabled.
    pub rss_enabled: u8,
    /// Non-zero if `rte_flow_isolate(1)` is active.
    pub flow_isolated: u8,
}

/// Caller-provided receive buffer descriptor for `aioduct_dpdk_rx_burst`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AioductDpdkRxDesc {
    /// Destination buffer pointer.
    pub buf: *mut u8,
    /// Destination buffer capacity in bytes.
    pub buf_cap: u32,
    /// Actual received Ethernet frame length populated by C shim.
    pub pkt_len: u32,
    /// Hardware RX flags (`AIODUCT_RX_FLAG_*`).
    pub rx_flags: u32,
}

/// Transmit descriptor passed to `aioduct_dpdk_tx_burst`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AioductDpdkTxDesc {
    /// Source Ethernet frame bytes.
    pub data: *const u8,
    /// Source Ethernet frame length in bytes.
    pub len: u32,
    /// Hardware TX offload request flags (`AIODUCT_TX_FLAG_*`).
    pub tx_flags: u32,
    /// L2 header length in bytes (14 or 18).
    pub l2_len: u8,
    /// L3 IPv4 header length in bytes (20).
    pub l3_len: u8,
    /// L4 TCP header length in bytes (20..=60) when TCP offload or TSO is requested.
    pub l4_len: u8,
    /// Maximum TCP segment payload size (MSS) for hardware TSO (`0` when TSO is unused).
    pub tso_segsz: u16,
}

/// Descriptor passed to `aioduct_dpdk_flow_create_tcp_rx` specifying a passive TCP listener
/// (`has_remote == 0`) or exact 4-tuple TCP connection (`has_remote != 0`) ingress flow.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AioductDpdkTcpFlowSpec {
    /// Local destination Ethernet MAC address.
    pub dst_mac: [u8; 6],
    /// Local TCP destination port in network byte order.
    pub dst_port_be: u16,
    /// Local IPv4 destination address in network byte order.
    pub dst_ip_be: u32,
    /// Remote IPv4 source address in network byte order (used when `has_remote != 0`).
    pub src_ip_be: u32,
    /// Remote TCP source port in network byte order (used when `has_remote != 0`).
    pub src_port_be: u16,
    /// 12-bit 802.1Q VLAN ID (used when `has_vlan != 0`).
    pub vlan_id: u16,
    /// Non-zero for an exact 4-tuple flow; zero for a passive listener rule.
    pub has_remote: u8,
    /// Non-zero when matching an 802.1Q VLAN tag.
    pub has_vlan: u8,
    /// Explicit tail padding matching the C struct layout.
    pub _pad: [u8; 2],
}

/// Port and mempool counters returned by `aioduct_dpdk_port_stats`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AioductDpdkStats {
    /// Received packets.
    pub ipackets: u64,
    /// Transmitted packets.
    pub opackets: u64,
    /// Received bytes.
    pub ibytes: u64,
    /// Transmitted bytes.
    pub obytes: u64,
    /// Hardware RX missed packets.
    pub imissed: u64,
    /// Hardware RX error packets.
    pub ierrors: u64,
    /// Hardware TX error packets.
    pub oerrors: u64,
    /// RX allocation failures (`rx_nombuf`).
    pub rx_nombuf: u64,
    /// Free mbufs currently in the port mempool.
    pub mempool_avail: u32,
    /// Allocated mbufs currently outside the port mempool.
    pub mempool_in_use: u32,
}

/// Returns `true` when compiled on Linux with native DPDK linking enabled.
#[must_use]
pub const fn is_dpdk_linked() -> bool {
    cfg!(all(target_os = "linux", feature = "dpdk"))
}

#[cfg(all(target_os = "linux", feature = "dpdk"))]
unsafe extern "C" {
    /// Initialize DPDK EAL with the given argument vector.
    pub fn aioduct_dpdk_eal_init(argc: c_int, argv: *mut *mut c_char) -> c_int;
    /// Clean up DPDK EAL resources.
    pub fn aioduct_dpdk_eal_cleanup() -> c_int;
    /// Register a non-EAL OS thread as a DPDK lcore so per-lcore mempool caches activate.
    pub fn aioduct_dpdk_thread_register() -> c_int;
    /// Unregister a previously registered non-EAL OS thread from DPDK EAL.
    pub fn aioduct_dpdk_thread_unregister();
    /// Return DPDK version string.
    pub fn aioduct_dpdk_version_str() -> *const c_char;
    /// Return the number of available Ethernet ports.
    pub fn aioduct_dpdk_port_count() -> u16;
    /// Probe hardware properties and offload capabilities of `port_id`.
    pub fn aioduct_dpdk_port_probe(port_id: u16, out: *mut AioductDpdkPortInfo) -> c_int;
    /// Configure, allocate mempool/queues, and start `cfg.port_id`.
    /// A non-null handle on error signals failed rollback. Keep EAL and
    /// the port reserved for the rest of the process in that case.
    pub fn aioduct_dpdk_port_setup(
        cfg: *const AioductDpdkPortCfg,
        out_handle: *mut *mut AioductDpdkPortHandle,
        out_caps: *mut AioductDpdkActiveCaps,
    ) -> c_int;
    /// Flush flows, stop/close port, and free mempools only after success.
    /// On error the device may still own DMA buffers. Do not clean up EAL.
    pub fn aioduct_dpdk_port_stop_and_close(h: *mut AioductDpdkPortHandle) -> c_int;
    /// Install an ingress UDP `rte_flow` rule steering matching frames to `queue_id`.
    pub fn aioduct_dpdk_flow_create_udp_rx(
        port_id: u16,
        queue_id: u16,
        dst_mac: *const u8,
        dst_ip_be: u32,
        dst_port_be: u16,
        has_vlan: c_int,
        vlan_id: u16,
        out_flow: *mut *mut c_void,
    ) -> c_int;
    /// Install an ingress TCP `rte_flow` rule steering matching listener (`spec.has_remote == 0`)
    /// or 4-tuple connection (`spec.has_remote != 0`) frames to `queue_id`.
    pub fn aioduct_dpdk_flow_create_tcp_rx(
        port_id: u16,
        queue_id: u16,
        spec: *const AioductDpdkTcpFlowSpec,
        out_flow: *mut *mut c_void,
    ) -> c_int;
    /// Destroy a previously installed `rte_flow` handle.
    pub fn aioduct_dpdk_flow_destroy(port_id: u16, flow: *mut c_void) -> c_int;
    /// Receive up to `max_pkts` frames into `out`, freeing DPDK mbufs immediately.
    pub fn aioduct_dpdk_rx_burst(
        h: *mut AioductDpdkPortHandle,
        queue_id: u16,
        out: *mut AioductDpdkRxDesc,
        max_pkts: u16,
    ) -> u16;
    /// Transmit up to `count` frames, freeing any unsent tail mbufs immediately.
    pub fn aioduct_dpdk_tx_burst(
        h: *mut AioductDpdkPortHandle,
        queue_id: u16,
        descs: *const AioductDpdkTxDesc,
        count: u16,
    ) -> u16;
    /// Read port hardware stats and mempool usage counters.
    pub fn aioduct_dpdk_port_stats(
        h: *mut AioductDpdkPortHandle,
        out: *mut AioductDpdkStats,
    ) -> c_int;
}
