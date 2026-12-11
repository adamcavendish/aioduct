//! Pure safe Rust L2/L3/ARP/ICMP/UDP user-space packet engine and deterministic simulator.
//!
//! This crate has zero C/DPDK dependencies and forbids `unsafe` code so protocol
//! logic and Quinn `AsyncUdpSocket` integration can be unit-tested, simulated
//! under packet loss/reordering, and checked with Miri on any host platform.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used, clippy::panic))]

/// RFC 826 Ethernet/IPv4 ARP neighbor table.
pub mod arp;
/// RFC 1071 internet checksum helpers.
pub mod checksum;
/// Abstract L2 packet device trait and hardware offload descriptors.
pub mod device;
/// Structured error types for the packet engine.
pub mod error;
/// Deterministic in-memory L2 network simulator.
pub mod sim;
/// Per-worker L2/L3/ARP/ICMP/UDP packet engine.
pub mod stack;
/// User-space UDP socket (`quinn::AsyncUdpSocket`) and per-worker port table.
pub mod udp;
/// Wire-format Ethernet II, 802.1Q VLAN, ARP, IPv4, ICMPv4, and UDP codecs.
pub mod wire;

pub use arp::{ArpLookup, ArpTable};
pub use device::{
    MacAddr, OffloadCaps, PacketDevice, RxFrameMeta, RxPacket, TxFrameMeta, TxPacket,
};
pub use error::NetError;
pub use sim::{LinkProfile, SimNetwork, SimPacketDevice};
pub use stack::{NetConfig, NetStack, PollStats};
pub use udp::{
    BoundedRing, DpdkUdpSocket, UdpPortEvent, UdpPortTable, UdpPortTableConfig, UdpRxDatagram,
    UdpTxDatagram,
};
