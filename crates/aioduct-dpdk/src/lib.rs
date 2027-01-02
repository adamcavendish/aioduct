//! DPDK dual-mode transport runtime and hybrid TCP/UDP adapters for `aioduct`.
//!
//! Native builds require Linux and DPDK 24.11.2 or later.
//!
//! All `unsafe` FFI interactions with DPDK are strictly confined to [`pmd`];
//! L2/L3/ARP/ICMP/UDP/TCP packet processing lives in the `#![forbid(unsafe_code)]`
//! `aioduct-dpdk-net` crate.

#![deny(missing_docs)]
#![deny(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used, clippy::panic))]

/// Multi-worker shared-nothing DPDK HTTP client (`DpdkClient`) with ECMP re-hashing.
pub mod client;
/// Configuration types for EAL, dual port ownership modes, CIDRs, and read-only neighbor loading.
pub mod config;
/// Dynamic service discovery directory and DPDK-vs-kernel transport routing bridge.
pub mod discovery;
/// Structured error types for `aioduct-dpdk`.
pub mod error;
/// Dual-path DPDK + OS kernel UDP socket and `aioduct::H3UdpSocketFactory`.
pub mod hybrid;
/// DPDK PMD runtime, port probing/setup, and queue packet device (`unsafe` isolated).
pub mod pmd;
#[cfg(feature = "probe")]
#[doc(hidden)]
pub mod server;
#[cfg(any(test, all(target_os = "linux", feature = "dpdk")))]
mod steering;
/// DPDK user-space TCP connectors (`DpdkTcpConnector`, `HybridTcpConnector`) for `aioduct`.
pub mod tcp;
/// Multi-shard dynamic work-stealing execution and zero-copy byte chunking for [`DpdkClient`].
pub mod work_stealing;
/// Dedicated per-queue dual-exit worker thread (`DpdkWorker`) and control handle (`WorkerHandle`).
pub mod worker;

pub use aioduct_dpdk_net::{DpdkTcpListener, DpdkTcpStream, TcpConnStats, TcpWorkerStats};
pub use client::{
    DpdkChunkDownload, DpdkClient, DpdkClientBuilder, DpdkClientStats, DpdkRequestBuilder,
    DpdkShardEngine, DpdkShardHandle, DpdkShardLease, EcmpRehashConfig, ShardHealthSnapshot,
    TokioDpdkClient,
};
#[cfg(target_os = "linux")]
pub use config::read_linux_proc_arp;
pub use config::{
    DpdkEalConfig, DpdkPortConfig, Ipv4Cidr, MemoryMode, OffloadOverrides, PortOwnershipMode,
    balanced_port_spread, balanced_port_spread_for_dst, lacp_xor_fold_port, parse_proc_arp,
    split_port_range,
};
pub use discovery::{DpdkEndpoint, DpdkEndpointDirectory, EndpointTransport, ServiceSnapshot};
pub use error::AioductDpdkError;
pub use hybrid::{HybridH3SocketFactory, HybridUdpSocket};
pub use pmd::{ActivePortCaps, PortInfo, PortStats, is_native_dpdk_available, pin_current_thread};
#[cfg(all(target_os = "linux", feature = "dpdk"))]
pub use pmd::{DpdkPort, DpdkQueueDevice, DpdkRuntime};
pub use tcp::{DpdkTcpConnector, DpdkTcpTransport, HybridTcpConnector, HybridTcpStream};
pub use work_stealing::{
    ByteChunk, ByteChunkIter, DpdkWorkStealing, WorkStealingError, WorkStealingRetry,
    split_bytes_chunks,
};
pub use worker::{DpdkWorker, FlowHook, NoopFlowHook, PollMode, WorkerHandle};
