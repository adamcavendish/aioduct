use std::any::Any;
use std::marker::PhantomData;

use aioduct_dpdk_net::{MacAddr, OffloadCaps};

/// Hardware metadata and offload capabilities probed from a DPDK Ethernet port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortInfo {
    /// PMD driver name reported by DPDK (e.g. `mlx5_pci`, `net_ice`, `net_hinic`).
    pub driver_name: String,
    /// Port Ethernet MAC address.
    pub mac: MacAddr,
    /// Current port MTU.
    pub mtu: u16,
    /// NUMA socket ID (`-1` if unspecified).
    pub socket_id: i32,
    /// Maximum supported RX queues.
    pub max_rx_queues: u16,
    /// Maximum supported TX queues.
    pub max_tx_queues: u16,
    /// Maximum supported RX Ethernet frame length.
    pub max_rx_pktlen: u32,
    /// Hardware offload capabilities advertised by the PMD.
    pub offloads: OffloadCaps,
}

/// Active capabilities negotiated when opening a DPDK Ethernet port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActivePortCaps {
    /// Port Ethernet MAC address.
    pub mac: MacAddr,
    /// Active port IP MTU.
    pub mtu: u16,
    /// Active hardware offloads enabled on the port.
    pub offloads: OffloadCaps,
    /// Whether multi-queue RSS distribution is active.
    pub rss_enabled: bool,
    /// Whether `rte_flow_isolate(1)` is active (`SharedBifurcated` ownership mode).
    pub flow_isolated: bool,
}

/// Hardware port and mempool counters snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PortStats {
    /// Received packets.
    pub ipackets: u64,
    /// Transmitted packets.
    pub opackets: u64,
    /// Received bytes.
    pub ibytes: u64,
    /// Transmitted bytes.
    pub obytes: u64,
    /// Hardware missed RX packets.
    pub imissed: u64,
    /// Hardware RX error packets.
    pub ierrors: u64,
    /// Hardware TX error packets.
    pub oerrors: u64,
    /// RX mbuf allocation failures.
    pub rx_nombuf: u64,
    /// Available mbufs currently free in mempool.
    pub mempool_avail: u32,
    /// Mbufs currently in use outside mempool.
    pub mempool_in_use: u32,
}

/// Returns `true` when this binary was built on Linux with native DPDK linking.
#[must_use]
pub const fn is_native_dpdk_available() -> bool {
    aioduct_dpdk_sys::is_dpdk_linked()
}

/// Clear `buf` and guarantee its capacity is at least `min_cap` bytes.
#[cfg(any(test, all(target_os = "linux", feature = "dpdk")))]
pub(crate) fn ensure_cleared_capacity(buf: &mut Vec<u8>, min_cap: usize) {
    buf.clear();
    if buf.capacity() < min_cap {
        // Because `buf.len() == 0` after `clear()`, `reserve(min_cap)` guarantees
        // `buf.capacity() >= min_cap` regardless of prior capacity.
        buf.reserve(min_cap);
    }
}

/// RAII guard registering the current OS worker thread with DPDK EAL so per-lcore
/// mempool caches activate on non-EAL threads.
///
/// Intentionally `!Send` and `!Sync` so unregistration is guaranteed to execute on the
/// exact OS thread that registered.
pub(crate) struct ThreadRegistrationGuard {
    #[cfg(all(target_os = "linux", feature = "dpdk"))]
    registration: Option<std::sync::Arc<native::EalGuard>>,
    _not_send_or_sync: PhantomData<*mut ()>,
}

impl ThreadRegistrationGuard {
    pub(crate) fn register(_device: &dyn Any) -> Self {
        Self {
            #[cfg(all(target_os = "linux", feature = "dpdk"))]
            registration: _device
                .downcast_ref::<native::DpdkQueueDevice>()
                .and_then(native::DpdkQueueDevice::register_thread),
            _not_send_or_sync: PhantomData,
        }
    }
}

impl Drop for ThreadRegistrationGuard {
    fn drop(&mut self) {
        #[cfg(all(target_os = "linux", feature = "dpdk"))]
        if self.registration.is_some() {
            // SAFETY: Paired with a successful `aioduct_dpdk_thread_register()` on this same
            // thread (`ThreadRegistrationGuard` is `!Send`).
            unsafe {
                aioduct_dpdk_sys::aioduct_dpdk_thread_unregister();
            }
        }
    }
}

/// Pin the calling OS thread to a logical CPU core on Linux (best-effort; no-op elsewhere).
pub fn pin_current_thread(cpu: usize) {
    #[cfg(target_os = "linux")]
    {
        use std::mem::{size_of, zeroed};

        // SAFETY: `cpu_set_t` is POD zero-initialized and `sched_setaffinity(0, ...)` targets
        // the calling thread only. Failures are non-fatal (e.g. restricted container cpuset).
        unsafe {
            let mut set: libc::cpu_set_t = zeroed();
            libc::CPU_ZERO(&mut set);
            if cpu < (libc::CPU_SETSIZE as usize) {
                libc::CPU_SET(cpu, &mut set);
                let _ = libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &set);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cpu;
    }
}

#[cfg(all(target_os = "linux", feature = "dpdk"))]
mod native {
    use std::collections::{HashMap, HashSet};
    use std::ffi::{CStr, CString, c_char, c_void};
    use std::fmt;
    use std::mem;
    use std::net::Ipv4Addr;
    use std::ptr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use aioduct_dpdk_net::{
        MacAddr, OffloadCaps, PacketDevice, RxFrameMeta, RxPacket, TcpTuple, TxPacket,
    };
    use aioduct_dpdk_sys::{
        AIODUCT_DPDK_MODE_DEDICATED_VF, AIODUCT_DPDK_MODE_SHARED_BIFURCATED,
        AIODUCT_RX_FLAG_IPV4_CKSUM_BAD, AIODUCT_RX_FLAG_IPV4_CKSUM_GOOD,
        AIODUCT_RX_FLAG_TCP_CKSUM_BAD, AIODUCT_RX_FLAG_TCP_CKSUM_GOOD,
        AIODUCT_RX_FLAG_UDP_CKSUM_BAD, AIODUCT_RX_FLAG_UDP_CKSUM_GOOD, AIODUCT_TX_FLAG_IPV4_CKSUM,
        AIODUCT_TX_FLAG_TCP_CKSUM, AIODUCT_TX_FLAG_TCP_TSO, AIODUCT_TX_FLAG_UDP_CKSUM,
        AioductDpdkActiveCaps, AioductDpdkPortCfg, AioductDpdkPortHandle, AioductDpdkPortInfo,
        AioductDpdkRxDesc, AioductDpdkStats, AioductDpdkTcpFlowSpec, AioductDpdkTxDesc,
        aioduct_dpdk_eal_cleanup, aioduct_dpdk_eal_init, aioduct_dpdk_flow_create_tcp_rx,
        aioduct_dpdk_flow_create_udp_rx, aioduct_dpdk_flow_destroy, aioduct_dpdk_port_count,
        aioduct_dpdk_port_probe, aioduct_dpdk_port_setup, aioduct_dpdk_port_stats,
        aioduct_dpdk_port_stop_and_close, aioduct_dpdk_rx_burst, aioduct_dpdk_tx_burst,
        aioduct_dpdk_version_str,
    };
    use parking_lot::Mutex;

    use crate::config::{DpdkEalConfig, DpdkPortConfig, PortOwnershipMode};
    use crate::error::AioductDpdkError;
    use crate::pmd::{ActivePortCaps, PortInfo, PortStats, ensure_cleared_capacity};
    use crate::steering::Steering;
    use crate::worker::{FlowHook, NoopFlowHook};

    // DPDK forbids reinitialization after cleanup. This flag reserves the
    // one initialization attempt, never permission to call into EAL.
    static EAL_CLAIMED: AtomicBool = AtomicBool::new(false);

    #[derive(Default)]
    pub(super) struct EalGuard {
        ports: Mutex<HashSet<u16>>,
    }

    impl Drop for EalGuard {
        fn drop(&mut self) {
            if !self.ports.get_mut().is_empty() {
                // A failed rollback/close leaves the device's DMA ownership
                // uncertain. Do not tear down its memory under a live PMD.
                return;
            }
            // SAFETY: All port and registered-thread references are gone and
            // EAL_CLAIMED prevents any new initialization or registration.
            let ret = unsafe { aioduct_dpdk_eal_cleanup() };
            if ret != 0 {
                eprintln!("rte_eal_cleanup failed ({ret})");
            }
        }
    }

    /// Process-scoped guard owning DPDK EAL initialization and cleanup.
    pub struct DpdkRuntime {
        version: String,
        eal: Arc<EalGuard>,
    }

    impl DpdkRuntime {
        /// Initialize DPDK EAL once for the current process.
        pub fn init(config: &DpdkEalConfig) -> Result<Self, AioductDpdkError> {
            // Validate all EAL arguments before flipping `EAL_CLAIMED` so config errors never
            // poison process-wide initialization state.
            let args = config.to_eal_args();
            let mut c_strings: Vec<Vec<u8>> = args
                .iter()
                .map(|s| {
                    CString::new(s.as_str())
                        .map(CString::into_bytes_with_nul)
                        .map_err(|err| {
                            AioductDpdkError::InvalidConfig(format!(
                                "EAL argument contains NUL byte: {err}"
                            ))
                        })
                })
                .collect::<Result<_, _>>()?;
            let argc = i32::try_from(c_strings.len()).map_err(|_| {
                AioductDpdkError::InvalidConfig("too many EAL arguments".to_owned())
            })?;
            let mut ptrs: Vec<*mut c_char> = Vec::with_capacity(c_strings.len() + 1);
            ptrs.extend(c_strings.iter_mut().map(|s| s.as_mut_ptr().cast()));
            // Maintain the C standard `argv[argc] == NULL` invariant for getopt/EAL parsers.
            ptrs.push(ptr::null_mut());

            if EAL_CLAIMED
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return Err(AioductDpdkError::AlreadyInitialized);
            }

            // SAFETY: `ptrs` holds `argc` writable NUL-terminated C strings followed by a NULL
            // terminator alive for the duration of `aioduct_dpdk_eal_init`, and `EAL_CLAIMED`
            // guarantees single initialization.
            let ret = unsafe { aioduct_dpdk_eal_init(argc, ptrs.as_mut_ptr()) };
            if ret < 0 {
                return Err(AioductDpdkError::Ffi {
                    op: "rte_eal_init",
                    code: ret,
                });
            }

            // SAFETY: `rte_version()` returns a static NUL-terminated string after EAL init.
            let version = unsafe {
                let raw = aioduct_dpdk_version_str();
                if raw.is_null() {
                    "unknown".to_owned()
                } else {
                    CStr::from_ptr(raw).to_string_lossy().into_owned()
                }
            };
            Ok(Self {
                version,
                eal: Arc::new(EalGuard::default()),
            })
        }

        /// Return the DPDK runtime version string (e.g. `DPDK 24.11.2`).
        #[must_use]
        pub fn version(&self) -> &str {
            &self.version
        }

        /// Return the number of available DPDK Ethernet ports.
        #[must_use]
        pub fn port_count(&self) -> u16 {
            let _ports = self.eal.ports.lock();
            // SAFETY: EAL is initialized while `&self` is alive.
            unsafe { aioduct_dpdk_port_count() }
        }

        /// Probe hardware metadata and capabilities of `port_id`.
        pub fn probe_port(&self, port_id: u16) -> Result<PortInfo, AioductDpdkError> {
            let ports = self.eal.ports.lock();
            if ports.contains(&port_id) {
                return Err(AioductDpdkError::InvalidConfig(format!(
                    "port {port_id} is already owned"
                )));
            }
            let mut raw = AioductDpdkPortInfo::default();
            // SAFETY: `raw` is a valid writable `AioductDpdkPortInfo` struct and EAL is active.
            let ret = unsafe { aioduct_dpdk_port_probe(port_id, &mut raw) };
            if ret != 0 {
                return Err(AioductDpdkError::Ffi {
                    op: "rte_eth_dev_info_get",
                    code: ret,
                });
            }
            // SAFETY: `driver_name` is guaranteed NUL-terminated by `snprintf` in the C shim.
            let driver_name = unsafe {
                CStr::from_ptr(raw.driver_name.as_ptr())
                    .to_string_lossy()
                    .into_owned()
            };
            let mut offloads = OffloadCaps::default();
            offloads.rx_ipv4_cksum = raw.has_rx_ipv4_cksum != 0;
            offloads.tx_ipv4_cksum = raw.has_tx_ipv4_cksum != 0;
            offloads.rx_udp_cksum = raw.has_rx_udp_cksum != 0;
            offloads.tx_udp_cksum = raw.has_tx_udp_cksum != 0;
            offloads.rx_tcp_cksum = raw.has_rx_tcp_cksum != 0;
            offloads.tx_tcp_cksum = raw.has_tx_tcp_cksum != 0;
            offloads.tx_tcp_tso = raw.has_tx_tcp_tso != 0;
            offloads.tx_multi_segs = raw.has_tx_multi_segs != 0;
            offloads.max_rx_pktlen = raw.max_rx_pktlen.min(u32::from(u16::MAX)) as u16;
            Ok(PortInfo {
                driver_name,
                mac: MacAddr::new(raw.mac),
                mtu: raw.mtu,
                socket_id: raw.socket_id,
                max_rx_queues: raw.max_rx_queues,
                max_tx_queues: raw.max_tx_queues,
                max_rx_pktlen: raw.max_rx_pktlen,
                offloads,
            })
        }

        /// Configure and start a DPDK Ethernet port with `num_queues` RX/TX queues.
        pub fn open_port(
            &self,
            config: &DpdkPortConfig,
        ) -> Result<Arc<DpdkPort>, AioductDpdkError> {
            if config.num_queues == 0 {
                return Err(AioductDpdkError::InvalidConfig(
                    "num_queues must be >= 1".to_owned(),
                ));
            }
            let ownership_mode = match config.ownership_mode {
                PortOwnershipMode::DedicatedVf => AIODUCT_DPDK_MODE_DEDICATED_VF,
                PortOwnershipMode::SharedBifurcated => AIODUCT_DPDK_MODE_SHARED_BIFURCATED,
            };
            let raw_cfg = AioductDpdkPortCfg {
                port_id: config.port_id,
                num_queues: config.num_queues,
                rx_desc: config.rx_desc,
                tx_desc: config.tx_desc,
                mtu: config.mtu,
                mbufs_per_queue: config.mbufs_per_queue,
                mempool_cache_size: config.mempool_cache_size,
                ownership_mode,
                disable_hw_rx_cksum: u8::from(config.offloads.disable_hw_rx_cksum),
                disable_hw_tx_cksum: u8::from(config.offloads.disable_hw_tx_cksum),
                disable_hw_tso: u8::from(config.offloads.disable_hw_tso),
                disable_hw_multi_segs: u8::from(config.offloads.disable_hw_multi_segs),
                promiscuous: u8::from(config.promiscuous),
            };
            let mut handle: *mut AioductDpdkPortHandle = ptr::null_mut();
            let mut raw_caps = AioductDpdkActiveCaps::default();
            let mut ports = self.eal.ports.lock();
            if !ports.insert(config.port_id) {
                return Err(AioductDpdkError::InvalidConfig(format!(
                    "port {} is already owned",
                    config.port_id
                )));
            }
            // SAFETY: All pointers are valid. The runtime owns EAL and holds
            // the port registry lock through setup and any rollback.
            let ret = unsafe { aioduct_dpdk_port_setup(&raw_cfg, &mut handle, &mut raw_caps) };
            if ret != 0 || handle.is_null() {
                if handle.is_null() {
                    ports.remove(&config.port_id);
                }
                return Err(AioductDpdkError::Ffi {
                    op: if handle.is_null() {
                        "aioduct_dpdk_port_setup"
                    } else {
                        "DPDK port rollback (resources retained)"
                    },
                    code: if ret != 0 { ret } else { -libc::EIO },
                });
            }
            let mut offloads = OffloadCaps::default();
            offloads.rx_ipv4_cksum = raw_caps.rx_ipv4_cksum != 0;
            offloads.tx_ipv4_cksum = raw_caps.tx_ipv4_cksum != 0;
            offloads.rx_udp_cksum = raw_caps.rx_udp_cksum != 0;
            offloads.tx_udp_cksum = raw_caps.tx_udp_cksum != 0;
            offloads.rx_tcp_cksum = raw_caps.rx_tcp_cksum != 0;
            offloads.tx_tcp_cksum = raw_caps.tx_tcp_cksum != 0;
            offloads.tx_tcp_tso = raw_caps.tx_tcp_tso != 0;
            offloads.max_tso_payload = raw_caps.max_tso_payload;
            offloads.tx_multi_segs = raw_caps.tx_multi_segs != 0;
            offloads.max_rx_pktlen = raw_caps.max_rx_pktlen;
            let caps = ActivePortCaps {
                mac: MacAddr::new(raw_caps.mac),
                mtu: raw_caps.mtu,
                offloads,
                rss_enabled: raw_caps.rss_enabled != 0,
                flow_isolated: raw_caps.flow_isolated != 0,
            };
            Ok(Arc::new(DpdkPort {
                port_id: config.port_id,
                num_queues: config.num_queues,
                ownership_mode: config.ownership_mode,
                vlan_id: config.vlan_id,
                caps,
                handle: PortHandlePtr(handle),
                flows: Mutex::new(HashMap::new()),
                steering: (config.ownership_mode == PortOwnershipMode::DedicatedVf
                    && config.num_queues > 1)
                    .then(|| Steering::new(config.num_queues)),
                claimed_queues: Mutex::new(vec![false; usize::from(config.num_queues)]),
                _eal: Arc::clone(&self.eal),
            }))
        }
    }

    struct PortHandlePtr(*mut AioductDpdkPortHandle);

    // SAFETY: DPDK permits concurrent access to distinct RX/TX queues of one port handle.
    // `DpdkPort::claimed_queues` enforces at most one live `DpdkQueueDevice` per `queue_id`,
    // control operations (`rte_flow_*`, `stats`) synchronize via `DpdkPort::flows` or DPDK locks,
    // and port teardown runs exclusively in `DpdkPort::drop` once all queue devices are dropped
    // while `DpdkPort::_eal` keeps EAL alive until after port teardown completes.
    unsafe impl Send for PortHandlePtr {}
    // SAFETY: See `Send` invariant above.
    unsafe impl Sync for PortHandlePtr {}

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    enum FlowKey {
        UdpPort(u16),
        TcpListener(u16),
        TcpConn(TcpTuple),
    }

    enum Flow {
        Installed(*mut c_void),
        // rte_flow_destroy failed. The handle cannot safely be reused.
        Unconfirmed(i32),
    }

    // SAFETY: Opaque `rte_flow*` handle is only created, accessed, and destroyed while holding
    // `DpdkPort::flows` mutex (or in `DpdkPort::drop` with exclusive `&mut self`).
    unsafe impl Send for Flow {}

    fn destroy_flow(
        flows: &mut HashMap<FlowKey, Flow>,
        key: FlowKey,
        destroy: impl FnOnce(*mut c_void) -> i32,
    ) -> Result<(), AioductDpdkError> {
        let code = match flows.get(&key) {
            None => return Ok(()),
            Some(Flow::Unconfirmed(code)) => *code,
            Some(Flow::Installed(raw)) => destroy(*raw),
        };
        if code != 0 {
            flows.insert(key, Flow::Unconfirmed(code));
            return Err(AioductDpdkError::Ffi {
                op: "rte_flow_destroy",
                code,
            });
        }
        flows.remove(&key);
        Ok(())
    }

    #[cfg(test)]
    #[test]
    fn failed_destroy_preserves_the_reservation_without_reusing_the_handle() {
        let key = FlowKey::UdpPort(44000);
        let mut flows = HashMap::from([(key, Flow::Installed(ptr::dangling_mut()))]);
        assert!(destroy_flow(&mut flows, key, |_| -libc::EIO).is_err());
        assert_eq!(flows.len(), 1);
        assert!(matches!(flows.get(&key), Some(Flow::Unconfirmed(_))));
        assert!(destroy_flow(&mut flows, key, |_| unreachable!()).is_err());
        assert_eq!(flows.len(), 1);
    }

    /// Started DPDK Ethernet port owning its mempools, queues, and tracked `rte_flow` rules.
    ///
    /// Field declaration order ensures `handle` and `flows` are torn down in `Drop::drop` before
    /// `_eal` releases the process-scoped DPDK EAL guard.
    pub struct DpdkPort {
        port_id: u16,
        num_queues: u16,
        ownership_mode: PortOwnershipMode,
        vlan_id: Option<u16>,
        caps: ActivePortCaps,
        handle: PortHandlePtr,
        flows: Mutex<HashMap<FlowKey, Flow>>,
        steering: Option<Steering>,
        claimed_queues: Mutex<Vec<bool>>,
        _eal: Arc<EalGuard>,
    }

    impl DpdkPort {
        /// Return the DPDK port ID.
        #[must_use]
        pub fn port_id(&self) -> u16 {
            self.port_id
        }

        /// Return the configured queue count.
        #[must_use]
        pub fn num_queues(&self) -> u16 {
            self.num_queues
        }

        /// Return the active ownership mode.
        #[must_use]
        pub fn ownership_mode(&self) -> PortOwnershipMode {
            self.ownership_mode
        }

        /// Return the negotiated hardware capabilities for this port.
        #[must_use]
        pub fn active_caps(&self) -> ActivePortCaps {
            self.caps
        }

        /// Create a queue-exclusive [`DpdkQueueDevice`] implementing [`PacketDevice`].
        ///
        /// Returns an error if `queue_id` is out of range or already claimed by another live
        /// [`DpdkQueueDevice`].
        pub fn queue_device(
            self: &Arc<Self>,
            queue_id: u16,
        ) -> Result<DpdkQueueDevice, AioductDpdkError> {
            if queue_id >= self.num_queues {
                return Err(AioductDpdkError::InvalidConfig(format!(
                    "queue_id {queue_id} out of range 0..{}",
                    self.num_queues
                )));
            }
            {
                let mut claimed = self.claimed_queues.lock();
                let idx = usize::from(queue_id);
                if claimed[idx] {
                    return Err(AioductDpdkError::InvalidConfig(format!(
                        "queue_id {queue_id} is already claimed by another DpdkQueueDevice"
                    )));
                }
                claimed[idx] = true;
            }
            let buf_cap = usize::from(self.caps.offloads.max_rx_pktlen.max(2048));
            let mut rx_pool = Vec::with_capacity(512);
            for _ in 0..256 {
                rx_pool.push(Vec::with_capacity(buf_cap));
            }
            let mut rx_staging = Vec::with_capacity(64);
            for _ in 0..64 {
                rx_staging.push(Vec::with_capacity(buf_cap));
            }
            Ok(DpdkQueueDevice {
                port: Arc::clone(self),
                queue_id,
                buf_cap,
                rx_pool,
                rx_staging,
            })
        }

        /// Build the required [`FlowHook`] for this worker (covering both UDP and TCP).
        ///
        /// Shared ports install exact hardware `rte_flow` ingress rules. Dedicated multi-queue
        /// ports forward RSS misses in software, including when the PMD lacks RSS support.
        #[must_use]
        pub fn flow_hook(self: &Arc<Self>, queue_id: u16, local_ip: Ipv4Addr) -> Arc<dyn FlowHook> {
            if self.ownership_mode == PortOwnershipMode::SharedBifurcated {
                Arc::new(SharedBifurcatedFlowHook {
                    port: Arc::clone(self),
                    queue_id,
                    local_ip,
                })
            } else if self.steering.is_some() {
                Arc::new(SteeringFlowHook {
                    port: Arc::clone(self),
                    queue_id,
                    local_ip,
                })
            } else {
                Arc::new(NoopFlowHook)
            }
        }

        fn install_rx_flow(
            &self,
            key: FlowKey,
            queue_id: u16,
            op: &'static str,
            label: impl fmt::Display,
            create: impl FnOnce(i32, u16, *mut *mut c_void) -> i32,
        ) -> Result<(), AioductDpdkError> {
            let mut guard = self.flows.lock();
            if queue_id >= self.num_queues || guard.contains_key(&key) {
                return Err(AioductDpdkError::InvalidConfig(format!(
                    "cannot install a second or invalid {label} flow on queue {queue_id}"
                )));
            }
            let mut flow_raw: *mut c_void = ptr::null_mut();
            let (has_vlan, vlan_id) = match self.vlan_id {
                Some(vid) => (1, vid),
                None => (0, 0),
            };
            let ret = create(has_vlan, vlan_id, &mut flow_raw);
            if ret != 0 || flow_raw.is_null() {
                return Err(AioductDpdkError::Ffi {
                    op,
                    code: if ret != 0 { ret } else { -libc::EIO },
                });
            }
            guard.insert(key, Flow::Installed(flow_raw));
            Ok(())
        }

        fn remove_rx_flow(&self, key: FlowKey) -> Result<(), AioductDpdkError> {
            destroy_flow(&mut self.flows.lock(), key, |raw| {
                // SAFETY: The port is live and the registry lock excludes
                // simultaneous use or destruction of this installed handle.
                unsafe { aioduct_dpdk_flow_destroy(self.port_id, raw) }
            })
        }

        /// Install an ingress UDP `rte_flow` steering `(local_mac, local_ip, local_port)` to `queue_id`.
        pub fn install_udp_rx_flow(
            &self,
            queue_id: u16,
            local_ip: Ipv4Addr,
            local_port: u16,
        ) -> Result<(), AioductDpdkError> {
            let dst_ip_be = u32::from_ne_bytes(local_ip.octets());
            let dst_port_be = local_port.to_be();
            self.install_rx_flow(
                FlowKey::UdpPort(local_port),
                queue_id,
                "rte_flow_create(udp_rx)",
                format_args!("UDP port {local_port}"),
                |has_vlan, vlan_id, out_flow| {
                    // SAFETY: `dst_mac` points to 6 valid bytes and `out_flow` is a valid out
                    // pointer; the port is started and remains open while `&self` is borrowed.
                    unsafe {
                        aioduct_dpdk_flow_create_udp_rx(
                            self.port_id,
                            queue_id,
                            self.caps.mac.as_bytes().as_ptr(),
                            dst_ip_be,
                            dst_port_be,
                            has_vlan,
                            vlan_id,
                            out_flow,
                        )
                    }
                },
            )
        }

        /// Remove a previously installed ingress UDP `rte_flow` rule for `local_port`.
        pub fn remove_udp_rx_flow(&self, local_port: u16) -> Result<(), AioductDpdkError> {
            self.remove_rx_flow(FlowKey::UdpPort(local_port))
        }

        /// Install an ingress TCP listener `rte_flow` steering `(local_mac, local_ip, local_port)` to `queue_id`.
        pub fn install_tcp_listener_rx_flow(
            &self,
            queue_id: u16,
            local_ip: Ipv4Addr,
            local_port: u16,
        ) -> Result<(), AioductDpdkError> {
            self.install_rx_flow(
                FlowKey::TcpListener(local_port),
                queue_id,
                "rte_flow_create(tcp_listener_rx)",
                format_args!("TCP listener port {local_port}"),
                |has_vlan, vlan_id, out_flow| {
                    let spec = AioductDpdkTcpFlowSpec {
                        dst_mac: *self.caps.mac.as_bytes(),
                        dst_port_be: local_port.to_be(),
                        dst_ip_be: u32::from_ne_bytes(local_ip.octets()),
                        src_ip_be: 0,
                        src_port_be: 0,
                        vlan_id,
                        has_remote: 0,
                        has_vlan: u8::from(has_vlan != 0),
                        _pad: [0; 2],
                    };
                    // SAFETY: `spec` and `out_flow` are valid pointers for the duration of the
                    // call, and the port is started and remains open while `&self` is borrowed.
                    unsafe {
                        aioduct_dpdk_flow_create_tcp_rx(self.port_id, queue_id, &spec, out_flow)
                    }
                },
            )
        }

        /// Remove a previously installed ingress TCP listener `rte_flow` rule for `local_port`.
        pub fn remove_tcp_listener_rx_flow(&self, local_port: u16) -> Result<(), AioductDpdkError> {
            self.remove_rx_flow(FlowKey::TcpListener(local_port))
        }

        /// Install an ingress 4-tuple TCP connection `rte_flow` steering `tuple` to `queue_id`.
        pub fn install_tcp_conn_rx_flow(
            &self,
            queue_id: u16,
            local_ip: Ipv4Addr,
            tuple: TcpTuple,
        ) -> Result<(), AioductDpdkError> {
            self.install_rx_flow(
                FlowKey::TcpConn(tuple),
                queue_id,
                "rte_flow_create(tcp_conn_rx)",
                format_args!("TCP {local_ip}:{} <-> {}", tuple.local_port, tuple.remote),
                |has_vlan, vlan_id, out_flow| {
                    let spec = AioductDpdkTcpFlowSpec {
                        dst_mac: *self.caps.mac.as_bytes(),
                        dst_port_be: tuple.local_port.to_be(),
                        dst_ip_be: u32::from_ne_bytes(local_ip.octets()),
                        src_ip_be: u32::from_ne_bytes(tuple.remote.ip().octets()),
                        src_port_be: tuple.remote.port().to_be(),
                        vlan_id,
                        has_remote: 1,
                        has_vlan: u8::from(has_vlan != 0),
                        _pad: [0; 2],
                    };
                    // SAFETY: `spec` and `out_flow` are valid pointers for the duration of the
                    // call, and the port is started and remains open while `&self` is borrowed.
                    unsafe {
                        aioduct_dpdk_flow_create_tcp_rx(self.port_id, queue_id, &spec, out_flow)
                    }
                },
            )
        }

        /// Remove a previously installed ingress 4-tuple TCP connection `rte_flow` rule.
        pub fn remove_tcp_conn_rx_flow(&self, tuple: TcpTuple) -> Result<(), AioductDpdkError> {
            self.remove_rx_flow(FlowKey::TcpConn(tuple))
        }

        /// Count installed rules including any whose removal is unconfirmed.
        #[must_use]
        pub fn active_flow_count(&self) -> usize {
            self.flows.lock().len()
        }

        /// Snapshot hardware port and mempool counters.
        pub fn stats(&self) -> Result<PortStats, AioductDpdkError> {
            let mut raw = AioductDpdkStats::default();
            // SAFETY: `self.handle.0` is valid while `&self` is alive and `raw` is writable.
            let ret = unsafe { aioduct_dpdk_port_stats(self.handle.0, &mut raw) };
            if ret != 0 {
                return Err(AioductDpdkError::Ffi {
                    op: "rte_eth_stats_get",
                    code: ret,
                });
            }
            Ok(PortStats {
                ipackets: raw.ipackets,
                opackets: raw.opackets,
                ibytes: raw.ibytes,
                obytes: raw.obytes,
                imissed: raw.imissed,
                ierrors: raw.ierrors,
                oerrors: raw.oerrors,
                rx_nombuf: raw.rx_nombuf,
                mempool_avail: raw.mempool_avail,
                mempool_in_use: raw.mempool_in_use,
            })
        }
    }

    impl Drop for DpdkPort {
        fn drop(&mut self) {
            let mut ports = self._eal.ports.lock();
            for (_, flow) in self.flows.get_mut().drain() {
                if let Flow::Installed(raw) = flow {
                    // SAFETY: The final port owner exclusively owns every
                    // still-installed handle. Never retry an uncertain handle.
                    let ret = unsafe { aioduct_dpdk_flow_destroy(self.port_id, raw) };
                    if ret != 0 {
                        eprintln!(
                            "DPDK port {}: rte_flow_destroy failed ({ret})",
                            self.port_id
                        );
                    }
                }
            }
            // SAFETY: No queue or other port owner remains. The registry
            // serializes close against setup, and retains failed ports.
            let ret = unsafe { aioduct_dpdk_port_stop_and_close(self.handle.0) };
            if ret == 0 {
                ports.remove(&self.port_id);
            } else {
                eprintln!(
                    "DPDK port {}: close failed ({ret}), retaining DMA buffers and EAL",
                    self.port_id
                );
            }
        }
    }

    struct SharedBifurcatedFlowHook {
        port: Arc<DpdkPort>,
        queue_id: u16,
        local_ip: Ipv4Addr,
    }

    impl FlowHook for SharedBifurcatedFlowHook {
        fn on_bind_udp(&self, port: u16) -> Result<(), AioductDpdkError> {
            self.port
                .install_udp_rx_flow(self.queue_id, self.local_ip, port)
        }

        fn on_release_udp(&self, port: u16) {
            if let Err(error) = self.port.remove_udp_rx_flow(port) {
                eprintln!("UDP port {port}: {error}");
            }
        }

        fn on_bind_tcp_listener(&self, port: u16) -> Result<(), AioductDpdkError> {
            self.port
                .install_tcp_listener_rx_flow(self.queue_id, self.local_ip, port)
        }

        fn on_release_tcp_listener(&self, port: u16) {
            if let Err(error) = self.port.remove_tcp_listener_rx_flow(port) {
                eprintln!("TCP listener port {port}: {error}");
            }
        }

        fn on_bind_tcp_conn(&self, tuple: TcpTuple) -> Result<(), AioductDpdkError> {
            self.port
                .install_tcp_conn_rx_flow(self.queue_id, self.local_ip, tuple)
        }

        fn on_release_tcp_conn(&self, tuple: TcpTuple) -> Result<(), AioductDpdkError> {
            self.port.remove_tcp_conn_rx_flow(tuple)
        }
    }

    struct SteeringFlowHook {
        port: Arc<DpdkPort>,
        queue_id: u16,
        local_ip: Ipv4Addr,
    }

    impl FlowHook for SteeringFlowHook {
        fn on_bind_udp(&self, port: u16) -> Result<(), AioductDpdkError> {
            if let Some(steering) = &self.port.steering {
                steering.bind_udp(self.queue_id, self.local_ip, port)?;
            }
            Ok(())
        }

        fn on_release_udp(&self, port: u16) {
            if let Some(steering) = &self.port.steering {
                steering.release_udp(self.queue_id, self.local_ip, port);
            }
        }

        fn on_bind_tcp_listener(&self, port: u16) -> Result<(), AioductDpdkError> {
            if let Some(steering) = &self.port.steering {
                steering.bind_tcp_listener(self.queue_id, self.local_ip, port)?;
            }
            Ok(())
        }

        fn on_release_tcp_listener(&self, port: u16) {
            if let Some(steering) = &self.port.steering {
                steering.release_tcp_listener(self.queue_id, self.local_ip, port);
            }
        }

        fn on_bind_tcp_conn(&self, tuple: TcpTuple) -> Result<(), AioductDpdkError> {
            if let Some(steering) = &self.port.steering {
                steering.bind_tcp_conn(self.queue_id, self.local_ip, tuple)?;
            }
            Ok(())
        }

        fn on_release_tcp_conn(&self, tuple: TcpTuple) -> Result<(), AioductDpdkError> {
            if let Some(steering) = &self.port.steering {
                steering.release_tcp_conn(self.queue_id, self.local_ip, tuple);
            }
            Ok(())
        }
    }

    /// Queue-exclusive [`PacketDevice`] backed by one RX queue and one TX queue of a [`DpdkPort`].
    pub struct DpdkQueueDevice {
        port: Arc<DpdkPort>,
        queue_id: u16,
        buf_cap: usize,
        rx_pool: Vec<Vec<u8>>,
        rx_staging: Vec<Vec<u8>>,
    }

    impl DpdkQueueDevice {
        pub(super) fn register_thread(&self) -> Option<Arc<EalGuard>> {
            let eal = Arc::clone(&self.port._eal);
            // SAFETY: This native device is only constructed after EAL init.
            // The non-Send registration guard retains EAL through unregister.
            let ret = unsafe { aioduct_dpdk_sys::aioduct_dpdk_thread_register() };
            (ret == 0).then_some(eal)
        }
    }

    impl Drop for DpdkQueueDevice {
        fn drop(&mut self) {
            let mut claimed = self.port.claimed_queues.lock();
            let idx = usize::from(self.queue_id);
            if let Some(slot) = claimed.get_mut(idx) {
                *slot = false;
            }
        }
    }

    impl PacketDevice for DpdkQueueDevice {
        fn mac_addr(&self) -> MacAddr {
            self.port.caps.mac
        }

        fn mtu(&self) -> u16 {
            self.port.caps.mtu
        }

        fn offloads(&self) -> OffloadCaps {
            self.port.caps.offloads
        }

        fn receives_arp(&self) -> bool {
            !self.port.caps.flow_isolated
        }

        fn rx_burst(&mut self, out: &mut Vec<RxPacket>, max: usize) -> usize {
            let before = out.len();
            let forwarded = self.port.steering.as_ref().map_or(0, |steering| {
                steering.drain(self.queue_id, out, max.div_ceil(2))
            });
            let batch = (max - forwarded).min(64);
            if batch == 0 {
                return forwarded;
            }
            let cap = self.buf_cap;
            let mut descs = [AioductDpdkRxDesc {
                buf: ptr::null_mut(),
                buf_cap: cap as u32,
                pkt_len: 0,
                rx_flags: 0,
            }; 64];
            while self.rx_staging.len() < batch {
                self.rx_staging.push(
                    self.rx_pool
                        .pop()
                        .unwrap_or_else(|| Vec::with_capacity(cap)),
                );
            }
            for (desc, slot) in descs[..batch]
                .iter_mut()
                .zip(self.rx_staging[..batch].iter_mut())
            {
                ensure_cleared_capacity(slot, cap);
                desc.buf = slot.as_mut_ptr();
                desc.buf_cap = slot.capacity().min(cap) as u32;
            }

            // SAFETY: Each `descs[0..batch].buf` points to the uninitialized spare capacity of a
            // distinct `Vec<u8>` in `self.rx_staging` with capacity >= `desc.buf_cap`, valid for
            // the entire synchronous C burst call, and `self` holds exclusive ownership of
            // `self.queue_id`.
            let rx_n = unsafe {
                aioduct_dpdk_rx_burst(
                    self.port.handle.0,
                    self.queue_id,
                    descs.as_mut_ptr(),
                    batch as u16,
                )
            } as usize;

            if rx_n == 0 {
                return forwarded;
            }

            for (slot, d) in self.rx_staging[..rx_n].iter_mut().zip(descs[..rx_n].iter()) {
                let replacement = self
                    .rx_pool
                    .pop()
                    .unwrap_or_else(|| Vec::with_capacity(cap));
                let mut buf = mem::replace(slot, replacement);
                let pkt_len = (d.pkt_len as usize).min(buf.capacity());
                // SAFETY: `aioduct_dpdk_rx_burst` initialized the first `d.pkt_len` bytes
                // (`<= desc.buf_cap <= buf.capacity()`) of `buf`.
                unsafe {
                    buf.set_len(pkt_len);
                }
                let f = d.rx_flags;
                let packet = RxPacket {
                    data: buf,
                    meta: RxFrameMeta {
                        rx_ipv4_cksum_good: (f & AIODUCT_RX_FLAG_IPV4_CKSUM_GOOD) != 0,
                        rx_ipv4_cksum_bad: (f & AIODUCT_RX_FLAG_IPV4_CKSUM_BAD) != 0,
                        rx_udp_cksum_good: (f & AIODUCT_RX_FLAG_UDP_CKSUM_GOOD) != 0,
                        rx_udp_cksum_bad: (f & AIODUCT_RX_FLAG_UDP_CKSUM_BAD) != 0,
                        rx_tcp_cksum_good: (f & AIODUCT_RX_FLAG_TCP_CKSUM_GOOD) != 0,
                        rx_tcp_cksum_bad: (f & AIODUCT_RX_FLAG_TCP_CKSUM_BAD) != 0,
                    },
                };
                if let Some(steering) = &self.port.steering {
                    steering.receive(self.queue_id, packet, out);
                } else {
                    out.push(packet);
                }
            }
            out.len() - before
        }

        fn tx_burst(&mut self, frames: &mut Vec<TxPacket>) -> usize {
            // Drop any leading malformed empty or oversized frames before FFI so an invalid
            // frame cannot wedge the contiguous TX prefix or cause index drift.
            let max_tx_len = if self.port.caps.offloads.tx_tcp_tso
                && self.port.caps.offloads.max_tso_payload > 0
            {
                (self.port.caps.offloads.max_tso_payload as usize + 128)
                    .min(usize::from(u16::MAX))
                    .max(self.buf_cap)
            } else {
                self.buf_cap
            };
            while let Some(front) = frames.first() {
                if front.data.is_empty() || front.data.len() > max_tx_len {
                    let mut dropped = frames.remove(0);
                    if self.rx_pool.len() < 512 && dropped.data.capacity() >= self.buf_cap {
                        dropped.data.clear();
                        self.rx_pool.push(dropped.data);
                    }
                } else {
                    break;
                }
            }
            if frames.is_empty() {
                return 0;
            }
            let mut batch = 0usize;
            let mut descs = [AioductDpdkTxDesc {
                data: ptr::null(),
                len: 0,
                tx_flags: 0,
                l2_len: 0,
                l3_len: 0,
                l4_len: 0,
                tso_segsz: 0,
            }; 64];
            for frame in frames.iter().take(64) {
                if frame.data.is_empty() || frame.data.len() > max_tx_len {
                    break;
                }
                let mut tx_flags = 0u32;
                if frame.meta.tx_ipv4_cksum {
                    tx_flags |= AIODUCT_TX_FLAG_IPV4_CKSUM;
                }
                if frame.meta.tx_udp_cksum {
                    tx_flags |= AIODUCT_TX_FLAG_UDP_CKSUM;
                }
                if frame.meta.tx_tcp_cksum {
                    tx_flags |= AIODUCT_TX_FLAG_TCP_CKSUM;
                }
                if frame.meta.tx_tcp_tso {
                    tx_flags |= AIODUCT_TX_FLAG_TCP_TSO;
                }
                descs[batch] = AioductDpdkTxDesc {
                    data: frame.data.as_ptr(),
                    len: frame.data.len() as u32,
                    tx_flags,
                    l2_len: frame.meta.l2_len,
                    l3_len: frame.meta.l3_len,
                    l4_len: frame.meta.l4_len,
                    tso_segsz: frame.meta.tso_segsz,
                };
                batch += 1;
            }
            if batch == 0 {
                return 0;
            }
            // SAFETY: Each `descs[i].data` borrows `frames[i].data` immutably for the synchronous
            // `aioduct_dpdk_tx_burst` call, which copies a contiguous prefix into DPDK mbufs
            // before returning, and `self` holds exclusive ownership of `self.queue_id`.
            let sent = unsafe {
                aioduct_dpdk_tx_burst(
                    self.port.handle.0,
                    self.queue_id,
                    descs.as_ptr(),
                    batch as u16,
                )
            } as usize;
            if sent > 0 {
                for mut pkt in frames.drain(..sent) {
                    if self.rx_pool.len() < 512 && pkt.data.capacity() >= self.buf_cap {
                        pkt.data.clear();
                        self.rx_pool.push(pkt.data);
                    }
                }
            }
            sent
        }

        fn alloc_tx_buf(&mut self, min_cap: usize) -> Vec<u8> {
            if let Some(mut buf) = self.rx_pool.pop() {
                ensure_cleared_capacity(&mut buf, min_cap);
                return buf;
            }
            Vec::with_capacity(min_cap.max(self.buf_cap))
        }

        fn recycle_rx_buf(&mut self, mut buf: Vec<u8>) {
            if self.rx_pool.len() < 512 && buf.capacity() >= self.buf_cap {
                buf.clear();
                self.rx_pool.push(buf);
            }
        }
    }
}

#[cfg(all(target_os = "linux", feature = "dpdk"))]
pub use native::{DpdkPort, DpdkQueueDevice, DpdkRuntime};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ensure_cleared_capacity_grows_even_when_old_cap_exceeds_half_target() {
        // Regression test for `buf.clear(); buf.reserve(cap - buf.capacity())` bug where
        // `old_cap = 1500` and `target = 2048` previously left `capacity == 1500`.
        let mut buf = Vec::with_capacity(1500);
        buf.extend_from_slice(&[1u8; 64]);
        ensure_cleared_capacity(&mut buf, 2048);
        assert!(buf.is_empty());
        assert!(buf.capacity() >= 2048);
    }

    #[test]
    fn thread_registration_guard_and_pin_are_safe_without_active_eal() {
        let guard = ThreadRegistrationGuard::register(&());
        drop(guard);
        pin_current_thread(0);
        assert_eq!(
            is_native_dpdk_available(),
            cfg!(all(target_os = "linux", feature = "dpdk"))
        );
    }
}
