use std::fmt;
use std::net::Ipv4Addr;
use std::ops::RangeInclusive;
use std::str::FromStr;

use aioduct_dpdk_net::MacAddr;

use crate::error::AioductDpdkError;

/// Port ownership strategy for multi-vendor and bifurcated NIC deployments.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum PortOwnershipMode {
    /// Exclusive VF/PF ownership (SR-IOV VF + Multus + HugePages).
    ///
    /// Universal default across NVIDIA, Intel, Broadcom, and domestic NICs.
    #[default]
    DedicatedVf,
    /// Shared bifurcated PF ownership (e.g. NVIDIA `mlx5` with `rte_flow_isolate(1)`).
    ///
    /// Never modifies host `/proc/sys/net/ipv4/ip_local_port_range`; isolates
    /// ingress traffic strictly via exact UDP and TCP `rte_flow` rules.
    SharedBifurcated,
}

/// DPDK EAL memory allocation mode.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MemoryMode {
    /// Production default backed by K8s `hugepages-2Mi` or `hugepages-1Gi`.
    HugePages {
        /// Per-Pod `--file-prefix` isolating EAL runtime files on shared hosts.
        file_prefix: String,
        /// Pass `--in-memory` so no hugetlbfs files persist on exit.
        in_memory: bool,
    },
    /// Development/fallback mode without HugePages (`--no-huge --in-memory`).
    NoHuge {
        /// Memory budget in MiB passed to `-m`.
        memory_mb: u32,
    },
}

impl Default for MemoryMode {
    fn default() -> Self {
        Self::HugePages {
            file_prefix: "aioduct".to_owned(),
            in_memory: true,
        }
    }
}

/// Explicit hardware offload overrides for NIC PMDs with incomplete/buggy offloads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct OffloadOverrides {
    /// Force software RX IPv4/UDP/TCP checksum verification.
    pub disable_hw_rx_cksum: bool,
    /// Force software TX IPv4/UDP/TCP checksum computation.
    pub disable_hw_tx_cksum: bool,
    /// Force software MSS segmentation instead of hardware TCP TSO.
    pub disable_hw_tso: bool,
    /// Force single-segment linear TX submission.
    pub disable_hw_multi_segs: bool,
}

/// IPv4 CIDR block used to route DPDK fast-path vs kernel fallback traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ipv4Cidr {
    network: u32,
    mask: u32,
    prefix_len: u8,
}

impl Ipv4Cidr {
    /// Construct an IPv4 CIDR block from an address and prefix length (`0..=32`).
    pub fn new(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, AioductDpdkError> {
        if prefix_len > 32 {
            return Err(AioductDpdkError::InvalidConfig(format!(
                "IPv4 CIDR prefix length {prefix_len} exceeds 32"
            )));
        }
        let mask = if prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - prefix_len)
        };
        let network = u32::from(addr) & mask;
        Ok(Self {
            network,
            mask,
            prefix_len,
        })
    }

    /// Return `true` if `ip` belongs to this CIDR block.
    #[must_use]
    pub const fn contains(&self, ip: Ipv4Addr) -> bool {
        let bits = u32::from_be_bytes(ip.octets());
        (bits & self.mask) == self.network
    }

    /// Return the canonical network address.
    #[must_use]
    pub const fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.network)
    }

    /// Return the CIDR prefix length.
    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network(), self.prefix_len)
    }
}

impl FromStr for Ipv4Cidr {
    type Err = AioductDpdkError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let Some((ip_str, prefix_str)) = s.split_once('/') else {
            return Err(AioductDpdkError::InvalidConfig(format!(
                "expected `<ipv4>/<prefix>`, got `{s}`"
            )));
        };
        let ip: Ipv4Addr = ip_str.parse().map_err(|e| {
            AioductDpdkError::InvalidConfig(format!("invalid IPv4 in CIDR `{s}`: {e}"))
        })?;
        let prefix: u8 = prefix_str.parse().map_err(|e| {
            AioductDpdkError::InvalidConfig(format!("invalid prefix in CIDR `{s}`: {e}"))
        })?;
        Self::new(ip, prefix)
    }
}

/// Configuration for DPDK EAL initialization.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct DpdkEalConfig {
    /// Program name passed as `argv[0]`.
    pub program_name: String,
    /// Optional explicit lcore list passed to `-l` (e.g. `"0-7"` or `"18,20"`).
    pub lcores: Option<String>,
    /// PCI devices explicitly allowed via `-a` (recommended in K8s Pods).
    pub pci_allow: Vec<String>,
    /// Memory allocation mode (`HugePages` default or `NoHuge`).
    pub memory: MemoryMode,
    /// Optional `--iova-mode` (`"va"` or `"pa"`).
    pub iova_mode: Option<String>,
    /// Additional raw EAL arguments appended verbatim.
    pub extra_args: Vec<String>,
}

impl Default for DpdkEalConfig {
    fn default() -> Self {
        Self {
            program_name: "aioduct-dpdk".to_owned(),
            lcores: None,
            pci_allow: Vec::new(),
            memory: MemoryMode::default(),
            iova_mode: None,
            extra_args: Vec::new(),
        }
    }
}

impl DpdkEalConfig {
    /// Render the complete `argv` list passed to `rte_eal_init`.
    #[must_use]
    pub fn to_eal_args(&self) -> Vec<String> {
        let mut args = vec![self.program_name.clone()];
        if let Some(ref lcores) = self.lcores {
            args.push("-l".to_owned());
            args.push(lcores.clone());
        }
        for dev in &self.pci_allow {
            args.push("-a".to_owned());
            args.push(dev.clone());
        }
        match &self.memory {
            MemoryMode::HugePages {
                file_prefix,
                in_memory,
            } => {
                args.push("--file-prefix".to_owned());
                args.push(file_prefix.clone());
                if *in_memory {
                    args.push("--in-memory".to_owned());
                }
            }
            MemoryMode::NoHuge { memory_mb } => {
                args.push("--no-huge".to_owned());
                args.push("--no-shconf".to_owned());
                args.push("-m".to_owned());
                args.push(memory_mb.to_string());
            }
        }
        if let Some(ref iova) = self.iova_mode {
            args.push(format!("--iova-mode={iova}"));
        }
        args.push("--no-telemetry".to_owned());
        args.extend(self.extra_args.iter().cloned());
        args
    }
}

/// Configuration for initializing a DPDK Ethernet port.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct DpdkPortConfig {
    /// DPDK Ethernet port index (usually `0`).
    pub port_id: u16,
    /// Number of RX and TX queues (arbitrary `1..=max_queues`).
    pub num_queues: u16,
    /// Port ownership mode ([`PortOwnershipMode::DedicatedVf`] vs [`PortOwnershipMode::SharedBifurcated`]).
    pub ownership_mode: PortOwnershipMode,
    /// Requested IP MTU (`1500` or `9000`).
    pub mtu: u16,
    /// RX ring descriptors per queue.
    pub rx_desc: u16,
    /// TX ring descriptors per queue.
    pub tx_desc: u16,
    /// Mbuf pool budget per queue.
    pub mbufs_per_queue: u32,
    /// Per-lcore mempool cache size.
    pub mempool_cache_size: u32,
    /// Hardware offload disable overrides.
    pub offloads: OffloadOverrides,
    /// Enable promiscuous mode in [`PortOwnershipMode::DedicatedVf`] mode.
    pub promiscuous: bool,
    /// Optional 802.1Q VLAN ID applied to traffic and [`PortOwnershipMode::SharedBifurcated`] flow rules.
    pub vlan_id: Option<u16>,
}

impl Default for DpdkPortConfig {
    fn default() -> Self {
        Self {
            port_id: 0,
            num_queues: 1,
            ownership_mode: PortOwnershipMode::DedicatedVf,
            mtu: 1500,
            rx_desc: 1024,
            tx_desc: 1024,
            mbufs_per_queue: 4096,
            mempool_cache_size: 256,
            offloads: OffloadOverrides::default(),
            promiscuous: false,
            vlan_id: None,
        }
    }
}

/// Split an inclusive port range into `num_workers` disjoint non-empty slices.
pub fn split_port_range(
    range: RangeInclusive<u16>,
    num_workers: usize,
) -> Result<Vec<RangeInclusive<u16>>, AioductDpdkError> {
    if num_workers == 0 {
        return Err(AioductDpdkError::InvalidConfig(
            "num_workers must be at least 1".to_owned(),
        ));
    }
    let start = usize::from(*range.start());
    let end = usize::from(*range.end());
    if start == 0 || start > end {
        return Err(AioductDpdkError::InvalidConfig(
            "port range must be non-empty and exclude port 0".to_owned(),
        ));
    }
    let total = end - start + 1;
    if total < num_workers {
        return Err(AioductDpdkError::InvalidConfig(format!(
            "port range has {total} ports, fewer than {num_workers} workers"
        )));
    }
    let base = total / num_workers;
    let rem = total % num_workers;
    let mut out = Vec::with_capacity(num_workers);
    let mut cursor = start;
    for idx in 0..num_workers {
        let len = base + usize::from(idx < rem);
        let slice_end = cursor + len - 1;
        out.push((cursor as u16)..=(slice_end as u16));
        cursor = slice_end + 1;
    }
    Ok(out)
}

/// Parse Linux `/proc/net/arp` contents into `(Ipv4Addr, MacAddr)` neighbor pairs (read-only).
///
/// If `iface_filter` is `Some(name)`, only entries matching that interface name are returned.
#[must_use]
pub fn parse_proc_arp(content: &str, iface_filter: Option<&str>) -> Vec<(Ipv4Addr, MacAddr)> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        if let Some(want) = iface_filter
            && cols[5] != want
        {
            continue;
        }
        // Skip incomplete entries (`flags == 0x0`).
        if cols[2] == "0x0" {
            continue;
        }
        let Ok(ip) = cols[0].parse::<Ipv4Addr>() else {
            continue;
        };
        let Ok(mac) = cols[3].parse::<MacAddr>() else {
            continue;
        };
        if mac == MacAddr::ZERO || mac.is_broadcast() {
            continue;
        }
        out.push((ip, mac));
    }
    out
}

/// Read current IPv4 ARP neighbors from Linux `/proc/net/arp` without modifying host state.
#[cfg(target_os = "linux")]
pub fn read_linux_proc_arp(
    iface_filter: Option<&str>,
) -> Result<Vec<(Ipv4Addr, MacAddr)>, AioductDpdkError> {
    let text = std::fs::read_to_string("/proc/net/arp")?;
    Ok(parse_proc_arp(&text, iface_filter))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_parsing_and_membership() {
        let cidr: Ipv4Cidr = "10.119.32.5/24".parse().unwrap();
        assert_eq!(cidr.to_string(), "10.119.32.0/24");
        assert!(cidr.contains(Ipv4Addr::new(10, 119, 32, 6)));
        assert!(!cidr.contains(Ipv4Addr::new(10, 119, 33, 6)));
        assert!("10.0.0.1/33".parse::<Ipv4Cidr>().is_err());
    }

    #[test]
    fn port_range_splits_cleanly_for_arbitrary_worker_counts() {
        for workers in [1usize, 3, 6, 7, 8, 12] {
            let slices = split_port_range(20000..=20099, workers).unwrap();
            assert_eq!(slices.len(), workers);
            let mut covered = 0usize;
            for pair in slices.windows(2) {
                assert_eq!(*pair[0].end() + 1, *pair[1].start());
            }
            for s in &slices {
                covered += usize::from(*s.end() - *s.start()) + 1;
            }
            assert_eq!(covered, 100);
        }
    }

    #[test]
    fn parse_proc_arp_extracts_valid_entries_for_interface() {
        let sample = "\
IP address       HW type     Flags       HW address            Mask     Device
10.119.32.6      0x1         0x2         b8:ce:f6:aa:bb:cc     *        bond0
10.119.32.7      0x1         0x0         00:00:00:00:00:00     *        bond0
192.168.1.1      0x1         0x2         02:11:22:33:44:55     *        eth0
";
        let all = parse_proc_arp(sample, Some("bond0"));
        assert_eq!(
            all,
            vec![(
                Ipv4Addr::new(10, 119, 32, 6),
                "b8:ce:f6:aa:bb:cc".parse().unwrap()
            )]
        );
    }

    #[test]
    fn eal_args_respect_memory_mode() {
        let cfg = DpdkEalConfig {
            lcores: Some("0-3".to_owned()),
            pci_allow: vec!["0000:37:00.0".to_owned()],
            memory: MemoryMode::HugePages {
                file_prefix: "pod-a".to_owned(),
                in_memory: true,
            },
            ..DpdkEalConfig::default()
        };
        let args = cfg.to_eal_args();
        assert!(args.contains(&"--file-prefix".to_owned()));
        assert!(args.contains(&"pod-a".to_owned()));
        assert!(args.contains(&"--in-memory".to_owned()));
        assert!(!args.contains(&"--no-huge".to_owned()));
    }
}
