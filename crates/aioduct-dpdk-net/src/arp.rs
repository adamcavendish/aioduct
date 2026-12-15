use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;

use quinn::udp::EcnCodepoint;

use crate::device::MacAddr;

/// Maximum pending outbound UDP datagrams buffered per unresolved ARP next hop.
pub const MAX_PENDING_PER_NEIGHBOR: usize = 64;
/// Maximum total neighbor entries held in the ARP table.
pub const MAX_ARP_ENTRIES: usize = 1024;
/// Minimum interval between ARP Request retries for the same next hop (1 second).
pub const ARP_RETRY_INTERVAL_NS: u64 = 1_000_000_000;
/// Maximum retry attempts before dropping an incomplete ARP entry.
pub const ARP_MAX_RETRIES: u8 = 5;
/// Neighbor cache TTL for dynamic entries (60 seconds).
pub const ARP_ENTRY_TTL_NS: u64 = 60_000_000_000;

/// Outbound IPv4/UDP datagram parked while awaiting ARP resolution for its next hop.
#[derive(Clone, Debug)]
pub struct PendingUdp {
    /// Destination IPv4 address.
    pub dst_ip: Ipv4Addr,
    /// Source UDP port.
    pub src_port: u16,
    /// Destination UDP port.
    pub dst_port: u16,
    /// Optional ECN codepoint.
    pub ecn: Option<EcnCodepoint>,
    /// UDP payload bytes.
    pub payload: Vec<u8>,
}

enum NeighborState {
    Resolved {
        mac: MacAddr,
        updated_ns: u64,
        pinned: bool,
    },
    Stale {
        mac: MacAddr,
        last_probe_ns: u64,
        probes: u8,
    },
    Incomplete {
        last_request_ns: u64,
        retries: u8,
        pending: VecDeque<PendingUdp>,
    },
}

/// Result of looking up a next-hop IPv4 address in [`ArpTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ArpLookup {
    /// Next-hop MAC is fresh and resolved.
    Resolved(MacAddr),
    /// Next-hop MAC is cached but past its refresh TTL; caller may transmit
    /// immediately using `mac` and should send an ARP probe if `send_probe` is `true`.
    Stale {
        /// Last known next-hop MAC address.
        mac: MacAddr,
        /// Whether an ARP Request probe should be emitted now.
        send_probe: bool,
    },
    /// Next-hop is unresolved; caller should emit an ARP Request if `send_request` is `true`.
    Pending {
        /// Whether an ARP Request frame should be emitted now.
        send_request: bool,
    },
}

/// RFC 826 Ethernet/IPv4 ARP neighbor table with bounded pending transmit queues.
pub struct ArpTable {
    local_ip: Ipv4Addr,
    subnet_mask: u32,
    gateway: Ipv4Addr,
    entries: HashMap<Ipv4Addr, NeighborState>,
    incomplete_count: usize,
    last_resolved: Option<(Ipv4Addr, MacAddr, u64, bool)>,
}

impl ArpTable {
    /// Create a new ARP table for `(local_ip/prefix_len, gateway)`.
    #[must_use]
    pub fn new(local_ip: Ipv4Addr, prefix_len: u8, gateway: Ipv4Addr) -> Self {
        let subnet_mask = if prefix_len == 0 {
            0
        } else if prefix_len >= 32 {
            u32::MAX
        } else {
            u32::MAX << (32 - prefix_len)
        };
        Self {
            local_ip,
            subnet_mask,
            gateway,
            entries: HashMap::new(),
            incomplete_count: 0,
            last_resolved: None,
        }
    }

    /// Return `true` if `ip` belongs to the local IPv4 subnet configured on this table.
    #[must_use]
    pub fn is_local_subnet(&self, ip: Ipv4Addr) -> bool {
        let local_bits = u32::from(self.local_ip);
        let ip_bits = u32::from(ip);
        (local_bits & self.subnet_mask) == (ip_bits & self.subnet_mask)
    }

    /// Resolve the L3 next-hop IPv4 address for `dst_ip`.
    #[must_use]
    pub fn next_hop(&self, dst_ip: Ipv4Addr) -> Ipv4Addr {
        if self.is_local_subnet(dst_ip) {
            dst_ip
        } else {
            self.gateway
        }
    }

    /// Return `true` if `ip` currently has any entry (resolved, stale, or incomplete).
    #[must_use]
    pub fn has_entry(&self, ip: Ipv4Addr) -> bool {
        self.entries.contains_key(&ip)
    }

    /// Seed a pinned static neighbor entry that does not expire and is not overwritten dynamically.
    pub fn insert_static(&mut self, ip: Ipv4Addr, mac: MacAddr) {
        let prev = self.entries.insert(
            ip,
            NeighborState::Resolved {
                mac,
                updated_ns: 0,
                pinned: true,
            },
        );
        if matches!(prev, Some(NeighborState::Incomplete { .. })) {
            self.incomplete_count = self.incomplete_count.saturating_sub(1);
        }
        self.last_resolved = Some((ip, mac, 0, true));
    }

    /// Resolve `next_hop` for an outbound transmit, transitioning expired dynamic entries
    /// to [`ArpLookup::Stale`] for proactive refresh without stalling active flows.
    pub fn resolve(&mut self, next_hop: Ipv4Addr, now_ns: u64) -> ArpLookup {
        if let Some((ip, mac, updated_ns, pinned)) = self.last_resolved
            && ip == next_hop
            && (pinned || now_ns.saturating_sub(updated_ns) < ARP_ENTRY_TTL_NS)
        {
            return ArpLookup::Resolved(mac);
        }

        if let Some(state) = self.entries.get_mut(&next_hop) {
            match state {
                NeighborState::Resolved {
                    mac,
                    updated_ns,
                    pinned,
                } => {
                    let resolved_mac = *mac;
                    if *pinned || now_ns.saturating_sub(*updated_ns) < ARP_ENTRY_TTL_NS {
                        self.last_resolved = Some((next_hop, resolved_mac, *updated_ns, *pinned));
                        return ArpLookup::Resolved(resolved_mac);
                    }
                    *state = NeighborState::Stale {
                        mac: resolved_mac,
                        last_probe_ns: now_ns,
                        probes: 1,
                    };
                    if self.last_resolved.is_some_and(|(ip, ..)| ip == next_hop) {
                        self.last_resolved = None;
                    }
                    return ArpLookup::Stale {
                        mac: resolved_mac,
                        send_probe: true,
                    };
                }
                NeighborState::Stale {
                    mac,
                    last_probe_ns,
                    probes,
                } => {
                    let stale_mac = *mac;
                    if now_ns.saturating_sub(*last_probe_ns) >= ARP_RETRY_INTERVAL_NS {
                        if *probes >= ARP_MAX_RETRIES {
                            *state = NeighborState::Incomplete {
                                last_request_ns: now_ns,
                                retries: 1,
                                pending: VecDeque::with_capacity(4),
                            };
                            self.incomplete_count += 1;
                            return ArpLookup::Pending { send_request: true };
                        }
                        *last_probe_ns = now_ns;
                        *probes = probes.saturating_add(1);
                        return ArpLookup::Stale {
                            mac: stale_mac,
                            send_probe: true,
                        };
                    }
                    return ArpLookup::Stale {
                        mac: stale_mac,
                        send_probe: false,
                    };
                }
                NeighborState::Incomplete {
                    last_request_ns,
                    retries,
                    ..
                } => {
                    let should_send = now_ns.saturating_sub(*last_request_ns)
                        >= ARP_RETRY_INTERVAL_NS
                        && *retries < ARP_MAX_RETRIES;
                    if should_send {
                        *last_request_ns = now_ns;
                        *retries = retries.saturating_add(1);
                    }
                    return ArpLookup::Pending {
                        send_request: should_send,
                    };
                }
            }
        }

        if self.entries.len() >= MAX_ARP_ENTRIES {
            self.evict_one_unpinned();
        }
        self.entries.insert(
            next_hop,
            NeighborState::Incomplete {
                last_request_ns: now_ns,
                retries: 1,
                pending: VecDeque::with_capacity(4),
            },
        );
        self.incomplete_count += 1;
        ArpLookup::Pending { send_request: true }
    }

    /// Park `pending` behind an incomplete ARP entry for `next_hop` (bounded per neighbor).
    pub fn enqueue_pending(&mut self, next_hop: Ipv4Addr, pending: PendingUdp) {
        if let Some(NeighborState::Incomplete { pending: queue, .. }) =
            self.entries.get_mut(&next_hop)
        {
            if queue.len() >= MAX_PENDING_PER_NEIGHBOR {
                queue.pop_front();
            }
            queue.push_back(pending);
        }
    }

    /// Fast read-only lookup for a fresh or pinned resolved neighbor MAC.
    #[must_use]
    pub fn lookup(&self, next_hop: Ipv4Addr, now_ns: u64) -> Option<MacAddr> {
        if let Some((ip, mac, updated_ns, pinned)) = self.last_resolved
            && ip == next_hop
            && (pinned || now_ns.saturating_sub(updated_ns) < ARP_ENTRY_TTL_NS)
        {
            return Some(mac);
        }
        match self.entries.get(&next_hop) {
            Some(NeighborState::Resolved {
                mac,
                updated_ns,
                pinned,
            }) if *pinned || now_ns.saturating_sub(*updated_ns) < ARP_ENTRY_TTL_NS => Some(*mac),
            _ => None,
        }
    }

    /// Read-only lookup returning only pinned static neighbor entries (used on isolated ports).
    #[must_use]
    pub fn lookup_pinned(&self, next_hop: Ipv4Addr) -> Option<MacAddr> {
        match self.entries.get(&next_hop) {
            Some(NeighborState::Resolved {
                mac, pinned: true, ..
            }) => Some(*mac),
            _ => None,
        }
    }

    /// Refresh an observed same-subnet `(ip, mac)` pair on RX without excessive map lookups.
    pub fn touch(&mut self, ip: Ipv4Addr, mac: MacAddr, now_ns: u64) -> Vec<PendingUdp> {
        if let Some((cached_ip, cached_mac, updated_ns, pinned)) = self.last_resolved
            && cached_ip == ip
            && cached_mac == mac
            && (pinned || now_ns.saturating_sub(updated_ns) < ARP_ENTRY_TTL_NS / 4)
        {
            return Vec::new();
        }
        self.learn(ip, mac, now_ns)
    }

    /// Record a learned `(ip, mac)` mapping and return any queued outbound packets released by it.
    ///
    /// Pinned static entries are never overwritten by dynamic ARP or traffic learning.
    pub fn learn(&mut self, ip: Ipv4Addr, mac: MacAddr, now_ns: u64) -> Vec<PendingUdp> {
        if mac == MacAddr::ZERO || mac.is_broadcast() {
            return Vec::new();
        }
        if matches!(
            self.entries.get(&ip),
            Some(NeighborState::Resolved { pinned: true, .. })
        ) {
            return Vec::new();
        }
        if !self.entries.contains_key(&ip) && self.entries.len() >= MAX_ARP_ENTRIES {
            self.evict_one_unpinned();
        }
        let prev = self.entries.insert(
            ip,
            NeighborState::Resolved {
                mac,
                updated_ns: now_ns,
                pinned: false,
            },
        );
        self.last_resolved = Some((ip, mac, now_ns, false));
        match prev {
            Some(NeighborState::Incomplete { pending, .. }) => {
                self.incomplete_count = self.incomplete_count.saturating_sub(1);
                pending.into_iter().collect()
            }
            _ => Vec::new(),
        }
    }

    /// Advance ARP retry timers, returning next-hop IPs that need an ARP Request retransmitted.
    pub fn poll_timers(&mut self, now_ns: u64) -> Vec<Ipv4Addr> {
        if self.incomplete_count == 0 {
            return Vec::new();
        }
        let mut resend = Vec::new();
        let mut expired = Vec::new();
        for (&ip, state) in &mut self.entries {
            if let NeighborState::Incomplete {
                last_request_ns,
                retries,
                ..
            } = state
                && now_ns.saturating_sub(*last_request_ns) >= ARP_RETRY_INTERVAL_NS
            {
                if *retries >= ARP_MAX_RETRIES {
                    expired.push(ip);
                } else {
                    *last_request_ns = now_ns;
                    *retries = retries.saturating_add(1);
                    resend.push(ip);
                }
            }
        }
        for ip in expired {
            if matches!(
                self.entries.remove(&ip),
                Some(NeighborState::Incomplete { .. })
            ) {
                self.incomplete_count = self.incomplete_count.saturating_sub(1);
            }
        }
        resend
    }

    fn evict_one_unpinned(&mut self) {
        let candidate = self.entries.iter().find_map(|(&ip, state)| match state {
            NeighborState::Resolved { pinned: true, .. } => None,
            _ => Some(ip),
        });
        if let Some(ip) = candidate {
            if matches!(
                self.entries.remove(&ip),
                Some(NeighborState::Incomplete { .. })
            ) {
                self.incomplete_count = self.incomplete_count.saturating_sub(1);
            }
            if self.last_resolved.is_some_and(|(cached, ..)| cached == ip) {
                self.last_resolved = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subnet_routing_selects_direct_or_gateway() {
        let table = ArpTable::new(
            Ipv4Addr::new(10, 244, 1, 5),
            24,
            Ipv4Addr::new(10, 244, 1, 1),
        );
        assert_eq!(
            table.next_hop(Ipv4Addr::new(10, 244, 1, 99)),
            Ipv4Addr::new(10, 244, 1, 99)
        );
        assert_eq!(
            table.next_hop(Ipv4Addr::new(10, 244, 2, 99)),
            Ipv4Addr::new(10, 244, 1, 1)
        );
    }

    #[test]
    fn arp_queues_pending_and_flushes_on_learn() {
        let mut table = ArpTable::new(Ipv4Addr::new(10, 0, 0, 1), 24, Ipv4Addr::new(10, 0, 0, 254));
        let peer = Ipv4Addr::new(10, 0, 0, 2);
        assert_eq!(
            table.resolve(peer, 100),
            ArpLookup::Pending { send_request: true }
        );
        table.enqueue_pending(
            peer,
            PendingUdp {
                dst_ip: peer,
                src_port: 40000,
                dst_port: 443,
                ecn: None,
                payload: b"first".to_vec(),
            },
        );
        // Within retry interval: do not spam ARP requests.
        assert_eq!(
            table.resolve(peer, 200),
            ArpLookup::Pending {
                send_request: false
            }
        );
        table.enqueue_pending(
            peer,
            PendingUdp {
                dst_ip: peer,
                src_port: 40000,
                dst_port: 443,
                ecn: None,
                payload: b"second".to_vec(),
            },
        );

        let mac = MacAddr::new([0x02, 0, 0, 0, 0, 2]);
        let flushed = table.learn(peer, mac, 300);
        assert_eq!(flushed.len(), 2);
        assert_eq!(flushed[0].payload, b"first");
        assert_eq!(flushed[1].payload, b"second");
        assert_eq!(table.lookup(peer, 400), Some(mac));
    }

    #[test]
    fn arp_stale_entry_continues_forwarding_and_refreshes_on_reply() {
        let mut table = ArpTable::new(Ipv4Addr::new(10, 0, 0, 1), 24, Ipv4Addr::new(10, 0, 0, 254));
        let peer = Ipv4Addr::new(10, 0, 0, 2);
        let mac = MacAddr::new([0x02, 0, 0, 0, 0, 2]);
        table.learn(peer, mac, 1_000);
        assert_eq!(table.resolve(peer, 2_000), ArpLookup::Resolved(mac));

        // After TTL expiry, transitions to Stale with a refresh probe instead of parking traffic.
        let t_stale = 1_000 + ARP_ENTRY_TTL_NS;
        assert_eq!(
            table.resolve(peer, t_stale),
            ArpLookup::Stale {
                mac,
                send_probe: true
            }
        );
        assert_eq!(
            table.resolve(peer, t_stale + 100),
            ArpLookup::Stale {
                mac,
                send_probe: false
            }
        );

        // Touch/reply restores Resolved freshness.
        assert!(table.touch(peer, mac, t_stale + 200).is_empty());
        assert_eq!(table.resolve(peer, t_stale + 300), ArpLookup::Resolved(mac));
    }

    #[test]
    fn arp_pinned_static_neighbor_is_not_overwritten_by_dynamic_learn() {
        let mut table = ArpTable::new(Ipv4Addr::new(10, 0, 0, 1), 24, Ipv4Addr::new(10, 0, 0, 254));
        let peer = Ipv4Addr::new(10, 0, 0, 2);
        let static_mac = MacAddr::new([0x02, 0, 0, 0, 0, 2]);
        let spoof_mac = MacAddr::new([0x02, 0xde, 0xad, 0xbe, 0xef, 0x01]);
        table.insert_static(peer, static_mac);
        assert!(table.learn(peer, spoof_mac, 5_000).is_empty());
        assert_eq!(table.lookup(peer, 6_000), Some(static_mac));
    }
}
