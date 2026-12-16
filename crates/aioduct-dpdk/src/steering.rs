//! Dedicated ports may deliver any flow to any queue, including queue zero
//! when RSS is unavailable. Only the owning worker may demultiplex its UDP
//! sockets, TCP listeners, and TCP connections.
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::hash::Hash;
use std::net::{Ipv4Addr, SocketAddrV4};

use aioduct_dpdk_net::wire::{
    ARP_OP_REPLY, ArpPacket, ETHERTYPE_ARP, ETHERTYPE_IPV4, EtherFrame, ICMP_CODE_FRAG_NEEDED,
    ICMP_TYPE_DEST_UNREACH, IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP, Ipv4Packet,
};
use aioduct_dpdk_net::{RxPacket, TcpTuple};
use parking_lot::{Mutex, RwLock};

use crate::error::AioductDpdkError;

const INBOX_CAPACITY: usize = 2048;
/// Bounded fallback table remembering recently released TCP 4-tuple owners so retransmitted
/// peer `FIN`s arriving on another queue during `TIME_WAIT` still reach the owning worker.
const RECENT_TCP_OWNER_CAPACITY: usize = 4096;

struct RecentTcpOwners {
    map: HashMap<(Ipv4Addr, TcpTuple), (u16, u64)>,
    order: VecDeque<((Ipv4Addr, TcpTuple), u64)>,
    next_gen: u64,
}

impl RecentTcpOwners {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            next_gen: 1,
        }
    }

    fn insert(&mut self, key: (Ipv4Addr, TcpTuple), queue: u16) {
        let entry_gen = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        self.map.insert(key, (queue, entry_gen));
        self.order.push_back((key, entry_gen));

        while self.map.len() > RECENT_TCP_OWNER_CAPACITY {
            let Some((oldest, oldest_gen)) = self.order.pop_front() else {
                break;
            };
            if self
                .map
                .get(&oldest)
                .is_some_and(|&(_, cur_gen)| cur_gen == oldest_gen)
            {
                self.map.remove(&oldest);
            }
        }

        if self.order.len() > RECENT_TCP_OWNER_CAPACITY.saturating_mul(2) {
            let map = &self.map;
            self.order
                .retain(|(k, g)| map.get(k).is_some_and(|&(_, cur_gen)| cur_gen == *g));
        }
    }

    fn remove(&mut self, key: &(Ipv4Addr, TcpTuple)) {
        self.map.remove(key);
    }

    fn get(&self, key: &(Ipv4Addr, TcpTuple)) -> Option<u16> {
        self.map.get(key).map(|&(queue, _)| queue)
    }
}

pub(super) struct Steering {
    udp_owners: RwLock<HashMap<SocketAddrV4, u16>>,
    tcp_listener_owners: RwLock<HashMap<SocketAddrV4, u16>>,
    tcp_conn_owners: RwLock<HashMap<(Ipv4Addr, TcpTuple), u16>>,
    recent_tcp_owners: RwLock<RecentTcpOwners>,
    inboxes: Vec<Mutex<VecDeque<RxPacket>>>,
}

impl Steering {
    pub(super) fn new(queues: u16) -> Self {
        Self {
            udp_owners: RwLock::new(HashMap::new()),
            tcp_listener_owners: RwLock::new(HashMap::new()),
            tcp_conn_owners: RwLock::new(HashMap::new()),
            recent_tcp_owners: RwLock::new(RecentTcpOwners::new()),
            inboxes: (0..queues).map(|_| Mutex::default()).collect(),
        }
    }

    fn bind_owner<K: Eq + Hash>(
        &self,
        table: &RwLock<HashMap<K, u16>>,
        key: K,
        queue: u16,
        label: impl fmt::Display,
    ) -> Result<(), AioductDpdkError> {
        let mut owners = table.write();
        if usize::from(queue) >= self.inboxes.len() || owners.contains_key(&key) {
            return Err(AioductDpdkError::InvalidConfig(format!(
                "cannot steer {label} to queue {queue}"
            )));
        }
        owners.insert(key, queue);
        Ok(())
    }

    fn release_owner<K: Eq + Hash>(table: &RwLock<HashMap<K, u16>>, key: &K, queue: u16) -> bool {
        let mut owners = table.write();
        if owners.get(key) == Some(&queue) {
            owners.remove(key);
            true
        } else {
            false
        }
    }

    fn forward_to_queue(&self, target: u16, packet: RxPacket) {
        let mut inbox = self.inboxes[usize::from(target)].lock();
        if inbox.len() < INBOX_CAPACITY {
            inbox.push_back(packet);
        }
    }

    pub(super) fn bind_udp(
        &self,
        queue: u16,
        ip: Ipv4Addr,
        port: u16,
    ) -> Result<(), AioductDpdkError> {
        let addr = SocketAddrV4::new(ip, port);
        self.bind_owner(&self.udp_owners, addr, queue, format_args!("UDP {addr}"))
    }

    pub(super) fn release_udp(&self, queue: u16, ip: Ipv4Addr, port: u16) {
        let addr = SocketAddrV4::new(ip, port);
        Self::release_owner(&self.udp_owners, &addr, queue);
    }

    pub(super) fn bind_tcp_listener(
        &self,
        queue: u16,
        ip: Ipv4Addr,
        port: u16,
    ) -> Result<(), AioductDpdkError> {
        let addr = SocketAddrV4::new(ip, port);
        self.bind_owner(
            &self.tcp_listener_owners,
            addr,
            queue,
            format_args!("TCP listener {addr}"),
        )
    }

    pub(super) fn release_tcp_listener(&self, queue: u16, ip: Ipv4Addr, port: u16) {
        let addr = SocketAddrV4::new(ip, port);
        Self::release_owner(&self.tcp_listener_owners, &addr, queue);
    }

    pub(super) fn bind_tcp_conn(
        &self,
        queue: u16,
        ip: Ipv4Addr,
        tuple: TcpTuple,
    ) -> Result<(), AioductDpdkError> {
        let key = (ip, tuple);
        self.bind_owner(
            &self.tcp_conn_owners,
            key,
            queue,
            format_args!("TCP {ip}:{} <-> {}", tuple.local_port, tuple.remote),
        )?;
        self.recent_tcp_owners.write().remove(&key);
        Ok(())
    }

    pub(super) fn release_tcp_conn(&self, queue: u16, ip: Ipv4Addr, tuple: TcpTuple) {
        let key = (ip, tuple);
        if Self::release_owner(&self.tcp_conn_owners, &key, queue) {
            self.recent_tcp_owners.write().insert(key, queue);
        }
    }

    pub(super) fn drain(&self, queue: u16, out: &mut Vec<RxPacket>, max: usize) -> usize {
        let mut inbox = self.inboxes[usize::from(queue)].lock();
        let n = inbox.len().min(max);
        out.extend(inbox.drain(..n));
        n
    }

    fn fan_out_control(&self, queue: u16, packet: &RxPacket) {
        for (idx, inbox) in self.inboxes.iter().enumerate() {
            if idx != usize::from(queue) {
                let mut inbox = inbox.lock();
                if inbox.len() < INBOX_CAPACITY {
                    inbox.push_back(packet.clone());
                }
            }
        }
    }

    // Forward at most once. A full inbox drops the frame like a full RX ring.
    pub(super) fn receive(&self, queue: u16, packet: RxPacket, out: &mut Vec<RxPacket>) {
        if let Ok(eth) = EtherFrame::parse(&packet.data) {
            if eth.ethertype == ETHERTYPE_IPV4
                && let Ok(ip) = Ipv4Packet::parse(eth.payload, packet.meta)
            {
                match ip.proto {
                    IP_PROTO_UDP if ip.payload.len() >= 8 => {
                        let port = u16::from_be_bytes([ip.payload[2], ip.payload[3]]);
                        let target = self
                            .udp_owners
                            .read()
                            .get(&SocketAddrV4::new(ip.dst, port))
                            .copied();
                        if let Some(target) = target
                            && target != queue
                        {
                            self.forward_to_queue(target, packet);
                            return;
                        }
                    }
                    IP_PROTO_TCP if ip.payload.len() >= 20 => {
                        let src_port = u16::from_be_bytes([ip.payload[0], ip.payload[1]]);
                        let dst_port = u16::from_be_bytes([ip.payload[2], ip.payload[3]]);
                        let tuple = TcpTuple {
                            local_port: dst_port,
                            remote: SocketAddrV4::new(ip.src, src_port),
                        };
                        let key = (ip.dst, tuple);
                        let target = self
                            .tcp_conn_owners
                            .read()
                            .get(&key)
                            .copied()
                            .or_else(|| {
                                self.tcp_listener_owners
                                    .read()
                                    .get(&SocketAddrV4::new(ip.dst, dst_port))
                                    .copied()
                            })
                            .or_else(|| self.recent_tcp_owners.read().get(&key));
                        if let Some(target) = target
                            && target != queue
                        {
                            self.forward_to_queue(target, packet);
                            return;
                        }
                    }
                    IP_PROTO_ICMP
                        if ip.payload.len() >= 8
                            && ip.payload[0] == ICMP_TYPE_DEST_UNREACH
                            && ip.payload[1] == ICMP_CODE_FRAG_NEEDED =>
                    {
                        // Deliver router PMTU feedback to all queues so the owning worker sees it.
                        self.fan_out_control(queue, &packet);
                    }
                    _ => {}
                }
            } else if eth.ethertype == ETHERTYPE_ARP
                && let Ok(arp) = ArpPacket::parse(eth.payload)
                && arp.opcode == ARP_OP_REPLY
            {
                // Each worker resolves its own next hops. The NIC need not
                // receive the reply on the queue that sent the ARP request.
                self.fan_out_control(queue, &packet);
            }
        }
        out.push(packet);
    }
}

#[cfg(test)]
mod tests {
    use aioduct_dpdk_net::wire::{
        TCP_ACK, TCP_SYN, TcpFrameParams, TcpOptions, UdpFrameParams, build_arp_frame,
        build_tcp_frame, build_udp_frame,
    };
    use aioduct_dpdk_net::{MacAddr, OffloadCaps};

    use super::*;

    #[test]
    fn arp_replies_reach_workers_even_when_only_queue_zero_receives_them() {
        let steering = Steering::new(3);
        let arp = ArpPacket {
            opcode: ARP_OP_REPLY,
            sender_mac: MacAddr([2, 0, 0, 0, 0, 1]),
            sender_ip: Ipv4Addr::new(10, 0, 0, 1),
            target_mac: MacAddr([2, 0, 0, 0, 0, 2]),
            target_ip: Ipv4Addr::new(10, 0, 0, 2),
        };
        let tx = build_arp_frame(Vec::new(), arp.target_mac, arp.sender_mac, None, arp);
        let mut out = Vec::new();
        steering.receive(
            0,
            RxPacket {
                data: tx.data,
                meta: Default::default(),
            },
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(steering.drain(0, &mut out, 1), 0);
        for queue in 1..3 {
            assert_eq!(steering.drain(queue, &mut out, 1), 1);
            assert_eq!(out[usize::from(queue)].data, out[0].data);
        }
    }

    #[test]
    fn replies_follow_the_bind_even_if_every_packet_arrives_on_queue_zero() {
        let steering = Steering::new(3);
        let ip = Ipv4Addr::new(10, 1, 1, 1);
        let mut out = Vec::new();
        for q in 0..3 {
            let port = 44000 + q;
            steering.bind_udp(q, ip, port).unwrap();
            assert!(steering.bind_udp((q + 1) % 3, ip, port).is_err());
            let tx = build_udp_frame(
                Vec::new(),
                UdpFrameParams {
                    dst_mac: MacAddr::ZERO,
                    src_mac: MacAddr::ZERO,
                    vlan_id: Some(7),
                    src_ip: Ipv4Addr::LOCALHOST,
                    dst_ip: ip,
                    src_port: 443,
                    dst_port: port,
                    ip_id: q,
                    ecn: None,
                    dont_fragment: true,
                },
                &[q as u8],
                OffloadCaps::default(),
            );
            steering.receive(
                0,
                RxPacket {
                    data: tx.data,
                    meta: Default::default(),
                },
                &mut out,
            );
        }
        assert_eq!(out.len(), 1);
        for q in 1..3 {
            assert_eq!(steering.drain(q, &mut out, 1), 1);
            let packet = &out[usize::from(q)];
            let eth = EtherFrame::parse(&packet.data).unwrap();
            let ip_packet = Ipv4Packet::parse(eth.payload, packet.meta).unwrap();
            assert_eq!(ip_packet.payload[8], q as u8);
            steering.release_udp(q, ip, 44000 + q);
            steering.bind_udp(0, ip, 44000 + q).unwrap();
        }
    }

    #[test]
    fn tcp_listener_and_four_tuple_frames_steer_to_owning_queue() {
        let steering = Steering::new(3);
        let local_ip = Ipv4Addr::new(10, 2, 0, 1);
        let remote_ip = Ipv4Addr::new(10, 2, 0, 2);
        steering.bind_tcp_listener(2, local_ip, 8080).unwrap();
        let conn = TcpTuple {
            local_port: 45001,
            remote: SocketAddrV4::new(remote_ip, 8080),
        };
        steering.bind_tcp_conn(1, local_ip, conn).unwrap();

        let syn = build_tcp_frame(
            Vec::new(),
            TcpFrameParams {
                dst_mac: MacAddr::ZERO,
                src_mac: MacAddr::ZERO,
                vlan_id: None,
                src_ip: remote_ip,
                dst_ip: local_ip,
                src_port: 50000,
                dst_port: 8080,
                ip_id: 1,
                ecn: None,
                dont_fragment: true,
                seq: 100,
                ack: 0,
                flags: TCP_SYN,
                window: 65535,
                options: TcpOptions::default(),
                tso_segsz: 0,
            },
            &[],
            OffloadCaps::default(),
        );
        let data = build_tcp_frame(
            Vec::new(),
            TcpFrameParams {
                dst_mac: MacAddr::ZERO,
                src_mac: MacAddr::ZERO,
                vlan_id: None,
                src_ip: remote_ip,
                dst_ip: local_ip,
                src_port: 8080,
                dst_port: 45001,
                ip_id: 2,
                ecn: None,
                dont_fragment: true,
                seq: 200,
                ack: 300,
                flags: TCP_ACK,
                window: 65535,
                options: TcpOptions::default(),
                tso_segsz: 0,
            },
            b"hi",
            OffloadCaps::default(),
        );

        let mut q0 = Vec::new();
        steering.receive(
            0,
            RxPacket {
                data: syn.data,
                meta: Default::default(),
            },
            &mut q0,
        );
        steering.receive(
            0,
            RxPacket {
                data: data.data,
                meta: Default::default(),
            },
            &mut q0,
        );
        assert!(q0.is_empty());

        let mut q1 = Vec::new();
        let mut q2 = Vec::new();
        assert_eq!(steering.drain(1, &mut q1, 4), 1);
        assert_eq!(steering.drain(2, &mut q2, 4), 1);

        steering.release_tcp_conn(1, local_ip, conn);
        steering.release_tcp_listener(2, local_ip, 8080);

        // Retransmitted FINs for a recently released connection entering TIME_WAIT must still
        // steer to the prior owning queue instead of triggering a wrong-queue RST.
        let late_fin = build_tcp_frame(
            Vec::new(),
            TcpFrameParams {
                dst_mac: MacAddr::ZERO,
                src_mac: MacAddr::ZERO,
                vlan_id: None,
                src_ip: remote_ip,
                dst_ip: local_ip,
                src_port: 8080,
                dst_port: 45001,
                ip_id: 3,
                ecn: None,
                dont_fragment: true,
                seq: 202,
                ack: 300,
                flags: TCP_ACK,
                window: 65535,
                options: TcpOptions::default(),
                tso_segsz: 0,
            },
            &[],
            OffloadCaps::default(),
        );
        q0.clear();
        q1.clear();
        steering.receive(
            0,
            RxPacket {
                data: late_fin.data,
                meta: Default::default(),
            },
            &mut q0,
        );
        assert!(q0.is_empty());
        assert_eq!(steering.drain(1, &mut q1, 4), 1);
    }

    #[test]
    fn recent_tcp_owners_stays_bounded_and_never_evicts_reused_live_entry() {
        let mut recent = RecentTcpOwners::new();
        let ip = Ipv4Addr::new(10, 2, 0, 1);
        let hot = (
            ip,
            TcpTuple {
                local_port: 40000,
                remote: SocketAddrV4::new(Ipv4Addr::new(10, 2, 0, 2), 8080),
            },
        );
        // Repeatedly bind/release the same 4-tuple well past capacity: queue must stay bounded.
        for _ in 0..(RECENT_TCP_OWNER_CAPACITY * 3) {
            recent.remove(&hot);
            recent.insert(hot, 1);
        }
        assert!(recent.order.len() <= RECENT_TCP_OWNER_CAPACITY * 2);
        assert_eq!(recent.get(&hot), Some(1));

        // Fill capacity with distinct tuples, refresh `hot`, then insert one more: `hot` survives.
        for i in 0..RECENT_TCP_OWNER_CAPACITY {
            let key = (
                ip,
                TcpTuple {
                    local_port: 10000 + i as u16,
                    remote: SocketAddrV4::new(Ipv4Addr::new(10, 2, 0, 3), 8080),
                },
            );
            recent.insert(key, 2);
        }
        recent.remove(&hot);
        recent.insert(hot, 3);
        assert_eq!(recent.get(&hot), Some(3));
        assert!(recent.map.len() <= RECENT_TCP_OWNER_CAPACITY);
    }
}
