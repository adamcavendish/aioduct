//! Dedicated ports may deliver any flow to any queue, including queue zero
//! when RSS is unavailable. Only the binding worker may demultiplex its UDP.
use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddrV4};

use aioduct_dpdk_net::RxPacket;
use aioduct_dpdk_net::wire::{
    ARP_OP_REPLY, ArpPacket, ETHERTYPE_ARP, ETHERTYPE_IPV4, EtherFrame, IP_PROTO_UDP, Ipv4Packet,
};
use parking_lot::{Mutex, RwLock};

use crate::error::DpdkError;

const INBOX_CAPACITY: usize = 2048;

pub(super) struct Steering {
    owners: RwLock<HashMap<SocketAddrV4, u16>>,
    inboxes: Vec<Mutex<VecDeque<RxPacket>>>,
}

impl Steering {
    pub(super) fn new(queues: u16) -> Self {
        Self {
            owners: RwLock::new(HashMap::new()),
            inboxes: (0..queues).map(|_| Mutex::default()).collect(),
        }
    }

    pub(super) fn bind(&self, queue: u16, ip: Ipv4Addr, port: u16) -> Result<(), DpdkError> {
        let addr = SocketAddrV4::new(ip, port);
        let mut owners = self.owners.write();
        if usize::from(queue) >= self.inboxes.len() || owners.contains_key(&addr) {
            return Err(DpdkError::InvalidConfig(format!(
                "cannot steer {addr} to queue {queue}"
            )));
        }
        owners.insert(addr, queue);
        Ok(())
    }

    pub(super) fn release(&self, queue: u16, ip: Ipv4Addr, port: u16) {
        let addr = SocketAddrV4::new(ip, port);
        let mut owners = self.owners.write();
        if owners.get(&addr) == Some(&queue) {
            owners.remove(&addr);
        }
    }

    pub(super) fn drain(&self, queue: u16, out: &mut Vec<RxPacket>, max: usize) -> usize {
        let mut inbox = self.inboxes[usize::from(queue)].lock();
        let n = inbox.len().min(max);
        out.extend(inbox.drain(..n));
        n
    }

    // Forward at most once. A full inbox drops the frame like a full RX ring.
    pub(super) fn receive(&self, queue: u16, packet: RxPacket, out: &mut Vec<RxPacket>) {
        if let Ok(eth) = EtherFrame::parse(&packet.data) {
            if eth.ethertype == ETHERTYPE_IPV4
                && let Ok(ip) = Ipv4Packet::parse(eth.payload, packet.meta)
                && ip.proto == IP_PROTO_UDP
                && ip.payload.len() >= 8
            {
                let port = u16::from_be_bytes([ip.payload[2], ip.payload[3]]);
                let owners = self.owners.read();
                if let Some(&target) = owners.get(&SocketAddrV4::new(ip.dst, port))
                    && target != queue
                {
                    let mut inbox = self.inboxes[usize::from(target)].lock();
                    if inbox.len() < INBOX_CAPACITY {
                        inbox.push_back(packet);
                    }
                    return;
                }
            } else if eth.ethertype == ETHERTYPE_ARP
                && let Ok(arp) = ArpPacket::parse(eth.payload)
                && arp.opcode == ARP_OP_REPLY
            {
                // Each worker resolves its own next hops. The NIC need not
                // receive the reply on the queue that sent the ARP request.
                for (idx, inbox) in self.inboxes.iter().enumerate() {
                    if idx != usize::from(queue) {
                        let mut inbox = inbox.lock();
                        if inbox.len() < INBOX_CAPACITY {
                            inbox.push_back(packet.clone());
                        }
                    }
                }
            }
        }
        out.push(packet);
    }
}

#[cfg(test)]
mod tests {
    use aioduct_dpdk_net::wire::{UdpFrameParams, build_arp_frame, build_udp_frame};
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
            steering.bind(q, ip, port).unwrap();
            assert!(steering.bind((q + 1) % 3, ip, port).is_err());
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
            steering.release(q, ip, 44000 + q);
            steering.bind(0, ip, 44000 + q).unwrap();
        }
    }
}
