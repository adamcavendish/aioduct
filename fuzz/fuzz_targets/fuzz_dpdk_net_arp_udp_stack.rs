#![no_main]

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use aioduct_dpdk_net::arp::{
    ARP_ENTRY_TTL_NS, ARP_MAX_RETRIES, ARP_RETRY_INTERVAL_NS, ArpLookup, ArpTable, MAX_ARP_ENTRIES,
    MAX_PENDING_PER_NEIGHBOR, PendingUdp,
};
use aioduct_dpdk_net::checksum::ipv4_header_checksum;
use aioduct_dpdk_net::wire::{
    ARP_OP_REPLY, ARP_OP_REQUEST, ArpPacket, ETHERTYPE_ARP, ETHERTYPE_IPV4, EcnCodepoint,
    EtherFrame, ICMP_CODE_FRAG_NEEDED, ICMP_HDR_LEN, ICMP_TYPE_DEST_UNREACH, ICMP_TYPE_ECHO_REPLY,
    ICMP_TYPE_ECHO_REQUEST, IP_PROTO_ICMP, IP_PROTO_UDP, IPV4_MIN_HDR_LEN, Ipv4Packet, UDP_HDR_LEN,
    UdpDatagram, UdpFrameParams, build_arp_frame, build_udp_frame,
};
use aioduct_dpdk_net::{
    AioductDpdkNetError, BoundedRing, DpdkUdpSocket, MacAddr, NetConfig, NetStack, OffloadCaps,
    PacketDevice, RxFrameMeta, RxPacket, TxPacket, UdpPortEvent, UdpPortTable, UdpPortTableConfig,
    UdpRxDatagram,
};
use aioduct::{H3UdpSocket, UdpRecvMeta as RecvMeta, UdpTransmit as Transmit};
use arbitrary::Unstructured;
use atomic_waker::AtomicWaker;
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 8192;
const MAX_OPS: usize = 64;
const MAX_MOCK_QUEUE: usize = 512;
const MIN_QUIC_MTU: u16 = 1200 + (IPV4_MIN_HDR_LEN + UDP_HDR_LEN) as u16;
const QUOTE_PREFIX: usize = 26;

const LOCAL_MAC: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x01, 0x01]);
const PEER_MAC: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x01, 0x02]);
const GW_MAC: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x01, 0xfe]);
const LOCAL_IP: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 1);
const PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 2);
const REMOTE_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
const GW_IP: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 254);

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    let payload = if let Some((scenario, tail)) = split_scenario_prefix(data) {
        run_named_scenario(scenario, tail);
        tail
    } else {
        data
    };

    fuzz_track_a_arp_table(payload, false);
    fuzz_track_b_ring_and_udp(payload);
    fuzz_track_c_net_stack(payload);
});

fn split_scenario_prefix(data: &[u8]) -> Option<(&str, &[u8])> {
    if !data.starts_with(b"@") {
        return None;
    }
    let end = data.iter().position(|&b| b == b'\n').unwrap_or(data.len());
    let tag = std::str::from_utf8(&data[1..end]).ok()?.trim();
    let tail = if end < data.len() {
        &data[end + 1..]
    } else {
        &[]
    };
    Some((tag, tail))
}

fn run_named_scenario(tag: &str, tail: &[u8]) {
    match tag {
        "arp-caps" => {
            fuzz_track_a_arp_table(tail, true);
        }
        "ring-payload" => {
            scenario_ring_and_payload(tail);
        }
        "udp-lifecycle" => {
            scenario_udp_lifecycle_gso_gro(tail);
        }
        "stack-arp-udp" => {
            scenario_stack_arp_udp_pending_flush(tail);
        }
        "stack-icmp-pmtu" => {
            scenario_stack_icmp_echo_and_pmtu(tail);
        }
        "stack-malformed" => {
            scenario_stack_malformed_vlan_isolated(tail);
        }
        _ => {}
    }
}

struct CountingWaker(AtomicUsize);

impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn counting_waker() -> (Arc<CountingWaker>, Waker) {
    let counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&counter));
    (counter, waker)
}

fn pick_ecn(byte: u8) -> Option<EcnCodepoint> {
    match byte & 0x03 {
        1 => Some(EcnCodepoint::Ect1),
        2 => Some(EcnCodepoint::Ect0),
        3 => Some(EcnCodepoint::Ce),
        _ => None,
    }
}

fn arb_ipv4(u: &mut Unstructured<'_>) -> Ipv4Addr {
    let mut octets = [10, 99, 0, 2];
    if u.fill_buffer(&mut octets).is_err() {
        return PEER_IP;
    }
    Ipv4Addr::from(octets)
}

fn arb_unicast_mac(u: &mut Unstructured<'_>, fallback: MacAddr) -> MacAddr {
    let mut b = *fallback.as_bytes();
    if u.fill_buffer(&mut b).is_err() {
        return fallback;
    }
    b[0] = (b[0] & 0xfe) | 0x02;
    let mac = MacAddr::new(b);
    if mac == MacAddr::ZERO || mac.is_broadcast() {
        fallback
    } else {
        mac
    }
}

fn subnet_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

fn expected_next_hop(
    local_ip: Ipv4Addr,
    prefix_len: u8,
    gateway: Ipv4Addr,
    dst: Ipv4Addr,
) -> Ipv4Addr {
    let mask = subnet_mask(prefix_len);
    if (u32::from(local_ip) & mask) == (u32::from(dst) & mask) {
        dst
    } else {
        gateway
    }
}

// ---------------------------------------------------------------------------
// Track A: ArpTable state machine
// ---------------------------------------------------------------------------

fn fuzz_track_a_arp_table(data: &[u8], force_caps: bool) {
    let mut u = Unstructured::new(data);
    let local_ip = arb_ipv4(&mut u);
    let prefix_len = u.int_in_range(0u8..=32).unwrap_or(24);
    let gateway = arb_ipv4(&mut u);

    let mut table = ArpTable::new(local_ip, prefix_len, gateway);
    let mut pinned: HashMap<Ipv4Addr, MacAddr> = HashMap::new();
    let mut known_ips: HashSet<Ipv4Addr> = HashSet::new();
    let mut now_ns: u64 = 1_000;

    // Verify subnet/next-hop routing accuracy on sampled addresses.
    for sample in [
        local_ip,
        gateway,
        Ipv4Addr::new(0, 0, 0, 0),
        Ipv4Addr::new(255, 255, 255, 255),
        arb_ipv4(&mut u),
        arb_ipv4(&mut u),
    ] {
        let mask = subnet_mask(prefix_len);
        let in_subnet = (u32::from(local_ip) & mask) == (u32::from(sample) & mask);
        assert_eq!(table.is_local_subnet(sample), in_subnet);
        assert_eq!(
            table.next_hop(sample),
            expected_next_hop(local_ip, prefix_len, gateway, sample)
        );
    }

    // Exercise cap, pending queue, retry throttling, and drop invariants.
    if force_caps || (data.first().copied().unwrap_or(0) & 0x07 == 0) {
        verify_arp_caps_retries_and_pinning(local_ip, prefix_len, gateway);
    }

    let ops = u.int_in_range(1usize..=MAX_OPS).unwrap_or(16);
    for _ in 0..ops {
        let Ok(op) = u.int_in_range(0u8..=8) else {
            break;
        };
        let ip = Ipv4Addr::new(
            10,
            99,
            u.int_in_range(0u8..=1).unwrap_or(0),
            u.int_in_range(1u8..=16).unwrap_or(2),
        );
        match op {
            0 => {
                // Lookup / lookup_pinned invariants.
                let mac = table.lookup(ip, now_ns);
                if let Some(&pin_mac) = pinned.get(&ip) {
                    assert_eq!(mac, Some(pin_mac));
                    assert_eq!(table.lookup_pinned(ip), Some(pin_mac));
                } else {
                    assert_eq!(table.lookup_pinned(ip), None);
                }
            }
            1 => {
                // Resolve next hop.
                let next_hop = table.next_hop(ip);
                let res = table.resolve(next_hop, now_ns);
                known_ips.insert(next_hop);
                if let Some(&pin_mac) = pinned.get(&next_hop) {
                    assert_eq!(res, ArpLookup::Resolved(pin_mac));
                }
            }
            2 => {
                // Insert pinned static entry (keep count small so dynamic cap tests stay bounded).
                if pinned.len() < 4 || pinned.contains_key(&ip) {
                    let mac = arb_unicast_mac(&mut u, GW_MAC);
                    table.insert_static(ip, mac);
                    pinned.insert(ip, mac);
                    known_ips.insert(ip);
                    assert_eq!(table.lookup_pinned(ip), Some(mac));
                    assert_eq!(
                        table.lookup(ip, now_ns.saturating_add(ARP_ENTRY_TTL_NS * 4)),
                        Some(mac)
                    );
                }
            }
            3 => {
                // Learn dynamic mapping (including invalid zero/broadcast MACs).
                let mac = match u.int_in_range(0u8..=5).unwrap_or(0) {
                    0 => MacAddr::ZERO,
                    1 => MacAddr::BROADCAST,
                    _ => arb_unicast_mac(&mut u, PEER_MAC),
                };
                let flushed = table.learn(ip, mac, now_ns);
                assert!(flushed.len() <= MAX_PENDING_PER_NEIGHBOR);
                if mac == MacAddr::ZERO || mac.is_broadcast() {
                    assert!(flushed.is_empty());
                } else if let Some(&pin_mac) = pinned.get(&ip) {
                    assert!(flushed.is_empty());
                    assert_eq!(table.lookup(ip, now_ns), Some(pin_mac));
                } else {
                    known_ips.insert(ip);
                    assert_eq!(table.lookup(ip, now_ns), Some(mac));
                }
            }
            4 => {
                // Touch dynamic mapping.
                let mac = arb_unicast_mac(&mut u, PEER_MAC);
                let flushed = table.touch(ip, mac, now_ns);
                assert!(flushed.len() <= MAX_PENDING_PER_NEIGHBOR);
                if let Some(&pin_mac) = pinned.get(&ip) {
                    assert!(flushed.is_empty());
                    assert_eq!(table.lookup(ip, now_ns), Some(pin_mac));
                } else {
                    known_ips.insert(ip);
                }
            }
            5 => {
                // Queue pending UDP packet on `ip`.
                let ecn = pick_ecn(u.arbitrary().unwrap_or(0));
                table.enqueue_pending(
                    ip,
                    PendingUdp {
                        dst_ip: ip,
                        src_port: 40_000,
                        dst_port: 443,
                        ecn,
                        payload: vec![u.arbitrary().unwrap_or(0xaa); 4],
                    },
                );
            }
            6 => {
                // Advance time (including TTL expiry and retry intervals).
                let delta = match u.int_in_range(0u8..=4).unwrap_or(0) {
                    0 => ARP_RETRY_INTERVAL_NS / 2,
                    1 => ARP_RETRY_INTERVAL_NS,
                    2 => ARP_ENTRY_TTL_NS,
                    3 => ARP_ENTRY_TTL_NS.saturating_mul(2),
                    _ => u
                        .int_in_range(0u64..=ARP_RETRY_INTERVAL_NS * 2)
                        .unwrap_or(1000),
                };
                now_ns = now_ns.saturating_add(delta);
            }
            7 => {
                // Poll retry/expiry timers.
                let resend = table.poll_timers(now_ns);
                for r_ip in resend {
                    assert!(!pinned.contains_key(&r_ip));
                    assert!(table.has_entry(r_ip));
                }
            }
            _ => {
                // Route check on arbitrary IP.
                let dst = arb_ipv4(&mut u);
                assert_eq!(
                    table.next_hop(dst),
                    expected_next_hop(local_ip, prefix_len, gateway, dst)
                );
            }
        }

        // Verify pinned entries always survive and total live count stays bounded.
        for (&pin_ip, &pin_mac) in &pinned {
            assert_eq!(table.lookup(pin_ip, now_ns), Some(pin_mac));
            assert_eq!(table.lookup_pinned(pin_ip), Some(pin_mac));
        }
        let live_count = known_ips.iter().filter(|&&k| table.has_entry(k)).count();
        assert!(live_count <= MAX_ARP_ENTRIES);
    }
}

fn verify_arp_caps_retries_and_pinning(local_ip: Ipv4Addr, prefix_len: u8, gateway: Ipv4Addr) {
    let mut table = ArpTable::new(local_ip, prefix_len, gateway);

    // 1. Pinned entries survive TTL expiry and MAX_ARP_ENTRIES dynamic eviction.
    let pin_ip = Ipv4Addr::new(10, 200, 0, 1);
    let pin_mac = MacAddr::new([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01]);
    table.insert_static(pin_ip, pin_mac);

    let total_dynamic = MAX_ARP_ENTRIES + 32;
    let mut inserted_dynamic = Vec::with_capacity(total_dynamic);
    for i in 0..total_dynamic {
        let ip = Ipv4Addr::new(10, 201, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8);
        let mac = MacAddr::new([
            0x02,
            0x10,
            0x00,
            0x00,
            ((i >> 8) & 0xff) as u8,
            (i & 0xff) as u8,
        ]);
        table.learn(ip, mac, 1_000);
        inserted_dynamic.push(ip);
    }
    let live = usize::from(table.has_entry(pin_ip))
        + inserted_dynamic
            .iter()
            .filter(|&&ip| table.has_entry(ip))
            .count();
    assert!(
        live <= MAX_ARP_ENTRIES,
        "ARP table exceeded MAX_ARP_ENTRIES: {live} > {MAX_ARP_ENTRIES}"
    );
    assert_eq!(table.lookup_pinned(pin_ip), Some(pin_mac));
    assert_eq!(
        table.lookup(pin_ip, 1_000 + ARP_ENTRY_TTL_NS * 10),
        Some(pin_mac)
    );
    assert!(table.learn(pin_ip, PEER_MAC, 2_000).is_empty());
    assert_eq!(table.lookup_pinned(pin_ip), Some(pin_mac));

    // 2. MAX_PENDING_PER_NEIGHBOR caps queued datagrams (dropping oldest) and flushes FIFO.
    let mut pending_table = ArpTable::new(local_ip, prefix_len, gateway);
    let peer = Ipv4Addr::new(10, 202, 0, 2);
    assert_eq!(
        pending_table.resolve(peer, 100),
        ArpLookup::Pending { send_request: true }
    );
    let total_queued = MAX_PENDING_PER_NEIGHBOR + 16;
    for seq in 0..total_queued {
        pending_table.enqueue_pending(
            peer,
            PendingUdp {
                dst_ip: peer,
                src_port: 40_000,
                dst_port: 443,
                ecn: Some(EcnCodepoint::Ect0),
                payload: (seq as u32).to_be_bytes().to_vec(),
            },
        );
    }
    let flushed = pending_table.learn(peer, PEER_MAC, 200);
    assert_eq!(flushed.len(), MAX_PENDING_PER_NEIGHBOR);
    for (idx, dgram) in flushed.iter().enumerate() {
        let expected_seq = (total_queued - MAX_PENDING_PER_NEIGHBOR + idx) as u32;
        assert_eq!(dgram.payload.as_slice(), &expected_seq.to_be_bytes());
    }

    // 3. Retry throttling by ARP_RETRY_INTERVAL_NS and drop after ARP_MAX_RETRIES.
    let retry_ip = Ipv4Addr::new(10, 202, 0, 3);
    let mut t = 5_000u64;
    assert_eq!(
        pending_table.resolve(retry_ip, t),
        ArpLookup::Pending { send_request: true }
    );
    assert_eq!(
        pending_table.resolve(retry_ip, t + ARP_RETRY_INTERVAL_NS - 1),
        ArpLookup::Pending {
            send_request: false
        }
    );
    assert!(
        pending_table
            .poll_timers(t + ARP_RETRY_INTERVAL_NS - 1)
            .is_empty()
    );

    // Initial resolve sent attempt #1; poll_timers emits attempts #2..=ARP_MAX_RETRIES.
    for _ in 1..ARP_MAX_RETRIES {
        t += ARP_RETRY_INTERVAL_NS;
        let resend = pending_table.poll_timers(t);
        assert_eq!(resend, vec![retry_ip]);
        assert_eq!(
            pending_table.resolve(retry_ip, t + ARP_RETRY_INTERVAL_NS - 1),
            ArpLookup::Pending {
                send_request: false
            }
        );
    }
    // After ARP_MAX_RETRIES, resolve stops requesting and the next timer sweep drops the entry.
    t += ARP_RETRY_INTERVAL_NS;
    assert_eq!(
        pending_table.resolve(retry_ip, t),
        ArpLookup::Pending {
            send_request: false
        }
    );
    assert!(pending_table.poll_timers(t).is_empty());
    assert!(!pending_table.has_entry(retry_ip));

    // 4. Stale transition after TTL expiry, probe throttling, and transition back to Incomplete.
    let stale_ip = Ipv4Addr::new(10, 202, 0, 4);
    pending_table.learn(stale_ip, PEER_MAC, 1_000);
    let mut st = 1_000 + ARP_ENTRY_TTL_NS;
    assert_eq!(
        pending_table.resolve(stale_ip, st),
        ArpLookup::Stale {
            mac: PEER_MAC,
            send_probe: true,
        }
    );
    assert_eq!(
        pending_table.resolve(stale_ip, st + ARP_RETRY_INTERVAL_NS - 1),
        ArpLookup::Stale {
            mac: PEER_MAC,
            send_probe: false,
        }
    );
    for _ in 1..ARP_MAX_RETRIES {
        st += ARP_RETRY_INTERVAL_NS;
        assert_eq!(
            pending_table.resolve(stale_ip, st),
            ArpLookup::Stale {
                mac: PEER_MAC,
                send_probe: true,
            }
        );
    }
    st += ARP_RETRY_INTERVAL_NS;
    assert_eq!(
        pending_table.resolve(stale_ip, st),
        ArpLookup::Pending { send_request: true }
    );
}

// ---------------------------------------------------------------------------
// Track B: BoundedRing + UdpRxDatagram + UdpPortTable + DpdkUdpSocket
// ---------------------------------------------------------------------------

fn fuzz_track_b_ring_and_udp(data: &[u8]) {
    let mut u = Unstructured::new(data);

    // B1: BoundedRing<u32> checked against VecDeque reference model.
    let raw_cap = u.int_in_range(0usize..=16).unwrap_or(4);
    let cap = raw_cap.max(1);
    let ring = BoundedRing::<u32>::new(raw_cap);
    let mut model = VecDeque::<u32>::new();
    let (read_wakes, read_waker) = counting_waker();
    let (write_wakes, write_waker) = counting_waker();
    let mut next_val = 1u32;

    let steps = u.int_in_range(1usize..=MAX_OPS).unwrap_or(16);
    for _ in 0..steps {
        let Ok(op) = u.int_in_range(0u8..=10) else {
            break;
        };
        match op {
            0 => {
                let v = next_val;
                next_val = next_val.wrapping_add(1);
                match ring.try_push(v) {
                    Ok(()) => {
                        assert!(model.len() < cap);
                        model.push_back(v);
                    }
                    Err(ret) => {
                        assert_eq!(ret, v);
                        assert_eq!(model.len(), cap);
                    }
                }
            }
            1 => {
                let n = u.int_in_range(0usize..=6).unwrap_or(2);
                let items: Vec<u32> = (0..n)
                    .map(|_| {
                        let v = next_val;
                        next_val = next_val.wrapping_add(1);
                        v
                    })
                    .collect();
                let pushed = ring.try_push_batch(n, items.iter().copied());
                if cap.saturating_sub(model.len()) >= n {
                    assert!(pushed);
                    model.extend(items);
                } else {
                    assert!(!pushed);
                }
            }
            2 => {
                let n = u.int_in_range(0usize..=6).unwrap_or(2);
                let mut slots: Vec<Option<u32>> = (0..n)
                    .map(|_| {
                        let v = next_val;
                        next_val = next_val.wrapping_add(1);
                        Some(v)
                    })
                    .collect();
                let pushed = ring.try_push_slice(&mut slots);
                if cap.saturating_sub(model.len()) >= n {
                    assert!(pushed);
                    for s in slots {
                        assert!(s.is_none());
                    }
                    for v in (next_val.wrapping_sub(n as u32))..next_val {
                        model.push_back(v);
                    }
                } else {
                    assert!(!pushed);
                    assert!(slots.iter().all(Option::is_some));
                }
            }
            3 => {
                let n = u.int_in_range(0usize..=6).unwrap_or(2);
                let mut items: Vec<u32> = (0..n)
                    .map(|_| {
                        let v = next_val;
                        next_val = next_val.wrapping_add(1);
                        v
                    })
                    .collect();
                let avail = cap.saturating_sub(model.len());
                let expect_pushed = avail.min(n);
                let expect_dropped = n - expect_pushed;
                let expected: Vec<u32> = items[..expect_pushed].to_vec();
                let (p, d) = ring.push_batch_partial(&mut items);
                assert_eq!((p, d), (expect_pushed, expect_dropped));
                assert!(items.is_empty());
                model.extend(expected);
            }
            4 => {
                let n = u.int_in_range(0usize..=6).unwrap_or(2);
                let mut items: Vec<u32> = (0..n)
                    .map(|_| {
                        let v = next_val;
                        next_val = next_val.wrapping_add(1);
                        v
                    })
                    .collect();
                let take = cap.saturating_sub(model.len()).min(n);
                model.extend(&items[..take]);
                ring.push_recycle_batch(&mut items);
                assert!(items.is_empty());
            }
            5 => {
                let n = u.int_in_range(0usize..=6).unwrap_or(2);
                let mut slots: Vec<Option<u32>> = (0..n)
                    .map(|_| {
                        let v = next_val;
                        next_val = next_val.wrapping_add(1);
                        Some(v)
                    })
                    .collect();
                let mut avail = cap.saturating_sub(model.len());
                for s in &slots {
                    if let Some(v) = *s
                        && avail > 0
                    {
                        model.push_back(v);
                        avail -= 1;
                    }
                }
                ring.push_recycle_slice(&mut slots);
                assert!(slots.iter().all(Option::is_none));
            }
            6 => {
                let max = u.int_in_range(0usize..=8).unwrap_or(2);
                let mut out = Vec::new();
                let drained = ring.drain_into(&mut out, max);
                let expect = model.len().min(max);
                assert_eq!(drained, expect);
                for v in out {
                    assert_eq!(model.pop_front(), Some(v));
                }
            }
            7 => {
                let max = u.int_in_range(0usize..=8).unwrap_or(2);
                let mut dst = vec![None; max];
                let popped = ring.pop_recycle_slice(&mut dst);
                let expect = model.len().min(max);
                assert_eq!(popped, expect);
                for slot in &dst[..popped] {
                    assert_eq!(model.pop_front(), *slot);
                }
                assert!(dst[popped..].iter().all(Option::is_none));
            }
            8 => {
                assert_eq!(ring.try_pop(), model.pop_front());
            }
            9 => {
                let mut cx = Context::from_waker(&read_waker);
                let poll = ring.poll_pop_where(&mut cx, |q| usize::from(q.pop_front().is_some()));
                if let Some(_expected) = model.pop_front() {
                    assert_eq!(poll, Poll::Ready(1));
                } else {
                    assert_eq!(poll, Poll::Pending);
                }
            }
            _ => {
                let min_slots = u.int_in_range(0usize..=cap.saturating_add(2)).unwrap_or(1);
                let mut cx = Context::from_waker(&write_waker);
                let poll = ring.poll_writable(&mut cx, min_slots);
                let needed = min_slots.clamp(1, cap);
                if cap.saturating_sub(model.len()) >= needed {
                    assert_eq!(poll, Poll::Ready(()));
                } else {
                    assert_eq!(poll, Poll::Pending);
                }
            }
        }
        assert_eq!(ring.len(), model.len());
        assert_eq!(ring.is_empty(), model.is_empty());
        assert!(ring.len() <= cap);
    }
    let _ = (
        read_wakes.0.load(Ordering::Relaxed),
        write_wakes.0.load(Ordering::Relaxed),
    );

    // B2: UdpRxDatagram::payload() bounds/overflow safety for arbitrary indices.
    let buf_len = u.int_in_range(0usize..=256).unwrap_or(0);
    let offset = match u.int_in_range(0u8..=4).unwrap_or(0) {
        0 => usize::MAX,
        1 => buf_len.saturating_add(1),
        _ => u.int_in_range(0usize..=512).unwrap_or(0),
    };
    let len = match u.int_in_range(0u8..=4).unwrap_or(0) {
        0 => usize::MAX,
        1 => buf_len.saturating_add(10),
        _ => u.int_in_range(0usize..=512).unwrap_or(0),
    };
    let dgram = UdpRxDatagram {
        src: SocketAddr::V4(SocketAddrV4::new(PEER_IP, 50_000)),
        dst_ip: LOCAL_IP,
        ecn: pick_ecn(u.arbitrary().unwrap_or(0)),
        buffer: (0..buf_len).map(|i| (i & 0xff) as u8).collect(),
        payload_offset: offset,
        payload_len: len,
    };
    let slice = dgram.payload();
    let expect_end = offset.saturating_add(len).min(buf_len);
    let expect_start = offset.min(expect_end);
    assert_eq!(slice.len(), expect_end - expect_start);
    assert_eq!(slice, &dgram.buffer[expect_start..expect_end]);

    // B3: UdpPortTable + DpdkUdpSocket lifecycle, poll_recv, and try_send.
    let ephem_start = 30_000u16;
    let ephem_end = 30_000u16 + u16::from(u.int_in_range(0u8..=3).unwrap_or(2));
    let max_payload_len = u.int_in_range(0usize..=1472).unwrap_or(1472);
    let mut table_cfg = UdpPortTableConfig::new(LOCAL_IP, max_payload_len);
    table_cfg.ephemeral_ports = ephem_start..=ephem_end;
    table_cfg.rx_ring_capacity = 16;
    table_cfg.tx_ring_capacity = 64;
    table_cfg.max_transmit_segments = u.int_in_range(0usize..=8).unwrap_or(4);
    table_cfg.max_receive_segments = u.int_in_range(0usize..=8).unwrap_or(4);
    let mut table = UdpPortTable::new(table_cfg, Arc::new(AtomicWaker::new()));

    let mut sockets: Vec<DpdkUdpSocket> = Vec::new();
    let mut expected_events: VecDeque<UdpPortEvent> = VecDeque::new();
    let mut drain_buf = Vec::new();
    let sock_ops = u.int_in_range(1usize..=24).unwrap_or(8);
    for _ in 0..sock_ops {
        let Ok(op) = u.int_in_range(0u8..=6) else {
            break;
        };
        match op {
            0 => {
                let req = match u.int_in_range(0u8..=3).unwrap_or(0) {
                    0 => None,
                    1 => Some(0),
                    2 => Some(4433),
                    _ => Some(ephem_start + u16::from(u.int_in_range(0u8..=3).unwrap_or(0))),
                };
                if let Ok(sock) = table.bind(req) {
                    let port = sock.bound_addr().port();
                    assert!(table.has_active_port(port));
                    expected_events.push_back(UdpPortEvent::Bound(port));
                    sockets.push(sock);
                }
            }
            1 => {
                if let Some(sock) = sockets.pop() {
                    let port = sock.bound_addr().port();
                    drop(sock);
                    assert!(!table.has_active_port(port));
                    let reaped = table.reap_closed();
                    assert_eq!(reaped, 1);
                    expected_events.push_back(UdpPortEvent::Released(port));
                }
            }
            2 => {
                let Some(sock) = sockets.first() else {
                    continue;
                };
                let dst = match u.int_in_range(0u8..=2).unwrap_or(0) {
                    0 => SocketAddr::V4(SocketAddrV4::new(PEER_IP, 443)),
                    1 => SocketAddr::V6(SocketAddrV6::new(PEER_IP.to_ipv6_mapped(), 443, 0, 0)),
                    _ => SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 0, 0)),
                };
                let data_len = u.int_in_range(0usize..=1600).unwrap_or(64);
                let mut payload = vec![0x55u8; data_len];
                if u.fill_buffer(&mut payload).is_err() {
                    payload.fill(0x55);
                }
                let seg_size = match u.int_in_range(0u8..=3).unwrap_or(0) {
                    0 => None,
                    1 => Some(0),
                    2 => Some(u.int_in_range(1usize..=64).unwrap_or(16)),
                    _ => Some(u.int_in_range(100usize..=1600).unwrap_or(1200)),
                };
                let tx = Transmit {
                    destination: dst,
                    ecn: pick_ecn(u.arbitrary().unwrap_or(0)),
                    contents: &payload,
                    segment_size: seg_size,
                    src_ip: None,
                };
                let _ = sock.try_send(&tx);
                let _ = sock.try_send_datagrams(&tx);
            }
            3 => {
                let Some(sock) = sockets.first() else {
                    continue;
                };
                let port = sock.bound_addr().port();
                let count = u.int_in_range(1usize..=6).unwrap_or(2);
                let mut batch = Vec::with_capacity(count);
                for _ in 0..count {
                    let blen = u.int_in_range(0usize..=128).unwrap_or(32);
                    let poff = u
                        .int_in_range(0usize..=blen.saturating_add(16))
                        .unwrap_or(0);
                    let plen = u
                        .int_in_range(0usize..=blen.saturating_add(32))
                        .unwrap_or(16);
                    batch.push(UdpRxDatagram {
                        src: SocketAddr::V4(SocketAddrV4::new(PEER_IP, 50_000)),
                        dst_ip: LOCAL_IP,
                        ecn: pick_ecn(u.arbitrary().unwrap_or(0)),
                        buffer: vec![0x3c; blen],
                        payload_offset: poff,
                        payload_len: plen,
                    });
                }
                let _ = table.deliver_rx_batch(port, &mut batch);
            }
            4 => {
                let Some(sock) = sockets.first() else {
                    continue;
                };
                let s0_len = u.int_in_range(0usize..=64).unwrap_or(0);
                let s1_len = u.int_in_range(0usize..=128).unwrap_or(32);
                let s2_len = u.int_in_range(0usize..=256).unwrap_or(128);
                let mut b0 = vec![0u8; s0_len];
                let mut b1 = vec![0u8; s1_len];
                let mut b2 = vec![0u8; s2_len];
                let mut bufs = [
                    IoSliceMut::new(&mut b0),
                    IoSliceMut::new(&mut b1),
                    IoSliceMut::new(&mut b2),
                ];
                let meta_len = u.int_in_range(0usize..=3).unwrap_or(3);
                let mut metas = vec![RecvMeta::default(); meta_len];
                let mut cx = Context::from_waker(Waker::noop());
                if let Poll::Ready(Ok(n)) = sock.poll_recv(&mut cx, &mut bufs, &mut metas) {
                    assert!(n <= meta_len);
                    for i in 0..n {
                        assert!(metas[i].len <= bufs[i].len());
                        assert!(metas[i].stride >= 1);
                    }
                }
            }
            5 => {
                drain_buf.clear();
                let _ = table.drain_tx(&mut drain_buf, 16);
                let mut bufs: Vec<Vec<u8>> = drain_buf.drain(..).map(|d| d.payload).collect();
                if let Some(sock) = sockets.first() {
                    table.recycle_tx_payloads(sock.bound_addr().port(), &mut bufs);
                }
                let mut rx_rec = Vec::new();
                let _ = table.drain_rx_recycled(&mut rx_rec, 16);
            }
            _ => {
                let mut events = Vec::new();
                let drained = table.drain_events(&mut events);
                assert_eq!(drained, expected_events.len());
                for ev in events {
                    assert_eq!(expected_events.pop_front(), Some(ev));
                }
            }
        }
    }
    assert_eq!(table.active_count(), sockets.len());
}

fn scenario_ring_and_payload(data: &[u8]) {
    for cap in [0usize, 1, 3, 16] {
        let ring = BoundedRing::<u32>::new(cap);
        let eff = cap.max(1);
        let (rw, r_waker) = counting_waker();
        let (ww, w_waker) = counting_waker();
        let mut rcx = Context::from_waker(&r_waker);
        let mut wcx = Context::from_waker(&w_waker);
        assert_eq!(
            ring.poll_pop_where(&mut rcx, |q| usize::from(q.pop_front().is_some())),
            Poll::Pending
        );
        for i in 0..eff {
            assert_eq!(ring.try_push(i as u32), Ok(()));
        }
        assert!(rw.0.load(Ordering::Relaxed) >= 1);
        assert_eq!(ring.try_push(99), Err(99));
        assert_eq!(ring.poll_writable(&mut wcx, 1), Poll::Pending);
        let mut out = Vec::new();
        assert_eq!(ring.drain_into(&mut out, eff), eff);
        assert!(ww.0.load(Ordering::Relaxed) >= 1);
        assert!(ring.is_empty());
    }
    // Extreme overflow / OOB payload slices.
    for (blen, off, plen) in [
        (0, 0, 0),
        (0, usize::MAX, usize::MAX),
        (10, 12, 5),
        (10, 5, usize::MAX),
        (10, 3, 4),
    ] {
        let d = UdpRxDatagram {
            src: SocketAddr::V4(SocketAddrV4::new(PEER_IP, 1234)),
            dst_ip: LOCAL_IP,
            ecn: None,
            buffer: vec![0xab; blen],
            payload_offset: off,
            payload_len: plen,
        };
        let p = d.payload();
        assert!(p.len() <= blen);
    }
    fuzz_track_b_ring_and_udp(data);
}

fn scenario_udp_lifecycle_gso_gro(data: &[u8]) {
    let waker = Arc::new(AtomicWaker::new());
    let mut table_cfg = UdpPortTableConfig::new(LOCAL_IP, 1272);
    table_cfg.ephemeral_ports = 40_000..=40_001;
    table_cfg.rx_ring_capacity = 32;
    table_cfg.tx_ring_capacity = 128;
    table_cfg.max_transmit_segments = 8;
    table_cfg.max_receive_segments = 4;
    let mut table = UdpPortTable::new(table_cfg, waker);
    let s1 = table.bind(None).expect("bind first ephemeral");
    let s2 = table.bind(None).expect("bind second ephemeral");
    assert!(matches!(
        table.bind(None),
        Err(AioductDpdkNetError::EphemeralPortsExhausted)
    ));
    let p1 = s1.bound_addr().port();
    assert!(
        matches!(table.bind(Some(p1)), Err(AioductDpdkNetError::PortInUse { port }) if port == p1)
    );

    // Exercise >64-chunk GSO branch, empty payload, ECN, IPv6, and DPLPMTUD.
    let big = vec![0x42u8; 70 * 10];
    let gso_tx = Transmit {
        destination: SocketAddr::V4(SocketAddrV4::new(PEER_IP, 443)),
        ecn: Some(EcnCodepoint::Ect1),
        contents: &big,
        segment_size: Some(10),
        src_ip: None,
    };
    s1.try_send(&gso_tx).expect("GSO >64 segments");
    let mut drained = Vec::new();
    assert_eq!(table.drain_tx(&mut drained, 128), 70);
    assert_eq!(drained[0].ecn, Some(EcnCodepoint::Ect1));

    let empty_tx = Transmit {
        destination: SocketAddr::V6(SocketAddrV6::new(PEER_IP.to_ipv6_mapped(), 443, 0, 0)),
        ecn: None,
        contents: &[],
        segment_size: Some(0),
        src_ip: None,
    };
    s1.try_send(&empty_tx).expect("empty IPv4-mapped IPv6");
    let v6_tx = Transmit {
        destination: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 0, 0)),
        ecn: None,
        contents: b"nope",
        segment_size: None,
        src_ip: None,
    };
    assert_eq!(
        s1.try_send(&v6_tx).unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );

    // DPLPMTUD oversized single datagram swallowed by DpdkUdpSocket::try_send.
    let probe = vec![0xeeu8; 1326];
    let probe_tx = Transmit {
        destination: SocketAddr::V4(SocketAddrV4::new(PEER_IP, 443)),
        ecn: None,
        contents: &probe,
        segment_size: None,
        src_ip: None,
    };
    assert_eq!(
        s1.try_send_datagrams(&probe_tx).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    s1.try_send(&probe_tx)
        .expect("DPLPMTUD probe silently dropped");

    // Release, reap, and rebind.
    let p2 = s2.bound_addr().port();
    drop(s2);
    assert_eq!(table.reap_closed(), 1);
    let _s2_rebound = table.bind(Some(p2)).expect("rebind released port");

    // Sender wake on socket drop.
    let s1_arc = Arc::new(s1);
    let mut sender = s1_arc.clone().create_sender();
    let mut cx = Context::from_waker(Waker::noop());
    let _ = sender.as_mut().poll_send(&mut cx, &probe_tx);

    // Malformed payload_len > buffer.len() with fragmented IoSliceMut buffers.
    let mut batch = vec![
        UdpRxDatagram {
            src: SocketAddr::V4(SocketAddrV4::new(PEER_IP, 50_000)),
            dst_ip: LOCAL_IP,
            ecn: Some(EcnCodepoint::Ce),
            buffer: vec![0x11; 8],
            payload_offset: 2,
            payload_len: 100,
        },
        UdpRxDatagram {
            src: SocketAddr::V4(SocketAddrV4::new(PEER_IP, 50_000)),
            dst_ip: LOCAL_IP,
            ecn: Some(EcnCodepoint::Ce),
            buffer: vec![0x22; 8],
            payload_offset: 0,
            payload_len: 8,
        },
    ];
    let _ = table.deliver_rx_batch(p1, &mut batch);
    let mut b0 = [0u8; 0];
    let mut b1 = [0u8; 32];
    let mut bufs = [IoSliceMut::new(&mut b0), IoSliceMut::new(&mut b1)];
    let mut metas = [RecvMeta::default(); 2];
    if let Poll::Ready(Ok(n)) = s1_arc.poll_recv(&mut cx, &mut bufs, &mut metas) {
        assert!(n <= 2);
        for i in 0..n {
            assert!(metas[i].len <= bufs[i].len());
        }
    }
    fuzz_track_b_ring_and_udp(data);
}

// ---------------------------------------------------------------------------
// Track C: NetStack mixed L2/L3/L4 ingress/egress over mock PacketDevice
// ---------------------------------------------------------------------------

struct MockPacketDevice {
    mac: MacAddr,
    mtu: u16,
    offloads: OffloadCaps,
    receives_arp: bool,
    rx_queue: VecDeque<RxPacket>,
    tx_queue: VecDeque<TxPacket>,
    recycled_rx: usize,
}

impl MockPacketDevice {
    fn new(mac: MacAddr, mtu: u16, offloads: OffloadCaps, receives_arp: bool) -> Self {
        Self {
            mac,
            mtu,
            offloads,
            receives_arp,
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
            recycled_rx: 0,
        }
    }

    fn push_rx(&mut self, data: Vec<u8>, meta: RxFrameMeta) {
        if self.rx_queue.len() < MAX_MOCK_QUEUE {
            self.rx_queue.push_back(RxPacket { data, meta });
        }
    }

    fn drain_tx(&mut self) -> Vec<TxPacket> {
        self.tx_queue.drain(..).collect()
    }
}

impl PacketDevice for MockPacketDevice {
    fn mac_addr(&self) -> MacAddr {
        self.mac
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }

    fn offloads(&self) -> OffloadCaps {
        self.offloads
    }

    fn receives_arp(&self) -> bool {
        self.receives_arp
    }

    fn rx_burst(&mut self, out: &mut Vec<RxPacket>, max: usize) -> usize {
        let mut n = 0;
        while n < max {
            let Some(pkt) = self.rx_queue.pop_front() else {
                break;
            };
            out.push(pkt);
            n += 1;
        }
        n
    }

    fn tx_burst(&mut self, frames: &mut Vec<TxPacket>) -> usize {
        let count = frames.len();
        for frame in frames.drain(..) {
            if self.tx_queue.len() < MAX_MOCK_QUEUE {
                self.tx_queue.push_back(frame);
            }
        }
        count
    }

    fn recycle_rx_buf(&mut self, _buf: Vec<u8>) {
        self.recycled_rx += 1;
    }
}

fn build_icmp_echo_request_frame(
    dst_mac: MacAddr,
    src_mac: MacAddr,
    vlan_id: Option<u16>,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    identifier: u16,
    sequence: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(64 + payload.len());
    frame.extend_from_slice(dst_mac.as_bytes());
    frame.extend_from_slice(src_mac.as_bytes());
    if let Some(vid) = vlan_id {
        frame.extend_from_slice(&0x8100u16.to_be_bytes());
        frame.extend_from_slice(&(vid & 0x0fff).to_be_bytes());
    }
    frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    let ip_start = frame.len();
    let total_len = (IPV4_MIN_HDR_LEN + ICMP_HDR_LEN + payload.len()) as u16;
    frame.extend_from_slice(&[
        0x45,
        0x00,
        (total_len >> 8) as u8,
        total_len as u8,
        0x00,
        0x01,
        0x40,
        0x00,
        64,
        IP_PROTO_ICMP,
        0x00,
        0x00,
    ]);
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());
    let ip_ck = ipv4_header_checksum(&frame[ip_start..ip_start + 20]);
    frame[ip_start + 10..ip_start + 12].copy_from_slice(&ip_ck.to_be_bytes());

    let icmp_start = frame.len();
    frame.push(ICMP_TYPE_ECHO_REQUEST);
    frame.push(0);
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&identifier.to_be_bytes());
    frame.extend_from_slice(&sequence.to_be_bytes());
    frame.extend_from_slice(payload);
    let icmp_ck = ipv4_header_checksum(&frame[icmp_start..]);
    frame[icmp_start + 2..icmp_start + 4].copy_from_slice(&icmp_ck.to_be_bytes());
    frame
}

fn build_icmp_frag_needed_frame(
    dst_mac: MacAddr,
    src_mac: MacAddr,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    next_hop_mtu: u16,
    quote: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(42 + ICMP_HDR_LEN + quote.len());
    frame.extend_from_slice(dst_mac.as_bytes());
    frame.extend_from_slice(src_mac.as_bytes());
    frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    let ip_start = frame.len();
    let total_len = (IPV4_MIN_HDR_LEN + ICMP_HDR_LEN + quote.len()) as u16;
    frame.extend_from_slice(&[
        0x45,
        0x00,
        (total_len >> 8) as u8,
        total_len as u8,
        0x00,
        0x02,
        0x40,
        0x00,
        64,
        IP_PROTO_ICMP,
        0x00,
        0x00,
    ]);
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());
    let ip_ck = ipv4_header_checksum(&frame[ip_start..ip_start + 20]);
    frame[ip_start + 10..ip_start + 12].copy_from_slice(&ip_ck.to_be_bytes());

    let icmp_start = frame.len();
    frame.extend_from_slice(&[
        ICMP_TYPE_DEST_UNREACH,
        ICMP_CODE_FRAG_NEEDED,
        0,
        0,
        0,
        0,
        (next_hop_mtu >> 8) as u8,
        next_hop_mtu as u8,
    ]);
    frame.extend_from_slice(quote);
    let icmp_ck = ipv4_header_checksum(&frame[icmp_start..]);
    frame[icmp_start + 2..icmp_start + 4].copy_from_slice(&icmp_ck.to_be_bytes());
    frame
}

fn make_stack(vlan_id: Option<u16>, mtu: u16, receives_arp: bool) -> NetStack<MockPacketDevice> {
    let dev = MockPacketDevice::new(LOCAL_MAC, mtu, OffloadCaps::default(), receives_arp);
    let mut cfg = NetConfig::new(LOCAL_IP, 24, GW_IP);
    cfg.vlan_id = vlan_id;
    cfg.rx_ring_capacity = 32;
    cfg.tx_ring_capacity = 64;
    cfg.rx_burst_size = 32;
    cfg.tx_burst_size = 32;
    NetStack::new(dev, cfg).expect("valid fuzz NetConfig")
}

fn assert_arp_reply_for(
    frames: &[TxPacket],
    expected_sender_ip: Ipv4Addr,
    expected_target_ip: Ipv4Addr,
    expected_target_mac: MacAddr,
) {
    let found = frames.iter().any(|pkt| {
        EtherFrame::parse(&pkt.data).is_ok_and(|eth| {
            eth.ethertype == ETHERTYPE_ARP
                && ArpPacket::parse(eth.payload).is_ok_and(|arp| {
                    arp.opcode == ARP_OP_REPLY
                        && arp.sender_ip == expected_sender_ip
                        && arp.sender_mac == LOCAL_MAC
                        && arp.target_ip == expected_target_ip
                        && arp.target_mac == expected_target_mac
                })
        })
    });
    assert!(
        found,
        "expected ARP Reply from {expected_sender_ip} to {expected_target_ip} ({expected_target_mac})"
    );
}

fn assert_icmp_echo_reply(
    frames: &[TxPacket],
    expected_id: u16,
    expected_seq: u16,
    expected_payload: &[u8],
) {
    let found = frames.iter().any(|pkt| {
        let Ok(eth) = EtherFrame::parse(&pkt.data) else {
            return false;
        };
        if eth.ethertype != ETHERTYPE_IPV4 {
            return false;
        }
        let Ok(ip) = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()) else {
            return false;
        };
        if ip.proto != IP_PROTO_ICMP || ip.payload.len() < ICMP_HDR_LEN {
            return false;
        }
        if ipv4_header_checksum(ip.payload) != 0 {
            return false;
        }
        ip.payload[0] == ICMP_TYPE_ECHO_REPLY
            && ip.payload[1] == 0
            && u16::from_be_bytes([ip.payload[4], ip.payload[5]]) == expected_id
            && u16::from_be_bytes([ip.payload[6], ip.payload[7]]) == expected_seq
            && &ip.payload[ICMP_HDR_LEN..] == expected_payload
    });
    assert!(
        found,
        "expected valid ICMP Echo Reply id={expected_id} seq={expected_seq}"
    );
}

fn fuzz_track_c_net_stack(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let mut stack = make_stack(None, 1500, true);
    let bound_port = 4433u16;
    let sock = stack.bind_udp(Some(bound_port)).expect("bind 4433");
    let mut now_ns = 1_000_000u64;
    let max_ctrl_tx = 32 * 4 + 16;

    // Raw frame ingress first.
    stack
        .device_mut()
        .push_rx(data.to_vec(), RxFrameMeta::default());
    let _ = stack.poll_once(now_ns);
    assert!(stack.path_mtu() >= MIN_QUIC_MTU);

    let steps = u.int_in_range(1usize..=MAX_OPS).unwrap_or(16);
    for _ in 0..steps {
        let Ok(op) = u.int_in_range(0u8..=10) else {
            break;
        };
        match op {
            0 => {
                // Arbitrary raw Ethernet frame with optional bad checksum meta.
                let flen = u.int_in_range(0usize..=128).unwrap_or(14);
                let mut raw = vec![0u8; flen];
                if u.fill_buffer(&mut raw).is_err() {
                    raw.truncate(flen.min(data.len()));
                }
                let meta = RxFrameMeta {
                    rx_ipv4_cksum_bad: u.arbitrary().unwrap_or(false),
                    rx_udp_cksum_bad: u.arbitrary().unwrap_or(false),
                    ..RxFrameMeta::default()
                };
                stack.device_mut().push_rx(raw, meta);
            }
            1 => {
                // ARP Request for local IP or other IP (or gratuitous / spoof).
                let target_ip = if u.arbitrary().unwrap_or(true) {
                    LOCAL_IP
                } else {
                    arb_ipv4(&mut u)
                };
                let sender_ip = match u.int_in_range(0u8..=3).unwrap_or(0) {
                    0 => PEER_IP,
                    1 => Ipv4Addr::UNSPECIFIED,
                    2 => LOCAL_IP,
                    _ => GW_IP,
                };
                let opcode = match u.int_in_range(0u8..=3).unwrap_or(0) {
                    0 => ARP_OP_REQUEST,
                    1 => ARP_OP_REPLY,
                    _ => u.arbitrary().unwrap_or(ARP_OP_REQUEST),
                };
                let sender_mac = arb_unicast_mac(&mut u, PEER_MAC);
                let dst_mac = if u.arbitrary().unwrap_or(true) {
                    MacAddr::BROADCAST
                } else {
                    LOCAL_MAC
                };
                let frame = build_arp_frame(
                    Vec::new(),
                    dst_mac,
                    sender_mac,
                    None,
                    ArpPacket {
                        opcode,
                        sender_mac,
                        sender_ip,
                        target_mac: MacAddr::ZERO,
                        target_ip,
                    },
                );
                stack
                    .device_mut()
                    .push_rx(frame.data, RxFrameMeta::default());
            }
            2 => {
                // ICMP Echo Request.
                let id = u.arbitrary().unwrap_or(0x1234);
                let seq = u.arbitrary().unwrap_or(1);
                let plen = u.int_in_range(0usize..=64).unwrap_or(8);
                let mut payload = vec![0x77u8; plen];
                if u.fill_buffer(&mut payload).is_err() {
                    payload.fill(0x77);
                }
                let frame = build_icmp_echo_request_frame(
                    LOCAL_MAC, PEER_MAC, None, PEER_IP, LOCAL_IP, id, seq, &payload,
                );
                stack.device_mut().push_rx(frame, RxFrameMeta::default());
            }
            3 => {
                // ICMP Frag Needed (arbitrary quote).
                let mtu = u.int_in_range(0u16..=2000).unwrap_or(1280);
                let qlen = u.int_in_range(0usize..=64).unwrap_or(28);
                let mut quote = vec![0u8; qlen];
                if u.fill_buffer(&mut quote).is_err() {
                    quote.fill(0);
                }
                let frame = build_icmp_frag_needed_frame(
                    LOCAL_MAC, PEER_MAC, PEER_IP, LOCAL_IP, mtu, &quote,
                );
                stack.device_mut().push_rx(frame, RxFrameMeta::default());
            }
            4 => {
                // ICMP Echo Reply / Dest Unreach Other.
                let mut frame = build_icmp_echo_request_frame(
                    LOCAL_MAC, PEER_MAC, None, PEER_IP, LOCAL_IP, 1, 1, b"x",
                );
                if frame.len() > 36 {
                    frame[34] = u.int_in_range(0u8..=40).unwrap_or(ICMP_TYPE_ECHO_REPLY);
                    frame[35] = u.int_in_range(0u8..=15).unwrap_or(0);
                    frame[36] = 0;
                    frame[37] = 0;
                    let ck = ipv4_header_checksum(&frame[34..]);
                    frame[36..38].copy_from_slice(&ck.to_be_bytes());
                }
                stack.device_mut().push_rx(frame, RxFrameMeta::default());
            }
            5 => {
                // IPv4 UDP datagram (valid or corrupted checksum, varying ports & ECN).
                let dst_port = if u.arbitrary().unwrap_or(true) {
                    bound_port
                } else {
                    u.arbitrary().unwrap_or(9999)
                };
                let plen = u.int_in_range(0usize..=128).unwrap_or(16);
                let mut payload = vec![0x33u8; plen];
                if u.fill_buffer(&mut payload).is_err() {
                    payload.fill(0x33);
                }
                let mut frame = build_udp_frame(
                    Vec::new(),
                    UdpFrameParams {
                        dst_mac: LOCAL_MAC,
                        src_mac: PEER_MAC,
                        vlan_id: None,
                        src_ip: PEER_IP,
                        dst_ip: LOCAL_IP,
                        src_port: 50_000,
                        dst_port,
                        ip_id: 1,
                        ecn: pick_ecn(u.arbitrary().unwrap_or(0)),
                        dont_fragment: u.arbitrary().unwrap_or(true),
                    },
                    &payload,
                    OffloadCaps::default(),
                );
                if u.int_in_range(0u8..=7).unwrap_or(0) == 0 && frame.data.len() > 41 {
                    frame.data[41] ^= 0xff;
                }
                stack
                    .device_mut()
                    .push_rx(frame.data, RxFrameMeta::default());
            }
            6 => {
                // Non-IPv4 / IPv6 frame.
                let mut frame = vec![0u8; 60];
                frame[0..6].copy_from_slice(LOCAL_MAC.as_bytes());
                frame[6..12].copy_from_slice(PEER_MAC.as_bytes());
                let ethertype: u16 = if u.arbitrary().unwrap_or(true) {
                    0x86dd
                } else {
                    u.arbitrary().unwrap_or(0x88b5)
                };
                frame[12..14].copy_from_slice(&ethertype.to_be_bytes());
                stack.device_mut().push_rx(frame, RxFrameMeta::default());
            }
            7 => {
                // Outbound UDP transmit through socket.
                let dst_ip = match u.int_in_range(0u8..=2).unwrap_or(0) {
                    0 => PEER_IP,
                    1 => REMOTE_IP,
                    _ => GW_IP,
                };
                let plen = u.int_in_range(0usize..=1400).unwrap_or(32);
                let payload = vec![0x9au8; plen];
                let tx = Transmit {
                    destination: SocketAddr::V4(SocketAddrV4::new(dst_ip, 443)),
                    ecn: pick_ecn(u.arbitrary().unwrap_or(0)),
                    contents: &payload,
                    segment_size: None,
                    src_ip: None,
                };
                let _ = sock.try_send(&tx);
            }
            8 => {
                // Drain RX from bound UDP socket.
                let mut buf = [0u8; 256];
                let mut bufs = [IoSliceMut::new(&mut buf)];
                let mut metas = [RecvMeta::default()];
                let mut cx = Context::from_waker(Waker::noop());
                let _ = sock.poll_recv(&mut cx, &mut bufs, &mut metas);
            }
            9 => {
                // Advance clock.
                let step = match u.int_in_range(0u8..=3).unwrap_or(0) {
                    0 => 1_000_000,
                    1 => ARP_RETRY_INTERVAL_NS,
                    2 => ARP_ENTRY_TTL_NS,
                    _ => u
                        .int_in_range(0u64..=ARP_RETRY_INTERVAL_NS)
                        .unwrap_or(10_000),
                };
                now_ns = now_ns.saturating_add(step);
            }
            _ => {
                // Insert static neighbor (including ignored zero/broadcast MACs).
                let mac = match u.int_in_range(0u8..=3).unwrap_or(0) {
                    0 => MacAddr::ZERO,
                    1 => MacAddr::BROADCAST,
                    _ => GW_MAC,
                };
                stack.insert_static_neighbor(GW_IP, mac);
            }
        }

        let stats = stack.poll_once(now_ns);
        assert!(stats.tx_frames <= max_ctrl_tx);
        assert!(stack.path_mtu() >= MIN_QUIC_MTU);
        let _ = stack.device_mut().drain_tx();
    }
    assert_eq!(stack.active_udp_ports(), vec![bound_port]);
}

fn scenario_stack_arp_udp_pending_flush(data: &[u8]) {
    let mut stack = make_stack(None, 1500, true);
    let sock = stack.bind_udp(Some(4433)).expect("bind 4433");

    // 1. Outbound UDP to unresolved peer queues pending packet and emits ARP Request.
    let tx = Transmit {
        destination: SocketAddr::V4(SocketAddrV4::new(PEER_IP, 50_000)),
        ecn: Some(EcnCodepoint::Ect0),
        contents: b"queued-for-arp",
        segment_size: None,
        src_ip: None,
    };
    sock.try_send(&tx).expect("enqueue udp");
    assert_eq!(stack.poll_once(1_000).tx_frames, 1);
    let tx1 = stack.device_mut().drain_tx();
    let eth = EtherFrame::parse(&tx1[0].data).expect("valid eth");
    assert_eq!(eth.ethertype, ETHERTYPE_ARP);
    let arp_req = ArpPacket::parse(eth.payload).expect("valid arp req");
    assert_eq!(arp_req.opcode, ARP_OP_REQUEST);
    assert_eq!(arp_req.target_ip, PEER_IP);

    // 2. ARP Reply flushes queued UDP datagram with ECN preserved.
    let reply = build_arp_frame(
        Vec::new(),
        LOCAL_MAC,
        PEER_MAC,
        None,
        ArpPacket {
            opcode: ARP_OP_REPLY,
            sender_mac: PEER_MAC,
            sender_ip: PEER_IP,
            target_mac: LOCAL_MAC,
            target_ip: LOCAL_IP,
        },
    );
    stack
        .device_mut()
        .push_rx(reply.data, RxFrameMeta::default());
    let stats = stack.poll_once(2_000);
    assert_eq!(stats.arp_rx, 1);
    assert_eq!(stats.tx_frames, 1);
    let tx2 = stack.device_mut().drain_tx();
    let eth2 = EtherFrame::parse(&tx2[0].data).expect("flushed eth");
    let ip2 = Ipv4Packet::parse(eth2.payload, RxFrameMeta::default()).expect("flushed ip");
    assert_eq!(ip2.proto, IP_PROTO_UDP);
    assert_eq!(ip2.ecn, Some(EcnCodepoint::Ect0));
    let udp2 = UdpDatagram::parse(ip2.src, ip2.dst, ip2.payload, RxFrameMeta::default())
        .expect("flushed udp");
    assert_eq!(udp2.payload, b"queued-for-arp");

    // 3. ARP Request targeting local IP generates ARP Reply.
    let req = build_arp_frame(
        Vec::new(),
        MacAddr::BROADCAST,
        GW_MAC,
        None,
        ArpPacket {
            opcode: ARP_OP_REQUEST,
            sender_mac: GW_MAC,
            sender_ip: GW_IP,
            target_mac: MacAddr::ZERO,
            target_ip: LOCAL_IP,
        },
    );
    stack.device_mut().push_rx(req.data, RxFrameMeta::default());
    let stats3 = stack.poll_once(3_000);
    assert_eq!(stats3.arp_rx, 1);
    let tx3 = stack.device_mut().drain_tx();
    assert_arp_reply_for(&tx3, LOCAL_IP, GW_IP, GW_MAC);

    fuzz_track_c_net_stack(data);
}

fn scenario_stack_icmp_echo_and_pmtu(data: &[u8]) {
    let mut stack = make_stack(None, 9000, true);
    stack.insert_static_neighbor(PEER_IP, PEER_MAC);
    let sock = stack.bind_udp(Some(4433)).expect("bind 4433");
    assert_eq!(stack.path_mtu(), 9000);

    // 1. ICMP Echo Request produces valid Echo Reply with matching id/seq/payload.
    let echo_payload = b"ping-pong-check";
    let echo = build_icmp_echo_request_frame(
        LOCAL_MAC,
        PEER_MAC,
        None,
        PEER_IP,
        LOCAL_IP,
        0xabcd,
        7,
        echo_payload,
    );
    stack.device_mut().push_rx(echo, RxFrameMeta::default());
    let stats = stack.poll_once(1_000);
    assert_eq!(stats.icmp_rx, 1);
    let tx = stack.device_mut().drain_tx();
    assert_icmp_echo_reply(&tx, 0xabcd, 7, echo_payload);

    // 2. Bogus ICMP Frag Needed does not lower PMTU.
    let bogus =
        build_icmp_frag_needed_frame(LOCAL_MAC, PEER_MAC, PEER_IP, LOCAL_IP, 1500, &[0u8; 28]);
    stack.device_mut().push_rx(bogus, RxFrameMeta::default());
    stack.poll_once(2_000);
    assert_eq!(stack.path_mtu(), 9000);

    // 3. Valid live-quoted ICMP Frag Needed lowers PMTU and expires after 10 min (RFC 1191 §3).
    let big = vec![0xaa; 2000];
    let send = Transmit {
        destination: SocketAddr::V4(SocketAddrV4::new(PEER_IP, 443)),
        ecn: None,
        contents: &big,
        segment_size: None,
        src_ip: None,
    };
    sock.try_send(&send).expect("send 2000B UDP");
    assert_eq!(stack.poll_once(3_000).tx_frames, 1);
    let sent = stack.device_mut().drain_tx();
    let ip_bytes = EtherFrame::parse(&sent[0].data).expect("valid eth").payload;
    let quote = &ip_bytes[..28 + QUOTE_PREFIX];
    let frag = build_icmp_frag_needed_frame(LOCAL_MAC, PEER_MAC, PEER_IP, LOCAL_IP, 1500, quote);
    stack.device_mut().push_rx(frag, RxFrameMeta::default());
    stack.poll_once(4_000);
    assert_eq!(stack.path_mtu(), 1500);
    stack.poll_once(61_000_000_000);
    assert_eq!(stack.path_mtu(), 1500);
    stack.poll_once(600_000_005_000);
    assert_eq!(stack.path_mtu(), 9000);

    fuzz_track_c_net_stack(data);
}

fn scenario_stack_malformed_vlan_isolated(data: &[u8]) {
    // VLAN-tagged stack drops untagged frames and accepts matching VLAN frames.
    let mut vlan_stack = make_stack(Some(100), 1500, true);
    let untagged_arp = build_arp_frame(
        Vec::new(),
        MacAddr::BROADCAST,
        PEER_MAC,
        None,
        ArpPacket {
            opcode: ARP_OP_REQUEST,
            sender_mac: PEER_MAC,
            sender_ip: PEER_IP,
            target_mac: MacAddr::ZERO,
            target_ip: LOCAL_IP,
        },
    );
    let tagged_arp = build_arp_frame(
        Vec::new(),
        MacAddr::BROADCAST,
        PEER_MAC,
        Some(100),
        ArpPacket {
            opcode: ARP_OP_REQUEST,
            sender_mac: PEER_MAC,
            sender_ip: PEER_IP,
            target_mac: MacAddr::ZERO,
            target_ip: LOCAL_IP,
        },
    );
    vlan_stack
        .device_mut()
        .push_rx(untagged_arp.data, RxFrameMeta::default());
    vlan_stack
        .device_mut()
        .push_rx(tagged_arp.data, RxFrameMeta::default());
    let stats = vlan_stack.poll_once(1_000);
    assert_eq!(stats.arp_rx, 1);
    assert_eq!(stats.tx_frames, 1);

    // Isolated port (receives_arp = false) enforces pinned static neighbors.
    let mut iso_stack = make_stack(None, 1500, false);
    let iso_sock = iso_stack.bind_udp(Some(4433)).expect("bind isolated");
    let tx = Transmit {
        destination: SocketAddr::V4(SocketAddrV4::new(PEER_IP, 443)),
        ecn: None,
        contents: b"isolated",
        segment_size: None,
        src_ip: None,
    };
    assert_eq!(
        iso_sock.try_send(&tx).unwrap_err().kind(),
        io::ErrorKind::HostUnreachable
    );
    iso_stack.insert_static_neighbor(PEER_IP, PEER_MAC);
    iso_sock.try_send(&tx).expect("send after static neighbor");
    assert_eq!(iso_stack.poll_once(1_000).tx_frames, 1);

    // Feed arbitrary bytes from seed.
    iso_stack
        .device_mut()
        .push_rx(data.to_vec(), RxFrameMeta::default());
    let _ = iso_stack.poll_once(2_000);
    assert!(iso_stack.path_mtu() >= MIN_QUIC_MTU);
}
