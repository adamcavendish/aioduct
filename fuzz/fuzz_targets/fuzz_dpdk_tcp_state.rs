#![no_main]

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use aioduct_dpdk_net::checksum::ipv4_header_checksum;
use aioduct_dpdk_net::wire::{
    ETHERTYPE_IPV4, EcnCodepoint, EtherFrame, ICMP_CODE_FRAG_NEEDED, ICMP_TYPE_DEST_UNREACH,
    IP_PROTO_ICMP, IP_PROTO_TCP, Ipv4Packet, TCP_ACK, TCP_FIN, TCP_SYN, TcpFrameParams, TcpOptions,
    TcpSegment, build_tcp_frame,
};
use aioduct_dpdk_net::{
    DctcpConfig, DpdkTcpConnect, DpdkTcpListener, DpdkTcpStream, EcnMode, LinkProfile, MacAddr,
    NetConfig, NetStack, OffloadCaps, PacketDevice, RxFrameMeta, SimNetwork, SimPacketDevice,
    SwiftConfig, TxFrameMeta, TxPacket,
};
use arbitrary::Unstructured;
use atomic_waker::AtomicWaker;
use hyper::rt::{Read, ReadBuf, Write};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 8192;
const WORKER_MAX_OOO_BYTES: usize = 16 * 1024;
const CONN_MAX_OOO_BYTES: usize = 8 * 1024;
const MAX_STEPS: usize = 64;

const SRV_MAC: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x01, 0x01]);
const PEER_MAC: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x01, 0x02]);
const SRV_IP: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 1);
const PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 2);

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

    fuzz_raw_ingress(payload);
    fuzz_structured_state_machine(payload);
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

fn noop_cx() -> Context<'static> {
    Context::from_waker(Waker::noop())
}

fn poll_read_some(stream: &mut DpdkTcpStream, out: &mut Vec<u8>) {
    let mut cx = noop_cx();
    let mut tmp = [0u8; 2048];
    let mut buf = ReadBuf::new(&mut tmp);
    if let Poll::Ready(Ok(())) = Pin::new(stream).poll_read(&mut cx, buf.unfilled()) {
        out.extend_from_slice(buf.filled());
    }
}

fn poll_write_some(stream: &mut DpdkTcpStream, data: &[u8]) -> usize {
    let mut cx = noop_cx();
    match Pin::new(stream).poll_write(&mut cx, data) {
        Poll::Ready(Ok(n)) => n,
        _ => 0,
    }
}

fn poll_shutdown_once(stream: &mut DpdkTcpStream) {
    let mut cx = noop_cx();
    let _ = Pin::new(stream).poll_shutdown(&mut cx);
}

fn poll_connect_once(fut: &mut DpdkTcpConnect) -> Option<DpdkTcpStream> {
    let mut cx = noop_cx();
    match Pin::new(fut).poll(&mut cx) {
        Poll::Ready(Ok(s)) => Some(s),
        _ => None,
    }
}

fn poll_accept_once(listener: &DpdkTcpListener) -> Option<DpdkTcpStream> {
    let mut cx = noop_cx();
    match listener.poll_accept(&mut cx) {
        Poll::Ready(Ok((s, _))) => Some(s),
        _ => None,
    }
}

#[derive(Clone, Copy)]
struct EndpointSpec {
    mac: MacAddr,
    ip: Ipv4Addr,
    peer_ip: Ipv4Addr,
    peer_mac: MacAddr,
    cc_choice: u8,
    ecn_choice: u8,
}

fn make_stack(net: &SimNetwork, spec: EndpointSpec) -> NetStack<SimPacketDevice> {
    let dev = net.attach_port(spec.mac, Arc::new(AtomicWaker::new()));
    let mut cfg = NetConfig::new(spec.ip, 24, spec.ip);
    cfg.static_neighbors.push((spec.peer_ip, spec.peer_mac));
    cfg.tcp.rx_buffer_bytes = 32 * 1024;
    cfg.tcp.tx_buffer_bytes = 32 * 1024;
    cfg.tcp.max_ooo_bytes = CONN_MAX_OOO_BYTES;
    cfg.tcp.worker_max_ooo_bytes = WORKER_MAX_OOO_BYTES;
    cfg.tcp.delayed_ack_ns = 2_000_000;
    cfg.tcp.min_rto_ns = 20_000_000;
    cfg.tcp.time_wait_ns = 100_000_000;
    cfg.tcp = match spec.cc_choice % 3 {
        0 => cfg.tcp.with_cubic(),
        1 => cfg.tcp.with_dctcp(DctcpConfig::default()),
        _ => cfg.tcp.with_swift(SwiftConfig::default()),
    };
    cfg.tcp.ecn_mode = match spec.ecn_choice % 3 {
        0 => EcnMode::Disabled,
        1 => EcnMode::Rfc3168,
        _ => EcnMode::Dctcp,
    };
    NetStack::new(dev, cfg).expect("valid fuzz NetConfig")
}

/// Inject raw fuzzed bytes as L2, MAC-addressed L3, and valid Ethernet/IPv4/TCP frames into a
/// listening `NetStack` to verify panic-freedom and strict OOO bounds across all parser layers.
fn fuzz_raw_ingress(data: &[u8]) {
    let net = SimNetwork::new(LinkProfile::default());
    let mut stack = make_stack(
        &net,
        EndpointSpec {
            mac: SRV_MAC,
            ip: SRV_IP,
            peer_ip: PEER_IP,
            peer_mac: PEER_MAC,
            cc_choice: 0,
            ecn_choice: 1,
        },
    );
    let mut peer_dev = net.attach_port(PEER_MAC, Arc::new(AtomicWaker::new()));
    let _listener = stack.listen_tcp(Some(80)).expect("listen port 80");

    let mut l3_wrapped = Vec::with_capacity(14 + data.len().min(1500));
    l3_wrapped.extend_from_slice(SRV_MAC.as_bytes());
    l3_wrapped.extend_from_slice(PEER_MAC.as_bytes());
    l3_wrapped.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    l3_wrapped.extend_from_slice(&data[..data.len().min(1500)]);

    let tcp_wrapped = build_tcp_frame(
        Vec::new(),
        TcpFrameParams {
            dst_mac: SRV_MAC,
            src_mac: PEER_MAC,
            vlan_id: None,
            src_ip: PEER_IP,
            dst_ip: SRV_IP,
            src_port: 40_000,
            dst_port: 80,
            seq: data
                .get(..4)
                .and_then(|b| <[u8; 4]>::try_from(b).ok())
                .map_or(1, u32::from_be_bytes),
            ack: data
                .get(4..8)
                .and_then(|b| <[u8; 4]>::try_from(b).ok())
                .map_or(0, u32::from_be_bytes),
            flags: data.get(8).copied().unwrap_or(TCP_SYN),
            window: data
                .get(9..11)
                .and_then(|b| <[u8; 2]>::try_from(b).ok())
                .map_or(8192, u16::from_be_bytes),
            ip_id: 1,
            ecn: match data.get(11).copied().unwrap_or(0) & 0x03 {
                1 => Some(EcnCodepoint::Ect1),
                2 => Some(EcnCodepoint::Ect0),
                3 => Some(EcnCodepoint::Ce),
                _ => None,
            },
            dont_fragment: true,
            options: TcpOptions::default(),
            tso_segsz: 0,
        },
        &data[..data.len().min(1448)],
        OffloadCaps::default(),
    );

    let mut tx = vec![
        TxPacket {
            data: data.to_vec(),
            meta: TxFrameMeta::default(),
        },
        TxPacket {
            data: l3_wrapped,
            meta: TxFrameMeta::default(),
        },
        tcp_wrapped,
    ];
    peer_dev.tx_burst(&mut tx);
    stack.poll_once(1_000_000);
    assert!(stack.tcp_worker_ooo_bytes() <= WORKER_MAX_OOO_BYTES);

    stack.shutdown_tcp();
    assert_eq!(stack.tcp_worker_ooo_bytes(), 0);
}

struct FuzzPeerState {
    peer_seq_base: u32,
    stack_seq_seen: u32,
    last_seg_seq: u32,
    peer_port: u16,
    local_port: u16,
    ip_id: u16,
}

fn inject_structured_tcp_segment(
    u: &mut Unstructured<'_>,
    peer: &mut FuzzPeerState,
    now_ns: u64,
    peer_dev: &mut SimPacketDevice,
) {
    let seq = if u.arbitrary().unwrap_or(true) {
        let delta = u.int_in_range(-2048i32..=16_384).unwrap_or(0);
        peer.peer_seq_base.wrapping_add(delta as u32)
    } else {
        u.arbitrary().unwrap_or(0)
    };
    let ack = if u.arbitrary().unwrap_or(true) {
        let delta = u.int_in_range(-2048i32..=16_384).unwrap_or(0);
        peer.stack_seq_seen.wrapping_add(delta as u32)
    } else {
        u.arbitrary().unwrap_or(0)
    };
    let flags = u.arbitrary().unwrap_or(TCP_ACK);
    let window = u.arbitrary().unwrap_or(16_384);
    let ecn = match u.int_in_range(0u8..=3).unwrap_or(0) {
        0 => None,
        1 => Some(EcnCodepoint::Ect1),
        2 => Some(EcnCodepoint::Ect0),
        _ => Some(EcnCodepoint::Ce),
    };
    let mut opts = TcpOptions::default();
    if u.arbitrary().unwrap_or(false) {
        opts.mss = Some(u.int_in_range(536u16..=1460).unwrap_or(1460));
    }
    if u.arbitrary().unwrap_or(false) {
        opts.window_scale = Some(u.int_in_range(0u8..=14).unwrap_or(7));
    }
    opts.sack_permitted = u.arbitrary().unwrap_or(true);
    if u.arbitrary().unwrap_or(true) {
        let ts_val = (now_ns / 1_000_000) as u32;
        let ts_ecr = u.arbitrary().unwrap_or(ts_val);
        opts.timestamps = Some((ts_val, ts_ecr));
    }
    let sack_n = u.int_in_range(0usize..=4).unwrap_or(0);
    for _ in 0..sack_n {
        let left = peer
            .stack_seq_seen
            .wrapping_add(u.int_in_range(0u32..=8192).unwrap_or(0));
        let len = u.int_in_range(1u32..=1460).unwrap_or(512);
        opts.push_sack_block(left, left.wrapping_add(len));
    }
    let payload_len = u.int_in_range(0usize..=1448).unwrap_or(0);
    let mut payload = vec![0u8; payload_len];
    if u.fill_buffer(&mut payload).is_err() {
        payload.clear();
    }
    if (flags & TCP_SYN) != 0 && (flags & TCP_ACK) == 0 {
        peer.peer_seq_base = seq.wrapping_add(1);
    } else if !payload.is_empty() && seq == peer.peer_seq_base {
        peer.peer_seq_base = peer.peer_seq_base.wrapping_add(payload.len() as u32);
    }
    peer.ip_id = peer.ip_id.wrapping_add(1);
    let frame = build_tcp_frame(
        Vec::new(),
        TcpFrameParams {
            dst_mac: SRV_MAC,
            src_mac: PEER_MAC,
            vlan_id: None,
            src_ip: PEER_IP,
            dst_ip: SRV_IP,
            src_port: peer.peer_port,
            dst_port: peer.local_port,
            seq,
            ack,
            flags,
            window,
            ip_id: peer.ip_id,
            ecn,
            dont_fragment: true,
            options: opts,
            tso_segsz: 0,
        },
        &payload,
        OffloadCaps::default(),
    );
    peer_dev.tx_burst(&mut vec![frame]);
}

fn fuzz_structured_state_machine(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(cc_choice) = u.arbitrary::<u8>() else {
        return;
    };
    let Ok(ecn_choice) = u.arbitrary::<u8>() else {
        return;
    };
    let Ok(use_tso) = u.arbitrary::<bool>() else {
        return;
    };

    let mut offloads = OffloadCaps::default();
    if use_tso {
        offloads.tx_ipv4_cksum = true;
        offloads.tx_tcp_cksum = true;
        offloads.tx_tcp_tso = true;
        offloads.max_tso_payload = 8192;
    }
    let net = SimNetwork::new(LinkProfile::default().with_offloads(offloads));
    let mut stack = make_stack(
        &net,
        EndpointSpec {
            mac: SRV_MAC,
            ip: SRV_IP,
            peer_ip: PEER_IP,
            peer_mac: PEER_MAC,
            cc_choice,
            ecn_choice,
        },
    );
    let mut peer_dev = net.attach_port(PEER_MAC, Arc::new(AtomicWaker::new()));

    let mut listener: Option<DpdkTcpListener> = stack.listen_tcp(Some(443)).ok();
    let mut active_connect: Option<DpdkTcpConnect> = None;
    let mut streams: Vec<DpdkTcpStream> = Vec::new();
    let mut peer = FuzzPeerState {
        peer_seq_base: u.arbitrary().unwrap_or(0x1000_0000),
        stack_seq_seen: 0,
        last_seg_seq: 0,
        peer_port: 40_000,
        local_port: 443,
        ip_id: 1,
    };
    let mut now_ns: u64 = 1_000_000;
    let mut rx_sink = Vec::new();

    let steps = u.int_in_range(1usize..=MAX_STEPS).unwrap_or(1);
    for _ in 0..steps {
        let Ok(op) = u.int_in_range(0u8..=11) else {
            break;
        };
        match op {
            0..=3 => inject_structured_tcp_segment(&mut u, &mut peer, now_ns, &mut peer_dev),
            4 => {
                // Inject ICMPv4 Fragmentation Needed PMTU quote.
                let mtu = u.int_in_range(500u16..=1600).unwrap_or(1200);
                let frame = build_icmp_frag_needed_frame(IcmpFragQuote {
                    dst_mac: SRV_MAC,
                    src_mac: PEER_MAC,
                    src_ip: PEER_IP,
                    dst_ip: SRV_IP,
                    quoted_src_port: peer.local_port,
                    quoted_dst_port: peer.peer_port,
                    quoted_seq: peer.last_seg_seq,
                    next_hop_mtu: mtu,
                });
                peer_dev.tx_burst(&mut vec![frame]);
            }
            5 => {
                // Advance time either arbitrarily or directly to the next armed TCP timer.
                if u.arbitrary().unwrap_or(false)
                    && let Some(dl) = stack.next_tcp_timer_deadline_ns()
                    && dl >= now_ns
                    && dl.saturating_sub(now_ns) <= 65_000_000_000
                {
                    now_ns = dl;
                } else {
                    let step_ns = u
                        .int_in_range(100_000u64..=250_000_000)
                        .unwrap_or(1_000_000);
                    now_ns = now_ns.saturating_add(step_ns);
                }
            }
            6 => {
                // Initiate an active connect from `stack` to `PEER_IP`.
                if active_connect.is_none()
                    && streams.len() < 4
                    && let Ok(fut) =
                        stack.connect_tcp(SocketAddrV4::new(PEER_IP, peer.peer_port), None)
                {
                    if let Some(addr) = fut.local_addr() {
                        peer.local_port = addr.port();
                    }
                    active_connect = Some(fut);
                }
            }
            7 => {
                // App write to an established stream.
                if let Some(stream) = streams.first_mut() {
                    let len = u.int_in_range(1usize..=4096).unwrap_or(64);
                    let buf = vec![0x5au8; len];
                    let _ = poll_write_some(stream, &buf);
                }
            }
            8 => {
                // App read from established streams.
                for stream in &mut streams {
                    rx_sink.clear();
                    poll_read_some(stream, &mut rx_sink);
                }
            }
            9 => {
                // App half-close (SHUT_WR) on first stream.
                if let Some(stream) = streams.first_mut() {
                    poll_shutdown_once(stream);
                }
            }
            10 => {
                // Drop a stream or rotate peer port to exercise TIME_WAIT / RST / teardown.
                if !streams.is_empty() {
                    let _ = streams.pop();
                } else {
                    peer.peer_port = 40_000 + u16::from(u.arbitrary::<u8>().unwrap_or(0) % 8);
                    peer.local_port = 443;
                }
            }
            _ => {
                // Drop and rebind listener to exercise orphan SYN_RECEIVED reaping.
                if listener.is_some() {
                    listener = None;
                } else {
                    listener = stack.listen_tcp(Some(443)).ok();
                    peer.local_port = 443;
                }
            }
        }

        net.advance(now_ns);
        let _ = stack.poll_once(now_ns);
        assert!(
            stack.tcp_worker_ooo_bytes() <= WORKER_MAX_OOO_BYTES,
            "worker OOO budget exceeded: {} > {}",
            stack.tcp_worker_ooo_bytes(),
            WORKER_MAX_OOO_BYTES
        );

        if let Some(l) = listener.as_ref()
            && let Some(s) = poll_accept_once(l)
            && streams.len() < 4
        {
            streams.push(s);
        }
        if let Some(fut) = active_connect.as_mut()
            && let Some(s) = poll_connect_once(fut)
        {
            active_connect = None;
            streams.push(s);
        }

        // Observe outbound segments from `stack` so subsequent crafted packets can track `SND.NXT`.
        let mut rx = Vec::new();
        peer_dev.rx_burst(&mut rx, 16);
        for pkt in rx {
            if let Ok(eth) = EtherFrame::parse(&pkt.data)
                && eth.ethertype == ETHERTYPE_IPV4
                && let Ok(ip) = Ipv4Packet::parse(eth.payload, RxFrameMeta::default())
                && ip.proto == IP_PROTO_TCP
                && let Ok(seg) =
                    TcpSegment::parse(ip.src, ip.dst, ip.payload, RxFrameMeta::default())
            {
                let span = seg.payload.len() as u32
                    + u32::from((seg.flags & TCP_SYN) != 0)
                    + u32::from((seg.flags & TCP_FIN) != 0);
                if span > 0 {
                    peer.last_seg_seq = seg.seq;
                }
                peer.stack_seq_seen = seg.seq.wrapping_add(span);
                peer.local_port = seg.src_port;
                peer.peer_port = seg.dst_port;
            }
        }
    }

    stack.shutdown_tcp();
    assert_eq!(stack.tcp_worker_ooo_bytes(), 0);
}

struct IcmpFragQuote {
    dst_mac: MacAddr,
    src_mac: MacAddr,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    quoted_src_port: u16,
    quoted_dst_port: u16,
    quoted_seq: u32,
    next_hop_mtu: u16,
}

fn build_icmp_frag_needed_frame(quote: IcmpFragQuote) -> TxPacket {
    let mut frame = Vec::with_capacity(70);
    frame.extend_from_slice(quote.dst_mac.as_bytes());
    frame.extend_from_slice(quote.src_mac.as_bytes());
    frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    let ip_start = frame.len();
    let total_len: u16 = 20 + 8 + 28;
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
    frame.extend_from_slice(&quote.src_ip.octets());
    frame.extend_from_slice(&quote.dst_ip.octets());
    let ip_ck = ipv4_header_checksum(&frame[ip_start..ip_start + 20]);
    frame[ip_start + 10..ip_start + 12].copy_from_slice(&ip_ck.to_be_bytes());

    let icmp_start = frame.len();
    frame.extend_from_slice(&[
        ICMP_TYPE_DEST_UNREACH,
        ICMP_CODE_FRAG_NEEDED,
        0x00,
        0x00,
        0x00,
        0x00,
        (quote.next_hop_mtu >> 8) as u8,
        quote.next_hop_mtu as u8,
    ]);
    // Quoted inner IPv4 header + 8 bytes of TCP header (originally sent by `dst_ip` -> `src_ip`).
    let q_ip_start = frame.len();
    frame.extend_from_slice(&[
        0x45,
        0x00,
        0x05,
        0xdc,
        0x00,
        0x02,
        0x40,
        0x00,
        64,
        IP_PROTO_TCP,
        0x00,
        0x00,
    ]);
    frame.extend_from_slice(&quote.dst_ip.octets());
    frame.extend_from_slice(&quote.src_ip.octets());
    let q_ck = ipv4_header_checksum(&frame[q_ip_start..q_ip_start + 20]);
    frame[q_ip_start + 10..q_ip_start + 12].copy_from_slice(&q_ck.to_be_bytes());
    frame.extend_from_slice(&quote.quoted_src_port.to_be_bytes());
    frame.extend_from_slice(&quote.quoted_dst_port.to_be_bytes());
    frame.extend_from_slice(&quote.quoted_seq.to_be_bytes());

    let icmp_ck = ipv4_header_checksum(&frame[icmp_start..]);
    frame[icmp_start + 2..icmp_start + 4].copy_from_slice(&icmp_ck.to_be_bytes());

    TxPacket {
        data: frame,
        meta: TxFrameMeta::default(),
    }
}

fn maybe_inject_pmtu_for_live_segment(
    u: &mut Unstructured<'_>,
    net: &SimNetwork,
    c_stack: &mut NetStack<SimPacketDevice>,
    s_stack: &mut NetStack<SimPacketDevice>,
    now_ns: &mut u64,
) -> bool {
    // Observe a live in-flight data segment before `s_stack` ACKs it so the ICMP
    // Fragmentation Needed quote satisfies RFC 5961 [SND.UNA, SND.NXT) on `c_stack`.
    *now_ns += 250_000;
    net.advance(*now_ns);
    let mut tap = Vec::new();
    s_stack.device_mut().rx_burst(&mut tap, 1);
    let Some(pkt) = tap.pop() else {
        return false;
    };
    let mut injected = false;
    if let Ok(eth) = EtherFrame::parse(&pkt.data)
        && eth.ethertype == ETHERTYPE_IPV4
        && let Ok(ip) = Ipv4Packet::parse(eth.payload, RxFrameMeta::default())
        && ip.proto == IP_PROTO_TCP
        && let Ok(seg) = TcpSegment::parse(ip.src, ip.dst, ip.payload, RxFrameMeta::default())
        && !seg.payload.is_empty()
    {
        let mtu = u.int_in_range(576u16..=1280).unwrap_or(1000);
        let frag = build_icmp_frag_needed_frame(IcmpFragQuote {
            dst_mac: PEER_MAC,
            src_mac: SRV_MAC,
            src_ip: SRV_IP,
            dst_ip: PEER_IP,
            quoted_src_port: seg.src_port,
            quoted_dst_port: seg.dst_port,
            quoted_seq: seg.seq,
            next_hop_mtu: mtu,
        });
        s_stack.device_mut().tx_burst(&mut vec![frag]);
        injected = true;
    }
    c_stack.device_mut().tx_burst(&mut vec![TxPacket {
        data: pkt.data,
        meta: TxFrameMeta::default(),
    }]);
    injected
}

fn run_named_scenario(tag: &str, tail: &[u8]) {
    let mut u = Unstructured::new(tail);
    let seed = u.arbitrary::<u64>().unwrap_or(0xA1B2_C3D4);
    let payload_len = u.int_in_range(2048usize..=16 * 1024).unwrap_or(8 * 1024);
    let (cc_choice, ecn_choice, mut profile, inject_pmtu) = match tag {
        "ecn-cubic" => (
            0u8,
            1u8,
            LinkProfile::default()
                .with_latency_ns(200_000)
                .with_bandwidth_bps(50_000_000)
                .with_ecn_mark_threshold_bytes(2 * 1024),
            false,
        ),
        "dctcp-ce" => (
            1u8,
            2u8,
            LinkProfile::default()
                .with_latency_ns(200_000)
                .with_bandwidth_bps(50_000_000)
                .with_ecn_mark_threshold_bytes(2 * 1024),
            false,
        ),
        "swift-delay" => (
            2u8,
            0u8,
            LinkProfile::default()
                .with_latency_ns(200_000)
                .with_bandwidth_bps(50_000_000)
                .with_max_queue_bytes(32 * 1024),
            false,
        ),
        "ooo-sack" => (
            0u8,
            0u8,
            LinkProfile::default()
                .with_latency_ns(300_000)
                .with_loss_ppm(50_000)
                .with_reorder_ppm(250_000),
            false,
        ),
        "pmtu-close" => (
            0u8,
            1u8,
            LinkProfile::default().with_latency_ns(200_000),
            true,
        ),
        _ => return,
    };
    profile = profile.with_seed(seed);

    let net = SimNetwork::new(profile);
    let mut c_stack = make_stack(
        &net,
        EndpointSpec {
            mac: PEER_MAC,
            ip: PEER_IP,
            peer_ip: SRV_IP,
            peer_mac: SRV_MAC,
            cc_choice,
            ecn_choice,
        },
    );
    let mut s_stack = make_stack(
        &net,
        EndpointSpec {
            mac: SRV_MAC,
            ip: SRV_IP,
            peer_ip: PEER_IP,
            peer_mac: PEER_MAC,
            cc_choice,
            ecn_choice,
        },
    );

    let listener = s_stack.listen_tcp(Some(8443)).expect("listen");
    let mut cf = c_stack
        .connect_tcp(SocketAddrV4::new(SRV_IP, 8443), None)
        .expect("connect");

    let mut now_ns = 0u64;
    let mut c_stream = None;
    let mut s_stream = None;
    for _ in 0..400 {
        now_ns += 500_000;
        net.advance(now_ns);
        c_stack.poll_once(now_ns);
        s_stack.poll_once(now_ns);
        if c_stream.is_none() {
            c_stream = poll_connect_once(&mut cf);
        }
        if s_stream.is_none() {
            s_stream = poll_accept_once(&listener);
        }
        if c_stream.is_some() && s_stream.is_some() {
            break;
        }
    }
    let (Some(mut cs), Some(mut ss)) = (c_stream, s_stream) else {
        return;
    };

    let payload = vec![u.arbitrary::<u8>().unwrap_or(0xab); payload_len];
    let mut sent = 0usize;
    let mut got = Vec::new();
    let mut pmtu_injected = false;
    for _ in 0..600 {
        if sent < payload.len() {
            sent += poll_write_some(&mut cs, &payload[sent..]);
        } else {
            poll_shutdown_once(&mut cs);
        }
        now_ns += 500_000;
        net.advance(now_ns);
        c_stack.poll_once(now_ns);
        if inject_pmtu && !pmtu_injected {
            pmtu_injected = maybe_inject_pmtu_for_live_segment(
                &mut u,
                &net,
                &mut c_stack,
                &mut s_stack,
                &mut now_ns,
            );
        }
        s_stack.poll_once(now_ns);
        assert!(c_stack.tcp_worker_ooo_bytes() <= WORKER_MAX_OOO_BYTES);
        assert!(s_stack.tcp_worker_ooo_bytes() <= WORKER_MAX_OOO_BYTES);
        poll_read_some(&mut ss, &mut got);
        if got.len() == payload.len() {
            break;
        }
    }
    assert_eq!(got.as_slice(), &payload[..got.len()]);
    drop((cs, ss, listener));
    c_stack.shutdown_tcp();
    s_stack.shutdown_tcp();
    assert_eq!(c_stack.tcp_worker_ooo_bytes(), 0);
    assert_eq!(s_stack.tcp_worker_ooo_bytes(), 0);
}
