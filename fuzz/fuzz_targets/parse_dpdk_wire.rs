#![no_main]

use std::net::Ipv4Addr;

use aioduct_dpdk_net::checksum::{
    ipv4_header_checksum, verify_ipv4_tcp_checksum, verify_ipv4_udp_checksum,
};
use aioduct_dpdk_net::wire::{
    ARP_OP_REPLY, ARP_OP_REQUEST, ArpPacket, ETHERTYPE_ARP, ETHERTYPE_IPV4, EcnCodepoint,
    EtherFrame, ICMP_TYPE_ECHO_REPLY, IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP,
    IcmpEchoReplyParams, IcmpMessage, Ipv4Packet, TcpFrameParams, TcpOptions, TcpSegment,
    UdpDatagram, UdpFrameParams, build_arp_frame, build_icmp_echo_reply_frame, build_tcp_frame,
    build_udp_frame, mark_ipv4_ecn_ce,
};
use aioduct_dpdk_net::{MacAddr, OffloadCaps, RxFrameMeta};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 8192;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_parsers(data);
    let mut u = Unstructured::new(data);
    let _ = fuzz_structured_roundtrips(&mut u);
});

fn fuzz_raw_parsers(data: &[u8]) {
    let good_meta = RxFrameMeta {
        rx_ipv4_cksum_good: true,
        rx_udp_cksum_good: true,
        rx_tcp_cksum_good: true,
        ..RxFrameMeta::default()
    };
    let bad_meta = RxFrameMeta {
        rx_ipv4_cksum_bad: true,
        rx_udp_cksum_bad: true,
        rx_tcp_cksum_bad: true,
        ..RxFrameMeta::default()
    };
    let default_meta = RxFrameMeta::default();

    // 1. Full L2 -> L3 -> L4 layered parse on arbitrary bytes.
    if let Ok(eth) = EtherFrame::parse(data) {
        assert_eq!(eth.header_len + eth.payload.len(), data.len());
        match eth.ethertype {
            ETHERTYPE_ARP => {
                let _ = ArpPacket::parse(eth.payload);
            }
            ETHERTYPE_IPV4 => {
                for meta in [default_meta, good_meta, bad_meta] {
                    if let Ok(ip) = Ipv4Packet::parse(eth.payload, meta) {
                        assert!(ip.header_len >= 20);
                        match ip.proto {
                            IP_PROTO_ICMP => {
                                let _ = IcmpMessage::parse(ip.payload);
                            }
                            IP_PROTO_UDP => {
                                let _ = UdpDatagram::parse(ip.src, ip.dst, ip.payload, meta);
                            }
                            IP_PROTO_TCP => {
                                if let Ok(seg) = TcpSegment::parse(ip.src, ip.dst, ip.payload, meta)
                                {
                                    assert!(seg.header_len >= 20 && seg.header_len <= 60);
                                    assert!(seg.options.sack_block_count <= 4);
                                    assert!(seg.options.window_scale.is_none_or(|ws| ws <= 14));
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }

    // 2. Direct standalone parser and checksum probes (no L2 wrapper required).
    let _ = ArpPacket::parse(data);
    let _ = IcmpMessage::parse(data);
    let _ = ipv4_header_checksum(data);

    let src_ip = Ipv4Addr::new(10, 0, 0, 1);
    let dst_ip = Ipv4Addr::new(10, 0, 0, 2);
    let _ = verify_ipv4_udp_checksum(src_ip, dst_ip, data);
    let _ = verify_ipv4_tcp_checksum(src_ip, dst_ip, data);

    for meta in [default_meta, good_meta] {
        let _ = Ipv4Packet::parse(data, meta);
        let _ = UdpDatagram::parse(src_ip, dst_ip, data, meta);
        let _ = TcpSegment::parse(src_ip, dst_ip, data, meta);
    }

    // 3. In-place ECN CE marking must only succeed on valid-checksum ECT IPv4 frames.
    let mut scratch = data.to_vec();
    if mark_ipv4_ecn_ce(&mut scratch) {
        let eth = EtherFrame::parse(&scratch).expect("marked frame must remain valid Ethernet");
        let ihl = usize::from(eth.payload[0] & 0x0f) * 4;
        assert_eq!(
            ipv4_header_checksum(&eth.payload[..ihl]),
            0,
            "marked frame must have valid IPv4 header checksum"
        );
        assert_eq!(eth.payload[1] & 0x03, 0x03);
        let is_frag = (u16::from_be_bytes([eth.payload[6], eth.payload[7]]) & 0x3fff) != 0;
        let parsed = Ipv4Packet::parse(eth.payload, default_meta);
        if is_frag {
            assert!(parsed.is_err());
        } else {
            let ip = parsed.expect("unfragmented marked frame must remain a valid IPv4 packet");
            assert_eq!(ip.ecn, Some(EcnCodepoint::Ce));
        }
    }
}

struct CommonFrameParams {
    dst_mac: MacAddr,
    src_mac: MacAddr,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    vlan_id: Option<u16>,
    ecn: Option<EcnCodepoint>,
    ip_id: u16,
    dont_fragment: bool,
    src_port: u16,
    dst_port: u16,
}

fn gen_ecn(u: &mut Unstructured<'_>) -> arbitrary::Result<Option<EcnCodepoint>> {
    match u.int_in_range(0u8..=3)? {
        0 => Ok(None),
        1 => Ok(Some(EcnCodepoint::Ect1)),
        2 => Ok(Some(EcnCodepoint::Ect0)),
        _ => Ok(Some(EcnCodepoint::Ce)),
    }
}

fn gen_vlan(u: &mut Unstructured<'_>) -> arbitrary::Result<Option<u16>> {
    if u.arbitrary()? {
        Ok(Some(u.int_in_range(0u16..=4095)?))
    } else {
        Ok(None)
    }
}

fn fuzz_structured_roundtrips(u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
    let common = CommonFrameParams {
        dst_mac: MacAddr::new(u.arbitrary::<[u8; 6]>()?),
        src_mac: MacAddr::new(u.arbitrary::<[u8; 6]>()?),
        src_ip: Ipv4Addr::from(u.arbitrary::<[u8; 4]>()?),
        dst_ip: Ipv4Addr::from(u.arbitrary::<[u8; 4]>()?),
        vlan_id: gen_vlan(u)?,
        ecn: gen_ecn(u)?,
        ip_id: u.arbitrary()?,
        dont_fragment: u.arbitrary()?,
        src_port: u.arbitrary()?,
        dst_port: u.arbitrary()?,
    };
    let payload_len = u.int_in_range(0usize..=1200)?;
    let mut payload = vec![0u8; payload_len];
    u.fill_buffer(&mut payload)?;

    roundtrip_arp(&common, u.arbitrary().unwrap_or(false));
    roundtrip_icmp(&common, &payload[..payload.len().min(256)]);
    roundtrip_udp(&common, &payload);
    roundtrip_tcp(&common, &payload, u);
    Ok(())
}

fn roundtrip_arp(common: &CommonFrameParams, is_request: bool) {
    let arp = ArpPacket {
        opcode: if is_request {
            ARP_OP_REQUEST
        } else {
            ARP_OP_REPLY
        },
        sender_mac: common.src_mac,
        sender_ip: common.src_ip,
        target_mac: common.dst_mac,
        target_ip: common.dst_ip,
    };
    let arp_tx = build_arp_frame(
        Vec::new(),
        common.dst_mac,
        common.src_mac,
        common.vlan_id,
        arp,
    );
    let eth = EtherFrame::parse(&arp_tx.data).expect("built ARP ethernet frame");
    assert_eq!(eth.vlan_id, common.vlan_id);
    assert_eq!(eth.ethertype, ETHERTYPE_ARP);
    assert_eq!(ArpPacket::parse(eth.payload).expect("built ARP"), arp);
}

fn roundtrip_icmp(common: &CommonFrameParams, icmp_payload: &[u8]) {
    let icmp_tx = build_icmp_echo_reply_frame(
        Vec::new(),
        IcmpEchoReplyParams {
            dst_mac: common.dst_mac,
            src_mac: common.src_mac,
            vlan_id: common.vlan_id,
            src_ip: common.src_ip,
            dst_ip: common.dst_ip,
            ip_id: common.ip_id,
            identifier: common.src_port,
            sequence: common.dst_port,
        },
        icmp_payload,
        OffloadCaps::default(),
    );
    let eth = EtherFrame::parse(&icmp_tx.data).expect("built ICMP ethernet frame");
    let ip = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()).expect("built ICMP IPv4");
    assert_eq!(ip.proto, IP_PROTO_ICMP);
    let msg = IcmpMessage::parse(ip.payload).expect("built ICMP message");
    assert!(matches!(
        msg,
        IcmpMessage::Other {
            icmp_type: ICMP_TYPE_ECHO_REPLY,
            code: 0
        }
    ));
}

fn roundtrip_udp(common: &CommonFrameParams, payload: &[u8]) {
    let udp_tx = build_udp_frame(
        Vec::new(),
        UdpFrameParams {
            dst_mac: common.dst_mac,
            src_mac: common.src_mac,
            vlan_id: common.vlan_id,
            src_ip: common.src_ip,
            dst_ip: common.dst_ip,
            src_port: common.src_port,
            dst_port: common.dst_port,
            ip_id: common.ip_id,
            ecn: common.ecn,
            dont_fragment: common.dont_fragment,
        },
        payload,
        OffloadCaps::default(),
    );
    let eth = EtherFrame::parse(&udp_tx.data).expect("built UDP ethernet frame");
    assert_eq!(eth.vlan_id, common.vlan_id);
    let ip = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()).expect("built UDP IPv4");
    assert_eq!(ip.ecn, common.ecn);
    assert_eq!(ip.proto, IP_PROTO_UDP);
    let udp = UdpDatagram::parse(ip.src, ip.dst, ip.payload, RxFrameMeta::default())
        .expect("built UDP datagram");
    assert_eq!(udp.src_port, common.src_port);
    assert_eq!(udp.dst_port, common.dst_port);
    assert_eq!(udp.payload, payload);
}

fn roundtrip_tcp(common: &CommonFrameParams, payload: &[u8], u: &mut Unstructured<'_>) {
    let seq = u.arbitrary().unwrap_or(0);
    let ack = u.arbitrary().unwrap_or(0);
    let flags = u.arbitrary().unwrap_or(0);
    let window = u.arbitrary().unwrap_or(0);
    let mut options = TcpOptions::default();
    if u.arbitrary().unwrap_or(false) {
        options.mss = Some(u.arbitrary().unwrap_or(1460));
    }
    if u.arbitrary().unwrap_or(false) {
        options.window_scale = Some(u.arbitrary().unwrap_or(7));
    }
    options.sack_permitted = u.arbitrary().unwrap_or(false);
    if u.arbitrary().unwrap_or(false) {
        options.timestamps = Some((u.arbitrary().unwrap_or(1), u.arbitrary().unwrap_or(2)));
    }
    let sack_count = u.int_in_range(0usize..=4).unwrap_or(0);
    for _ in 0..sack_count {
        let l = u.arbitrary().unwrap_or(0);
        let r = u.arbitrary().unwrap_or(0);
        options.push_sack_block(l, r);
    }

    let mut tcp_tx = build_tcp_frame(
        Vec::new(),
        TcpFrameParams {
            dst_mac: common.dst_mac,
            src_mac: common.src_mac,
            vlan_id: common.vlan_id,
            src_ip: common.src_ip,
            dst_ip: common.dst_ip,
            src_port: common.src_port,
            dst_port: common.dst_port,
            seq,
            ack,
            flags,
            window,
            ip_id: common.ip_id,
            ecn: common.ecn,
            dont_fragment: common.dont_fragment,
            options,
            tso_segsz: 0,
        },
        payload,
        OffloadCaps::default(),
    );
    let eth = EtherFrame::parse(&tcp_tx.data).expect("built TCP ethernet frame");
    assert_eq!(eth.vlan_id, common.vlan_id);
    let ip = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()).expect("built TCP IPv4");
    assert_eq!(ip.ecn, common.ecn);
    assert_eq!(ip.proto, IP_PROTO_TCP);
    let seg = TcpSegment::parse(ip.src, ip.dst, ip.payload, RxFrameMeta::default())
        .expect("built TCP segment");
    assert_eq!(seg.src_port, common.src_port);
    assert_eq!(seg.dst_port, common.dst_port);
    assert_eq!(seg.seq, seq);
    assert_eq!(seg.ack, ack);
    assert_eq!(seg.flags, flags);
    assert_eq!(seg.window, window);
    assert_eq!(seg.payload, payload);
    assert_eq!(seg.options.mss, options.mss);
    assert_eq!(seg.options.sack_permitted, options.sack_permitted);
    assert_eq!(
        seg.options.window_scale,
        options.window_scale.map(|ws| ws.min(14))
    );

    // RFC 3168 §5: mark_ipv4_ecn_ce transitions ONLY ECT(0)/ECT(1) -> CE.
    let should_mark = matches!(common.ecn, Some(EcnCodepoint::Ect0 | EcnCodepoint::Ect1));
    assert_eq!(mark_ipv4_ecn_ce(&mut tcp_tx.data), should_mark);
    if should_mark {
        let eth2 = EtherFrame::parse(&tcp_tx.data).expect("marked TCP ethernet");
        let ip2 = Ipv4Packet::parse(eth2.payload, RxFrameMeta::default()).expect("marked TCP IPv4");
        assert_eq!(ip2.ecn, Some(EcnCodepoint::Ce));
    }
}
