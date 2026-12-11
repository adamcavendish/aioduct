use std::net::Ipv4Addr;

use quinn::udp::EcnCodepoint;

use crate::checksum::{
    ipv4_header_checksum, ipv4_pseudo_header_sum, ipv4_udp_checksum, verify_ipv4_udp_checksum,
};
use crate::device::{MacAddr, OffloadCaps, RxFrameMeta, TxFrameMeta, TxPacket};
use crate::error::NetError;

/// EtherType for IPv4 (RFC 791).
pub const ETHERTYPE_IPV4: u16 = 0x0800;
/// EtherType for ARP (RFC 826).
pub const ETHERTYPE_ARP: u16 = 0x0806;
/// EtherType for IEEE 802.1Q VLAN tag.
pub const ETHERTYPE_VLAN: u16 = 0x8100;

/// IPv4 protocol number for ICMP (RFC 792).
pub const IP_PROTO_ICMP: u8 = 1;
/// IPv4 protocol number for UDP (RFC 768).
pub const IP_PROTO_UDP: u8 = 17;

/// Minimum Ethernet frame payload size (without FCS).
pub const ETH_MIN_FRAME_LEN: usize = 60;
/// Ethernet II header length without VLAN tag.
pub const ETH_HDR_LEN: usize = 14;
/// 802.1Q VLAN tag length.
pub const VLAN_TAG_LEN: usize = 4;
/// IPv4 header length without options.
pub const IPV4_MIN_HDR_LEN: usize = 20;
/// UDP header length.
pub const UDP_HDR_LEN: usize = 8;
/// ARP packet length for Ethernet/IPv4.
pub const ARP_PKT_LEN: usize = 28;
/// ICMPv4 header length.
pub const ICMP_HDR_LEN: usize = 8;
/// Minimum RFC 792 Destination Unreachable payload length: 8B ICMP + 20B IPv4 + 8B original data.
const ICMP_DEST_UNREACH_MIN_LEN: usize = ICMP_HDR_LEN + IPV4_MIN_HDR_LEN + 8;

/// ARP opcode for request (RFC 826).
pub const ARP_OP_REQUEST: u16 = 1;
/// ARP opcode for reply (RFC 826).
pub const ARP_OP_REPLY: u16 = 2;

/// ICMPv4 Echo Reply type (RFC 792).
pub const ICMP_TYPE_ECHO_REPLY: u8 = 0;
/// ICMPv4 Destination Unreachable type (RFC 792).
pub const ICMP_TYPE_DEST_UNREACH: u8 = 3;
/// ICMPv4 Echo Request type (RFC 792).
pub const ICMP_TYPE_ECHO_REQUEST: u8 = 8;
/// ICMPv4 code for Fragmentation Needed / DF set (RFC 792 / RFC 1191).
pub const ICMP_CODE_FRAG_NEEDED: u8 = 4;

/// Parsed Ethernet II frame (with optional single 802.1Q VLAN tag).
#[derive(Clone, Copy, Debug)]
pub struct EtherFrame<'a> {
    /// Destination MAC address.
    pub dst_mac: MacAddr,
    /// Source MAC address.
    pub src_mac: MacAddr,
    /// Optional 12-bit 802.1Q VLAN identifier.
    pub vlan_id: Option<u16>,
    /// Inner EtherType after stripping any 802.1Q tag.
    pub ethertype: u16,
    /// Total L2 header length in bytes (14, or 18 with 802.1Q VLAN).
    pub header_len: usize,
    /// Frame payload slice.
    pub payload: &'a [u8],
}

impl<'a> EtherFrame<'a> {
    /// Parse an Ethernet II frame, stripping a single 802.1Q VLAN tag if present.
    pub fn parse(frame: &'a [u8]) -> Result<Self, NetError> {
        if frame.len() < ETH_HDR_LEN {
            return Err(NetError::MalformedPacket("ethernet frame shorter than 14B"));
        }
        let dst_mac = MacAddr::new([frame[0], frame[1], frame[2], frame[3], frame[4], frame[5]]);
        let src_mac = MacAddr::new([frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]]);
        let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        let mut offset = ETH_HDR_LEN;
        let mut vlan_id = None;
        if ethertype == ETHERTYPE_VLAN {
            if frame.len() < ETH_HDR_LEN + VLAN_TAG_LEN {
                return Err(NetError::MalformedPacket("truncated 802.1Q VLAN header"));
            }
            let tci = u16::from_be_bytes([frame[14], frame[15]]);
            vlan_id = Some(tci & 0x0fff);
            ethertype = u16::from_be_bytes([frame[16], frame[17]]);
            offset += VLAN_TAG_LEN;
        }
        Ok(Self {
            dst_mac,
            src_mac,
            vlan_id,
            ethertype,
            header_len: offset,
            payload: &frame[offset..],
        })
    }
}

/// Parsed Ethernet/IPv4 ARP packet (RFC 826).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpPacket {
    /// Operation (`1` = Request, `2` = Reply).
    pub opcode: u16,
    /// Sender hardware (MAC) address.
    pub sender_mac: MacAddr,
    /// Sender IPv4 address.
    pub sender_ip: Ipv4Addr,
    /// Target hardware (MAC) address.
    pub target_mac: MacAddr,
    /// Target IPv4 address.
    pub target_ip: Ipv4Addr,
}

impl ArpPacket {
    /// Parse an Ethernet/IPv4 ARP packet.
    pub fn parse(bytes: &[u8]) -> Result<Self, NetError> {
        if bytes.len() < ARP_PKT_LEN {
            return Err(NetError::MalformedPacket("ARP packet shorter than 28B"));
        }
        let htype = u16::from_be_bytes([bytes[0], bytes[1]]);
        let ptype = u16::from_be_bytes([bytes[2], bytes[3]]);
        let hlen = bytes[4];
        let plen = bytes[5];
        if htype != 1 || ptype != ETHERTYPE_IPV4 || hlen != 6 || plen != 4 {
            return Err(NetError::MalformedPacket(
                "unsupported ARP hardware/protocol",
            ));
        }
        let opcode = u16::from_be_bytes([bytes[6], bytes[7]]);
        let sender_mac = MacAddr::new([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13],
        ]);
        let sender_ip = Ipv4Addr::new(bytes[14], bytes[15], bytes[16], bytes[17]);
        let target_mac = MacAddr::new([
            bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let target_ip = Ipv4Addr::new(bytes[24], bytes[25], bytes[26], bytes[27]);
        Ok(Self {
            opcode,
            sender_mac,
            sender_ip,
            target_mac,
            target_ip,
        })
    }
}

/// Parsed IPv4 packet (RFC 791).
#[derive(Clone, Copy, Debug)]
pub struct Ipv4Packet<'a> {
    /// Source IPv4 address.
    pub src: Ipv4Addr,
    /// Destination IPv4 address.
    pub dst: Ipv4Addr,
    /// IPv4 protocol number.
    pub proto: u8,
    /// Optional RFC 3168 ECN codepoint decoded from the TOS byte.
    pub ecn: Option<EcnCodepoint>,
    /// IPv4 header length in bytes (`IHL * 4`).
    pub header_len: usize,
    /// IPv4 payload slice (stripped of Ethernet padding).
    pub payload: &'a [u8],
}

impl<'a> Ipv4Packet<'a> {
    /// Parse and validate an IPv4 packet, rejecting fragmented packets and bad checksums.
    pub fn parse(bytes: &'a [u8], meta: RxFrameMeta) -> Result<Self, NetError> {
        if bytes.len() < IPV4_MIN_HDR_LEN {
            return Err(NetError::MalformedPacket("IPv4 packet shorter than 20B"));
        }
        let ver_ihl = bytes[0];
        if (ver_ihl >> 4) != 4 {
            return Err(NetError::MalformedPacket("IPv4 version != 4"));
        }
        let ihl = usize::from(ver_ihl & 0x0f) * 4;
        if ihl < IPV4_MIN_HDR_LEN || ihl > bytes.len() {
            return Err(NetError::MalformedPacket("invalid IPv4 IHL"));
        }
        let total_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        if total_len < ihl || total_len > bytes.len() {
            return Err(NetError::MalformedPacket("invalid IPv4 total_len"));
        }
        let flags_frag = u16::from_be_bytes([bytes[6], bytes[7]]);
        // Reject MF (0x2000) or non-zero fragment offset (0x1fff).
        if (flags_frag & 0x3fff) != 0 {
            return Err(NetError::MalformedPacket(
                "fragmented IPv4 packet unsupported",
            ));
        }
        if meta.rx_ipv4_cksum_bad {
            return Err(NetError::MalformedPacket("hardware IPv4 checksum failed"));
        }
        if !meta.rx_ipv4_cksum_good && ipv4_header_checksum(&bytes[..ihl]) != 0 {
            return Err(NetError::MalformedPacket("software IPv4 checksum failed"));
        }
        let ecn = EcnCodepoint::from_bits(bytes[1] & 0x03);
        let proto = bytes[9];
        let src = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
        let dst = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);
        Ok(Self {
            src,
            dst,
            proto,
            ecn,
            header_len: ihl,
            payload: &bytes[ihl..total_len],
        })
    }
}

/// Parsed UDP datagram (RFC 768).
#[derive(Clone, Copy, Debug)]
pub struct UdpDatagram<'a> {
    /// Source UDP port.
    pub src_port: u16,
    /// Destination UDP port.
    pub dst_port: u16,
    /// UDP payload slice.
    pub payload: &'a [u8],
}

impl<'a> UdpDatagram<'a> {
    /// Parse and validate an IPv4 UDP datagram.
    pub fn parse(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        bytes: &'a [u8],
        meta: RxFrameMeta,
    ) -> Result<Self, NetError> {
        if bytes.len() < UDP_HDR_LEN {
            return Err(NetError::MalformedPacket("UDP datagram shorter than 8B"));
        }
        let udp_len = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
        if udp_len < UDP_HDR_LEN || udp_len > bytes.len() {
            return Err(NetError::MalformedPacket("invalid UDP length"));
        }
        let udp_slice = &bytes[..udp_len];
        if meta.rx_udp_cksum_bad {
            return Err(NetError::MalformedPacket("hardware UDP checksum failed"));
        }
        if !meta.rx_udp_cksum_good && !verify_ipv4_udp_checksum(src_ip, dst_ip, udp_slice) {
            return Err(NetError::MalformedPacket("software UDP checksum failed"));
        }
        let src_port = u16::from_be_bytes([udp_slice[0], udp_slice[1]]);
        let dst_port = u16::from_be_bytes([udp_slice[2], udp_slice[3]]);
        Ok(Self {
            src_port,
            dst_port,
            payload: &udp_slice[UDP_HDR_LEN..],
        })
    }
}

/// Parsed ICMPv4 message (RFC 792).
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum IcmpMessage<'a> {
    /// ICMP Echo Request (type 8, code 0).
    EchoRequest {
        /// Echo identifier.
        identifier: u16,
        /// Echo sequence number.
        sequence: u16,
        /// Echo payload bytes.
        payload: &'a [u8],
    },
    /// ICMP Destination Unreachable / Fragmentation Needed (type 3, code 4).
    FragmentationNeeded {
        /// Reported next-hop MTU (RFC 1191).
        next_hop_mtu: u16,
    },
    /// Other ICMP message ignored by the UDP stack.
    Other {
        /// ICMP message type.
        icmp_type: u8,
        /// ICMP message code.
        code: u8,
    },
}

impl<'a> IcmpMessage<'a> {
    /// Parse and checksum-verify an ICMPv4 message.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, NetError> {
        if bytes.len() < ICMP_HDR_LEN {
            return Err(NetError::MalformedPacket("ICMP packet shorter than 8B"));
        }
        if ipv4_header_checksum(bytes) != 0 {
            return Err(NetError::MalformedPacket("invalid ICMP checksum"));
        }
        let icmp_type = bytes[0];
        let code = bytes[1];
        match (icmp_type, code) {
            (ICMP_TYPE_ECHO_REQUEST, 0) => Ok(Self::EchoRequest {
                identifier: u16::from_be_bytes([bytes[4], bytes[5]]),
                sequence: u16::from_be_bytes([bytes[6], bytes[7]]),
                payload: &bytes[ICMP_HDR_LEN..],
            }),
            (ICMP_TYPE_DEST_UNREACH, ICMP_CODE_FRAG_NEEDED) => {
                if bytes.len() < ICMP_DEST_UNREACH_MIN_LEN {
                    return Err(NetError::MalformedPacket(
                        "ICMP Fragmentation Needed shorter than 36B",
                    ));
                }
                Ok(Self::FragmentationNeeded {
                    next_hop_mtu: u16::from_be_bytes([bytes[6], bytes[7]]),
                })
            }
            _ => Ok(Self::Other { icmp_type, code }),
        }
    }
}

fn push_eth_header(
    buf: &mut Vec<u8>,
    dst_mac: MacAddr,
    src_mac: MacAddr,
    vlan_id: Option<u16>,
    ethertype: u16,
) -> u8 {
    buf.extend_from_slice(dst_mac.as_bytes());
    buf.extend_from_slice(src_mac.as_bytes());
    if let Some(vid) = vlan_id {
        buf.extend_from_slice(&ETHERTYPE_VLAN.to_be_bytes());
        buf.extend_from_slice(&(vid & 0x0fff).to_be_bytes());
        buf.extend_from_slice(&ethertype.to_be_bytes());
        (ETH_HDR_LEN + VLAN_TAG_LEN) as u8
    } else {
        buf.extend_from_slice(&ethertype.to_be_bytes());
        ETH_HDR_LEN as u8
    }
}

/// Build an Ethernet/IPv4 ARP Request or Reply frame.
#[must_use]
pub fn build_arp_frame(
    mut buf: Vec<u8>,
    dst_mac: MacAddr,
    src_mac: MacAddr,
    vlan_id: Option<u16>,
    arp: ArpPacket,
) -> TxPacket {
    buf.clear();
    let l2_len = push_eth_header(&mut buf, dst_mac, src_mac, vlan_id, ETHERTYPE_ARP);
    buf.extend_from_slice(&1u16.to_be_bytes()); // HTYPE Ethernet
    buf.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes()); // PTYPE IPv4
    buf.push(6); // HLEN
    buf.push(4); // PLEN
    buf.extend_from_slice(&arp.opcode.to_be_bytes());
    buf.extend_from_slice(arp.sender_mac.as_bytes());
    buf.extend_from_slice(&arp.sender_ip.octets());
    buf.extend_from_slice(arp.target_mac.as_bytes());
    buf.extend_from_slice(&arp.target_ip.octets());
    if buf.len() < ETH_MIN_FRAME_LEN {
        buf.resize(ETH_MIN_FRAME_LEN, 0);
    }
    TxPacket {
        data: buf,
        meta: TxFrameMeta {
            tx_ipv4_cksum: false,
            tx_udp_cksum: false,
            l2_len,
            l3_len: 0,
        },
    }
}

/// Parameters for serializing an Ethernet/IPv4 ICMP Echo Reply frame.
#[derive(Clone, Copy, Debug)]
pub struct IcmpEchoReplyParams {
    /// Destination Ethernet MAC address.
    pub dst_mac: MacAddr,
    /// Source Ethernet MAC address.
    pub src_mac: MacAddr,
    /// Optional 802.1Q VLAN ID.
    pub vlan_id: Option<u16>,
    /// Source IPv4 address.
    pub src_ip: Ipv4Addr,
    /// Destination IPv4 address.
    pub dst_ip: Ipv4Addr,
    /// IPv4 identification field.
    pub ip_id: u16,
    /// ICMP echo identifier.
    pub identifier: u16,
    /// ICMP echo sequence number.
    pub sequence: u16,
}

struct Ipv4HeaderParams {
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    proto: u8,
    payload_len: usize,
    ip_id: u16,
    tos: u8,
    dont_fragment: bool,
    offload_cksum: bool,
}

fn push_ipv4_header(buf: &mut Vec<u8>, params: Ipv4HeaderParams) {
    let ip_start = buf.len();
    let total_len = (IPV4_MIN_HDR_LEN + params.payload_len) as u16;
    let flags_hi = if params.dont_fragment { 0x40 } else { 0x00 };
    buf.extend_from_slice(&[
        0x45,
        params.tos,
        (total_len >> 8) as u8,
        total_len as u8,
        (params.ip_id >> 8) as u8,
        params.ip_id as u8,
        flags_hi,
        0x00,
        64, // TTL
        params.proto,
        0x00,
        0x00,
    ]);
    buf.extend_from_slice(&params.src_ip.octets());
    buf.extend_from_slice(&params.dst_ip.octets());
    if !params.offload_cksum {
        let ip_cksum = ipv4_header_checksum(&buf[ip_start..ip_start + IPV4_MIN_HDR_LEN]);
        buf[ip_start + 10..ip_start + 12].copy_from_slice(&ip_cksum.to_be_bytes());
    }
}

/// Build an Ethernet/IPv4 ICMP Echo Reply frame.
#[must_use]
pub fn build_icmp_echo_reply_frame(
    mut buf: Vec<u8>,
    params: IcmpEchoReplyParams,
    payload: &[u8],
    offloads: OffloadCaps,
) -> TxPacket {
    buf.clear();
    let l2_len = push_eth_header(
        &mut buf,
        params.dst_mac,
        params.src_mac,
        params.vlan_id,
        ETHERTYPE_IPV4,
    );
    push_ipv4_header(
        &mut buf,
        Ipv4HeaderParams {
            src_ip: params.src_ip,
            dst_ip: params.dst_ip,
            proto: IP_PROTO_ICMP,
            payload_len: ICMP_HDR_LEN + payload.len(),
            ip_id: params.ip_id,
            tos: 0,
            dont_fragment: true,
            offload_cksum: offloads.tx_ipv4_cksum,
        },
    );
    let icmp_start = buf.len();
    buf.push(ICMP_TYPE_ECHO_REPLY);
    buf.push(0);
    buf.extend_from_slice(&[0x00, 0x00]); // checksum placeholder
    buf.extend_from_slice(&params.identifier.to_be_bytes());
    buf.extend_from_slice(&params.sequence.to_be_bytes());
    buf.extend_from_slice(payload);
    let icmp_cksum = ipv4_header_checksum(&buf[icmp_start..]);
    buf[icmp_start + 2..icmp_start + 4].copy_from_slice(&icmp_cksum.to_be_bytes());
    if buf.len() < ETH_MIN_FRAME_LEN {
        buf.resize(ETH_MIN_FRAME_LEN, 0);
    }
    TxPacket {
        data: buf,
        meta: TxFrameMeta {
            tx_ipv4_cksum: offloads.tx_ipv4_cksum,
            tx_udp_cksum: false,
            l2_len,
            l3_len: IPV4_MIN_HDR_LEN as u8,
        },
    }
}

/// Parameters for serializing an Ethernet/IPv4/UDP datagram.
#[derive(Clone, Copy, Debug)]
pub struct UdpFrameParams {
    /// Destination Ethernet MAC address.
    pub dst_mac: MacAddr,
    /// Source Ethernet MAC address.
    pub src_mac: MacAddr,
    /// Optional 802.1Q VLAN ID.
    pub vlan_id: Option<u16>,
    /// Source IPv4 address.
    pub src_ip: Ipv4Addr,
    /// Destination IPv4 address.
    pub dst_ip: Ipv4Addr,
    /// Source UDP port.
    pub src_port: u16,
    /// Destination UDP port.
    pub dst_port: u16,
    /// IPv4 identification field.
    pub ip_id: u16,
    /// Optional RFC 3168 ECN codepoint.
    pub ecn: Option<EcnCodepoint>,
    /// Set the IPv4 Don't Fragment flag (recommended for QUIC PMTUD).
    pub dont_fragment: bool,
}

/// Serialize an Ethernet/IPv4/UDP frame, honoring hardware checksum offloads when enabled.
#[must_use]
pub fn build_udp_frame(
    mut buf: Vec<u8>,
    params: UdpFrameParams,
    payload: &[u8],
    offloads: OffloadCaps,
) -> TxPacket {
    buf.clear();
    let l2_len = push_eth_header(
        &mut buf,
        params.dst_mac,
        params.src_mac,
        params.vlan_id,
        ETHERTYPE_IPV4,
    );
    let udp_len = (UDP_HDR_LEN + payload.len()) as u16;
    let tos = params.ecn.map_or(0u8, |codepoint| codepoint as u8);
    push_ipv4_header(
        &mut buf,
        Ipv4HeaderParams {
            src_ip: params.src_ip,
            dst_ip: params.dst_ip,
            proto: IP_PROTO_UDP,
            payload_len: usize::from(udp_len),
            ip_id: params.ip_id,
            tos,
            dont_fragment: params.dont_fragment,
            offload_cksum: offloads.tx_ipv4_cksum,
        },
    );

    let udp_cksum = if offloads.tx_udp_cksum {
        ipv4_pseudo_header_sum(params.src_ip, params.dst_ip, IP_PROTO_UDP, udp_len)
    } else {
        ipv4_udp_checksum(
            params.src_ip,
            params.dst_ip,
            params.src_port,
            params.dst_port,
            payload,
        )
    };
    buf.extend_from_slice(&params.src_port.to_be_bytes());
    buf.extend_from_slice(&params.dst_port.to_be_bytes());
    buf.extend_from_slice(&udp_len.to_be_bytes());
    buf.extend_from_slice(&udp_cksum.to_be_bytes());
    buf.extend_from_slice(payload);

    TxPacket {
        data: buf,
        meta: TxFrameMeta {
            tx_ipv4_cksum: offloads.tx_ipv4_cksum,
            tx_udp_cksum: offloads.tx_udp_cksum,
            l2_len,
            l3_len: IPV4_MIN_HDR_LEN as u8,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_frame_roundtrip_with_vlan_and_ecn() {
        let src_mac = MacAddr::new([0x02, 0, 0, 0, 0, 1]);
        let dst_mac = MacAddr::new([0x02, 0, 0, 0, 0, 2]);
        let src_ip = Ipv4Addr::new(10, 10, 0, 1);
        let dst_ip = Ipv4Addr::new(10, 10, 0, 2);
        let payload = b"quic-initial-packet";
        let tx = build_udp_frame(
            Vec::new(),
            UdpFrameParams {
                dst_mac,
                src_mac,
                vlan_id: Some(100),
                src_ip,
                dst_ip,
                src_port: 40001,
                dst_port: 443,
                ip_id: 7,
                ecn: Some(EcnCodepoint::Ect0),
                dont_fragment: true,
            },
            payload,
            OffloadCaps::default(),
        );
        assert_eq!(tx.meta.l2_len, 18);
        assert_eq!(tx.meta.l3_len, 20);
        assert!(!tx.meta.tx_ipv4_cksum);
        assert!(!tx.meta.tx_udp_cksum);

        let eth = EtherFrame::parse(&tx.data).unwrap();
        assert_eq!(eth.dst_mac, dst_mac);
        assert_eq!(eth.src_mac, src_mac);
        assert_eq!(eth.vlan_id, Some(100));
        assert_eq!(eth.ethertype, ETHERTYPE_IPV4);

        let ip = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()).unwrap();
        assert_eq!(ip.src, src_ip);
        assert_eq!(ip.dst, dst_ip);
        assert_eq!(ip.proto, IP_PROTO_UDP);
        assert_eq!(ip.ecn, Some(EcnCodepoint::Ect0));

        let udp = UdpDatagram::parse(ip.src, ip.dst, ip.payload, RxFrameMeta::default()).unwrap();
        assert_eq!(udp.src_port, 40001);
        assert_eq!(udp.dst_port, 443);
        assert_eq!(udp.payload, payload);
    }

    #[test]
    fn tx_checksum_offload_sets_zero_ip_cksum_and_pseudo_header_udp_cksum() {
        let src_ip = Ipv4Addr::new(10, 1, 2, 3);
        let dst_ip = Ipv4Addr::new(10, 1, 2, 4);
        let payload = b"offload-check";
        let tx = build_udp_frame(
            Vec::new(),
            UdpFrameParams {
                dst_mac: MacAddr::new([0x02, 0, 0, 0, 0, 2]),
                src_mac: MacAddr::new([0x02, 0, 0, 0, 0, 1]),
                vlan_id: None,
                src_ip,
                dst_ip,
                src_port: 50000,
                dst_port: 4433,
                ip_id: 1,
                ecn: None,
                dont_fragment: true,
            },
            payload,
            OffloadCaps {
                tx_ipv4_cksum: true,
                tx_udp_cksum: true,
                ..OffloadCaps::default()
            },
        );
        assert!(tx.meta.tx_ipv4_cksum);
        assert!(tx.meta.tx_udp_cksum);
        // IPv4 checksum bytes at offset 14 + 10..12 must be zero for DPDK offload.
        assert_eq!(&tx.data[24..26], &[0, 0]);
        // UDP checksum bytes at offset 14 + 20 + 6..8 must hold the pseudo-header sum.
        let expected_phdr =
            ipv4_pseudo_header_sum(src_ip, dst_ip, IP_PROTO_UDP, (8 + payload.len()) as u16);
        assert_eq!(
            u16::from_be_bytes([tx.data[40], tx.data[41]]),
            expected_phdr
        );
    }

    #[test]
    fn arp_and_icmp_roundtrip() {
        let arp = ArpPacket {
            opcode: ARP_OP_REQUEST,
            sender_mac: MacAddr::new([0x02, 1, 2, 3, 4, 5]),
            sender_ip: Ipv4Addr::new(10, 0, 0, 1),
            target_mac: MacAddr::ZERO,
            target_ip: Ipv4Addr::new(10, 0, 0, 2),
        };
        let frame = build_arp_frame(Vec::new(), MacAddr::BROADCAST, arp.sender_mac, None, arp);
        assert!(frame.data.len() >= ETH_MIN_FRAME_LEN);
        let eth = EtherFrame::parse(&frame.data).unwrap();
        assert_eq!(eth.ethertype, ETHERTYPE_ARP);
        assert_eq!(ArpPacket::parse(eth.payload).unwrap(), arp);

        let reply = build_icmp_echo_reply_frame(
            Vec::new(),
            IcmpEchoReplyParams {
                dst_mac: MacAddr::new([0x02, 1, 2, 3, 4, 5]),
                src_mac: MacAddr::new([0x02, 9, 8, 7, 6, 5]),
                vlan_id: None,
                src_ip: Ipv4Addr::new(10, 0, 0, 2),
                dst_ip: Ipv4Addr::new(10, 0, 0, 1),
                ip_id: 12,
                identifier: 0x1234,
                sequence: 0x0007,
            },
            b"ping",
            OffloadCaps::default(),
        );
        let eth = EtherFrame::parse(&reply.data).unwrap();
        let ip = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()).unwrap();
        assert_eq!(ip.proto, IP_PROTO_ICMP);
        let msg = IcmpMessage::parse(ip.payload).unwrap();
        assert!(matches!(
            msg,
            IcmpMessage::Other {
                icmp_type: ICMP_TYPE_ECHO_REPLY,
                code: 0
            }
        ));
    }

    #[test]
    fn icmp_fragmentation_needed_requires_rfc792_quoted_header() {
        let mut short = vec![
            ICMP_TYPE_DEST_UNREACH,
            ICMP_CODE_FRAG_NEEDED,
            0,
            0,
            0,
            0,
            0x05,
            0xdc,
        ];
        let ck = ipv4_header_checksum(&short);
        short[2..4].copy_from_slice(&ck.to_be_bytes());
        assert!(IcmpMessage::parse(&short).is_err());

        let mut full = vec![0u8; 36];
        full[0] = ICMP_TYPE_DEST_UNREACH;
        full[1] = ICMP_CODE_FRAG_NEEDED;
        full[6..8].copy_from_slice(&1400u16.to_be_bytes());
        full[8] = 0x45; // quoted IPv4 header start
        let ck = ipv4_header_checksum(&full);
        full[2..4].copy_from_slice(&ck.to_be_bytes());
        assert!(matches!(
            IcmpMessage::parse(&full).unwrap(),
            IcmpMessage::FragmentationNeeded { next_hop_mtu: 1400 }
        ));
    }
}
