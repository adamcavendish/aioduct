use std::net::Ipv4Addr;

pub use quinn::udp::EcnCodepoint;

use crate::checksum::{
    ipv4_header_checksum, ipv4_pseudo_header_sum, ipv4_tcp_checksum, ipv4_udp_checksum,
    verify_ipv4_tcp_checksum, verify_ipv4_udp_checksum,
};
use crate::device::{MacAddr, OffloadCaps, RxFrameMeta, TxFrameMeta, TxPacket};
use crate::error::AioductDpdkNetError;

/// EtherType for IPv4 (RFC 791).
pub const ETHERTYPE_IPV4: u16 = 0x0800;
/// EtherType for ARP (RFC 826).
pub const ETHERTYPE_ARP: u16 = 0x0806;
/// EtherType for IEEE 802.1Q VLAN tag.
pub const ETHERTYPE_VLAN: u16 = 0x8100;

/// IPv4 protocol number for ICMP (RFC 792).
//= references/rfc/rfc792.txt
//# Protocol
//#
//#    ICMP = 1
pub const IP_PROTO_ICMP: u8 = 1;
/// IPv4 protocol number for TCP (RFC 9293).
pub const IP_PROTO_TCP: u8 = 6;
/// IPv4 protocol number for UDP (RFC 768).
//= references/rfc/rfc768.txt
//# This is protocol  17 (21 octal)  when used  in  the  Internet  Protocol.
pub const IP_PROTO_UDP: u8 = 17;

/// Minimum Ethernet frame payload size (without FCS).
pub const ETH_MIN_FRAME_LEN: usize = 60;
/// Ethernet II header length without VLAN tag.
pub const ETH_HDR_LEN: usize = 14;
/// 802.1Q VLAN tag length.
pub const VLAN_TAG_LEN: usize = 4;
/// IPv4 header length without options.
pub const IPV4_MIN_HDR_LEN: usize = 20;
/// Minimum TCP header length without options (RFC 9293).
pub const TCP_MIN_HDR_LEN: usize = 20;
/// Maximum TCP header length including options (RFC 9293).
pub const TCP_MAX_HDR_LEN: usize = 60;
/// UDP header length.
pub const UDP_HDR_LEN: usize = 8;

/// TCP FIN flag (RFC 9293).
pub const TCP_FIN: u8 = 0x01;
/// TCP SYN flag (RFC 9293).
pub const TCP_SYN: u8 = 0x02;
/// TCP RST flag (RFC 9293).
pub const TCP_RST: u8 = 0x04;
/// TCP PSH flag (RFC 9293).
pub const TCP_PSH: u8 = 0x08;
/// TCP ACK flag (RFC 9293).
pub const TCP_ACK: u8 = 0x10;
/// TCP URG flag (RFC 9293).
pub const TCP_URG: u8 = 0x20;
/// TCP ECE flag (RFC 3168).
pub const TCP_ECE: u8 = 0x40;
/// TCP CWR flag (RFC 3168).
pub const TCP_CWR: u8 = 0x80;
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
    pub fn parse(frame: &'a [u8]) -> Result<Self, AioductDpdkNetError> {
        if frame.len() < ETH_HDR_LEN {
            return Err(AioductDpdkNetError::MalformedPacket(
                "ethernet frame shorter than 14B",
            ));
        }
        let dst_mac = MacAddr::new([frame[0], frame[1], frame[2], frame[3], frame[4], frame[5]]);
        let src_mac = MacAddr::new([frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]]);
        let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        let mut offset = ETH_HDR_LEN;
        let mut vlan_id = None;
        if ethertype == ETHERTYPE_VLAN {
            if frame.len() < ETH_HDR_LEN + VLAN_TAG_LEN {
                return Err(AioductDpdkNetError::MalformedPacket(
                    "truncated 802.1Q VLAN header",
                ));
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
    pub fn parse(bytes: &[u8]) -> Result<Self, AioductDpdkNetError> {
        if bytes.len() < ARP_PKT_LEN {
            return Err(AioductDpdkNetError::MalformedPacket(
                "ARP packet shorter than 28B",
            ));
        }
        //= references/rfc/rfc826.txt
        //# 16.bit: (ar$hrd) Hardware address space (e.g., Ethernet,
        //# 		 Packet Radio Net.)
        //# 16.bit: (ar$pro) Protocol address space.  For Ethernet
        //# 		 hardware, this is from the set of type
        //# 		 fields ether_typ$<protocol>.
        //#  8.bit: (ar$hln) byte length of each hardware address
        //#  8.bit: (ar$pln) byte length of each protocol address
        //# 16.bit: (ar$op)  opcode (ares_op$REQUEST | ares_op$REPLY)
        let htype = u16::from_be_bytes([bytes[0], bytes[1]]);
        let ptype = u16::from_be_bytes([bytes[2], bytes[3]]);
        let hlen = bytes[4];
        let plen = bytes[5];
        if htype != 1 || ptype != ETHERTYPE_IPV4 || hlen != 6 || plen != 4 {
            return Err(AioductDpdkNetError::MalformedPacket(
                "unsupported ARP hardware/protocol",
            ));
        }
        //= references/rfc/rfc826.txt
        //# There are no padding bytes between addresses.  The packet data
        //# should be viewed as a byte stream in which only 3 byte pairs are
        //# defined to be words (ar$hrd, ar$pro and ar$op) which are sent
        //# most significant byte first (Ethernet/PDP-10 byte style).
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
    pub fn parse(bytes: &'a [u8], meta: RxFrameMeta) -> Result<Self, AioductDpdkNetError> {
        if bytes.len() < IPV4_MIN_HDR_LEN {
            return Err(AioductDpdkNetError::MalformedPacket(
                "IPv4 packet shorter than 20B",
            ));
        }
        let ver_ihl = bytes[0];
        //= references/rfc/rfc791.txt#section-3.1
        //# Version:  4 bits
        //#
        //#   The Version field indicates the format of the internet header.  This
        //#   document describes version 4.
        if (ver_ihl >> 4) != 4 {
            return Err(AioductDpdkNetError::MalformedPacket("IPv4 version != 4"));
        }
        //= references/rfc/rfc791.txt#section-3.1
        //# IHL:  4 bits
        //#
        //#   Internet Header Length is the length of the internet header in 32
        //#   bit words, and thus points to the beginning of the data.  Note that
        //#   the minimum value for a correct header is 5.
        let ihl = usize::from(ver_ihl & 0x0f) * 4;
        if ihl < IPV4_MIN_HDR_LEN || ihl > bytes.len() {
            return Err(AioductDpdkNetError::MalformedPacket("invalid IPv4 IHL"));
        }
        //= references/rfc/rfc791.txt#section-3.1
        //# Total Length:  16 bits
        //#
        //#   Total Length is the length of the datagram, measured in octets,
        //#   including internet header and data.
        let total_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        if total_len < ihl || total_len > bytes.len() {
            return Err(AioductDpdkNetError::MalformedPacket(
                "invalid IPv4 total_len",
            ));
        }
        //= references/rfc/rfc791.txt#section-3.1
        //# Flags:  3 bits
        //#
        //#   Various Control Flags.
        //#
        //#     Bit 0: reserved, must be zero
        //#     Bit 1: (DF) 0 = May Fragment,  1 = Don't Fragment.
        //#     Bit 2: (MF) 0 = Last Fragment, 1 = More Fragments.
        let flags_frag = u16::from_be_bytes([bytes[6], bytes[7]]);
        // Reject MF (0x2000) or non-zero fragment offset (0x1fff).
        if (flags_frag & 0x3fff) != 0 {
            return Err(AioductDpdkNetError::MalformedPacket(
                "fragmented IPv4 packet unsupported",
            ));
        }
        if meta.rx_ipv4_cksum_bad {
            return Err(AioductDpdkNetError::MalformedPacket(
                "hardware IPv4 checksum failed",
            ));
        }
        if !meta.rx_ipv4_cksum_good && ipv4_header_checksum(&bytes[..ihl]) != 0 {
            return Err(AioductDpdkNetError::MalformedPacket(
                "software IPv4 checksum failed",
            ));
        }
        let ecn = EcnCodepoint::from_bits(bytes[1] & 0x03);
        //= references/rfc/rfc1122.txt
        //# A host MUST NOT discard a datagram just because it was
        //# received with TTL less than 2.
        //= references/rfc/rfc791.txt#section-3.1
        //# Protocol:  8 bits
        //#
        //#   This field indicates the next level protocol used in the data
        //#   portion of the internet datagram.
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

/// Parsed TCP header options (RFC 9293, RFC 7323, RFC 2018, RFC 2883).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpOptions {
    /// Maximum Segment Size option (kind 2).
    pub mss: Option<u16>,
    /// Window Scale shift count clamped to `0..=14` (kind 3, RFC 7323 §2.3).
    pub window_scale: Option<u8>,
    /// SACK Permitted option (kind 4, RFC 2018).
    pub sack_permitted: bool,
    /// TCP Timestamps `(ts_val, ts_ecr)` (kind 8, RFC 7323).
    pub timestamps: Option<(u32, u32)>,
    /// Up to 4 SACK/D-SACK `(left_edge, right_edge)` blocks (kind 5).
    pub sack_blocks: [(u32, u32); 4],
    /// Number of valid entries in `sack_blocks` (`0..=4`).
    pub sack_block_count: u8,
}

impl TcpOptions {
    /// Borrow the active SACK/D-SACK blocks slice.
    #[must_use]
    pub fn sack_slice(&self) -> &[(u32, u32)] {
        &self.sack_blocks[..usize::from(self.sack_block_count).min(4)]
    }

    /// Push a SACK/D-SACK block if fewer than 4 blocks are already stored.
    pub fn push_sack_block(&mut self, left: u32, right: u32) {
        let idx = usize::from(self.sack_block_count);
        if idx < 4 {
            self.sack_blocks[idx] = (left, right);
            self.sack_block_count += 1;
        }
    }

    fn parse(bytes: &[u8]) -> Result<Self, AioductDpdkNetError> {
        let mut opts = Self::default();
        let mut i = 0usize;
        while i < bytes.len() {
            let kind = bytes[i];
            match kind {
                0 => break, // EOL
                1 => {
                    i += 1; // NOP
                }
                _ => {
                    if i + 1 >= bytes.len() {
                        return Err(AioductDpdkNetError::MalformedPacket(
                            "truncated TCP option length",
                        ));
                    }
                    let opt_len = usize::from(bytes[i + 1]);
                    //= references/rfc/rfc1122.txt
                    //# A TCP MUST ignore without error any TCP option it does not
                    //# implement, assuming that the option has a length field (all
                    //# TCP options defined in the future will have length fields).
                    //# TCP MUST be prepared to handle an illegal option length
                    //# (e.g., zero) without crashing; a suggested procedure is to
                    //# reset the connection and log the reason.
                    if opt_len < 2 || i + opt_len > bytes.len() {
                        return Err(AioductDpdkNetError::MalformedPacket(
                            "invalid TCP option length",
                        ));
                    }
                    let body = &bytes[i + 2..i + opt_len];
                    match kind {
                        2 if opt_len == 4 => {
                            opts.mss = Some(u16::from_be_bytes([body[0], body[1]]));
                        }
                        3 if opt_len == 3 => {
                            //= references/rfc/rfc7323.txt#section-2.3
                            //# If a Window Scale option is received with a shift.cnt value larger than
                            //# 14, the TCP SHOULD log the error but MUST use 14 instead of the
                            //# specified value.
                            opts.window_scale = Some(body[0].min(14));
                        }
                        4 if opt_len == 2 => {
                            opts.sack_permitted = true;
                        }
                        5 if opt_len >= 10 && (opt_len - 2).is_multiple_of(8) => {
                            let mut off = 0usize;
                            while off + 8 <= body.len() && opts.sack_block_count < 4 {
                                let left = u32::from_be_bytes([
                                    body[off],
                                    body[off + 1],
                                    body[off + 2],
                                    body[off + 3],
                                ]);
                                let right = u32::from_be_bytes([
                                    body[off + 4],
                                    body[off + 5],
                                    body[off + 6],
                                    body[off + 7],
                                ]);
                                opts.push_sack_block(left, right);
                                off += 8;
                            }
                        }
                        8 if opt_len == 10 => {
                            let ts_val = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                            let ts_ecr = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
                            opts.timestamps = Some((ts_val, ts_ecr));
                        }
                        _ => {}
                    }
                    i += opt_len;
                }
            }
        }
        Ok(opts)
    }

    fn encode_stack(&self) -> ([u8; 40], usize) {
        let mut buf = [0u8; 40];
        let mut len = 0usize;
        if let Some(mss) = self.mss {
            buf[len..len + 4].copy_from_slice(&[2, 4, (mss >> 8) as u8, mss as u8]);
            len += 4;
        }
        if self.sack_permitted {
            //= references/rfc/rfc2018.txt#section-2
            //# This two-byte option may be sent in a SYN by a TCP that has been
            //# extended to receive (and presumably process) the SACK option once the
            //# connection has opened.  It MUST NOT be sent on non-SYN segments.
            buf[len..len + 2].copy_from_slice(&[4, 2]);
            len += 2;
        }
        if let Some(ws) = self.window_scale {
            buf[len..len + 3].copy_from_slice(&[3, 3, ws.min(14)]);
            len += 3;
        }
        if let Some((ts_val, ts_ecr)) = self.timestamps {
            // Pad with NOPs before Timestamps when space allows for 4-byte alignment.
            while !len.is_multiple_of(4) && len + 12 <= 40 {
                buf[len] = 1;
                len += 1;
            }
            if len + 10 <= 40 {
                if len + 12 <= 40 {
                    buf[len] = 1;
                    buf[len + 1] = 1;
                    len += 2;
                }
                buf[len] = 8;
                buf[len + 1] = 10;
                buf[len + 2..len + 6].copy_from_slice(&ts_val.to_be_bytes());
                buf[len + 6..len + 10].copy_from_slice(&ts_ecr.to_be_bytes());
                len += 10;
            }
        }
        let sack = self.sack_slice();
        if !sack.is_empty() {
            //= references/rfc/rfc2018.txt#section-3
            //# A SACK option that specifies n blocks will have a length of 8*n+2
            //# bytes, so the 40 bytes available for TCP options can specify a
            //# maximum of 4 blocks.  It is expected that SACK will often be used in
            //# conjunction with the Timestamp option used for RTTM [Jacobson92],
            //# which takes an additional 10 bytes (plus two bytes of padding); thus
            //# a maximum of 3 SACK blocks will be allowed in this case.
            // Reserve 2 bytes for kind+len; each block consumes 8 bytes.
            let max_blocks = (40usize.saturating_sub(len).saturating_sub(2)) / 8;
            let count = sack.len().min(max_blocks);
            if count > 0 {
                let opt_len = (2 + count * 8) as u8;
                buf[len] = 5;
                buf[len + 1] = opt_len;
                len += 2;
                for &(left, right) in &sack[..count] {
                    buf[len..len + 4].copy_from_slice(&left.to_be_bytes());
                    buf[len + 4..len + 8].copy_from_slice(&right.to_be_bytes());
                    len += 8;
                }
            }
        }
        while !len.is_multiple_of(4) {
            buf[len] = 1; // NOP pad to 32-bit boundary
            len += 1;
        }
        (buf, len)
    }
}

/// Parsed TCP segment (RFC 9293).
#[derive(Clone, Copy, Debug)]
pub struct TcpSegment<'a> {
    /// Source TCP port.
    pub src_port: u16,
    /// Destination TCP port.
    pub dst_port: u16,
    /// 32-bit sequence number.
    pub seq: u32,
    /// 32-bit acknowledgment number.
    pub ack: u32,
    /// TCP control flags (`TCP_*`).
    pub flags: u8,
    /// Raw 16-bit advertised window field (before window scaling).
    pub window: u16,
    /// TCP header length in bytes (`20..=60`).
    pub header_len: usize,
    /// Parsed TCP header options.
    pub options: TcpOptions,
    /// TCP payload bytes.
    pub payload: &'a [u8],
}

impl<'a> TcpSegment<'a> {
    /// Parse and checksum-verify an IPv4 TCP segment.
    pub fn parse(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        bytes: &'a [u8],
        meta: RxFrameMeta,
    ) -> Result<Self, AioductDpdkNetError> {
        if bytes.len() < TCP_MIN_HDR_LEN {
            return Err(AioductDpdkNetError::MalformedPacket(
                "TCP segment shorter than 20B",
            ));
        }
        let header_len = usize::from(bytes[12] >> 4) * 4;
        if !(TCP_MIN_HDR_LEN..=TCP_MAX_HDR_LEN).contains(&header_len) || header_len > bytes.len() {
            return Err(AioductDpdkNetError::MalformedPacket(
                "invalid TCP data offset",
            ));
        }
        if meta.rx_tcp_cksum_bad {
            return Err(AioductDpdkNetError::MalformedPacket(
                "hardware TCP checksum failed",
            ));
        }
        if !meta.rx_tcp_cksum_good && !verify_ipv4_tcp_checksum(src_ip, dst_ip, bytes) {
            return Err(AioductDpdkNetError::MalformedPacket(
                "software TCP checksum failed",
            ));
        }
        let src_port = u16::from_be_bytes([bytes[0], bytes[1]]);
        let dst_port = u16::from_be_bytes([bytes[2], bytes[3]]);
        let seq = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let ack = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let flags = bytes[13];
        let window = u16::from_be_bytes([bytes[14], bytes[15]]);
        let options = if header_len > TCP_MIN_HDR_LEN {
            TcpOptions::parse(&bytes[TCP_MIN_HDR_LEN..header_len])?
        } else {
            TcpOptions::default()
        };
        Ok(Self {
            src_port,
            dst_port,
            seq,
            ack,
            flags,
            window,
            header_len,
            options,
            payload: &bytes[header_len..],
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
    ) -> Result<Self, AioductDpdkNetError> {
        if bytes.len() < UDP_HDR_LEN {
            return Err(AioductDpdkNetError::MalformedPacket(
                "UDP datagram shorter than 8B",
            ));
        }
        //= references/rfc/rfc768.txt
        //# Length  is the length  in octets  of this user datagram  including  this
        //# header  and the data.   (This  means  the minimum value of the length is
        //# eight.)
        let udp_len = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
        if udp_len < UDP_HDR_LEN || udp_len > bytes.len() {
            return Err(AioductDpdkNetError::MalformedPacket("invalid UDP length"));
        }
        let udp_slice = &bytes[..udp_len];
        if meta.rx_udp_cksum_bad {
            return Err(AioductDpdkNetError::MalformedPacket(
                "hardware UDP checksum failed",
            ));
        }
        if !meta.rx_udp_cksum_good && !verify_ipv4_udp_checksum(src_ip, dst_ip, udp_slice) {
            //= references/rfc/rfc1122.txt
            //# If a UDP datagram is received with a checksum that is non-
            //# zero and invalid, UDP MUST silently discard the datagram.
            return Err(AioductDpdkNetError::MalformedPacket(
                "software UDP checksum failed",
            ));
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
    pub fn parse(bytes: &'a [u8]) -> Result<Self, AioductDpdkNetError> {
        if bytes.len() < ICMP_HDR_LEN {
            return Err(AioductDpdkNetError::MalformedPacket(
                "ICMP packet shorter than 8B",
            ));
        }
        //= references/rfc/rfc792.txt
        //# Checksum
        //#
        //#    The checksum is the 16-bit ones's complement of the one's
        //#    complement sum of the ICMP message starting with the ICMP Type.
        //#    For computing the checksum , the checksum field should be zero.
        if ipv4_header_checksum(bytes) != 0 {
            return Err(AioductDpdkNetError::MalformedPacket(
                "invalid ICMP checksum",
            ));
        }
        let icmp_type = bytes[0];
        let code = bytes[1];
        match (icmp_type, code) {
            (ICMP_TYPE_ECHO_REQUEST, 0) => Ok(Self::EchoRequest {
                identifier: u16::from_be_bytes([bytes[4], bytes[5]]),
                sequence: u16::from_be_bytes([bytes[6], bytes[7]]),
                payload: &bytes[ICMP_HDR_LEN..],
            }),
            //= references/rfc/rfc792.txt
            //# Type
            //#
            //#    3
            //#
            //# Code
            //#
            //#    0 = net unreachable;
            //#
            //#    1 = host unreachable;
            //#
            //#    2 = protocol unreachable;
            //#
            //#    3 = port unreachable;
            //#
            //#    4 = fragmentation needed and DF set;
            //#
            //#    5 = source route failed.
            (ICMP_TYPE_DEST_UNREACH, ICMP_CODE_FRAG_NEEDED) => {
                //= references/rfc/rfc792.txt
                //# The internet header plus the first 64 bits of the original
                //# datagram's data.
                if bytes.len() < ICMP_DEST_UNREACH_MIN_LEN {
                    return Err(AioductDpdkNetError::MalformedPacket(
                        "ICMP Fragmentation Needed shorter than 36B",
                    ));
                }
                //= references/rfc/rfc1191.txt#section-4
                //# To support the Path MTU Discovery
                //# technique specified in this memo, the router MUST include the MTU of
                //# that next-hop network in the low-order 16 bits of the ICMP header
                //# field that is labelled "unused" in the ICMP specification [7].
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
            ..TxFrameMeta::default()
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
    //= references/rfc/rfc791.txt#section-2.3
    //# The originating
    //#   protocol module of a complete datagram sets the
    //#   more-fragments flag to zero and the fragment offset to zero.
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
        //= references/rfc/rfc1122.txt
        //# A host MUST NOT send a datagram with a Time-to-Live (TTL)
        //# value of zero.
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
    //= references/rfc/rfc792.txt
    //# The address of the source in an echo message will be the
    //# destination of the echo reply message.  To form an echo reply
    //# message, the source and destination addresses are simply reversed,
    //# the type code changed to 0, and the checksum recomputed.
    //= references/rfc/rfc792.txt
    //# The echoer returns these same values
    //# in the echo reply.
    //= references/rfc/rfc792.txt
    //# The data received in the echo message must be returned in the echo
    //# reply message.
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
            ..TxFrameMeta::default()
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
            ..TxFrameMeta::default()
        },
    }
}

/// Parameters for serializing an Ethernet/IPv4/TCP segment (or hardware TSO super-segment).
#[derive(Clone, Copy, Debug)]
pub struct TcpFrameParams {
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
    /// Source TCP port.
    pub src_port: u16,
    /// Destination TCP port.
    pub dst_port: u16,
    /// 32-bit TCP sequence number.
    pub seq: u32,
    /// 32-bit TCP acknowledgment number.
    pub ack: u32,
    /// TCP control flags (`TCP_*`).
    pub flags: u8,
    /// Raw 16-bit advertised window value (already scaled by `rcv_wscale`).
    pub window: u16,
    /// IPv4 identification field.
    pub ip_id: u16,
    /// Optional RFC 3168 ECN codepoint.
    pub ecn: Option<EcnCodepoint>,
    /// Set the IPv4 Don't Fragment flag.
    pub dont_fragment: bool,
    /// TCP header options.
    pub options: TcpOptions,
    /// Non-zero MSS when requesting hardware TSO segmentation (`payload.len() > tso_segsz`).
    pub tso_segsz: u16,
}

/// Serialize an Ethernet/IPv4/TCP frame, honoring hardware checksum and TSO offloads.
#[must_use]
pub fn build_tcp_frame(
    mut buf: Vec<u8>,
    params: TcpFrameParams,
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

    // Encode TCP options into a fixed 40-byte stack array to compute exact L4 header length.
    let (opt_arr, opt_len) = params.options.encode_stack();
    let opt_buf = &opt_arr[..opt_len];
    let tcp_hdr_len = TCP_MIN_HDR_LEN + opt_len;
    let tcp_total_len = tcp_hdr_len + payload.len();

    let use_tso = offloads.tx_tcp_tso
        && params.tso_segsz > 0
        && payload.len() > usize::from(params.tso_segsz);
    let use_hw_ipv4 = offloads.tx_ipv4_cksum || use_tso;
    let use_hw_tcp = offloads.tx_tcp_cksum || use_tso;

    let tos = params.ecn.map_or(0u8, |codepoint| codepoint as u8);
    push_ipv4_header(
        &mut buf,
        Ipv4HeaderParams {
            src_ip: params.src_ip,
            dst_ip: params.dst_ip,
            proto: IP_PROTO_TCP,
            payload_len: tcp_total_len,
            ip_id: params.ip_id,
            tos,
            dont_fragment: params.dont_fragment,
            offload_cksum: use_hw_ipv4,
        },
    );

    let tcp_start = buf.len();
    let data_offset_byte = ((tcp_hdr_len / 4) as u8) << 4;
    buf.extend_from_slice(&params.src_port.to_be_bytes());
    buf.extend_from_slice(&params.dst_port.to_be_bytes());
    buf.extend_from_slice(&params.seq.to_be_bytes());
    buf.extend_from_slice(&params.ack.to_be_bytes());
    buf.push(data_offset_byte);
    buf.push(params.flags);
    buf.extend_from_slice(&params.window.to_be_bytes());
    buf.extend_from_slice(&[0x00, 0x00]); // checksum placeholder
    buf.extend_from_slice(&[0x00, 0x00]); // urgent pointer
    buf.extend_from_slice(opt_buf);

    let tcp_cksum = if use_tso {
        // DPDK RTE_MBUF_F_TX_TCP_SEG expects the IPv4 pseudo-header sum with L4 length = 0.
        ipv4_pseudo_header_sum(params.src_ip, params.dst_ip, IP_PROTO_TCP, 0)
    } else if use_hw_tcp {
        ipv4_pseudo_header_sum(
            params.src_ip,
            params.dst_ip,
            IP_PROTO_TCP,
            tcp_total_len as u16,
        )
    } else {
        ipv4_tcp_checksum(params.src_ip, params.dst_ip, &buf[tcp_start..], payload)
    };
    buf[tcp_start + 16..tcp_start + 18].copy_from_slice(&tcp_cksum.to_be_bytes());
    buf.extend_from_slice(payload);

    TxPacket {
        data: buf,
        meta: TxFrameMeta {
            tx_ipv4_cksum: use_hw_ipv4,
            tx_udp_cksum: false,
            tx_tcp_cksum: use_hw_tcp,
            tx_tcp_tso: use_tso,
            l2_len,
            l3_len: IPV4_MIN_HDR_LEN as u8,
            l4_len: tcp_hdr_len as u8,
            tso_segsz: if use_tso { params.tso_segsz } else { 0 },
        },
    }
}

/// Mark an in-place Ethernet/IPv4 frame with RFC 3168 Congestion Encountered (`CE`)
/// if and only if its IPv4 header has a valid checksum and currently carries `ECT(0)` or `ECT(1)`.
///
/// Updates the IPv4 header checksum when the ECN bits transition to `CE` and returns
/// `true`. Non-IPv4, malformed, checksum-corrupt, `Not-ECT`, or already-`CE` frames are left
/// untouched and return `false`.
pub fn mark_ipv4_ecn_ce(frame: &mut [u8]) -> bool {
    let Ok(eth) = EtherFrame::parse(frame) else {
        return false;
    };
    let l2_len = eth.header_len;
    if eth.ethertype != ETHERTYPE_IPV4 || frame.len() < l2_len + IPV4_MIN_HDR_LEN {
        return false;
    }
    let ver_ihl = frame[l2_len];
    if (ver_ihl >> 4) != 4 {
        return false;
    }
    let ihl = usize::from(ver_ihl & 0x0f) * 4;
    if ihl < IPV4_MIN_HDR_LEN || frame.len() < l2_len + ihl {
        return false;
    }
    let total_len = usize::from(u16::from_be_bytes([frame[l2_len + 2], frame[l2_len + 3]]));
    if total_len < ihl || frame.len() < l2_len + total_len {
        return false;
    }
    let tos = frame[l2_len + 1];
    let ecn_bits = tos & 0x03;
    //= references/rfc/rfc3168.txt#section-5
    //# The not-ECT codepoint '00' indicates a packet that is not using ECN.
    //# The CE codepoint '11' is set by a router to indicate congestion to
    //# the end nodes.
    // RFC 3168 §5: only mark ECT(0) (0b10) or ECT(1) (0b01) packets; never mark Not-ECT (0b00).
    if ecn_bits != 0b01 && ecn_bits != 0b10 {
        return false;
    }
    // RFC 1812 §5.2.2: never repair a corrupted IPv4 header checksum when setting CE.
    if ipv4_header_checksum(&frame[l2_len..l2_len + ihl]) != 0 {
        return false;
    }
    frame[l2_len + 1] = tos | 0x03;
    frame[l2_len + 10..l2_len + 12].fill(0);
    let cksum = ipv4_header_checksum(&frame[l2_len..l2_len + ihl]);
    frame[l2_len + 10..l2_len + 12].copy_from_slice(&cksum.to_be_bytes());
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_frame_roundtrip_with_vlan_and_ecn() {
        //= references/rfc/rfc768.txt
        //= type=test
        //# This is protocol  17 (21 octal)  when used  in  the  Internet  Protocol.
        //= references/rfc/rfc791.txt#section-2.3
        //= type=test
        //# The originating
        //#   protocol module of a complete datagram sets the
        //#   more-fragments flag to zero and the fragment offset to zero.
        //= references/rfc/rfc791.txt#section-3.1
        //= type=test
        //# Protocol:  8 bits
        //#
        //#   This field indicates the next level protocol used in the data
        //#   portion of the internet datagram.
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
    fn ipv4_and_udp_parse_reject_invalid_headers() {
        //= references/rfc/rfc791.txt#section-3.1
        //= type=test
        //# Version:  4 bits
        //#
        //#   The Version field indicates the format of the internet header.  This
        //#   document describes version 4.
        //= references/rfc/rfc791.txt#section-3.1
        //= type=test
        //# IHL:  4 bits
        //#
        //#   Internet Header Length is the length of the internet header in 32
        //#   bit words, and thus points to the beginning of the data.  Note that
        //#   the minimum value for a correct header is 5.
        //= references/rfc/rfc791.txt#section-3.1
        //= type=test
        //# Total Length:  16 bits
        //#
        //#   Total Length is the length of the datagram, measured in octets,
        //#   including internet header and data.
        //= references/rfc/rfc791.txt#section-3.1
        //= type=test
        //# Flags:  3 bits
        //#
        //#   Various Control Flags.
        //#
        //#     Bit 0: reserved, must be zero
        //#     Bit 1: (DF) 0 = May Fragment,  1 = Don't Fragment.
        //#     Bit 2: (MF) 0 = Last Fragment, 1 = More Fragments.
        //= references/rfc/rfc768.txt
        //= type=test
        //# Length  is the length  in octets  of this user datagram  including  this
        //# header  and the data.   (This  means  the minimum value of the length is
        //# eight.)
        let make_ip = |mutate: &dyn Fn(&mut [u8])| {
            let mut pkt = vec![0u8; 20];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&20u16.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = IP_PROTO_UDP;
            mutate(&mut pkt);
            pkt[10..12].fill(0);
            let ck = ipv4_header_checksum(&pkt);
            pkt[10..12].copy_from_slice(&ck.to_be_bytes());
            pkt
        };
        assert!(Ipv4Packet::parse(&make_ip(&|p| p[0] = 0x65), RxFrameMeta::default()).is_err());
        assert!(Ipv4Packet::parse(&make_ip(&|p| p[0] = 0x44), RxFrameMeta::default()).is_err());
        assert!(Ipv4Packet::parse(&make_ip(&|p| p[3] = 19), RxFrameMeta::default()).is_err());
        assert!(Ipv4Packet::parse(&make_ip(&|p| p[6] = 0x20), RxFrameMeta::default()).is_err());
        assert!(Ipv4Packet::parse(&make_ip(&|p| p[7] = 0x01), RxFrameMeta::default()).is_err());

        let src_ip = Ipv4Addr::new(10, 0, 0, 1);
        let dst_ip = Ipv4Addr::new(10, 0, 0, 2);
        let short_udp = [0, 1, 0, 2, 0, 7, 0, 0];
        assert!(UdpDatagram::parse(src_ip, dst_ip, &short_udp, RxFrameMeta::default()).is_err());
        let oversized_udp = [0, 1, 0, 2, 0, 12, 0, 0];
        assert!(
            UdpDatagram::parse(src_ip, dst_ip, &oversized_udp, RxFrameMeta::default()).is_err()
        );
    }

    #[test]
    fn arp_and_icmp_roundtrip() {
        //= references/rfc/rfc826.txt
        //= type=test
        //# 16.bit: (ar$hrd) Hardware address space (e.g., Ethernet,
        //# 		 Packet Radio Net.)
        //# 16.bit: (ar$pro) Protocol address space.  For Ethernet
        //# 		 hardware, this is from the set of type
        //# 		 fields ether_typ$<protocol>.
        //#  8.bit: (ar$hln) byte length of each hardware address
        //#  8.bit: (ar$pln) byte length of each protocol address
        //# 16.bit: (ar$op)  opcode (ares_op$REQUEST | ares_op$REPLY)
        //= references/rfc/rfc826.txt
        //= type=test
        //# There are no padding bytes between addresses.  The packet data
        //# should be viewed as a byte stream in which only 3 byte pairs are
        //# defined to be words (ar$hrd, ar$pro and ar$op) which are sent
        //# most significant byte first (Ethernet/PDP-10 byte style).
        //= references/rfc/rfc792.txt
        //= type=test
        //# Protocol
        //#
        //#    ICMP = 1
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
        //= references/rfc/rfc792.txt
        //= type=test
        //# Checksum
        //#
        //#    The checksum is the 16-bit ones's complement of the one's
        //#    complement sum of the ICMP message starting with the ICMP Type.
        //#    For computing the checksum , the checksum field should be zero.
        //= references/rfc/rfc792.txt
        //= type=test
        //# Type
        //#
        //#    3
        //#
        //# Code
        //#
        //#    0 = net unreachable;
        //#
        //#    1 = host unreachable;
        //#
        //#    2 = protocol unreachable;
        //#
        //#    3 = port unreachable;
        //#
        //#    4 = fragmentation needed and DF set;
        //#
        //#    5 = source route failed.
        //= references/rfc/rfc792.txt
        //= type=test
        //# The internet header plus the first 64 bits of the original
        //# datagram's data.
        //= references/rfc/rfc1191.txt#section-4
        //= type=test
        //# To support the Path MTU Discovery
        //# technique specified in this memo, the router MUST include the MTU of
        //# that next-hop network in the low-order 16 bits of the ICMP header
        //# field that is labelled "unused" in the ICMP specification [7].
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

    #[test]
    fn tcp_frame_roundtrip_with_options_and_tso_metadata() {
        let src_mac = MacAddr::new([0x02, 0, 0, 0, 0, 1]);
        let dst_mac = MacAddr::new([0x02, 0, 0, 0, 0, 2]);
        let src_ip = Ipv4Addr::new(10, 20, 0, 1);
        let dst_ip = Ipv4Addr::new(10, 20, 0, 2);

        let mut opts = TcpOptions {
            mss: Some(1460),
            window_scale: Some(7),
            sack_permitted: true,
            timestamps: Some((12345, 67890)),
            ..TcpOptions::default()
        };
        opts.push_sack_block(1000, 2460);

        let tx = build_tcp_frame(
            Vec::new(),
            TcpFrameParams {
                dst_mac,
                src_mac,
                vlan_id: Some(42),
                src_ip,
                dst_ip,
                src_port: 41000,
                dst_port: 443,
                seq: 0x1000_0001,
                ack: 0x2000_0002,
                flags: TCP_ACK | TCP_PSH,
                window: 1024,
                ip_id: 9,
                ecn: Some(EcnCodepoint::Ect0),
                dont_fragment: true,
                options: opts,
                tso_segsz: 0,
            },
            b"tcp-payload-test",
            OffloadCaps::default(),
        );
        assert!(!tx.meta.tx_tcp_tso);
        let eth = EtherFrame::parse(&tx.data).unwrap();
        assert_eq!(eth.vlan_id, Some(42));
        let ip = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()).unwrap();
        assert_eq!(ip.proto, IP_PROTO_TCP);
        let seg = TcpSegment::parse(ip.src, ip.dst, ip.payload, RxFrameMeta::default()).unwrap();
        assert_eq!(seg.src_port, 41000);
        assert_eq!(seg.dst_port, 443);
        assert_eq!(seg.seq, 0x1000_0001);
        assert_eq!(seg.ack, 0x2000_0002);
        assert_eq!(seg.flags, TCP_ACK | TCP_PSH);
        assert_eq!(seg.window, 1024);
        assert_eq!(seg.options.mss, Some(1460));
        assert_eq!(seg.options.window_scale, Some(7));
        //= references/rfc/rfc2018.txt#section-2
        //= type=test
        //# This two-byte option may be sent in a SYN by a TCP that has been
        //# extended to receive (and presumably process) the SACK option once the
        //# connection has opened.  It MUST NOT be sent on non-SYN segments.
        assert!(seg.options.sack_permitted);
        assert_eq!(seg.options.timestamps, Some((12345, 67890)));
        //= references/rfc/rfc2018.txt#section-3
        //= type=test
        //# A SACK option that specifies n blocks will have a length of 8*n+2
        //# bytes, so the 40 bytes available for TCP options can specify a
        //# maximum of 4 blocks.  It is expected that SACK will often be used in
        //# conjunction with the Timestamp option used for RTTM [Jacobson92],
        //# which takes an additional 10 bytes (plus two bytes of padding); thus
        //# a maximum of 3 SACK blocks will be allowed in this case.
        assert_eq!(seg.options.sack_slice(), &[(1000, 2460)]);
        assert_eq!(seg.payload, b"tcp-payload-test");

        // Verify at most 3 SACK blocks fit alongside Timestamps, and at most 4 without.
        let mut full_with_ts = TcpOptions {
            timestamps: Some((1, 2)),
            ..TcpOptions::default()
        };
        for i in 0..4u32 {
            full_with_ts.push_sack_block(100 + i * 10, 105 + i * 10);
        }
        let (encoded_ts, len_ts) = full_with_ts.encode_stack();
        assert_eq!(len_ts, 40);
        let parsed_ts = TcpOptions::parse(&encoded_ts[..len_ts]).unwrap();
        assert_eq!(parsed_ts.sack_slice().len(), 3);

        let mut full_no_ts = TcpOptions::default();
        for i in 0..4u32 {
            full_no_ts.push_sack_block(100 + i * 10, 105 + i * 10);
        }
        let (encoded_no_ts, len_no_ts) = full_no_ts.encode_stack();
        assert_eq!(len_no_ts, 36);
        let parsed_no_ts = TcpOptions::parse(&encoded_no_ts[..len_no_ts]).unwrap();
        assert_eq!(parsed_no_ts.sack_slice().len(), 4);

        // Verify hardware TSO offload encoding uses l4_len = 0 pseudo-header sum.
        let big = vec![0xab; 4000];
        let tso_caps = OffloadCaps {
            tx_tcp_tso: true,
            ..OffloadCaps::default()
        };
        let tso_tx = build_tcp_frame(
            Vec::new(),
            TcpFrameParams {
                dst_mac,
                src_mac,
                vlan_id: None,
                src_ip,
                dst_ip,
                src_port: 41000,
                dst_port: 443,
                seq: 500,
                ack: 1,
                flags: TCP_ACK | TCP_PSH,
                window: 2048,
                ip_id: 10,
                ecn: None,
                dont_fragment: true,
                options: TcpOptions::default(),
                tso_segsz: 1460,
            },
            &big,
            tso_caps,
        );
        assert!(tso_tx.meta.tx_tcp_tso);
        assert_eq!(tso_tx.meta.tso_segsz, 1460);
        assert_eq!(tso_tx.meta.l4_len, 20);
        let expected_phdr = ipv4_pseudo_header_sum(src_ip, dst_ip, IP_PROTO_TCP, 0);
        assert_eq!(
            u16::from_be_bytes([tso_tx.data[14 + 20 + 16], tso_tx.data[14 + 20 + 17]]),
            expected_phdr
        );
    }

    #[test]
    fn mark_ipv4_ecn_ce_marks_only_ect_and_keeps_checksum_valid() {
        let src_mac = MacAddr::new([0x02, 0, 0, 0, 0, 1]);
        let dst_mac = MacAddr::new([0x02, 0, 0, 0, 0, 2]);
        let src_ip = Ipv4Addr::new(10, 30, 0, 1);
        let dst_ip = Ipv4Addr::new(10, 30, 0, 2);

        let build = |vlan: Option<u16>, ecn: Option<EcnCodepoint>| {
            build_tcp_frame(
                Vec::new(),
                TcpFrameParams {
                    dst_mac,
                    src_mac,
                    vlan_id: vlan,
                    src_ip,
                    dst_ip,
                    src_port: 40000,
                    dst_port: 443,
                    seq: 100,
                    ack: 200,
                    flags: TCP_ACK | TCP_ECE | TCP_CWR,
                    window: 1024,
                    ip_id: 1,
                    ecn,
                    dont_fragment: true,
                    options: TcpOptions::default(),
                    tso_segsz: 0,
                },
                b"ecn-test",
                OffloadCaps::default(),
            )
            .data
        };

        //= references/rfc/rfc3168.txt#section-5
        //= type=test
        //# The not-ECT codepoint '00' indicates a packet that is not using ECN.
        //# The CE codepoint '11' is set by a router to indicate congestion to
        //# the end nodes.
        // Not-ECT must never be marked CE (RFC 3168 §5).
        let mut not_ect = build(None, None);
        assert!(!mark_ipv4_ecn_ce(&mut not_ect));
        let ip = Ipv4Packet::parse(
            EtherFrame::parse(&not_ect).unwrap().payload,
            RxFrameMeta::default(),
        )
        .unwrap();
        assert_eq!(ip.ecn, None);

        // ECT(0) with VLAN tag transitions cleanly to CE with valid checksum.
        let mut ect0 = build(Some(77), Some(EcnCodepoint::Ect0));
        assert!(mark_ipv4_ecn_ce(&mut ect0));
        assert!(!mark_ipv4_ecn_ce(&mut ect0)); // already CE
        let eth = EtherFrame::parse(&ect0).unwrap();
        let ip = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()).unwrap();
        assert_eq!(ip.ecn, Some(EcnCodepoint::Ce));
        let seg = TcpSegment::parse(ip.src, ip.dst, ip.payload, RxFrameMeta::default()).unwrap();
        assert_eq!(seg.flags, TCP_ACK | TCP_ECE | TCP_CWR);

        // ECT(1) also transitions to CE.
        let mut ect1 = build(None, Some(EcnCodepoint::Ect1));
        assert!(mark_ipv4_ecn_ce(&mut ect1));
        let ip = Ipv4Packet::parse(
            EtherFrame::parse(&ect1).unwrap().payload,
            RxFrameMeta::default(),
        )
        .unwrap();
        assert_eq!(ip.ecn, Some(EcnCodepoint::Ce));

        // Corrupted IPv4 header checksum must return false untouched (RFC 1812 §5.2.2).
        let mut corrupt = build(None, Some(EcnCodepoint::Ect0));
        corrupt[14 + 10] ^= 0xFF;
        let snapshot = corrupt.clone();
        assert!(!mark_ipv4_ecn_ce(&mut corrupt));
        assert_eq!(corrupt, snapshot);

        // Non-IPv4 (ARP) returns false untouched.
        let mut arp = build_arp_frame(
            Vec::new(),
            MacAddr::BROADCAST,
            src_mac,
            None,
            ArpPacket {
                opcode: ARP_OP_REQUEST,
                sender_mac: src_mac,
                sender_ip: src_ip,
                target_mac: MacAddr::ZERO,
                target_ip: dst_ip,
            },
        )
        .data;
        assert!(!mark_ipv4_ecn_ce(&mut arp));
    }

    #[test]
    fn ipv4_ttl_and_tcp_unknown_or_illegal_options_follow_rfc1122() {
        //= references/rfc/rfc1122.txt
        //= type=test
        //# A host MUST NOT send a datagram with a Time-to-Live (TTL)
        //# value of zero.
        //= references/rfc/rfc1122.txt
        //= type=test
        //# A host MUST NOT discard a datagram just because it was
        //# received with TTL less than 2.
        let mut out_buf = Vec::new();
        push_ipv4_header(
            &mut out_buf,
            Ipv4HeaderParams {
                src_ip: Ipv4Addr::new(10, 0, 0, 1),
                dst_ip: Ipv4Addr::new(10, 0, 0, 2),
                proto: IP_PROTO_UDP,
                payload_len: 8,
                ip_id: 1,
                tos: 0,
                dont_fragment: true,
                offload_cksum: false,
            },
        );
        assert_ne!(out_buf[8], 0);
        for ttl in [0u8, 1u8] {
            let mut pkt = out_buf.clone();
            pkt.extend_from_slice(&[0u8; 8]);
            pkt[8] = ttl;
            pkt[10..12].fill(0);
            let ck = ipv4_header_checksum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&ck.to_be_bytes());
            assert!(Ipv4Packet::parse(&pkt, RxFrameMeta::default()).is_ok());
        }

        //= references/rfc/rfc1122.txt
        //= type=test
        //# If a UDP datagram is received with a checksum that is non-
        //# zero and invalid, UDP MUST silently discard the datagram.
        let src_ip = Ipv4Addr::new(10, 0, 0, 1);
        let dst_ip = Ipv4Addr::new(10, 0, 0, 2);
        let bad_udp = [0x10, 0x00, 0x20, 0x00, 0x00, 0x09, 0xbe, 0xef, 0x42];
        assert!(UdpDatagram::parse(src_ip, dst_ip, &bad_udp, RxFrameMeta::default()).is_err());

        //= references/rfc/rfc1122.txt
        //= type=test
        //# A TCP MUST ignore without error any TCP option it does not
        //# implement, assuming that the option has a length field (all
        //# TCP options defined in the future will have length fields).
        //# TCP MUST be prepared to handle an illegal option length
        //# (e.g., zero) without crashing; a suggested procedure is to
        //# reset the connection and log the reason.
        // Unknown option kind 253 (length 4) followed by MSS option (kind 2, length 4, value 1460).
        let opts = TcpOptions::parse(&[253, 4, 0xaa, 0xbb, 2, 4, 0x05, 0xb4]).unwrap();
        assert_eq!(opts.mss, Some(1460));
        // Illegal zero-length and truncated option lengths fail cleanly without looping/panicking.
        assert!(TcpOptions::parse(&[253, 0, 0, 0]).is_err());
        assert!(TcpOptions::parse(&[253, 1, 0, 0]).is_err());
        assert!(TcpOptions::parse(&[253]).is_err());
        assert!(TcpOptions::parse(&[253, 8, 1, 2]).is_err());
    }
}
