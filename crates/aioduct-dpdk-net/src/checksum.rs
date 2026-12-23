use std::net::Ipv4Addr;

/// Accumulate the un-folded ones'-complement 16-bit big-endian sum over `data` (RFC 1071).
#[must_use]
pub fn ones_complement_sum(data: &[u8]) -> u32 {
    //= references/rfc/rfc1071.txt#section-1
    //# (1)  Adjacent octets to be checksummed are paired to form 16-bit
    //#      integers, and the 1's complement sum of these 16-bit integers is
    //#      formed.
    //= references/rfc/rfc1071.txt
    //# Depending upon the machine, it may be more efficient to defer
    //# adding end-around carries until the main summation loop is
    //# finished.
    let mut sum: u64 = 0;
    let (chunks, rem) = data.as_chunks::<8>();
    for chunk in chunks {
        let a = u16::from_be_bytes([chunk[0], chunk[1]]);
        let b = u16::from_be_bytes([chunk[2], chunk[3]]);
        let c = u16::from_be_bytes([chunk[4], chunk[5]]);
        let d = u16::from_be_bytes([chunk[6], chunk[7]]);
        sum += u64::from(a) + u64::from(b) + u64::from(c) + u64::from(d);
    }
    let (pairs, tail) = rem.as_chunks::<2>();
    for pair in pairs {
        sum += u64::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    //= references/rfc/rfc792.txt
    //# If the total length is odd, the received data is padded with one
    //# octet of zeros for computing the checksum.
    if let [last] = tail {
        sum += u64::from(u16::from_be_bytes([*last, 0]));
    }
    while (sum >> 32) != 0 {
        sum = (sum & 0xffff_ffff) + (sum >> 32);
    }
    sum as u32
}

/// Fold a 32-bit ones'-complement accumulator down to 16 bits without inverting.
#[must_use]
pub fn fold_sum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// Finalize a 32-bit ones'-complement accumulator into a standard internet checksum.
#[must_use]
pub fn finalize_checksum(sum: u32) -> u16 {
    //= references/rfc/rfc1071.txt#section-1
    //# (2)  To generate a checksum, the checksum field itself is cleared,
    //#      the 16-bit 1's complement sum is computed over the octets
    //#      concerned, and the 1's complement of this sum is placed in the
    //#      checksum field.
    !fold_sum(sum)
}

/// Compute the IPv4 header checksum (RFC 791).
#[must_use]
pub fn ipv4_header_checksum(header: &[u8]) -> u16 {
    //= references/rfc/rfc791.txt#section-3.1
    //# The checksum algorithm is:
    //#
    //#   The checksum field is the 16 bit one's complement of the one's
    //#   complement sum of all 16 bit words in the header.  For purposes of
    //#   computing the checksum, the value of the checksum field is zero.
    finalize_checksum(ones_complement_sum(header))
}

/// Compute the un-complemented IPv4 pseudo-header sum expected by DPDK L4 TX checksum offloads.
#[must_use]
pub fn ipv4_pseudo_header_sum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, l4_len: u16) -> u16 {
    //= references/rfc/rfc768.txt
    //# The pseudo  header  conceptually prefixed to the UDP header contains the
    //# source  address,  the destination  address,  the protocol,  and the  UDP
    //# length.
    let s = src.octets();
    let d = dst.octets();
    let sum = u32::from(u16::from_be_bytes([s[0], s[1]]))
        + u32::from(u16::from_be_bytes([s[2], s[3]]))
        + u32::from(u16::from_be_bytes([d[0], d[1]]))
        + u32::from(u16::from_be_bytes([d[2], d[3]]))
        + u32::from(proto)
        + u32::from(l4_len);
    fold_sum(sum)
}

/// Compute the RFC 768 IPv4 UDP checksum over header fields and payload.
///
/// Maps a computed zero checksum to `0xffff` as required by RFC 768.
#[must_use]
pub fn ipv4_udp_checksum(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> u16 {
    let udp_len = (8usize.saturating_add(payload.len())) as u16;
    let phdr = u32::from(ipv4_pseudo_header_sum(src, dst, 17, udp_len));
    let hdr = u32::from(src_port) + u32::from(dst_port) + u32::from(udp_len);
    let data = ones_complement_sum(payload);
    //= references/rfc/rfc768.txt
    //# Checksum is the 16-bit one's complement of the one's complement sum of a
    //# pseudo header of information from the IP header, the UDP header, and the
    //# data,  padded  with zero octets  at the end (if  necessary)  to  make  a
    //# multiple of two octets.
    let cksum = finalize_checksum(phdr + hdr + data);
    //= references/rfc/rfc768.txt
    //# If the computed  checksum  is zero,  it is transmitted  as all ones (the
    //# equivalent  in one's complement  arithmetic).   An all zero  transmitted
    //# checksum  value means that the transmitter  generated  no checksum
    if cksum == 0 { 0xffff } else { cksum }
}

/// Verify an incoming RFC 768 IPv4 UDP datagram (`udp_bytes` includes the 8-byte UDP header).
///
/// Returns `true` when valid (or when the sender omitted the optional IPv4 UDP checksum `0`).
#[must_use]
pub fn verify_ipv4_udp_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp_bytes: &[u8]) -> bool {
    if udp_bytes.len() < 8 {
        return false;
    }
    let wire_cksum = u16::from_be_bytes([udp_bytes[6], udp_bytes[7]]);
    if wire_cksum == 0 {
        return true;
    }
    let phdr = u32::from(ipv4_pseudo_header_sum(src, dst, 17, udp_bytes.len() as u16));
    let total = phdr + ones_complement_sum(udp_bytes);
    //= references/rfc/rfc1071.txt#section-1
    //# (3)  To check a checksum, the 1's complement sum is computed over the
    //#      same set of octets, including the checksum field.  If the result
    //#      is all 1 bits (-0 in 1's complement arithmetic), the check
    //#      succeeds.
    finalize_checksum(total) == 0
}

/// Compute the RFC 9293 IPv4 TCP checksum over header bytes (checksum field zeroed) and payload.
#[must_use]
pub fn ipv4_tcp_checksum(src: Ipv4Addr, dst: Ipv4Addr, tcp_header: &[u8], payload: &[u8]) -> u16 {
    let total_len = tcp_header.len().saturating_add(payload.len());
    let tcp_len = u16::try_from(total_len).unwrap_or(u16::MAX);
    let phdr = u32::from(ipv4_pseudo_header_sum(src, dst, 6, tcp_len));
    let mut sum = phdr;
    if tcp_header.len().is_multiple_of(2) {
        sum += ones_complement_sum(tcp_header);
        sum += ones_complement_sum(payload);
    } else {
        // Handle odd header lengths cleanly by bridging the trailing header byte with payload[0].
        sum += ones_complement_sum(&tcp_header[..tcp_header.len() - 1]);
        let bridge = [
            tcp_header[tcp_header.len() - 1],
            payload.first().copied().unwrap_or(0),
        ];
        sum += u32::from(u16::from_be_bytes(bridge));
        if payload.len() > 1 {
            sum += ones_complement_sum(&payload[1..]);
        }
    }
    finalize_checksum(sum)
}

/// Verify an incoming RFC 9293 IPv4 TCP segment (`tcp_bytes` includes the TCP header and payload).
#[must_use]
pub fn verify_ipv4_tcp_checksum(src: Ipv4Addr, dst: Ipv4Addr, tcp_bytes: &[u8]) -> bool {
    if tcp_bytes.len() < 20 {
        return false;
    }
    let Ok(tcp_len) = u16::try_from(tcp_bytes.len()) else {
        return false;
    };
    let phdr = u32::from(ipv4_pseudo_header_sum(src, dst, 6, tcp_len));
    let total = phdr + ones_complement_sum(tcp_bytes);
    finalize_checksum(total) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1071_ipv4_header_checksum_matches_known_vector() {
        //= references/rfc/rfc791.txt#section-3.1
        //= type=test
        //# The checksum algorithm is:
        //#
        //#   The checksum field is the 16 bit one's complement of the one's
        //#   complement sum of all 16 bit words in the header.  For purposes of
        //#   computing the checksum, the value of the checksum field is zero.
        // Classic RFC 1071 / Wikipedia IPv4 header example: checksum 0xb861.
        let mut hdr = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        let cksum = ipv4_header_checksum(&hdr);
        assert_eq!(cksum, 0xb861);
        hdr[10..12].copy_from_slice(&cksum.to_be_bytes());
        assert_eq!(ipv4_header_checksum(&hdr), 0);
    }

    #[test]
    fn udp_checksum_roundtrip_and_odd_length_payload() {
        //= references/rfc/rfc768.txt
        //= type=test
        //# Checksum is the 16-bit one's complement of the one's complement sum of a
        //# pseudo header of information from the IP header, the UDP header, and the
        //# data,  padded  with zero octets  at the end (if  necessary)  to  make  a
        //# multiple of two octets.
        //= references/rfc/rfc768.txt
        //= type=test
        //# The pseudo  header  conceptually prefixed to the UDP header contains the
        //# source  address,  the destination  address,  the protocol,  and the  UDP
        //# length.
        //= references/rfc/rfc792.txt
        //= type=test
        //# If the total length is odd, the received data is padded with one
        //# octet of zeros for computing the checksum.
        let src = Ipv4Addr::new(10, 0, 0, 1);
        let dst = Ipv4Addr::new(10, 0, 0, 2);
        let payload = b"hello-dpdk-udp!";
        let cksum = ipv4_udp_checksum(src, dst, 40000, 4433, payload);
        assert_ne!(cksum, 0);

        let mut udp = Vec::with_capacity(8 + payload.len());
        udp.extend_from_slice(&40000u16.to_be_bytes());
        udp.extend_from_slice(&4433u16.to_be_bytes());
        udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&cksum.to_be_bytes());
        udp.extend_from_slice(payload);

        assert!(verify_ipv4_udp_checksum(src, dst, &udp));
        udp[10] ^= 0x01;
        assert!(!verify_ipv4_udp_checksum(src, dst, &udp));
    }

    #[test]
    fn udp_computed_zero_checksum_is_transmitted_as_ffff() {
        //= references/rfc/rfc768.txt
        //= type=test
        //# If the computed  checksum  is zero,  it is transmitted  as all ones (the
        //# equivalent  in one's complement  arithmetic).   An all zero  transmitted
        //# checksum  value means that the transmitter  generated  no checksum
        let src = Ipv4Addr::new(10, 0, 0, 1);
        let dst = Ipv4Addr::new(10, 0, 0, 2);
        // Pseudo-header + header sum is 0x142b; adding 0xebd4 produces 0xffff (!0xffff == 0).
        let payload = 0xebd4u16.to_be_bytes();
        let cksum = ipv4_udp_checksum(src, dst, 1, 2, &payload);
        assert_eq!(cksum, 0xffff);
        let mut udp = vec![0, 1, 0, 2, 0, 10, 0xff, 0xff];
        udp.extend_from_slice(&payload);
        assert!(verify_ipv4_udp_checksum(src, dst, &udp));
    }

    #[test]
    fn udp_zero_wire_checksum_is_accepted_on_rx() {
        //= references/rfc/rfc768.txt
        //= type=test
        //# If the computed  checksum  is zero,  it is transmitted  as all ones (the
        //# equivalent  in one's complement  arithmetic).   An all zero  transmitted
        //# checksum  value means that the transmitter  generated  no checksum
        let src = Ipv4Addr::new(10, 0, 0, 1);
        let dst = Ipv4Addr::new(10, 0, 0, 2);
        let udp = [0x10, 0x00, 0x20, 0x00, 0x00, 0x09, 0x00, 0x00, 0x42];
        assert!(verify_ipv4_udp_checksum(src, dst, &udp));
    }

    #[test]
    fn tcp_checksum_roundtrip_and_corruption_detection() {
        let src = Ipv4Addr::new(10, 0, 0, 1);
        let dst = Ipv4Addr::new(10, 0, 0, 2);
        let mut hdr = [0u8; 20];
        hdr[0..2].copy_from_slice(&45000u16.to_be_bytes());
        hdr[2..4].copy_from_slice(&443u16.to_be_bytes());
        hdr[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        hdr[8..12].copy_from_slice(&0x9abc_def0u32.to_be_bytes());
        hdr[12] = 0x50; // data offset = 5 (20B)
        hdr[13] = 0x18; // PSH | ACK
        hdr[14..16].copy_from_slice(&65535u16.to_be_bytes());
        let payload = b"hello-dpdk-tcp-odd!";

        let cksum = ipv4_tcp_checksum(src, dst, &hdr, payload);
        hdr[16..18].copy_from_slice(&cksum.to_be_bytes());

        let mut seg = Vec::with_capacity(hdr.len() + payload.len());
        seg.extend_from_slice(&hdr);
        seg.extend_from_slice(payload);
        assert!(verify_ipv4_tcp_checksum(src, dst, &seg));

        seg[22] ^= 0x80;
        assert!(!verify_ipv4_tcp_checksum(src, dst, &seg));
    }

    #[test]
    fn rfc1071_section3_numerical_example_and_deferred_carries() {
        //= references/rfc/rfc1071.txt#section-1
        //= type=test
        //# (1)  Adjacent octets to be checksummed are paired to form 16-bit
        //#      integers, and the 1's complement sum of these 16-bit integers is
        //#      formed.
        //= references/rfc/rfc1071.txt#section-1
        //= type=test
        //# (2)  To generate a checksum, the checksum field itself is cleared,
        //#      the 16-bit 1's complement sum is computed over the octets
        //#      concerned, and the 1's complement of this sum is placed in the
        //#      checksum field.
        //= references/rfc/rfc1071.txt#section-1
        //= type=test
        //# (3)  To check a checksum, the 1's complement sum is computed over the
        //#      same set of octets, including the checksum field.  If the result
        //#      is all 1 bits (-0 in 1's complement arithmetic), the check
        //#      succeeds.
        //= references/rfc/rfc1071.txt
        //= type=test
        //# Depending upon the machine, it may be more efficient to defer
        //# adding end-around carries until the main summation loop is
        //# finished.
        let sample = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(fold_sum(ones_complement_sum(&sample)), 0xddf2);
        let cksum = finalize_checksum(ones_complement_sum(&sample));
        assert_eq!(cksum, !0xddf2);

        let mut with_cksum = sample.to_vec();
        with_cksum.extend_from_slice(&cksum.to_be_bytes());
        assert_eq!(fold_sum(ones_complement_sum(&with_cksum)), 0xffff);
        assert_eq!(finalize_checksum(ones_complement_sum(&with_cksum)), 0);

        // Large buffer triggers deferred 32-bit end-around carry folding.
        let large = vec![0xffu8; 8192];
        assert_eq!(fold_sum(ones_complement_sum(&large)), 0xffff);
        assert_eq!(finalize_checksum(ones_complement_sum(&large)), 0);
    }
}
