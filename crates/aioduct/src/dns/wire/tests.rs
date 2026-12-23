use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use super::*;
use crate::dns::{DnsError, DnsResponseMismatchKind, DnsSection, DnsWireKind};

fn sample_soa(owner: &str, ttl: u32, minimum: u32) -> Record {
    Record::new(
        Name::from_ascii(owner).unwrap(),
        DnsClass::In,
        ttl,
        Rdata::Soa(SoaRecord {
            mname: Name::from_ascii("ns1.example.com.").unwrap(),
            rname: Name::from_ascii("hostmaster.example.com.").unwrap(),
            serial: 2026121501,
            refresh: 7200,
            retry: 900,
            expire: 1209600,
            minimum,
        }),
    )
}

fn minimal_response_for(query: &Message) -> Message {
    let mut header = query.header;
    header.qr = true;
    header.ra = true;
    header.ancount = 0;
    header.nscount = 0;
    header.arcount = 0;
    Message {
        header,
        questions: query.questions.clone(),
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: None,
    }
}

#[test]
fn header_round_trip_all_flags_and_counts() {
    let header = Header {
        id: 0xABCD,
        qr: true,
        opcode: Opcode::Notify,
        aa: true,
        tc: true,
        rd: true,
        ra: true,
        z: true,
        ad: true,
        cd: true,
        rcode: Rcode::Refused,
        qdcount: 1,
        ancount: 2,
        nscount: 3,
        arcount: 4,
    };

    let mut wire = Vec::new();
    header
        .encode_with_counts(
            header.qdcount,
            header.ancount,
            header.nscount,
            header.arcount,
            &mut wire,
        )
        .unwrap();
    assert_eq!(wire.len(), HEADER_LEN);

    let decoded = decode_header(&wire).unwrap();
    assert_eq!(decoded, header);
}

#[test]
fn header_rejects_truncated_and_out_of_range_fields() {
    for len in 0..HEADER_LEN {
        assert_eq!(
            decode_header(&vec![0u8; len]),
            Err(DnsError::Wire(DnsWireKind::TruncatedHeader { actual: len }))
        );
    }

    assert_eq!(Opcode::Unknown(15).to_u8(), Ok(15));
    assert_eq!(
        Opcode::Unknown(16).to_u8(),
        Err(DnsError::Wire(DnsWireKind::InvalidOpcode(16)))
    );

    assert_eq!(Rcode::Unknown(0x0FFF).to_u16(), Ok(0x0FFF));
    assert_eq!(
        Rcode::Unknown(0x1000).to_u16(),
        Err(DnsError::Wire(DnsWireKind::InvalidRcode(0x1000)))
    );
}

#[test]
fn name_size_boundaries_63_and_255_enforced() {
    //= references/rfc/rfc1035.txt#section-3.1
    //= type=test
    //# The
    //# high order two bits of every length octet must be zero, and the
    //# remaining six bits of the length field limit the label to 63 octets or
    //# less.
    let label_63 = "a".repeat(MAX_LABEL_LEN);
    let label_64 = "a".repeat(MAX_LABEL_LEN + 1);
    assert!(Name::from_ascii(&label_63).is_ok());
    assert_eq!(
        Name::from_ascii(&label_64),
        Err(DnsError::Wire(DnsWireKind::LabelTooLong { len: 64 }))
    );
    assert_eq!(
        Name::from_labels([label_64.as_bytes()]),
        Err(DnsError::Wire(DnsWireKind::LabelTooLong { len: 64 }))
    );

    //= references/rfc/rfc1035.txt#section-3.1
    //= type=test
    //# To simplify implementations, the total length of a domain name (i.e.,
    //# label octets and label length octets) is restricted to 255 octets or
    //# less.
    let label_61 = "b".repeat(61);
    let label_62 = "b".repeat(62);
    let max_255 = format!("{label_63}.{label_63}.{label_63}.{label_61}.");
    let over_256 = format!("{label_63}.{label_63}.{label_63}.{label_62}.");

    let parsed_255 = Name::from_ascii(&max_255).unwrap();
    assert_eq!(parsed_255.as_wire().len(), MAX_NAME_WIRE_LEN);
    assert_eq!(parsed_255.to_fqdn(), max_255);
    assert_eq!(
        Name::from_ascii(&over_256),
        Err(DnsError::Wire(DnsWireKind::NameTooLong { len: 256 }))
    );

    // Wire decoding must enforce the 255-byte limit even across compression pointers.
    let mut pkt = vec![0u8; HEADER_LEN];
    // Offset 12: three 63-byte labels + root = 193 bytes (ends at offset 205).
    for _ in 0..3 {
        pkt.push(63);
        pkt.extend_from_slice(&[b'x'; 63]);
    }
    pkt.push(0);

    // Offset 205: 61-byte label + pointer to offset 12 => 62 + 193 = 255 bytes (valid).
    let start_255 = pkt.len();
    pkt.push(61);
    pkt.extend_from_slice(&[b'y'; 61]);
    pkt.extend_from_slice(&[0xC0, HEADER_LEN as u8]);
    let (decoded_255, next) = Name::decode_wire(&pkt, start_255, pkt.len()).unwrap();
    assert_eq!(decoded_255.as_wire().len(), 255);
    assert_eq!(next, pkt.len());

    // 62-byte label + pointer to offset 12 => 63 + 193 = 256 bytes (must fail).
    let start_256 = pkt.len();
    pkt.push(62);
    pkt.extend_from_slice(&[b'z'; 62]);
    pkt.extend_from_slice(&[0xC0, HEADER_LEN as u8]);
    assert_eq!(
        Name::decode_wire(&pkt, start_256, pkt.len()),
        Err(DnsError::Wire(DnsWireKind::NameTooLong { len: 256 }))
    );
}

#[test]
fn name_text_validation_and_binary_labels() {
    assert_eq!(
        Name::from_ascii(""),
        Err(DnsError::Wire(DnsWireKind::EmptyName))
    );
    assert_eq!(
        Name::from_ascii(".."),
        Err(DnsError::Wire(DnsWireKind::EmptyLabel))
    );
    assert_eq!(
        Name::from_ascii(".example.com"),
        Err(DnsError::Wire(DnsWireKind::EmptyLabel))
    );
    assert_eq!(
        Name::from_ascii("a..b"),
        Err(DnsError::Wire(DnsWireKind::EmptyLabel))
    );
    assert_eq!(
        Name::from_ascii("a.b.."),
        Err(DnsError::Wire(DnsWireKind::EmptyLabel))
    );
    assert_eq!(
        Name::from_ascii("ex\u{00e4}mple.com"),
        Err(DnsError::Wire(DnsWireKind::InvalidAsciiName))
    );
    assert_eq!(
        Name::from_ascii("bad host.com"),
        Err(DnsError::Wire(DnsWireKind::InvalidAsciiName))
    );
    assert_eq!(
        Name::from_ascii("bad\\host.com"),
        Err(DnsError::Wire(DnsWireKind::InvalidAsciiName))
    );
    assert_eq!(
        Name::from_ascii("bad\0host.com"),
        Err(DnsError::Wire(DnsWireKind::InvalidAsciiName))
    );
    assert_eq!(
        Name::from_labels([&b""[..]]),
        Err(DnsError::Wire(DnsWireKind::EmptyLabel))
    );

    let root = Name::from_ascii(".").unwrap();
    assert!(root.is_root());
    assert_eq!(root.label_count(), 0);
    assert_eq!(root.to_fqdn(), ".");
    assert_eq!(Name::from_labels([] as [&[u8]; 0]).unwrap(), Name::root());

    // RFC 2181 §11 binary labels preserve exact octets and escape cleanly in Display.
    let binary = Name::from_labels([&b"a.b\\c \x00\xdd"[..], &b"Test"[..]]).unwrap();
    let labels: Vec<&[u8]> = {
        let iter: Labels<'_> = binary.labels();
        iter.collect()
    };
    assert_eq!(labels, vec![&b"a.b\\c \x00\xdd"[..], &b"Test"[..]]);
    assert_eq!(binary.label_count(), 2);
    assert_eq!(binary.to_fqdn(), "a\\.b\\\\c\\032\\000\\221.Test.");
}

#[test]
fn name_case_preservation_and_rfc4343_ascii_only_folding() {
    //= references/rfc/rfc4343.txt#section-3
    //= type=test
    //# According to the original DNS design decision, comparisons on name
    //# lookup for DNS queries should be case insensitive [STD13].  That is
    //# to say, a lookup string octet with a value in the inclusive range
    //# from 0x41 to 0x5A, the uppercase ASCII letters, MUST match the
    //# identical value and also match the corresponding value in the
    //# inclusive range from 0x61 to 0x7A, the lowercase ASCII letters.  A
    //# lookup string octet with a lowercase ASCII letter value MUST
    //# similarly match the identical value and also match the corresponding
    //# value in the uppercase ASCII letter range.
    let mixed = Name::from_ascii("wWw.ExAmPlE.CoM").unwrap();
    let lower = Name::from_ascii("www.example.com.").unwrap();

    assert_eq!(mixed.to_fqdn(), "wWw.ExAmPlE.CoM.");
    assert_eq!(mixed, lower);
    assert!(mixed.eq_ignore_ascii_case(&lower));
    assert!(!mixed.eq_exact_case(&lower));
    assert!(mixed.to_lowercase().eq_exact_case(&lower));

    let mut map = HashMap::new();
    map.insert(mixed.clone(), 42u32);
    assert_eq!(map.get(&lower), Some(&42));

    // Non-ASCII octets 0xDD and 0xFD must NOT fold (RFC 4343 §3).
    let upper_iso = Name::from_labels([&[0xDD][..]]).unwrap();
    let lower_iso = Name::from_labels([&[0xFD][..]]).unwrap();
    assert_ne!(upper_iso, lower_iso);
    assert!(!upper_iso.eq_ignore_ascii_case(&lower_iso));

    // Deterministic 0x20 bit application keeps canonical equality while flipping letter case.
    let randomized = lower.apply_0x20_bits(&[0b1010_0101, 0b0101_1010]);
    assert_eq!(randomized, lower);
    assert!(!randomized.eq_exact_case(&lower));
    assert_eq!(randomized.to_fqdn(), "WwW.exAmPlE.cOM.");
}

#[test]
fn name_zone_of_and_subdomain_checks() {
    let root = Name::root();
    let com = Name::from_ascii("com.").unwrap();
    let example = Name::from_ascii("Example.COM.").unwrap();
    let www = Name::from_ascii("www.example.com.").unwrap();
    let deep = Name::from_ascii("a.b.www.example.com.").unwrap();
    let not_example = Name::from_ascii("notexample.com.").unwrap();
    let partial = Name::from_ascii("ample.com.").unwrap();

    assert!(root.zone_of(&root));
    assert!(root.zone_of(&deep));
    assert!(com.zone_of(&example));
    assert!(example.zone_of(&example));
    assert!(example.zone_of(&www));
    assert!(example.zone_of(&deep));
    assert!(deep.is_subdomain_of(&example));
    assert!(!www.zone_of(&example));
    assert!(!example.zone_of(&not_example));
    assert!(!partial.zone_of(&example));

    // Guard against binary label bytes mimicking a suffix wire encoding.
    let binary_spoof = Name::from_labels([&[b'x', 3, b'c', b'o', b'm'][..]]).unwrap();
    assert!(!com.zone_of(&binary_spoof));
}

#[test]
fn compression_pointer_valid_cross_section_and_malicious_cases() {
    //= references/rfc/rfc1035.txt#section-4.1.4
    //= type=test
    //# Programs are free to avoid using pointers in messages they generate,
    //# although this will reduce datagram capacity, and may cause truncation.
    //# However all programs are required to understand arriving messages that
    //# contain pointers.
    let qname = Name::from_ascii("WwW.ExAmPlE.CoM.").unwrap();
    let target = Name::from_ascii("cdn.ExAmPlE.CoM.").unwrap();
    let mname = Name::from_ascii("ns1.ExAmPlE.CoM.").unwrap();
    let rname = Name::from_ascii("admin.cdn.ExAmPlE.CoM.").unwrap();

    let mut header = Header::new_query(0x1234);
    header.qr = true;
    header.ra = true;
    header.qdcount = 1;
    header.ancount = 1;
    header.nscount = 1;
    header.arcount = 1;

    let msg = Message {
        header,
        questions: vec![Question::new(qname.clone(), RecordType::A, DnsClass::In)],
        answers: vec![Record::new(
            qname.clone(),
            DnsClass::In,
            300,
            Rdata::Cname(target.clone()),
        )],
        authorities: vec![Record::new(
            Name::from_ascii("ExAmPlE.CoM.").unwrap(),
            DnsClass::In,
            600,
            Rdata::Soa(SoaRecord {
                mname: mname.clone(),
                rname: rname.clone(),
                serial: 1,
                refresh: 2,
                retry: 3,
                expire: 4,
                minimum: 5,
            }),
        )],
        additionals: vec![Record::new(
            mname.clone(),
            DnsClass::In,
            120,
            Rdata::A(Ipv4Addr::new(192, 0, 2, 1)),
        )],
        edns: None,
    };

    let uncompressed = encode_message(&msg, WireMode::Unicast).unwrap();
    let compressed = encode_message_compressed(&msg, WireMode::Unicast).unwrap();
    assert!(compressed.len() < uncompressed.len());

    let decoded = decode_message(&compressed, WireMode::Unicast).unwrap();
    assert_eq!(decoded, msg);
    assert!(decoded.questions[0].qname.eq_exact_case(&qname));
    assert!(decoded.answers[0].name.eq_exact_case(&qname));
    if let Rdata::Cname(decoded_target) = &decoded.answers[0].rdata {
        assert!(decoded_target.eq_exact_case(&target));
    } else {
        panic!("expected CNAME answer");
    }

    // Self-loop pointer at offset 12 -> 12.
    let mut self_loop = vec![0u8; HEADER_LEN];
    self_loop.extend_from_slice(&[0xC0, 0x0C]);
    assert_eq!(
        Name::decode_wire(&self_loop, HEADER_LEN, self_loop.len()),
        Err(DnsError::Wire(DnsWireKind::InvalidCompressionPointer {
            from: HEADER_LEN,
            target: HEADER_LEN,
        }))
    );

    // Forward pointer at offset 12 -> 14.
    let mut forward = vec![0u8; HEADER_LEN];
    forward.extend_from_slice(&[0xC0, 0x0E, 0x00]);
    assert_eq!(
        Name::decode_wire(&forward, HEADER_LEN, forward.len()),
        Err(DnsError::Wire(DnsWireKind::InvalidCompressionPointer {
            from: HEADER_LEN,
            target: HEADER_LEN + 2,
        }))
    );

    // Two-node cycle: offset 12 -> 14, offset 14 -> 12.
    let mut cycle = vec![0u8; HEADER_LEN];
    cycle.extend_from_slice(&[0xC0, 0x0E, 0xC0, 0x0C]);
    assert_eq!(
        Name::decode_wire(&cycle, HEADER_LEN + 2, cycle.len()),
        Err(DnsError::Wire(DnsWireKind::InvalidCompressionPointer {
            from: HEADER_LEN,
            target: HEADER_LEN + 2,
        }))
    );

    // Label-interior backward jump loop: [0x04, 0xC0, 0x0C, 'a', 'b', 0xC0, 0x0D].
    let mut interior_loop = vec![0u8; HEADER_LEN];
    interior_loop.extend_from_slice(&[0x04, 0xC0, 0x0C, b'a', b'b', 0xC0, 0x0D]);
    assert_eq!(
        Name::decode_wire(&interior_loop, HEADER_LEN, interior_loop.len()),
        Err(DnsError::Wire(DnsWireKind::InvalidCompressionPointer {
            from: HEADER_LEN + 5,
            target: HEADER_LEN + 1,
        }))
    );

    // Pointer into 12-byte header (offset 0 and offset 11).
    let mut header_ptr = vec![0u8; HEADER_LEN];
    header_ptr.extend_from_slice(&[0xC0, 0x00]);
    assert_eq!(
        Name::decode_wire(&header_ptr, HEADER_LEN, header_ptr.len()),
        Err(DnsError::Wire(DnsWireKind::InvalidCompressionPointer {
            from: HEADER_LEN,
            target: 0,
        }))
    );

    // Out-of-bounds pointer.
    let mut oob = vec![0u8; HEADER_LEN];
    oob.extend_from_slice(&[0xC0, 0xFF]);
    assert_eq!(
        Name::decode_wire(&oob, HEADER_LEN, oob.len()),
        Err(DnsError::Wire(DnsWireKind::CompressionPointerOutOfBounds {
            from: HEADER_LEN,
            target: 0xFF,
            packet_len: oob.len(),
        }))
    );

    // Reserved label types (01 and 10 top bits).
    for bad in [0x40u8, 0x80u8] {
        let mut reserved = vec![0u8; HEADER_LEN];
        reserved.push(bad);
        assert_eq!(
            Name::decode_wire(&reserved, HEADER_LEN, reserved.len()),
            Err(DnsError::Wire(DnsWireKind::InvalidLabelType {
                byte: bad,
                offset: HEADER_LEN,
            }))
        );
    }

    // Compression hop depth exceeded (> 128 backward pointer hops).
    let mut deep_chain = vec![0u8; HEADER_LEN];
    deep_chain.push(0x00); // root at offset 12
    let mut prev_offset = HEADER_LEN;
    for _ in 0..=MAX_COMPRESSION_HOPS {
        let cur = deep_chain.len();
        let ptr = 0xC000u16 | (prev_offset as u16);
        deep_chain.extend_from_slice(&ptr.to_be_bytes());
        prev_offset = cur;
    }
    assert_eq!(
        Name::decode_wire(&deep_chain, prev_offset, deep_chain.len()),
        Err(DnsError::Wire(DnsWireKind::CompressionDepthExceeded {
            max_hops: MAX_COMPRESSION_HOPS,
        }))
    );

    // Truncated 1-byte pointer at end of buffer.
    let mut trunc_ptr = vec![0u8; HEADER_LEN];
    trunc_ptr.push(0xC0);
    assert_eq!(
        Name::decode_wire(&trunc_ptr, HEADER_LEN, trunc_ptr.len()),
        Err(DnsError::Wire(DnsWireKind::UnexpectedEof))
    );
}

//= references/rfc/rfc6762.txt#section-5.4
//= type=test
//# Multicast DNS defines the top bit in the class field of a DNS
//# question as the unicast-response bit.
//= references/rfc/rfc6762.txt#section-10.2
//= type=test
//# the host sets the most
//# significant bit of the rrclass field of the resource record.  This
//# bit, the cache-flush bit, tells neighboring hosts that this is not a
//# shared record type.
#[test]
fn wire_mode_unicast_vs_multicast_bit15_isolation() {
    let mut header = Header::new_query(0);
    header.qr = true;
    header.qdcount = 1;
    header.ancount = 1;
    header.arcount = 1;

    let mut raw = Vec::new();
    header.encode_with_counts(1, 1, 0, 1, &mut raw).unwrap();
    // Question with raw QCLASS = 0x8001 (IN + bit 15).
    Name::from_ascii("printer.local.")
        .unwrap()
        .encode_uncompressed(&mut raw);
    raw.extend_from_slice(&RecordType::A.to_u16().to_be_bytes());
    raw.extend_from_slice(&0x8001u16.to_be_bytes());
    // Answer with raw CLASS = 0x8001 (IN + bit 15).
    raw.extend_from_slice(&[0xC0, HEADER_LEN as u8]);
    raw.extend_from_slice(&RecordType::A.to_u16().to_be_bytes());
    raw.extend_from_slice(&0x8001u16.to_be_bytes());
    raw.extend_from_slice(&120u32.to_be_bytes());
    raw.extend_from_slice(&4u16.to_be_bytes());
    raw.extend_from_slice(&[192, 0, 2, 55]);
    // OPT RR with UDP payload size 0x8000 (bit 15 set in CLASS slot, must NOT strip!).
    raw.push(0);
    raw.extend_from_slice(&RecordType::Opt.to_u16().to_be_bytes());
    raw.extend_from_slice(&0x8000u16.to_be_bytes());
    raw.extend_from_slice(&0u32.to_be_bytes());
    raw.extend_from_slice(&0u16.to_be_bytes());

    // Unicast must NEVER strip bit 15 on Question or Answer.
    let unicast = decode_message(&raw, WireMode::Unicast).unwrap();
    assert_eq!(unicast.questions[0].qclass, DnsClass::Unknown(0x8001));
    assert!(!unicast.questions[0].unicast_response);
    assert_eq!(unicast.answers[0].class, DnsClass::Unknown(0x8001));
    assert!(!unicast.answers[0].cache_flush);
    assert!(matches!(
        unicast.answers[0].rdata,
        Rdata::Unknown {
            rtype: RecordType::A,
            ..
        }
    ));
    assert_eq!(unicast.edns.as_ref().unwrap().udp_payload_size, 0x8000);

    // Multicast cleanly separates bit 15 into QU & cache_flush, leaving OPT payload intact.
    let multicast = decode_message(&raw, WireMode::Multicast).unwrap();
    assert_eq!(multicast.questions[0].qclass, DnsClass::In);
    assert!(multicast.questions[0].unicast_response);
    assert_eq!(multicast.answers[0].class, DnsClass::In);
    assert!(multicast.answers[0].cache_flush);
    assert_eq!(
        multicast.answers[0].rdata,
        Rdata::A(Ipv4Addr::new(192, 0, 2, 55))
    );
    assert_eq!(multicast.edns.as_ref().unwrap().udp_payload_size, 0x8000);

    // Re-encoding multicast message preserves both bit-15 flags; unicast rejects them.
    let constructed_mcast_q = Question::new(
        Name::from_ascii("printer.local.").unwrap(),
        RecordType::A,
        DnsClass::In,
    )
    .with_unicast_response(true);
    let constructed_mcast_rr = Record::new(
        Name::from_ascii("printer.local.").unwrap(),
        DnsClass::In,
        120,
        Rdata::A(Ipv4Addr::new(192, 0, 2, 55)),
    )
    .with_cache_flush(true);
    assert_eq!(multicast.questions[0], constructed_mcast_q);
    assert_eq!(multicast.answers[0], constructed_mcast_rr);
    let reencoded = encode_message(&multicast, WireMode::Multicast).unwrap();
    assert_eq!(
        decode_message(&reencoded, WireMode::Multicast).unwrap(),
        multicast
    );
    assert_eq!(
        encode_message(&multicast, WireMode::Unicast),
        Err(DnsError::Wire(DnsWireKind::MulticastFlagInUnicastMode))
    );
}

#[test]
fn rdata_validation_a_aaaa_cname_soa_unknown_and_ttl_msb() {
    // Reject bad A and AAAA lengths in IN class.
    for (rtype, bad_len) in [
        (RecordType::A, 3usize),
        (RecordType::A, 5),
        (RecordType::Aaaa, 15),
        (RecordType::Aaaa, 17),
    ] {
        let mut wire = Vec::new();
        let mut h = Header::new_query(1);
        h.qr = true;
        h.encode_with_counts(0, 1, 0, 0, &mut wire).unwrap();
        wire.push(0);
        wire.extend_from_slice(&rtype.to_u16().to_be_bytes());
        wire.extend_from_slice(&DnsClass::In.to_u16().to_be_bytes());
        wire.extend_from_slice(&60u32.to_be_bytes());
        wire.extend_from_slice(&(bad_len as u16).to_be_bytes());
        wire.extend(std::iter::repeat_n(0u8, bad_len));
        assert!(matches!(
            decode_message(&wire, WireMode::Unicast),
            Err(DnsError::Wire(DnsWireKind::InvalidRdataLength { rtype: err_t, actual, .. }))
                if err_t == rtype.to_u16() && actual == bad_len
        ));
    }

    // Reject trailing byte inside CNAME RDATA.
    let mut cname_trailing = Vec::new();
    let mut h = Header::new_query(2);
    h.qr = true;
    h.encode_with_counts(0, 1, 0, 0, &mut cname_trailing)
        .unwrap();
    cname_trailing.push(0);
    cname_trailing.extend_from_slice(&RecordType::Cname.to_u16().to_be_bytes());
    cname_trailing.extend_from_slice(&DnsClass::In.to_u16().to_be_bytes());
    cname_trailing.extend_from_slice(&60u32.to_be_bytes());
    cname_trailing.extend_from_slice(&2u16.to_be_bytes());
    cname_trailing.extend_from_slice(&[0x00, 0xFF]);
    assert!(matches!(
        decode_message(&cname_trailing, WireMode::Unicast),
        Err(DnsError::Wire(DnsWireKind::InvalidRdataLength {
            rtype: 5,
            actual: 2,
            ..
        }))
    ));

    // Reject CNAME RDATA label that attempts to read past rdlength into the next record.
    let mut cname_overflow = Vec::new();
    h.encode_with_counts(0, 2, 0, 0, &mut cname_overflow)
        .unwrap();
    cname_overflow.push(0);
    cname_overflow.extend_from_slice(&RecordType::Cname.to_u16().to_be_bytes());
    cname_overflow.extend_from_slice(&DnsClass::In.to_u16().to_be_bytes());
    cname_overflow.extend_from_slice(&60u32.to_be_bytes());
    cname_overflow.extend_from_slice(&2u16.to_be_bytes());
    cname_overflow.extend_from_slice(&[0x05, b'a']); // claims 5-byte label inside 2-byte RDATA
    // Fake second record bytes immediately following:
    cname_overflow
        .extend_from_slice(b"bcde\x00\x00\x01\x00\x01\x00\x00\x00\x01\x00\x04\x01\x02\x03\x04");
    assert_eq!(
        decode_message(&cname_overflow, WireMode::Unicast),
        Err(DnsError::Wire(DnsWireKind::TruncatedSection {
            section: DnsSection::Answer,
        }))
    );

    // Reject SOA with trailing byte inside RDATA.
    let mut soa_trailing = Vec::new();
    h.encode_with_counts(0, 1, 0, 0, &mut soa_trailing).unwrap();
    soa_trailing.push(0);
    soa_trailing.extend_from_slice(&RecordType::Soa.to_u16().to_be_bytes());
    soa_trailing.extend_from_slice(&DnsClass::In.to_u16().to_be_bytes());
    soa_trailing.extend_from_slice(&60u32.to_be_bytes());
    soa_trailing.extend_from_slice(&23u16.to_be_bytes()); // 1 + 1 + 20 + 1 extra
    soa_trailing.extend_from_slice(&[0, 0]);
    soa_trailing.extend_from_slice(&[0u8; 21]);
    assert!(matches!(
        decode_message(&soa_trailing, WireMode::Unicast),
        Err(DnsError::Wire(DnsWireKind::InvalidRdataLength {
            rtype: 6,
            actual: 23,
            ..
        }))
    ));

    //= references/rfc/rfc3597.txt#section-3
    //= type=test
    //# To enable new RR types to be deployed without server changes, name
    //# servers and resolvers MUST handle RRs of unknown type transparently.
    //# That is, they must treat the RDATA section of such RRs as
    //# unstructured binary data, storing and transmitting it without change
    //# [RFC1123].
    //= references/rfc/rfc3597.txt#section-4
    //= type=test
    //# To avoid such corruption, servers MUST NOT compress domain names
    //# embedded in the RDATA of types that are class-specific or not well-
    //# known.
    // Embed literal wire encoding of earlier name `example.com.` inside Unknown RDATA
    // to verify `encode_message_compressed` never compresses unknown RR types (RFC 3597 §4).
    let https_payload = b"\x00\x01\x07example\x03com\x00\x00\x01\x00\x03\x02h2".to_vec();
    let aaaa_addr = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
    //= references/rfc/rfc3596.txt#section-2.1
    //= type=test
    //# The AAAA resource record type is a record specific to the Internet
    //# class that stores a single IPv6 address.
    //#
    //# The IANA assigned value of the type is 28 (decimal).
    assert_eq!(RecordType::Aaaa.to_u16(), 28);
    assert_eq!(RecordType::from_u16(28), RecordType::Aaaa);
    let mut resp_header = Header::new_query(0x55AA);
    resp_header.qr = true;
    resp_header.ancount = 2;
    let unknown_msg = Message {
        header: resp_header,
        questions: Vec::new(),
        answers: vec![
            Record::new(
                Name::from_ascii("example.com.").unwrap(),
                DnsClass::In,
                MAX_TTL,
                Rdata::Aaaa(aaaa_addr),
            ),
            Record::new(
                Name::from_ascii("example.com.").unwrap(),
                DnsClass::In,
                300,
                Rdata::Unknown {
                    rtype: RecordType::Https,
                    data: https_payload.clone(),
                },
            ),
        ],
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: None,
    };
    let wire_comp = encode_message_compressed(&unknown_msg, WireMode::Unicast).unwrap();
    assert!(
        wire_comp.ends_with(&https_payload),
        "compressed encoding must preserve exact uncompressed Unknown RDATA bytes"
    );
    let decoded_unknown = decode_message(&wire_comp, WireMode::Unicast).unwrap();
    //= references/rfc/rfc3596.txt#section-2.2
    //= type=test
    //# A 128 bit IPv6 address is encoded in the data portion of an AAAA
    //# resource record in network byte order (high-order byte first).
    assert_eq!(decoded_unknown.answers[0].rdata, Rdata::Aaaa(aaaa_addr));
    assert!(
        wire_comp
            .windows(16)
            .any(|w| w == aaaa_addr.octets().as_slice()),
        "AAAA RDATA must carry the 128-bit address in network byte order"
    );
    assert_eq!(decoded_unknown.answers[0].ttl(), MAX_TTL);
    assert_eq!(
        decoded_unknown.answers[1].rdata,
        Rdata::Unknown {
            rtype: RecordType::Https,
            data: https_payload,
        }
    );

    //= references/rfc/rfc2181.txt#section-8
    //= type=test
    //# Implementations should treat TTL values received with the most
    //# significant bit set as if the entire value received was zero.
    let mut ttl_wire = Vec::new();
    h.encode_with_counts(0, 1, 0, 0, &mut ttl_wire).unwrap();
    ttl_wire.push(0);
    ttl_wire.extend_from_slice(&RecordType::A.to_u16().to_be_bytes());
    ttl_wire.extend_from_slice(&DnsClass::In.to_u16().to_be_bytes());
    ttl_wire.extend_from_slice(&0x8000_012Cu32.to_be_bytes());
    ttl_wire.extend_from_slice(&4u16.to_be_bytes());
    ttl_wire.extend_from_slice(&[198, 51, 100, 10]);

    let decoded_ttl = decode_message(&ttl_wire, WireMode::Unicast).unwrap();
    assert_eq!(effective_ttl(0x8000_0000), 0);
    assert_eq!(effective_ttl(MAX_TTL), MAX_TTL);
    assert_eq!(decoded_ttl.answers[0].raw_ttl(), 0x8000_012C);
    assert_eq!(decoded_ttl.answers[0].ttl(), 0);
    // Re-encoding transmits MSB-cleared zero TTL.
    let reencoded_ttl = encode_message(&decoded_ttl, WireMode::Unicast).unwrap();
    let redecoded_ttl = decode_message(&reencoded_ttl, WireMode::Unicast).unwrap();
    assert_eq!(redecoded_ttl.answers[0].raw_ttl(), 0);
    assert_eq!(redecoded_ttl.answers[0].ttl(), 0);
}

#[test]
fn edns0_opt_single_record_extended_rcode_options_and_payload_floor() {
    //= references/rfc/rfc6891.txt#section-6.2.3
    //= type=test
    //# Values lower than 512 MUST be treated as equal to 512.
    assert_eq!(OptRecord::new(256).effective_udp_payload_size(), 512);
    assert_eq!(OptRecord::new(512).effective_udp_payload_size(), 512);
    assert_eq!(OptRecord::new(1232).effective_udp_payload_size(), 1232);

    // Extended RCODE BADVERS (16 = upper 1, lower 0) + options round-trip.
    let mut header = Header::new_query(0x7788);
    header.qr = true;
    header.rcode = Rcode::NoError;
    header.arcount = 1;
    let opt = OptRecord::new(1232)
        .with_extended_rcode(1)
        .with_version(0)
        .with_dnssec_ok(true)
        .with_option(EdnsOption {
            code: 10,
            data: vec![1, 2, 3, 4, 5, 6, 7, 8],
        })
        .with_option(EdnsOption {
            code: 12,
            data: Vec::new(),
        });
    let msg = Message {
        header,
        questions: Vec::new(),
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: Some(opt.clone()),
    };

    let wire = encode_message(&msg, WireMode::Unicast).unwrap();
    let decoded = decode_message(&wire, WireMode::Unicast).unwrap();
    assert_eq!(decoded.header.rcode, Rcode::BadVers);
    assert_eq!(decoded.rcode(), Rcode::BadVers);
    assert_eq!(decoded.edns, Some(opt));

    // build_query keeps header.rcode consistent when options.edns sets extended_rcode.
    let mut ext_q_opts = QueryOptions::standard();
    ext_q_opts.edns = Some(OptRecord::new(1232).with_extended_rcode(1));
    let ext_qname = Name::from_ascii("edns.example.com.").unwrap();
    let ext_query = build_query(
        0x778B,
        ext_qname.clone(),
        RecordType::A,
        DnsClass::In,
        &ext_q_opts,
    );
    assert_eq!(ext_query.header.rcode, Rcode::BadVers);
    let ext_q_wire =
        encode_query(0x778B, &ext_qname, RecordType::A, DnsClass::In, &ext_q_opts).unwrap();
    assert_eq!(
        decode_message(&ext_q_wire, WireMode::Unicast).unwrap(),
        ext_query
    );

    // Custom 12-bit extended RCODE 0x0ABC (upper 0xAB, lower 0x0C).
    let mut custom_header = Header::new_query(0x7789);
    custom_header.qr = true;
    custom_header.rcode = Rcode::Unknown(0x0ABC);
    let custom_msg = Message {
        header: custom_header,
        questions: Vec::new(),
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: Some(OptRecord::new(1232)),
    };
    let custom_wire = encode_message(&custom_msg, WireMode::Unicast).unwrap();
    let custom_decoded = decode_message(&custom_wire, WireMode::Unicast).unwrap();
    assert_eq!(custom_decoded.header.rcode, Rcode::Unknown(0x0ABC));
    assert_eq!(custom_decoded.rcode(), Rcode::Unknown(0x0ABC));

    // Message::rcode preserves extended header.rcode even without OPT, while encoding rejects it.
    let no_opt_extended = Message {
        header: custom_header,
        questions: Vec::new(),
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: None,
    };
    assert_eq!(no_opt_extended.rcode(), Rcode::Unknown(0x0ABC));
    assert_eq!(
        encode_message(&no_opt_extended, WireMode::Unicast),
        Err(DnsError::Wire(DnsWireKind::ExtendedRcodeWithoutOpt))
    );

    // OPT may appear before other Additional RRs (RFC 6891 §6.1.1).
    let mut opt_before_additional = Vec::new();
    let mut h_opt_first = Header::new_query(0x778A);
    h_opt_first.qr = true;
    h_opt_first
        .encode_with_counts(0, 0, 0, 2, &mut opt_before_additional)
        .unwrap();
    // Additional[0]: OPT with extended_rcode = 1 (BADVERS).
    opt_before_additional.push(0);
    opt_before_additional.extend_from_slice(&RecordType::Opt.to_u16().to_be_bytes());
    opt_before_additional.extend_from_slice(&1232u16.to_be_bytes());
    opt_before_additional.extend_from_slice(&0x0100_0000u32.to_be_bytes());
    opt_before_additional.extend_from_slice(&0u16.to_be_bytes());
    // Additional[1]: standard A glue record.
    Name::from_ascii("ns1.example.com.")
        .unwrap()
        .encode_uncompressed(&mut opt_before_additional);
    opt_before_additional.extend_from_slice(&RecordType::A.to_u16().to_be_bytes());
    opt_before_additional.extend_from_slice(&DnsClass::In.to_u16().to_be_bytes());
    opt_before_additional.extend_from_slice(&300u32.to_be_bytes());
    opt_before_additional.extend_from_slice(&4u16.to_be_bytes());
    opt_before_additional.extend_from_slice(&[192, 0, 2, 53]);
    let decoded_opt_first = decode_message(&opt_before_additional, WireMode::Unicast).unwrap();
    assert_eq!(decoded_opt_first.header.rcode, Rcode::BadVers);
    assert_eq!(decoded_opt_first.rcode(), Rcode::BadVers);
    assert_eq!(
        decoded_opt_first.edns,
        Some(OptRecord::new(1232).with_extended_rcode(1))
    );
    assert_eq!(decoded_opt_first.additionals.len(), 1);
    assert_eq!(
        decoded_opt_first.additionals[0].rdata,
        Rdata::A(Ipv4Addr::new(192, 0, 2, 53))
    );

    //= references/rfc/rfc6891.txt#section-6.1.1
    //= type=test
    //# When an OPT RR is included within any DNS message, it MUST be the
    //# only OPT RR in that message.
    let mut two_opts = Vec::new();
    let mut h = Header::new_query(0x9999);
    h.qr = true;
    h.encode_with_counts(0, 0, 0, 2, &mut two_opts).unwrap();
    for _ in 0..2 {
        two_opts.push(0);
        two_opts.extend_from_slice(&RecordType::Opt.to_u16().to_be_bytes());
        two_opts.extend_from_slice(&1232u16.to_be_bytes());
        two_opts.extend_from_slice(&0u32.to_be_bytes());
        two_opts.extend_from_slice(&0u16.to_be_bytes());
    }
    assert_eq!(
        decode_message(&two_opts, WireMode::Unicast),
        Err(DnsError::Wire(DnsWireKind::MultipleOptRecords))
    );

    // Non-root OPT owner name must fail.
    let mut non_root_opt = Vec::new();
    h.encode_with_counts(0, 0, 0, 1, &mut non_root_opt).unwrap();
    Name::from_ascii("bad.example.")
        .unwrap()
        .encode_uncompressed(&mut non_root_opt);
    non_root_opt.extend_from_slice(&RecordType::Opt.to_u16().to_be_bytes());
    non_root_opt.extend_from_slice(&1232u16.to_be_bytes());
    non_root_opt.extend_from_slice(&0u32.to_be_bytes());
    non_root_opt.extend_from_slice(&0u16.to_be_bytes());
    assert_eq!(
        decode_message(&non_root_opt, WireMode::Unicast),
        Err(DnsError::Wire(DnsWireKind::InvalidOptOwnerName))
    );

    // OPT in Answer section must fail.
    let mut opt_in_answer = Vec::new();
    h.encode_with_counts(0, 1, 0, 0, &mut opt_in_answer)
        .unwrap();
    opt_in_answer.push(0);
    opt_in_answer.extend_from_slice(&RecordType::Opt.to_u16().to_be_bytes());
    opt_in_answer.extend_from_slice(&1232u16.to_be_bytes());
    opt_in_answer.extend_from_slice(&0u32.to_be_bytes());
    opt_in_answer.extend_from_slice(&0u16.to_be_bytes());
    assert_eq!(
        decode_message(&opt_in_answer, WireMode::Unicast),
        Err(DnsError::Wire(DnsWireKind::OptOutsideAdditionalSection {
            section: DnsSection::Answer,
        }))
    );

    // Truncated OPT TLV option payload must fail.
    let mut bad_opt_tlv = Vec::new();
    h.encode_with_counts(0, 0, 0, 1, &mut bad_opt_tlv).unwrap();
    bad_opt_tlv.push(0);
    bad_opt_tlv.extend_from_slice(&RecordType::Opt.to_u16().to_be_bytes());
    bad_opt_tlv.extend_from_slice(&1232u16.to_be_bytes());
    bad_opt_tlv.extend_from_slice(&0u32.to_be_bytes());
    bad_opt_tlv.extend_from_slice(&5u16.to_be_bytes());
    bad_opt_tlv.extend_from_slice(&[0x00, 0x0A, 0x00, 0x04, 0xFF]); // claims 4 bytes, has 1
    assert!(matches!(
        decode_message(&bad_opt_tlv, WireMode::Unicast),
        Err(DnsError::Wire(DnsWireKind::InvalidRdataLength {
            rtype: 41,
            ..
        }))
    ));
}

#[test]
fn trailing_bytes_tc_handling_and_dos_caps() {
    let qname = Name::from_ascii("example.com.").unwrap();
    let opts = QueryOptions::standard();
    let mut wire = encode_query(0x1111, &qname, RecordType::A, DnsClass::In, &opts).unwrap();

    // Non-truncated message with trailing garbage must fail.
    wire.push(0xDE);
    wire.push(0xAD);
    assert_eq!(
        decode_message(&wire, WireMode::Unicast),
        Err(DnsError::Wire(DnsWireKind::TrailingBytes { remaining: 2 }))
    );

    // Same message with TC=1 permits trailing bytes while all declared sections remain intact.
    wire[2] |= 0x02; // set TC bit
    let decoded_tc = decode_message(&wire, WireMode::Unicast).unwrap();
    assert!(decoded_tc.header.tc);
    assert_eq!(decoded_tc.questions[0].qname, qname);

    // Truncating any declared record fails even when TC=1.
    let mut trunc_record =
        encode_query(0x1112, &qname, RecordType::A, DnsClass::In, &opts).unwrap();
    trunc_record[2] |= 0x02;
    trunc_record.pop();
    assert_eq!(
        decode_message(&trunc_record, WireMode::Unicast),
        Err(DnsError::Wire(DnsWireKind::TruncatedSection {
            section: DnsSection::Additional,
        }))
    );

    // Forged section count DoS caps.
    let mut qd_bomb = vec![0u8; HEADER_LEN];
    qd_bomb[4..6].copy_from_slice(&((MAX_MESSAGE_QUESTIONS as u16) + 1).to_be_bytes());
    assert_eq!(
        decode_message(&qd_bomb, WireMode::Unicast),
        Err(DnsError::Wire(DnsWireKind::QuestionLimitExceeded {
            count: MAX_MESSAGE_QUESTIONS + 1,
            max: MAX_MESSAGE_QUESTIONS,
        }))
    );

    let mut rr_bomb = vec![0u8; HEADER_LEN];
    rr_bomb[6..8].copy_from_slice(&((MAX_MESSAGE_RECORDS as u16) + 1).to_be_bytes());
    assert_eq!(
        decode_message(&rr_bomb, WireMode::Unicast),
        Err(DnsError::Wire(DnsWireKind::RecordLimitExceeded {
            count: MAX_MESSAGE_RECORDS + 1,
            max: MAX_MESSAGE_RECORDS,
        }))
    );
}

#[test]
fn query_encoder_and_rfc5452_response_matching() {
    //= references/rfc/rfc5452.txt#section-9.1
    //= type=test
    //# A resolver implementation MUST match responses to all of the
    //# following attributes of the query:
    //#
    //# o  Source address against query destination address
    //#
    //# o  Destination address against query source address
    //#
    //# o  Destination port against query source port
    //#
    //# o  Query ID
    //#
    //# o  Query name
    //#
    //# o  Query class and type
    //#
    //# before applying DNS trustworthiness rules (see Section 5.4.1 of
    //# [RFC2181]).
    //#
    //# A mismatch and the response MUST be considered invalid.
    let qname = Name::from_ascii("ApI.ExAmPlE.CoM.").unwrap();
    let mut opts = QueryOptions::standard();
    opts.cd = true;
    opts.edns = Some(OptRecord::new(DEFAULT_EDNS_UDP_PAYLOAD_SIZE).with_dnssec_ok(true));

    let query = build_query(0x4242, qname.clone(), RecordType::Aaaa, DnsClass::In, &opts);
    let wire = encode_query(0x4242, &qname, RecordType::Aaaa, DnsClass::In, &opts).unwrap();
    let decoded_query = decode_message(&wire, WireMode::Unicast).unwrap();
    assert_eq!(decoded_query, query);
    assert!(decoded_query.questions[0].qname.eq_exact_case(&qname));
    assert!(decoded_query.header.rd);
    assert!(decoded_query.header.cd);
    assert!(decoded_query.edns.as_ref().unwrap().dnssec_ok);

    let valid_resp = minimal_response_for(&query);
    assert_eq!(validate_response_matches_query(&query, &valid_resp), Ok(()));

    // QR=0 rejected.
    let mut not_resp = valid_resp.clone();
    not_resp.header.qr = false;
    assert_eq!(
        validate_response_matches_query(&query, &not_resp),
        Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::NotAResponse
        ))
    );

    // ID mismatch rejected.
    let mut bad_id = valid_resp.clone();
    bad_id.header.id = 0x4243;
    assert_eq!(
        validate_response_matches_query(&query, &bad_id),
        Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::IdMismatch {
                expected: 0x4242,
                actual: 0x4243,
            }
        ))
    );

    // Opcode mismatch rejected.
    let mut bad_opcode = valid_resp.clone();
    bad_opcode.header.opcode = Opcode::Status;
    assert_eq!(
        validate_response_matches_query(&query, &bad_opcode),
        Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::OpcodeMismatch {
                expected: Opcode::Query.raw_u8(),
                actual: Opcode::Status.raw_u8(),
            }
        ))
    );

    // QDCOUNT != 1 and mismatched questions.len() rejected with accurate actual count.
    let mut zero_qd = valid_resp.clone();
    zero_qd.header.qdcount = 0;
    zero_qd.questions.clear();
    assert_eq!(
        validate_response_matches_query(&query, &zero_qd),
        Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::QuestionCountMismatch {
                expected: 1,
                actual: 0,
            }
        ))
    );

    let mut stale_qdcount = valid_resp.clone();
    stale_qdcount.questions.clear();
    assert_eq!(
        validate_response_matches_query(&query, &stale_qdcount),
        Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::QuestionCountMismatch {
                expected: 1,
                actual: 0,
            }
        ))
    );

    let mut header_two_qd = valid_resp.clone();
    header_two_qd.header.qdcount = 2;
    assert_eq!(
        validate_response_matches_query(&query, &header_two_qd),
        Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::QuestionCountMismatch {
                expected: 1,
                actual: 2,
            }
        ))
    );

    let mut bad_query_qdcount = query.clone();
    bad_query_qdcount.header.qdcount = 0;
    assert_eq!(
        validate_response_matches_query(&bad_query_qdcount, &valid_resp),
        Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::InvalidQuery
        ))
    );

    // 0x20 case mismatch distinguished from wrong domain name.
    let mut bad_case = valid_resp.clone();
    bad_case.questions[0].qname = Name::from_ascii("api.example.com.").unwrap();
    assert_eq!(
        validate_response_matches_query(&query, &bad_case),
        Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::QnameCaseMismatch
        ))
    );

    let mut wrong_name = valid_resp.clone();
    wrong_name.questions[0].qname = Name::from_ascii("other.example.com.").unwrap();
    assert_eq!(
        validate_response_matches_query(&query, &wrong_name),
        Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::QnameMismatch
        ))
    );

    // QTYPE mismatch rejected.
    let mut bad_qtype = valid_resp.clone();
    bad_qtype.questions[0].qtype = RecordType::A;
    assert_eq!(
        validate_response_matches_query(&query, &bad_qtype),
        Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::QtypeMismatch {
                expected: RecordType::Aaaa.to_u16(),
                actual: RecordType::A.to_u16(),
            }
        ))
    );

    // QCLASS mismatch rejected.
    let mut bad_qclass = valid_resp.clone();
    bad_qclass.questions[0].qclass = DnsClass::Ch;
    assert_eq!(
        validate_response_matches_query(&query, &bad_qclass),
        Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::QclassMismatch {
                expected: DnsClass::In.to_u16(),
                actual: DnsClass::Ch.to_u16(),
            }
        ))
    );

    // Passing a response as the query argument returns InvalidQuery.
    assert_eq!(
        validate_response_matches_query(&valid_resp, &valid_resp),
        Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::InvalidQuery
        ))
    );
}

#[test]
fn rfc2308_negative_ttl_clamping_and_soa_zone_ownership() {
    //= references/rfc/rfc2308.txt#section-5
    //= type=test
    //# When the authoritative server creates this record its TTL
    //# is taken from the minimum of the SOA.MINIMUM field and SOA's TTL.
    let target = Name::from_ascii("missing.www.example.com.").unwrap();
    let apex = Name::from_ascii("example.com.").unwrap();

    // min(soa.ttl, soa.minimum) in both directions.
    let soa_lower_ttl = sample_soa("EXAMPLE.COM.", 120, 600);
    let soa_lower_min = sample_soa("example.com.", 600, 90);
    assert_eq!(negative_ttl(&soa_lower_ttl, &target), Some(120));
    assert_eq!(negative_ttl(&soa_lower_min, &target), Some(90));
    assert_eq!(negative_ttl(&soa_lower_min, &apex), Some(90));

    // Root SOA owns any domain name.
    let root_soa = sample_soa(".", 300, 180);
    assert_eq!(negative_ttl(&root_soa, &target), Some(180));

    // Foreign, child, and partial-label-suffix SOAs MUST be rejected.
    let foreign_soa = sample_soa("evil.com.", 300, 180);
    let child_soa = sample_soa("www.example.com.", 300, 180);
    let suffix_spoof = sample_soa("ample.com.", 300, 180);
    assert_eq!(negative_ttl(&foreign_soa, &target), None);
    assert_eq!(negative_ttl(&child_soa, &apex), None);
    assert_eq!(negative_ttl(&suffix_spoof, &target), None);

    // Non-SOA record returns None.
    let a_record = Record::new(
        apex.clone(),
        DnsClass::In,
        300,
        Rdata::A(Ipv4Addr::new(192, 0, 2, 1)),
    );
    assert_eq!(negative_ttl(&a_record, &target), None);

    // MSB-set SOA TTL or MINIMUM clamps to 0 per RFC 2181 §8.
    let msb_ttl_soa = sample_soa("example.com.", 0x8000_0064, 300);
    let msb_min_soa = sample_soa("example.com.", 300, 0x8000_0064);
    assert_eq!(negative_ttl(&msb_ttl_soa, &target), Some(0));
    assert_eq!(negative_ttl(&msb_min_soa, &target), Some(0));

    // Message::negative_ttl ignores unrelated-zone and mismatched-class SOAs.
    let mut ch_soa = sample_soa("example.com.", 30, 30);
    ch_soa.class = DnsClass::Ch;

    let mut header = Header::new_query(0x2222);
    header.qr = true;
    header.rcode = Rcode::NxDomain;
    header.qdcount = 1;
    header.nscount = 3;
    let msg = Message {
        header,
        questions: vec![Question::new(target.clone(), RecordType::A, DnsClass::In)],
        answers: Vec::new(),
        authorities: vec![foreign_soa, ch_soa.clone(), soa_lower_min],
        additionals: Vec::new(),
        edns: None,
    };
    assert_eq!(msg.negative_ttl(&target), Some(90));

    // A CH-only SOA must not satisfy an IN question.
    let ch_only_msg = Message {
        header,
        questions: vec![Question::new(target.clone(), RecordType::A, DnsClass::In)],
        answers: Vec::new(),
        authorities: vec![ch_soa],
        additionals: Vec::new(),
        edns: None,
    };
    assert_eq!(ch_only_msg.negative_ttl(&target), None);
}

#[test]
fn tcp_framing_encode_decode_partial_multi_frame_and_zero_length() {
    //= references/rfc/rfc7766.txt#section-8
    //= type=test
    //# DNS clients and servers SHOULD pass the two-octet length field, and
    //# the message described by that length field, to the TCP layer at the
    //# same time (e.g., in a single "write" system call) to make it more
    //# likely that all the data will be transmitted in a single TCP segment.
    let qname = Name::from_ascii("tcp.example.com.").unwrap();
    let msg1 = encode_query(
        0x0001,
        &qname,
        RecordType::A,
        DnsClass::In,
        &QueryOptions::without_edns(),
    )
    .unwrap();
    let msg2 = encode_query(
        0x0002,
        &qname,
        RecordType::Aaaa,
        DnsClass::In,
        &QueryOptions::standard(),
    )
    .unwrap();

    assert_eq!(
        encode_tcp_frame(&[]),
        Err(DnsError::Wire(DnsWireKind::InvalidTcpFrameLength))
    );
    let oversized = vec![0u8; MAX_DNS_MESSAGE_LEN + 1];
    assert_eq!(
        encode_tcp_frame(&oversized),
        Err(DnsError::Wire(DnsWireKind::MessageTooLarge {
            len: MAX_DNS_MESSAGE_LEN + 1,
            max: MAX_DNS_MESSAGE_LEN,
        }))
    );

    let frame1 = encode_tcp_frame(&msg1).unwrap();
    assert_eq!(frame1.len(), TCP_LENGTH_PREFIX_LEN + msg1.len());
    assert_eq!(
        u16::from_be_bytes([frame1[0], frame1[1]]) as usize,
        msg1.len()
    );

    // Incomplete prefix and incomplete body cases.
    assert_eq!(
        decode_tcp_frame(&[]),
        TcpFrameDecode::Incomplete { needed: 2 }
    );
    assert_eq!(
        decode_tcp_frame(&frame1[..1]),
        TcpFrameDecode::Incomplete { needed: 1 }
    );
    assert_eq!(
        decode_tcp_frame(&frame1[..frame1.len() - 3]),
        TcpFrameDecode::Incomplete { needed: 3 }
    );

    // Zero-length TCP frame rejected.
    assert_eq!(decode_tcp_frame(&[0, 0]), TcpFrameDecode::InvalidLength);
    assert_eq!(
        decode_tcp_frame(&[0, 0, 0x12, 0x34]),
        TcpFrameDecode::InvalidLength
    );

    // Multi-frame stream with trailing partial third frame.
    let mut stream = frame1.clone();
    encode_tcp_frame_into(&msg2, &mut stream).unwrap();
    stream.extend_from_slice(&[0x00, 0x20, 0xAA, 0xBB]);

    let TcpFrameDecode::Ready {
        frame: f1,
        consumed: c1,
    } = decode_tcp_frame(&stream)
    else {
        panic!("expected first TCP frame");
    };
    assert_eq!(f1, msg1.as_slice());

    let TcpFrameDecode::Ready {
        frame: f2,
        consumed: c2,
    } = decode_tcp_frame(&stream[c1..])
    else {
        panic!("expected second TCP frame");
    };
    assert_eq!(f2, msg2.as_slice());

    assert_eq!(
        decode_tcp_frame(&stream[c1 + c2..]),
        TcpFrameDecode::Incomplete { needed: 30 }
    );
}

#[test]
fn encode_guards_and_enum_round_trips() {
    // Reject non-IN class for typed A/AAAA RDATA on encode, while preserving non-IN on decode.
    let mut header = Header::new_query(0x3131);
    header.qr = true;
    header.ancount = 1;
    let bad_class_msg = Message {
        header,
        questions: Vec::new(),
        answers: vec![Record::new(
            Name::from_ascii("example.com.").unwrap(),
            DnsClass::Ch,
            60,
            Rdata::A(Ipv4Addr::LOCALHOST),
        )],
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: None,
    };
    assert_eq!(
        encode_message(&bad_class_msg, WireMode::Unicast),
        Err(DnsError::Wire(DnsWireKind::InvalidClassForRdata {
            rtype: RecordType::A.to_u16(),
            class: DnsClass::Ch.to_u16(),
        }))
    );

    // Reject OPT placed in additionals list instead of Message::edns, or in authority.
    let opt_in_add = Message {
        header,
        questions: Vec::new(),
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: vec![Record::new(
            Name::root(),
            DnsClass::In,
            0,
            Rdata::Unknown {
                rtype: RecordType::Opt,
                data: Vec::new(),
            },
        )],
        edns: None,
    };
    assert_eq!(
        encode_message(&opt_in_add, WireMode::Unicast),
        Err(DnsError::Wire(DnsWireKind::OptInAdditionalsList))
    );

    // Reject OPT in Authority section on decode.
    let mut opt_in_auth = Vec::new();
    header
        .encode_with_counts(0, 0, 1, 0, &mut opt_in_auth)
        .unwrap();
    opt_in_auth.push(0);
    opt_in_auth.extend_from_slice(&RecordType::Opt.to_u16().to_be_bytes());
    opt_in_auth.extend_from_slice(&1232u16.to_be_bytes());
    opt_in_auth.extend_from_slice(&0u32.to_be_bytes());
    opt_in_auth.extend_from_slice(&0u16.to_be_bytes());
    assert_eq!(
        decode_message(&opt_in_auth, WireMode::Unicast),
        Err(DnsError::Wire(DnsWireKind::OptOutsideAdditionalSection {
            section: DnsSection::Authority,
        }))
    );

    // Reject conflicting extended RCODE between header and OPT, and out-of-range EDNS Z flags.
    let mut conflict_header = Header::new_query(0x3132);
    conflict_header.qr = true;
    conflict_header.rcode = Rcode::Unknown(0x0020);
    let conflict_msg = Message {
        header: conflict_header,
        questions: Vec::new(),
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: Some(OptRecord::new(1232).with_extended_rcode(0x01)),
    };
    assert_eq!(
        encode_message(&conflict_msg, WireMode::Unicast),
        Err(DnsError::Wire(DnsWireKind::ConflictingExtendedRcode {
            header_upper: 0x02,
            opt_upper: 0x01,
        }))
    );

    let mut bad_z_opt = OptRecord::new(1232);
    bad_z_opt.z = 0x8000;
    let bad_z_msg = Message {
        header: Header::new_query(0x3133),
        questions: Vec::new(),
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: Some(bad_z_opt),
    };
    assert_eq!(
        encode_message(&bad_z_msg, WireMode::Unicast),
        Err(DnsError::Wire(DnsWireKind::InvalidEdnsFlags(0x8000)))
    );

    // Reject bit-15 raw class in multicast encode mode.
    let mut conflict_mcast = Header::new_query(0x3134);
    conflict_mcast.qdcount = 1;
    let mcast_conflict_msg = Message {
        header: conflict_mcast,
        questions: vec![Question::new(
            Name::from_ascii("m.local.").unwrap(),
            RecordType::A,
            DnsClass::Unknown(0x8001),
        )],
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: None,
    };
    assert_eq!(
        encode_message(&mcast_conflict_msg, WireMode::Multicast),
        Err(DnsError::Wire(DnsWireKind::MulticastClassBitConflict {
            raw_class: 0x8001
        }))
    );

    // Reject decoding messages larger than MAX_DNS_MESSAGE_LEN.
    let oversized = vec![0u8; MAX_DNS_MESSAGE_LEN + 1];
    assert_eq!(
        decode_message(&oversized, WireMode::Unicast),
        Err(DnsError::Wire(DnsWireKind::MessageTooLarge {
            len: MAX_DNS_MESSAGE_LEN + 1,
            max: MAX_DNS_MESSAGE_LEN,
        }))
    );

    // Pointer to root 0x00 and overlapping jumped label checks.
    let mut root_ptr = vec![0u8; HEADER_LEN];
    root_ptr.push(0x00); // root at offset 12
    root_ptr.extend_from_slice(&[0xC0, HEADER_LEN as u8]); // pointer at offset 13 -> 12
    let (decoded_root, next) =
        Name::decode_wire(&root_ptr, HEADER_LEN + 1, root_ptr.len()).unwrap();
    assert!(decoded_root.is_root());
    assert_eq!(next, HEADER_LEN + 3);

    // Jumped-to label whose length extends into the jumping name must fail.
    let mut overlap = vec![0u8; HEADER_LEN];
    overlap.push(10); // claims 10-byte label starting at offset 12 (needs bytes 13..23)
    overlap.extend_from_slice(b"abc"); // ends at offset 16
    let ptr_pos = overlap.len(); // offset 16 < 23!
    overlap.extend_from_slice(&[0xC0, HEADER_LEN as u8, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        Name::decode_wire(&overlap, ptr_pos, overlap.len()),
        Err(DnsError::Wire(DnsWireKind::UnexpectedEof))
    );

    // Verify all named RecordType, DnsClass, Opcode, and Rcode codes round-trip.
    let all_types = [
        RecordType::A,
        RecordType::Ns,
        RecordType::Cname,
        RecordType::Soa,
        RecordType::Ptr,
        RecordType::Txt,
        RecordType::Aaaa,
        RecordType::Srv,
        RecordType::Opt,
        RecordType::Ds,
        RecordType::Rrsig,
        RecordType::Nsec,
        RecordType::Dnskey,
        RecordType::Nsec3,
        RecordType::Svcb,
        RecordType::Https,
        RecordType::Any,
        RecordType::Unknown(65280),
    ];
    for rtype in all_types {
        assert_eq!(RecordType::from_u16(rtype.to_u16()), rtype);
    }

    let all_classes = [
        DnsClass::In,
        DnsClass::Ch,
        DnsClass::Hs,
        DnsClass::Any,
        DnsClass::Unknown(99),
    ];
    for class in all_classes {
        assert_eq!(DnsClass::from_u16(class.to_u16()), class);
    }

    let all_opcodes = [
        Opcode::Query,
        Opcode::IQuery,
        Opcode::Status,
        Opcode::Notify,
        Opcode::Update,
        Opcode::Unknown(15),
    ];
    for opcode in all_opcodes {
        assert_eq!(Opcode::from_u8(opcode.to_u8().unwrap()), opcode);
    }

    let all_rcodes = [
        Rcode::NoError,
        Rcode::FormErr,
        Rcode::ServFail,
        Rcode::NxDomain,
        Rcode::NotImp,
        Rcode::Refused,
        Rcode::YxDomain,
        Rcode::YxRrSet,
        Rcode::NxRrSet,
        Rcode::NotAuth,
        Rcode::NotZone,
        Rcode::BadVers,
        Rcode::Unknown(0x0ABC),
    ];
    for rcode in all_rcodes {
        let raw = rcode.to_u16().unwrap();
        assert_eq!(Rcode::from_u16(raw), rcode);
        assert_eq!(
            Rcode::from_parts(rcode.low_nibble().unwrap(), rcode.extended_upper().unwrap()),
            rcode
        );
    }
}

#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
#[test]
fn fuzz_harness_replays_all_committed_seeds_and_structured_checks() {
    let seeds_dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds/parse_dns_wire");
    let mut entries: Vec<_> = std::fs::read_dir(&seeds_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_file())
        .collect();
    entries.sort();
    assert!(entries.len() >= 6, "expected committed DNS wire seeds");

    for path in &entries {
        let bytes = std::fs::read(path).unwrap();
        super::fuzz_harness::check_raw_packet(&bytes).unwrap_or_else(|err| {
            panic!("seed `{}` failed check_raw_packet: {err}", path.display());
        });
        super::fuzz_harness::check_tcp_framing(&bytes).unwrap_or_else(|err| {
            panic!("seed `{}` failed check_tcp_framing: {err}", path.display());
        });
    }

    // Verify seed semantics directly.
    let s1 = std::fs::read(seeds_dir.join("01_query_edns0.bin")).unwrap();
    let m1 = decode_message(&s1, WireMode::Unicast).unwrap();
    assert!(m1.edns.as_ref().unwrap().dnssec_ok);
    assert_eq!(m1.questions[0].qname.to_fqdn(), "wWw.ExAmPlE.CoM.");

    let s2 = std::fs::read(seeds_dir.join("02_response_compressed_cname_a_aaaa.bin")).unwrap();
    let m2 = decode_message(&s2, WireMode::Unicast).unwrap();
    assert_eq!(m2.answers.len(), 3);

    let s3 = std::fs::read(seeds_dir.join("03_nxdomain_soa_authority.bin")).unwrap();
    let m3 = decode_message(&s3, WireMode::Unicast).unwrap();
    assert_eq!(m3.rcode(), Rcode::NxDomain);
    assert_eq!(
        m3.negative_ttl(&Name::from_ascii("missing.example.com.").unwrap()),
        Some(180)
    );

    let s4 = std::fs::read(seeds_dir.join("04_multicast_qu_cache_flush.bin")).unwrap();
    let m4 = decode_message(&s4, WireMode::Multicast).unwrap();
    assert!(m4.questions[0].unicast_response);
    assert!(m4.answers[0].cache_flush);

    let s6 = std::fs::read(seeds_dir.join("06_malformed_pointer_loop.bin")).unwrap();
    assert!(matches!(
        decode_message(&s6, WireMode::Unicast),
        Err(DnsError::Wire(
            DnsWireKind::InvalidCompressionPointer { .. }
        ))
    ));

    super::fuzz_harness::check_name_from_ascii("wWw.ExAmPlE.CoM.").unwrap();
    super::fuzz_harness::check_name_from_ascii("invalid host").unwrap();

    for multicast in [false, true] {
        super::fuzz_harness::check_structured_roundtrip(super::fuzz_harness::StructuredWireInput {
            id: 0x1357,
            multicast,
            unicast_response: multicast,
            cache_flush: multicast,
            rd: true,
            cd: true,
            ad: false,
            aa: true,
            ra: true,
            qname: "ApI.ExAmPlE.CoM.".to_owned(),
            qtype: 28,
            cname_target: "cdN.ExAmPlE.CoM.".to_owned(),
            ipv4: Ipv4Addr::new(192, 0, 2, 10),
            ipv6: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x10),
            soa_owner: "ExAmPlE.CoM.".to_owned(),
            soa_mname: "ns1.ExAmPlE.CoM.".to_owned(),
            soa_rname: "hostmaster.ExAmPlE.CoM.".to_owned(),
            soa_ttl: 600,
            soa_minimum: 120,
            answer_ttl: 0x8000_003C,
            unknown_rtype: 65,
            unknown_rdata: vec![0, 1, 0, 0, 1, 0, 3, 2, b'h', b'2'],
            include_edns: true,
            udp_payload_size: 400,
            extended_rcode: 1,
            dnssec_ok: true,
            edns_opt_code: 10,
            edns_opt_data: vec![0xDE, 0xAD, 0xBE, 0xEF],
        })
        .unwrap();
    }
}

#[test]
fn apply_age_secs_reduces_positive_and_soa_negative_ttls_and_saturates_at_zero() {
    //= references/rfc/rfc8484.txt#section-5.1
    //= type=test
    //# DoH clients MUST account for the Age response header field's value
    //# [RFC7234] when calculating the DNS TTL of a response.
    let target = Name::from_ascii("www.example.com.").unwrap();
    let zone = Name::from_ascii("example.com.").unwrap();
    let mut msg = Message {
        header: Header::new_query(0),
        questions: vec![Question::new(target.clone(), RecordType::A, DnsClass::In)],
        answers: vec![
            Record::new(
                target.clone(),
                DnsClass::In,
                600,
                Rdata::A(Ipv4Addr::new(192, 0, 2, 1)),
            ),
            // MSB-set TTL normalizes to 0 per RFC 2181 §8 before subtraction.
            Record::new(
                target.clone(),
                DnsClass::In,
                0x8000_0300,
                Rdata::A(Ipv4Addr::new(192, 0, 2, 2)),
            ),
        ],
        authorities: vec![Record::new(
            zone.clone(),
            DnsClass::In,
            3600,
            Rdata::Soa(SoaRecord {
                mname: Name::from_ascii("ns1.example.com.").unwrap(),
                rname: Name::from_ascii("hostmaster.example.com.").unwrap(),
                serial: 1,
                refresh: 3600,
                retry: 600,
                expire: 86400,
                minimum: 300,
            }),
        )],
        additionals: vec![Record::new(
            zone,
            DnsClass::In,
            100,
            Rdata::A(Ipv4Addr::new(192, 0, 2, 53)),
        )],
        edns: None,
    };

    // Age 0 is a no-op.
    msg.apply_age_secs(0);
    assert_eq!(msg.answers[0].ttl(), 600);
    assert_eq!(msg.negative_ttl(&target), Some(300));

    // Age 250 reduces 600 -> 350, min(3600, 300) -> 50, additional 100 -> 0.
    msg.apply_age_secs(250);
    assert_eq!(msg.answers[0].ttl(), 350);
    assert_eq!(msg.answers[1].ttl(), 0);
    assert_eq!(msg.negative_ttl(&target), Some(50));
    assert_eq!(msg.additionals[0].ttl(), 0);

    // Subtracting beyond remaining TTL saturates cleanly at 0.
    msg.apply_age_secs(10_000);
    assert_eq!(msg.answers[0].ttl(), 0);
    assert_eq!(msg.negative_ttl(&target), Some(0));
}
