use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use super::*;
use crate::dns::{
    DnsError, DnsRdataLengthExpectation, DnsResponseMismatchKind, DnsSection, DnsWireKind,
};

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
    let custom_rtype = RecordType::Unknown(65_280);
    let custom_payload = b"\x00\x01\x07example\x03com\x00\x00\x01\x00\x03\x02h2".to_vec();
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
                    rtype: custom_rtype,
                    data: custom_payload.clone(),
                },
            ),
        ],
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: None,
    };
    let wire_comp = encode_message_compressed(&unknown_msg, WireMode::Unicast).unwrap();
    assert!(
        wire_comp.ends_with(&custom_payload),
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
            rtype: custom_rtype,
            data: custom_payload,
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
    assert!(entries.len() >= 9, "expected committed DNS wire seeds");

    for path in &entries {
        let bytes = std::fs::read(path).unwrap();
        super::fuzz_harness::check_raw_packet(&bytes).unwrap_or_else(|err| {
            panic!("seed `{}` failed check_raw_packet: {err}", path.display());
        });
        super::fuzz_harness::check_svcb_rdata(&bytes).unwrap_or_else(|err| {
            panic!("seed `{}` failed check_svcb_rdata: {err}", path.display());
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

    let s7 = std::fs::read(seeds_dir.join("07_svcb_https_service_and_alias.bin")).unwrap();
    let m7 = decode_message(&s7, WireMode::Unicast).unwrap();
    assert_eq!(m7.answers.len(), 2);
    assert!(matches!(m7.answers[0].rdata, Rdata::Https(_)));
    assert!(matches!(m7.answers[1].rdata, Rdata::Svcb(_)));

    let s8 = std::fs::read(seeds_dir.join("08_svcb_malformed_params.bin")).unwrap();
    assert!(matches!(
        decode_message(&s8, WireMode::Unicast),
        Err(DnsError::Wire(
            DnsWireKind::SvcbParamKeysNotAscending { .. }
        ))
    ));

    let s9 = std::fs::read(seeds_dir.join("09_raw_svcb_rdata.bin")).unwrap();
    super::fuzz_harness::check_svcb_rdata(&s9).unwrap();
    super::fuzz_harness::check_svcb_rdata(b"\x00\x00\x03svc\x07example\x03net\x00").unwrap();
    // Oversized >65,535-byte structurally valid SVCB buffer is rejected cleanly by decode_svcb_rdata.
    let mut oversized_svcb = vec![0x00, 0x01, 0x00, 0x00, 0x08, 0x80, 0x00];
    oversized_svcb.resize(7 + 32_768, 0x11);
    oversized_svcb.extend_from_slice(&[0x00, 0x09, 0x7F, 0xF5]);
    oversized_svcb.resize(65_536, 0x22);
    super::fuzz_harness::check_svcb_rdata(&oversized_svcb).unwrap();

    super::fuzz_harness::check_name_from_ascii("wWw.ExAmPlE.CoM.").unwrap();
    super::fuzz_harness::check_name_from_ascii("invalid host").unwrap();

    for (multicast, svcb_priority, svcb_use_https, svcb_root_target, svcb_param_mask) in [
        (false, 1u16, true, false, 0x0DFFu16),
        (true, 0u16, false, true, 0x0342u16),
    ] {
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
            svcb_priority,
            svcb_use_https,
            svcb_root_target,
            svcb_param_mask,
            svcb_port: 8443,
            svcb_unknown_key: 65_300,
            svcb_dohpath_variant: 0,
            svcb_alpn_extra: vec![0x00, 0xFF, b'x'],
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

fn wrap_single_rr_packet(owner: &str, rtype: RecordType, class: DnsClass, rdata: &[u8]) -> Vec<u8> {
    let mut header = Header::new_query(0x9460);
    header.qr = true;
    let mut wire = Vec::new();
    header.encode_with_counts(0, 1, 0, 0, &mut wire).unwrap();
    Name::from_ascii(owner)
        .unwrap()
        .encode_uncompressed(&mut wire);
    wire.extend_from_slice(&rtype.to_u16().to_be_bytes());
    wire.extend_from_slice(&class.to_u16().to_be_bytes());
    wire.extend_from_slice(&300u32.to_be_bytes());
    wire.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    wire.extend_from_slice(rdata);
    wire
}

fn decode_single_svcb_rdata(rtype: RecordType, rdata: &[u8]) -> Result<SvcbRecord, DnsError> {
    let packet = wrap_single_rr_packet("example.com.", rtype, DnsClass::In, rdata);
    let msg = decode_message(&packet, WireMode::Unicast)?;
    let rec = msg.answers[0].rdata.as_svcb().unwrap().clone();
    assert_eq!(msg.answers[0].rtype(), rtype);
    Ok(rec)
}

fn encode_single_svcb_rdata(rtype: RecordType, svcb: &SvcbRecord) -> Result<Vec<u8>, DnsError> {
    let rdata = match rtype {
        RecordType::Svcb => Rdata::Svcb(svcb.clone()),
        RecordType::Https => Rdata::Https(svcb.clone()),
        _ => panic!("expected SVCB or HTTPS"),
    };
    let mut header = Header::new_query(0x9460);
    header.qr = true;
    let msg = Message {
        header,
        questions: Vec::new(),
        answers: vec![Record::new(
            Name::from_ascii("example.com.").unwrap(),
            DnsClass::In,
            300,
            rdata,
        )],
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: None,
    };
    let wire = encode_message(&msg, WireMode::Unicast)?;
    // Header (12) + `example.com.` (13) + TYPE(2) + CLASS(2) + TTL(4) + RDLEN(2) = 35.
    let rdlen = usize::from(u16::from_be_bytes([wire[33], wire[34]]));
    assert_eq!(wire.len(), 35 + rdlen);
    Ok(wire[35..].to_vec())
}

#[test]
fn svcb_https_rfc9460_appendix_d_test_vectors() {
    //= references/rfc/rfc9460.txt#section-14.1
    //= type=test
    //# Type:  SVCB
    //# Value:  64
    assert_eq!(RecordType::Svcb.to_u16(), 64);
    assert_eq!(RecordType::from_u16(64), RecordType::Svcb);

    //= references/rfc/rfc9460.txt#section-14.2
    //= type=test
    //# Type:  HTTPS
    //# Value:  65
    assert_eq!(RecordType::Https.to_u16(), 65);
    assert_eq!(RecordType::from_u16(65), RecordType::Https);

    //= references/rfc/rfc9460.txt#section-2.4.1
    //= type=test
    //# When SvcPriority is 0, the SVCB record is in AliasMode
    //# (Section 2.4.2).  Otherwise, it is in ServiceMode (Section 2.4.3).
    //
    //= references/rfc/rfc9460.txt#section-6
    //= type=test
    //# An RR type is called "SVCB-compatible" if it permits an
    //# implementation that is identical to SVCB in its:
    //#
    //# *  RDATA presentation format
    //#
    //# *  RDATA wire format
    //#
    //# *  IANA registry used for SvcParamKeys
    //#
    //# *  Authoritative server Additional section processing
    //#
    //# *  Recursive resolution process
    //#
    //# *  Relevant Class (i.e., Internet ("IN") [RFC1035])
    //
    //= references/rfc/rfc9460.txt#section-7.1.1
    //= type=test
    //# The wire-format value for "alpn" consists of at least one alpn-id
    //# prefixed by its length as a single octet, and these length-value
    //# pairs are concatenated to form the SvcParamValue.  These pairs MUST
    //# exactly fill the SvcParamValue; otherwise, the SvcParamValue is
    //# malformed.
    //
    //= references/rfc/rfc9460.txt#section-7.2
    //= type=test
    //# The wire format of the SvcParamValue is the corresponding 2-octet
    //# numeric value in network byte order.
    //
    //= references/rfc/rfc9460.txt#section-7.3
    //= type=test
    //# The wire format for each parameter is a sequence of IP addresses in
    //# network byte order (for the respective address family).
    //
    //= references/rfc/rfc9460.txt#section-2.5.2
    //= type=test
    //# For ServiceMode SVCB RRs, if TargetName has the value ".", then the
    //# owner name of this record MUST be used as the effective TargetName.

    // RFC 9460 Appendix D.1, Figure 2: AliasMode (`example.com. HTTPS 0 foo.example.com.`).
    let fig2: &[u8] = &[
        0x00, 0x00, // priority = 0
        0x03, 0x66, 0x6f, 0x6f, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f,
        0x6d, 0x00, // target = foo.example.com.
    ];
    let rec2 = decode_single_svcb_rdata(RecordType::Https, fig2).unwrap();
    assert!(rec2.is_alias_mode());
    assert!(!rec2.is_service_mode());
    assert_eq!(
        rec2,
        SvcbRecord::alias(Name::from_ascii("foo.example.com.").unwrap())
    );
    assert_eq!(
        encode_single_svcb_rdata(RecordType::Https, &rec2).unwrap(),
        fig2
    );

    // RFC 9460 Appendix D.2, Figure 3: TargetName is "." (`example.com. SVCB 1 .`).
    let fig3: &[u8] = &[0x00, 0x01, 0x00];
    let rec3 = decode_single_svcb_rdata(RecordType::Svcb, fig3).unwrap();
    assert!(rec3.is_service_mode());
    assert!(rec3.target_name.is_root());
    let owner = Name::from_ascii("example.com.").unwrap();
    assert_eq!(rec3.effective_target(&owner), Some(&owner));
    assert_eq!(
        encode_single_svcb_rdata(RecordType::Svcb, &rec3).unwrap(),
        fig3
    );

    // RFC 9460 Appendix D.2, Figure 4: `example.com. SVCB 16 foo.example.com. port=53`.
    let fig4: &[u8] = &[
        0x00, 0x10, // priority = 16
        0x03, 0x66, 0x6f, 0x6f, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f,
        0x6d, 0x00, // foo.example.com.
        0x00, 0x03, // key 3 (port)
        0x00, 0x02, // length 2
        0x00, 0x35, // 53
    ];
    let rec4 = decode_single_svcb_rdata(RecordType::Svcb, fig4).unwrap();
    assert_eq!(rec4.priority, 16);
    assert_eq!(rec4.port(), Some(53));
    assert_eq!(
        encode_single_svcb_rdata(RecordType::Svcb, &rec4).unwrap(),
        fig4
    );

    // RFC 9460 Appendix D.2, Figure 5: `example.com. SVCB 1 foo.example.com. key667=hello`.
    let fig5: &[u8] = &[
        0x00, 0x01, // priority = 1
        0x03, 0x66, 0x6f, 0x6f, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f,
        0x6d, 0x00, // foo.example.com.
        0x02, 0x9b, // key 667
        0x00, 0x05, // length 5
        0x68, 0x65, 0x6c, 0x6c, 0x6f, // "hello"
    ];
    let rec5 = decode_single_svcb_rdata(RecordType::Svcb, fig5).unwrap();
    assert_eq!(
        rec5.param(SvcParamKey::from_u16(667).unwrap()),
        Some(&SvcParam::Unknown {
            key: SvcParamKey::from_u16(667).unwrap(),
            value: b"hello".to_vec(),
        })
    );
    assert_eq!(
        encode_single_svcb_rdata(RecordType::Svcb, &rec5).unwrap(),
        fig5
    );

    // RFC 9460 Appendix D.2, Figure 6: `key667="hello\210qoo"`.
    let fig6: &[u8] = &[
        0x00, 0x01, 0x03, 0x66, 0x6f, 0x6f, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03,
        0x63, 0x6f, 0x6d, 0x00, 0x02, 0x9b, 0x00, 0x09, 0x68, 0x65, 0x6c, 0x6c, 0x6f, 0xd2, 0x71,
        0x6f, 0x6f,
    ];
    let rec6 = decode_single_svcb_rdata(RecordType::Svcb, fig6).unwrap();
    assert_eq!(
        rec6.param(SvcParamKey::from_u16(667).unwrap()),
        Some(&SvcParam::Unknown {
            key: SvcParamKey::from_u16(667).unwrap(),
            value: b"hello\xd2qoo".to_vec(),
        })
    );
    assert_eq!(
        encode_single_svcb_rdata(RecordType::Svcb, &rec6).unwrap(),
        fig6
    );

    // RFC 9460 Appendix D.2, Figure 7: two IPv6 hints.
    let fig7: &[u8] = &[
        0x00, 0x01, 0x03, 0x66, 0x6f, 0x6f, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03,
        0x63, 0x6f, 0x6d, 0x00, 0x00, 0x06, 0x00, 0x20, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x53, 0x00, 0x01,
    ];
    let rec7 = decode_single_svcb_rdata(RecordType::Svcb, fig7).unwrap();
    assert_eq!(
        rec7.ipv6_hints(),
        Some(
            [
                "2001:db8::1".parse::<Ipv6Addr>().unwrap(),
                "2001:db8::53:1".parse::<Ipv6Addr>().unwrap(),
            ]
            .as_slice()
        )
    );
    assert_eq!(
        encode_single_svcb_rdata(RecordType::Svcb, &rec7).unwrap(),
        fig7
    );

    // RFC 9460 Appendix D.2, Figure 8: IPv6 hint with embedded IPv4 syntax.
    let fig8: &[u8] = &[
        0x00, 0x01, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00,
        0x00, 0x06, 0x00, 0x10, 0x20, 0x01, 0x0d, 0xb8, 0x01, 0x22, 0x03, 0x44, 0x00, 0x00, 0x00,
        0x00, 0xc0, 0x00, 0x02, 0x21,
    ];
    let rec8 = decode_single_svcb_rdata(RecordType::Svcb, fig8).unwrap();
    assert_eq!(
        rec8.ipv6_hints(),
        Some(["2001:db8:122:344::192.0.2.33".parse::<Ipv6Addr>().unwrap()].as_slice())
    );
    assert_eq!(
        encode_single_svcb_rdata(RecordType::Svcb, &rec8).unwrap(),
        fig8
    );

    // RFC 9460 Appendix D.2, Figure 9: mandatory + alpn + ipv4hint sorted on wire.
    let fig9: &[u8] = &[
        0x00, 0x10, 0x03, 0x66, 0x6f, 0x6f, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03,
        0x6f, 0x72, 0x67, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01, 0x00, 0x04, 0x00, 0x01, 0x00,
        0x09, 0x02, 0x68, 0x32, 0x05, 0x68, 0x33, 0x2d, 0x31, 0x39, 0x00, 0x04, 0x00, 0x04, 0xc0,
        0x00, 0x02, 0x01,
    ];
    let rec9 = decode_single_svcb_rdata(RecordType::Svcb, fig9).unwrap();
    assert_eq!(rec9.priority, 16);
    assert_eq!(
        rec9.mandatory(),
        Some([SvcParamKey::ALPN, SvcParamKey::IPV4HINT].as_slice())
    );
    assert_eq!(
        rec9.alpn(),
        Some([b"h2".to_vec(), b"h3-19".to_vec()].as_slice())
    );
    assert_eq!(
        rec9.ipv4_hints(),
        Some([Ipv4Addr::new(192, 0, 2, 1)].as_slice())
    );
    assert_eq!(
        encode_single_svcb_rdata(RecordType::Svcb, &rec9).unwrap(),
        fig9
    );
    // Identical RDATA also decodes cleanly under HTTPS (RFC 9460 §6).
    let rec9_https = decode_single_svcb_rdata(RecordType::Https, fig9).unwrap();
    assert_eq!(rec9_https, rec9);
    assert_eq!(
        encode_single_svcb_rdata(RecordType::Https, &rec9_https).unwrap(),
        fig9
    );

    // RFC 9460 Appendix D.2, Figure 10: alpn with comma and backslash (`f\oo,bar`, `h2`).
    let fig10: &[u8] = &[
        0x00, 0x10, 0x03, 0x66, 0x6f, 0x6f, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03,
        0x6f, 0x72, 0x67, 0x00, 0x00, 0x01, 0x00, 0x0c, 0x08, 0x66, 0x5c, 0x6f, 0x6f, 0x2c, 0x62,
        0x61, 0x72, 0x02, 0x68, 0x32,
    ];
    let rec10 = decode_single_svcb_rdata(RecordType::Svcb, fig10).unwrap();
    assert_eq!(
        rec10.alpn(),
        Some([b"f\\oo,bar".to_vec(), b"h2".to_vec()].as_slice())
    );
    assert_eq!(
        encode_single_svcb_rdata(RecordType::Svcb, &rec10).unwrap(),
        fig10
    );
}

#[test]
fn svcb_https_rfc9460_appendix_d3_and_wire_failure_cases() {
    //= references/rfc/rfc9460.txt#section-2.2
    //= type=test
    //# Clients MUST consider an RR malformed if:
    //#
    //# *  the end of the RDATA occurs within a SvcParam.
    //#
    //# *  SvcParamKeys are not in strictly increasing numeric order.
    //#
    //# *  the SvcParamValue for a SvcParamKey does not have the expected
    //#    format.
    //
    //= references/rfc/rfc9460.txt#section-2.4.3
    //= type=test
    //# Clients MUST reject any RR
    //# whose recognized SvcParams are not self-consistent and MAY reject the
    //# entire RRset.
    //
    //= references/rfc/rfc9460.txt#section-7.1.1
    //= type=test
    //# The wire-format value for "alpn" consists of at least one alpn-id
    //# prefixed by its length as a single octet, and these length-value
    //# pairs are concatenated to form the SvcParamValue.  These pairs MUST
    //# exactly fill the SvcParamValue; otherwise, the SvcParamValue is
    //# malformed.
    //
    //= references/rfc/rfc9460.txt#section-7.1.1
    //= type=test
    //# For "no-default-alpn", the presentation and wire-format values MUST
    //# be empty.
    //
    //= references/rfc/rfc9460.txt#section-7.1.1
    //= type=test
    //# When "no-default-alpn" is specified in an RR, "alpn" must
    //# also be specified in order for the RR to be "self-consistent"
    //# (Section 2.4.3).
    //
    //= references/rfc/rfc9460.txt#section-7.3
    //= type=test
    //# An empty
    //# list of addresses is invalid.
    //
    //= references/rfc/rfc9460.txt#section-8
    //= type=test
    //# For self-consistency
    //# (Section 2.4.3), listed keys MUST also appear in the SvcParams.
    //
    //= references/rfc/rfc9460.txt#section-8
    //= type=test
    //# In wire format, the keys are represented by their numeric values in
    //# network byte order, concatenated in strictly increasing numeric
    //# order.
    //#
    //# This SvcParamKey is always automatically mandatory and MUST NOT
    //# appear in its own value-list.
    //
    //= references/rfc/rfc9460.txt#section-14.3.2
    //= type=test
    //# |   65535   | N/A             | Reserved       |RFC 9460 |IETF      |
    //# |           |                 | ("Invalid      |         |          |
    //# |           |                 | key")          |         |          |

    let base: &[u8] = &[0x00, 0x01, 0x00]; // priority=1, target="."
    let with_params = |tail: &[u8]| {
        let mut buf = base.to_vec();
        buf.extend_from_slice(tail);
        buf
    };

    // Header / TargetName truncation (including complete label missing root 0x00).
    for short in [
        &[][..],
        &[0x00][..],
        &[0x00, 0x01][..],
        &[0x00, 0x01, 0x01, b'a'][..],
        &[0x00, 0x01, 0x05, b'a', b'b'][..],
    ] {
        assert_eq!(
            decode_single_svcb_rdata(RecordType::Https, short),
            Err(DnsError::Wire(DnsWireKind::InvalidRdataLength {
                rtype: RecordType::Https.to_u16(),
                expected: DnsRdataLengthExpectation::SvcbHeader,
                actual: short.len(),
            }))
        );
    }

    // Direct Name::decode_wire_uncompressed edge cases (offset >= max_end, exact 255-byte
    // max valid TargetName, and 256-byte NameTooLong boundary).
    assert_eq!(
        Name::decode_wire_uncompressed(&[0x00], 1, 1),
        Err(DnsError::Wire(DnsWireKind::UnexpectedEof))
    );
    let mut max_valid_target = vec![0x00, 0x01];
    for len in [63usize, 63, 63, 61] {
        max_valid_target.push(len as u8);
        max_valid_target.extend(std::iter::repeat_n(b'a', len));
    }
    max_valid_target.push(0x00); // 64*3 + 62 + 1 = 255 bytes exact TargetName
    let decoded_max = decode_single_svcb_rdata(RecordType::Svcb, &max_valid_target).unwrap();
    assert_eq!(decoded_max.target_name.as_wire().len(), MAX_NAME_WIRE_LEN);
    assert_eq!(
        encode_single_svcb_rdata(RecordType::Svcb, &decoded_max).unwrap(),
        max_valid_target
    );

    let mut target_256 = vec![0x00, 0x01];
    for len in [63usize, 63, 63, 62] {
        target_256.push(len as u8);
        target_256.extend(std::iter::repeat_n(b'a', len));
    }
    target_256.push(0x00); // 64*3 + 63 + 1 = 256 bytes -> NameTooLong
    assert_eq!(
        decode_single_svcb_rdata(RecordType::Svcb, &target_256),
        Err(DnsError::Wire(DnsWireKind::NameTooLong { len: 256 }))
    );

    // Direct decode_svcb_rdata bounds checks: out-of-range span and >u16::MAX RDATA.
    assert_eq!(
        super::svcb::decode_svcb_rdata(&[0x00, 0x01], RecordType::Svcb, 0, 5),
        Err(DnsError::Wire(DnsWireKind::UnexpectedEof))
    );
    let mut over_u16_rdata = vec![0x00, 0x01, 0x00, 0x00, 0x08, 0x80, 0x00];
    over_u16_rdata.resize(7 + 32_768, 0x11);
    over_u16_rdata.extend_from_slice(&[0x00, 0x09, 0x7F, 0xF5]);
    over_u16_rdata.resize(65_536, 0x22);
    assert_eq!(
        super::svcb::decode_svcb_rdata(&over_u16_rdata, RecordType::Svcb, 0, over_u16_rdata.len()),
        Err(DnsError::Wire(DnsWireKind::MessageTooLarge {
            len: 65_536,
            max: 65_535,
        }))
    );

    // Compressed TargetName rejected (pointer to earlier owner name at offset 12).
    let compressed_target: &[u8] = &[0x00, 0x01, 0xC0, 0x0C];
    assert_eq!(
        decode_single_svcb_rdata(RecordType::Https, compressed_target),
        Err(DnsError::Wire(DnsWireKind::CompressedNameNotAllowed {
            offset: 37,
        }))
    );

    // Reserved label type inside TargetName rejected cleanly.
    let bad_label_type: &[u8] = &[0x00, 0x01, 0x40, 0x00];
    assert_eq!(
        decode_single_svcb_rdata(RecordType::Svcb, bad_label_type),
        Err(DnsError::Wire(DnsWireKind::InvalidLabelType {
            byte: 0x40,
            offset: 37,
        }))
    );

    // Truncated SvcParam header (1, 2, 3 trailing bytes) and payload.
    for trunc_hdr in [&[0x00][..], &[0x00, 0x03][..], &[0x00, 0x03, 0x00][..]] {
        assert_eq!(
            decode_single_svcb_rdata(RecordType::Svcb, &with_params(trunc_hdr)),
            Err(DnsError::Wire(DnsWireKind::InvalidRdataLength {
                rtype: RecordType::Svcb.to_u16(),
                expected: DnsRdataLengthExpectation::SvcbParamHeader,
                actual: trunc_hdr.len(),
            }))
        );
    }
    assert_eq!(
        decode_single_svcb_rdata(
            RecordType::Svcb,
            &with_params(&[0x00, 0x03, 0x00, 0x02, 0x01]),
        ),
        Err(DnsError::Wire(DnsWireKind::InvalidRdataLength {
            rtype: RecordType::Svcb.to_u16(),
            expected: DnsRdataLengthExpectation::SvcbParamValue {
                key: 3,
                expected: 2,
            },
            actual: 1,
        }))
    );

    // Appendix D.3 Figure 11: duplicate SvcParamKey (`key123` twice) and unsorted keys.
    let dup_key = with_params(&[
        0x00, 0x7b, 0x00, 0x03, b'a', b'b', b'c', 0x00, 0x7b, 0x00, 0x03, b'd', b'e', b'f',
    ]);
    assert_eq!(
        decode_single_svcb_rdata(RecordType::Svcb, &dup_key),
        Err(DnsError::Wire(DnsWireKind::SvcbParamKeysNotAscending {
            previous: 123,
            current: 123,
        }))
    );
    let unsorted_keys = with_params(&[
        0x00, 0x03, 0x00, 0x02, 0x00, 0x50, 0x00, 0x01, 0x00, 0x03, 0x02, b'h', b'2',
    ]);
    assert_eq!(
        decode_single_svcb_rdata(RecordType::Https, &unsorted_keys),
        Err(DnsError::Wire(DnsWireKind::SvcbParamKeysNotAscending {
            previous: 3,
            current: 1,
        }))
    );

    // Appendix D.3 Figure 12: empty mandatory, alpn, port, ipv4hint, ipv6hint.
    for key in [0u16, 1, 3, 4, 5, 6, 7] {
        let mut tail = Vec::new();
        tail.extend_from_slice(&key.to_be_bytes());
        tail.extend_from_slice(&0u16.to_be_bytes());
        assert_eq!(
            decode_single_svcb_rdata(RecordType::Svcb, &with_params(&tail)),
            Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue { key }))
        );
    }

    // Appendix D.3 Figure 13: non-empty `no-default-alpn`.
    let bad_no_default = with_params(&[
        0x00, 0x01, 0x00, 0x03, 0x02, b'h', b'2', // alpn=h2
        0x00, 0x02, 0x00, 0x03, b'a', b'b', b'c', // no-default-alpn=abc
    ]);
    assert_eq!(
        decode_single_svcb_rdata(RecordType::Svcb, &bad_no_default),
        Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: 2
        }))
    );

    // ServiceMode self-consistency: `no-default-alpn` without `alpn`.
    let no_default_without_alpn = with_params(&[0x00, 0x02, 0x00, 0x00]);
    assert_eq!(
        decode_single_svcb_rdata(RecordType::Https, &no_default_without_alpn),
        Err(DnsError::Wire(DnsWireKind::SvcbNoDefaultAlpnWithoutAlpn))
    );

    // Appendix D.3 Figure 14: `mandatory=key123` with missing `key123`.
    let missing_mandatory = with_params(&[0x00, 0x00, 0x00, 0x02, 0x00, 0x7b]);
    assert_eq!(
        decode_single_svcb_rdata(RecordType::Svcb, &missing_mandatory),
        Err(DnsError::Wire(DnsWireKind::SvcbMissingMandatoryParam {
            key: 123
        }))
    );

    // Appendix D.3 Figure 15: `mandatory=mandatory` (self-reference).
    let self_mandatory = with_params(&[0x00, 0x00, 0x00, 0x02, 0x00, 0x00]);
    assert_eq!(
        decode_single_svcb_rdata(RecordType::Svcb, &self_mandatory),
        Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: 0
        }))
    );

    // Appendix D.3 Figure 16: duplicate/unsorted/odd-length keys in `mandatory`.
    for bad_mandatory in [
        &[0x00, 0x00, 0x00, 0x04, 0x00, 0x7b, 0x00, 0x7b][..], // duplicate 123,123
        &[0x00, 0x00, 0x00, 0x04, 0x00, 0xc8, 0x00, 0x64][..], // descending 200,100
        &[0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0x00][..],       // odd byte length 3
    ] {
        assert_eq!(
            decode_single_svcb_rdata(RecordType::Svcb, &with_params(bad_mandatory)),
            Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
                key: 0
            }))
        );
    }

    // Reserved key 65535 ("Invalid key") rejected as outer key (InvalidSvcbParamKey)
    // and inside `mandatory` (InvalidSvcbParamValue for key 0).
    assert_eq!(
        SvcParamKey::from_u16(INVALID_SVC_PARAM_KEY),
        Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamKey {
            key: 65_535
        }))
    );
    let outer_invalid_key = with_params(&[0xFF, 0xFF, 0x00, 0x00]);
    assert_eq!(
        decode_single_svcb_rdata(RecordType::Svcb, &outer_invalid_key),
        Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamKey {
            key: 65_535
        }))
    );
    let mandatory_invalid_key = with_params(&[0x00, 0x00, 0x00, 0x02, 0xFF, 0xFF]);
    assert_eq!(
        decode_single_svcb_rdata(RecordType::Svcb, &mandatory_invalid_key),
        Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: 0
        }))
    );

    // Malformed `alpn` (zero-length ID, truncated ID), `port` (1 or 3 bytes),
    // `ipv4hint` (3 or 5 bytes), `ipv6hint` (15 or 17 bytes).
    for (key, bad_val) in [
        (1u16, &[0x00][..]),
        (1, &[0x03, b'h', b'2'][..]),
        (1, &[0x02, b'h', b'2', 0x04, b'h', b'3'][..]),
        (3, &[0x01][..]),
        (3, &[0x00, 0x50, 0x00][..]),
        (4, &[192, 0, 2][..]),
        (4, &[192, 0, 2, 1, 9][..]),
        (6, &[0u8; 15][..]),
        (6, &[0u8; 17][..]),
    ] {
        let mut tail = Vec::new();
        tail.extend_from_slice(&key.to_be_bytes());
        tail.extend_from_slice(&(bad_val.len() as u16).to_be_bytes());
        tail.extend_from_slice(bad_val);
        assert_eq!(
            decode_single_svcb_rdata(RecordType::Svcb, &with_params(&tail)),
            Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue { key }))
        );
    }

    // Valid edge ports (0 and 65535) and empty unknown/private key value are accepted.
    for port in [0u16, 65_535] {
        let mut tail = vec![0x00, 0x03, 0x00, 0x02];
        tail.extend_from_slice(&port.to_be_bytes());
        tail.extend_from_slice(&[0xFF, 0x14, 0x00, 0x00]); // key 65300 with empty value
        let rec = decode_single_svcb_rdata(RecordType::Https, &with_params(&tail)).unwrap();
        assert_eq!(rec.port(), Some(port));
        assert_eq!(
            rec.param(SvcParamKey::from_u16(65_300).unwrap()),
            Some(&SvcParam::Unknown {
                key: SvcParamKey::from_u16(65_300).unwrap(),
                value: Vec::new(),
            })
        );
    }
}

#[test]
fn svcb_https_ech_rfc9848_and_dohpath_rfc9461_codec() {
    //= references/rfc/rfc9848.txt#section-3
    //= type=test
    //# In wire format, the value of the parameter is an ECHConfigList
    //# (Section 4 of [ECH]), including the redundant length prefix.
    //
    //= references/rfc/rfc9848.txt#section-9
    //= type=test
    //# | 5      | ech  | TLS Encrypted      | IETF       | RFC 9848  |
    //# |        |      | ClientHello Config |            |           |
    //
    //= references/rfc/rfc9461.txt#section-5
    //= type=test
    //# "dohpath" is a single-valued SvcParamKey whose value (in both
    //# presentation format and wire format) MUST be a URI Template in
    //# relative form ([RFC6570], Section 1.1) encoded in UTF-8 [RFC3629].
    //
    //= references/rfc/rfc9461.txt#section-5
    //= type=test
    //# The URI Template MUST contain a "dns" variable, and MUST be chosen
    //# such that the result after DoH URI Template expansion (Section 6 of
    //# [RFC8484]) is always a valid and functional ":path" value ([RFC9113],
    //# Section 8.3.1).
    //
    //= references/rfc/rfc9461.txt#section-9
    //= type=test
    //# |  7   |dohpath| DNS-over-HTTPS |RFC 9461 | IETF       | RFC 9461  |
    //# |      |       | path template  |         |            |           |

    assert_eq!(SvcParamKey::ECH.to_u16(), 5);
    assert_eq!(SvcParamKey::DOHPATH.to_u16(), 7);

    // RFC 9848 Figure 1 ECHConfigList (public_name = "ech-sites.example.net").
    let rfc9848_fig1_ech: Vec<u8> = vec![
        0x00, 0x48, // ECHConfigList length = 72
        0xfe, 0x0d, // ECHConfig.version = 0xfe0d
        0x00, 0x44, // ECHConfig.length = 68
        0x01, 0x00, 0x20, 0x00, 0x20, 0x1d, 0x77, 0xeb, 0x1c, 0x52, 0x2d, 0x08, 0x60, 0x5b, 0x17,
        0x9d, 0x42, 0x14, 0xee, 0x4a, 0x36, 0x35, 0xdf, 0x7e, 0x17, 0xc3, 0x36, 0xea, 0x90, 0x06,
        0x65, 0x5a, 0x73, 0xfc, 0xaa, 0xd6, 0x3e, 0x00, 0x04, 0x00, 0x01, 0x00, 0x01, 0x64, 0x15,
        b'e', b'c', b'h', b'-', b's', b'i', b't', b'e', b's', b'.', b'e', b'x', b'a', b'm', b'p',
        b'l', b'e', b'.', b'n', b'e', b't', 0x00, 0x00,
    ];
    assert_eq!(rfc9848_fig1_ech.len(), 74);

    // Multi-entry ECHConfigList: valid RFC 9848 0xfe0d entry + unknown future version 0xfeff.
    let mut multi_ech = Vec::new();
    multi_ech.extend_from_slice(&((72u16 + 5u16).to_be_bytes())); // list_len = 77
    multi_ech.extend_from_slice(&rfc9848_fig1_ech[2..]); // valid 72-byte 0xfe0d entry
    multi_ech.extend_from_slice(&[0xfe, 0xff, 0x00, 0x01, 0x99]); // future version entry (5 bytes)

    for ech_bytes in [&rfc9848_fig1_ech, &multi_ech] {
        let mut rdata = vec![0x00, 0x01, 0x00, 0x00, 0x05];
        rdata.extend_from_slice(&(ech_bytes.len() as u16).to_be_bytes());
        rdata.extend_from_slice(ech_bytes);
        let decoded = decode_single_svcb_rdata(RecordType::Https, &rdata).unwrap();
        assert_eq!(decoded.ech(), Some(ech_bytes.as_slice()));
        assert_eq!(
            encode_single_svcb_rdata(RecordType::Https, &decoded).unwrap(),
            rdata
        );
    }

    // Invalid ECHConfigList framings rejected cleanly.
    for bad_ech in [
        &[][..],
        &[0x00][..],
        &[0x00, 0x00][..],
        &[0x00, 0x03, 0xfe, 0x0d, 0x00][..],       // < 6 bytes
        &[0x00, 0x03, 0xfe, 0x0d, 0x00, 0x00][..], // list_len != value.len() - 2
        &[0x00, 0x04, 0xfe, 0x0d, 0x00, 0x00, 0x99][..], // trailing byte past list_len
        &[0x00, 0x08, 0xfe, 0x0d, 0x00, 0x00][..], // list_len exceeds slice
        &[0x00, 0x05, 0xfe, 0x0d, 0x00, 0x00, 0xaa][..], // trailing 1 byte inside list
        &[0x00, 0x06, 0xfe, 0x0d, 0x00, 0x04, 0x01, 0x02][..], // entry overflows list
    ] {
        let mut rdata = vec![0x00, 0x01, 0x00, 0x00, 0x05];
        rdata.extend_from_slice(&(bad_ech.len() as u16).to_be_bytes());
        rdata.extend_from_slice(bad_ech);
        assert_eq!(
            decode_single_svcb_rdata(RecordType::Https, &rdata),
            Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
                key: 5
            })),
            "expected invalid ech for {bad_ech:02x?}"
        );
    }

    // Valid RFC 9461 `dohpath` URI Templates (valid `:path` on both GET and POST expansion).
    for valid_path in [
        "/dns-query{?dns}",
        "/q{?dns}",
        "/{?dns}",
        "/{dns}",
        "{/dns}/query",
        "/dns-query?v=1{&dns}",
        "/v1/dns/{dns}",
        "/v1/dns{/dns}",
        "{/prefix}/dns-query{?dns}",
        "/dns-query{?a,dns,b}",
        "/dns-query{?dns*}",
        "/dns-query{?dns:100}",
        "/dns-query{;dns}",
        "/dns-query{.dns}",
        "/dns-query{+dns}",
        "/%E6%9F%A5%E8%AF%A2{?dns}",
        "/\u{67e5}\u{8be2}{?dns}",
        "/\u{E1000}{?dns}",
        "/dns-query{?foo.bar,dns}",
        "/dns-query{?a%20b,dns}",
        "/dns-query{?dns}{#other}",
    ] {
        let mut rdata = vec![0x00, 0x01, 0x00, 0x00, 0x07];
        rdata.extend_from_slice(&(valid_path.len() as u16).to_be_bytes());
        rdata.extend_from_slice(valid_path.as_bytes());
        let decoded = decode_single_svcb_rdata(RecordType::Svcb, &rdata).unwrap();
        assert_eq!(decoded.dohpath(), Some(valid_path));
        assert_eq!(
            encode_single_svcb_rdata(RecordType::Svcb, &decoded).unwrap(),
            rdata
        );
    }

    // Invalid `dohpath` values (non-UTF-8, missing `dns`, absolute URI, network-path,
    // invalid GET or POST `:path`, `[`/`]`, forbidden Plane 14 tags, fragments, bad RFC 6570).
    let invalid_dohpaths: &[&[u8]] = &[
        b"",
        &[b'/', 0xFF, b'{', b'?', b'd', b'n', b's', b'}'],
        b"/dns-query",
        b"/dns-query{?query}",
        b"https://doh.example/dns-query{?dns}",
        b"//doh.example/dns-query{?dns}",
        b"{prefix}//doh.example/dns-query{?dns}",
        b"{/dns}",
        b"{/a}{/dns}",
        b"{/dns}dns-query",
        b"{/dns}?v=1",
        b"/{dns}/query",
        b"/{+dns}/query",
        b"{/dns}//evil.example/query",
        b"dns-query{?dns}",
        b"{?dns}",
        b"{+dns}",
        b"{.dns}",
        b"{;dns}",
        b"{&dns}",
        b"%2Fdns{?dns}",
        "\u{67e5}{?dns}".as_bytes(),
        b"/dns[0]{?dns}",
        b"/dns-query?k=[1]{&dns}",
        b"/a]{?dns}",
        b"/dns-query{?dns}#frag",
        b"/dns-query{#dns}",
        b"/dns-query{#other,dns}",
        b"/dns-query{=dns}",
        b"/dns-query{?dns",
        b"/dns-query}?dns",
        b"/dns-query{}",
        b"/dns-query{?}",
        b"/dns-query{?dns,}",
        b"/dns-query{?*,dns}",
        b"/dns-query{?:10,dns}",
        b"/dns-query{?.dns}",
        b"/dns-query{?dns.}",
        b"/dns-query{?a..b,dns}",
        b"/dns-query{?a-b,dns}",
        b"/dns-query{?a%2,dns}",
        b"/dns-query{?a%ZZ,dns}",
        b"/dns-query{?dns:0}",
        b"/dns-query{?dns:10000}",
        b"/dns-query{?dns:1a}",
        b"/dns-query{?dns:}",
        b"/dns query{?dns}",
        b"/dns\"q{?dns}",
        b"/dns%2{?dns}",
        b"/dns%ZZ{?dns}",
        "/\u{0085}{?dns}".as_bytes(),
        "/\u{FDD0}{?dns}".as_bytes(),
        "/\u{E0001}{?dns}".as_bytes(),
        "/\u{E0FFF}{?dns}".as_bytes(),
    ];
    for &bad_path in invalid_dohpaths {
        let mut rdata = vec![0x00, 0x01, 0x00, 0x00, 0x07];
        rdata.extend_from_slice(&(bad_path.len() as u16).to_be_bytes());
        rdata.extend_from_slice(bad_path);
        assert_eq!(
            decode_single_svcb_rdata(RecordType::Svcb, &rdata),
            Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
                key: 7
            })),
            "expected invalid dohpath for {:?}",
            String::from_utf8_lossy(bad_path)
        );
    }
}

#[test]
fn svcb_https_compression_class_alias_compatibility_and_encode_validation() {
    //= references/rfc/rfc3597.txt#section-3
    //= type=test
    //# In particular, the character case of domain names that
    //# are not subject to compression MUST be preserved.
    //
    //= references/rfc/rfc9460.txt#section-2.1
    //= type=test
    //# The SVCB record is defined specifically within the Internet ("IN")
    //# Class ([RFC1035], Section 3.2.4).
    //
    //= references/rfc/rfc9460.txt#section-2.2
    //= type=test
    //# *  the uncompressed, fully qualified TargetName, represented as a
    //#    sequence of length-prefixed labels per Section 3.1 of [RFC1035].
    //
    //= references/rfc/rfc9460.txt#section-2.2
    //= type=test
    //# SvcParamKeys SHALL appear in increasing numeric order.
    //
    //= references/rfc/rfc9460.txt#section-2.4.2
    //= type=test
    //# In AliasMode, recipients MUST ignore any SvcParams that are present.
    //
    //= references/rfc/rfc9460.txt#section-2.4.3
    //= type=test
    //# Unless specified otherwise by the protocol mapping, clients
    //# MUST ignore any SvcParam that they do not recognize.
    //
    //= references/rfc/rfc9460.txt#section-8
    //= type=test
    //# The SvcParamKey "mandatory" is used to indicate
    //# any mandatory keys for this RR, in addition to any automatically
    //# mandatory keys that are present.

    // 1. Compressed encoding MUST NOT compress TargetName in SVCB or HTTPS even when
    //    TargetName matches an earlier QNAME/owner name, and MUST preserve exact ASCII case.
    let qname = Name::from_ascii("SvC.ExAmPlE.CoM.").unwrap();
    let mut header = Header::new_query(0x4321);
    header.qr = true;
    header.ancount = 2;
    let svcb_rec = SvcbRecord {
        priority: 1,
        target_name: qname.clone(),
        params: vec![
            SvcParam::Alpn(vec![b"h3".to_vec(), b"h2".to_vec()]),
            SvcParam::NoDefaultAlpn,
            SvcParam::Port(8443),
        ],
    };
    let msg = Message {
        header,
        questions: vec![Question::new(
            qname.clone(),
            RecordType::Https,
            DnsClass::In,
        )],
        answers: vec![
            Record::new(
                qname.clone(),
                DnsClass::In,
                300,
                Rdata::Https(svcb_rec.clone()),
            ),
            Record::new(qname.clone(), DnsClass::In, 300, Rdata::Svcb(svcb_rec)),
        ],
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: None,
    };
    let wire_comp = encode_message_compressed(&msg, WireMode::Unicast).unwrap();
    let expected_uncompressed_target = qname.as_wire();
    // Uncompressed TargetName wire bytes appear in the question AND inside both RDATA payloads.
    let target_occurrences = wire_comp
        .windows(expected_uncompressed_target.len())
        .filter(|w| *w == expected_uncompressed_target)
        .count();
    assert_eq!(
        target_occurrences, 3,
        "QNAME plus both SVCB/HTTPS TargetNames must remain uncompressed with exact case"
    );
    let decoded = decode_message(&wire_comp, WireMode::Unicast).unwrap();
    assert_eq!(decoded, msg);
    assert!(
        decoded.answers[0]
            .rdata
            .as_svcb()
            .unwrap()
            .target_name
            .eq_exact_case(&qname)
    );
    assert!(
        decoded.answers[1]
            .rdata
            .as_svcb()
            .unwrap()
            .target_name
            .eq_exact_case(&qname)
    );
    assert_eq!(Rdata::A(Ipv4Addr::LOCALHOST).as_svcb(), None);

    // 2. Non-IN class SVCB and HTTPS decode opaquely as Unknown, and encoding typed Rdata
    //    with non-IN class fails with InvalidClassForRdata.
    let raw_non_in = b"\xde\xad\xbe\xef";
    for (rtype, rdata) in [
        (
            RecordType::Svcb,
            Rdata::Svcb(SvcbRecord::alias(Name::root())),
        ),
        (
            RecordType::Https,
            Rdata::Https(SvcbRecord::alias(Name::root())),
        ),
    ] {
        let ch_packet = wrap_single_rr_packet("example.com.", rtype, DnsClass::Ch, raw_non_in);
        let ch_decoded = decode_message(&ch_packet, WireMode::Unicast).unwrap();
        assert_eq!(
            ch_decoded.answers[0].rdata,
            Rdata::Unknown {
                rtype,
                data: raw_non_in.to_vec(),
            }
        );
        let bad_class_msg = Message {
            header: Header::new_query(1),
            questions: Vec::new(),
            answers: vec![Record::new(
                Name::from_ascii("example.com.").unwrap(),
                DnsClass::Ch,
                300,
                rdata,
            )],
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns: None,
        };
        assert_eq!(
            encode_message(&bad_class_msg, WireMode::Unicast),
            Err(DnsError::Wire(DnsWireKind::InvalidClassForRdata {
                rtype: rtype.to_u16(),
                class: DnsClass::Ch.to_u16(),
            }))
        );
    }

    // 3. AliasMode ignores SvcParams semantically (even ServiceMode-inconsistent ones
    //    whose individual wire encodings are valid) and returns None for TargetName ".".
    let alias_with_params_wire: &[u8] = &[
        0x00, 0x00, // priority = 0 (AliasMode)
        0x00, // target = "."
        0x00, 0x00, 0x00, 0x02, 0x00, 0x7b, // mandatory=key123 (no key123 present)
        0x00, 0x02, 0x00, 0x00, // no-default-alpn (no alpn present)
        0x00, 0x03, 0x00, 0x02, 0x20, 0xfb, // port=8443
    ];
    let alias_rec = decode_single_svcb_rdata(RecordType::Https, alias_with_params_wire).unwrap();
    assert!(alias_rec.is_alias_mode());
    assert_eq!(alias_rec.effective_target(&qname), None);
    assert!(alias_rec.service_params().is_empty());
    assert_eq!(alias_rec.mandatory(), None);
    assert_eq!(alias_rec.alpn(), None);
    assert!(!alias_rec.no_default_alpn());
    assert_eq!(alias_rec.port(), None);
    assert_eq!(alias_rec.ipv4_hints(), None);
    assert_eq!(alias_rec.ech(), None);
    assert_eq!(alias_rec.ipv6_hints(), None);
    assert_eq!(alias_rec.dohpath(), None);
    assert_eq!(alias_rec.param(SvcParamKey::PORT), None);
    assert!(!alias_rec.supports_mandatory_keys(&[SvcParamKey::PORT], &[]));
    assert_eq!(
        encode_single_svcb_rdata(RecordType::Https, &alias_rec).unwrap(),
        alias_with_params_wire
    );
    let alias_named = SvcbRecord::alias(Name::from_ascii("target.example.net.").unwrap());
    assert_eq!(
        alias_named.effective_target(&qname),
        Some(&Name::from_ascii("target.example.net.").unwrap())
    );

    // 4. ServiceMode compatibility (RFC 9460 §8): unknown non-mandatory key is allowed;
    //    unknown mandatory key renders record incompatible without failing wire decode.
    let key_65333 = SvcParamKey::from_u16(65_333).unwrap();
    let key_65444 = SvcParamKey::from_u16(65_444).unwrap();
    assert!(!SvcParamKey::from_u16(65_279).unwrap().is_private_use());
    assert!(SvcParamKey::from_u16(65_280).unwrap().is_private_use());
    assert!(SvcParamKey::from_u16(65_534).unwrap().is_private_use());
    assert!(key_65333.is_private_use());
    assert!(!key_65333.is_known());
    assert_eq!(
        SvcbRecord {
            priority: 1,
            target_name: Name::from_ascii("alt.example.net.").unwrap(),
            params: Vec::new(),
        }
        .effective_target(&qname),
        Some(&Name::from_ascii("alt.example.net.").unwrap())
    );
    assert_eq!(key_65333.to_string(), "key65333");
    assert_eq!(SvcParamKey::MANDATORY.to_string(), "mandatory");
    assert_eq!(SvcParamKey::ALPN.to_string(), "alpn");
    assert_eq!(SvcParamKey::NO_DEFAULT_ALPN.to_string(), "no-default-alpn");
    assert_eq!(SvcParamKey::PORT.to_string(), "port");
    assert_eq!(SvcParamKey::IPV4HINT.to_string(), "ipv4hint");
    assert_eq!(SvcParamKey::ECH.to_string(), "ech");
    assert_eq!(SvcParamKey::IPV6HINT.to_string(), "ipv6hint");
    assert_eq!(SvcParamKey::DOHPATH.to_string(), "dohpath");

    let compat_rec = SvcbRecord {
        priority: 1,
        target_name: Name::root(),
        params: vec![
            SvcParam::Mandatory(vec![SvcParamKey::IPV6HINT, key_65444]),
            SvcParam::Port(8443),
            SvcParam::Ipv6Hint(vec!["2001:db8::1".parse().unwrap()]),
            SvcParam::Unknown {
                key: key_65333,
                value: b"ex1".to_vec(),
            },
            SvcParam::Unknown {
                key: key_65444,
                value: b"ex2".to_vec(),
            },
        ],
    };
    let compat_wire = encode_single_svcb_rdata(RecordType::Https, &compat_rec).unwrap();
    let compat_dec = decode_single_svcb_rdata(RecordType::Https, &compat_wire).unwrap();
    assert_eq!(compat_dec, compat_rec);
    // Client that does not recognize key65444 sees the RR as incompatible.
    assert!(!compat_dec.supports_mandatory_keys(
        &[SvcParamKey::PORT, SvcParamKey::IPV6HINT],
        &[SvcParamKey::PORT, SvcParamKey::NO_DEFAULT_ALPN],
    ));
    // Client that recognizes key65444 and ipv6hint, but NOT automatically-mandatory `port`.
    assert!(!compat_dec.supports_mandatory_keys(
        &[SvcParamKey::IPV6HINT, key_65444],
        &[SvcParamKey::PORT, SvcParamKey::NO_DEFAULT_ALPN],
    ));
    // Client that recognizes ipv6hint, key65444, and port ignores unknown non-mandatory key65333.
    assert!(compat_dec.supports_mandatory_keys(
        &[SvcParamKey::PORT, SvcParamKey::IPV6HINT, key_65444],
        &[SvcParamKey::PORT, SvcParamKey::NO_DEFAULT_ALPN],
    ));
    // Record without mandatory list still checks automatically-mandatory keys.
    let no_mandatory_rec = SvcbRecord {
        priority: 1,
        target_name: Name::root(),
        params: vec![
            SvcParam::Alpn(vec![b"h2".to_vec()]),
            SvcParam::NoDefaultAlpn,
        ],
    };
    assert!(no_mandatory_rec.no_default_alpn());
    assert!(!no_mandatory_rec.supports_mandatory_keys(
        &[SvcParamKey::ALPN],
        &[SvcParamKey::PORT, SvcParamKey::NO_DEFAULT_ALPN],
    ));
    assert!(no_mandatory_rec.supports_mandatory_keys(
        &[SvcParamKey::ALPN, SvcParamKey::NO_DEFAULT_ALPN],
        &[SvcParamKey::PORT, SvcParamKey::NO_DEFAULT_ALPN],
    ));

    // Unsorted manually constructed SvcbRecord still resolves params & mandatory checks safely.
    let unsorted_rec = SvcbRecord {
        priority: 1,
        target_name: Name::root(),
        params: vec![
            SvcParam::Alpn(vec![b"h2".to_vec()]),
            SvcParam::Port(8443),
            SvcParam::Mandatory(vec![SvcParamKey::PORT]),
        ],
    };
    assert_eq!(
        unsorted_rec.mandatory(),
        Some([SvcParamKey::PORT].as_slice())
    );
    assert_eq!(unsorted_rec.port(), Some(8443));
    assert!(!unsorted_rec.supports_mandatory_keys(&[], &[]));
    assert!(unsorted_rec.supports_mandatory_keys(&[SvcParamKey::PORT], &[]));

    // 5. Encode-side validation catches every malformed manually constructed SvcbRecord.
    let encode_err = |params: Vec<SvcParam>| {
        let rec = SvcbRecord {
            priority: 1,
            target_name: Name::root(),
            params,
        };
        encode_single_svcb_rdata(RecordType::Svcb, &rec)
    };
    assert_eq!(
        encode_err(vec![
            SvcParam::Port(443),
            SvcParam::Alpn(vec![b"h2".to_vec()])
        ]),
        Err(DnsError::Wire(DnsWireKind::SvcbParamKeysNotAscending {
            previous: 3,
            current: 1,
        }))
    );
    assert_eq!(
        encode_err(vec![SvcParam::Mandatory(Vec::new())]),
        Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: 0
        }))
    );
    assert_eq!(
        encode_err(vec![SvcParam::Mandatory(vec![SvcParamKey::MANDATORY])]),
        Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: 0
        }))
    );
    assert_eq!(
        encode_err(vec![SvcParam::Mandatory(vec![
            SvcParamKey::PORT,
            SvcParamKey::ALPN,
        ])]),
        Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: 0
        }))
    );
    assert_eq!(
        encode_err(vec![SvcParam::Mandatory(vec![
            SvcParamKey::PORT,
            SvcParamKey::PORT,
        ])]),
        Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: 0
        }))
    );
    assert_eq!(
        encode_err(vec![SvcParam::Mandatory(vec![SvcParamKey::PORT])]),
        Err(DnsError::Wire(DnsWireKind::SvcbMissingMandatoryParam {
            key: 3
        }))
    );
    assert_eq!(
        encode_err(vec![SvcParam::Alpn(Vec::new())]),
        Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: 1
        }))
    );
    assert_eq!(
        encode_err(vec![SvcParam::Alpn(vec![Vec::new()])]),
        Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: 1
        }))
    );
    assert_eq!(
        encode_err(vec![SvcParam::Alpn(vec![vec![b'a'; 256]])]),
        Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: 1
        }))
    );
    assert_eq!(
        encode_err(vec![SvcParam::NoDefaultAlpn]),
        Err(DnsError::Wire(DnsWireKind::SvcbNoDefaultAlpnWithoutAlpn))
    );
    assert_eq!(
        encode_err(vec![SvcParam::Ipv4Hint(Vec::new())]),
        Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: 4
        }))
    );
    assert_eq!(
        encode_err(vec![SvcParam::Ech(vec![0, 0])]),
        Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: 5
        }))
    );
    assert_eq!(
        encode_err(vec![SvcParam::Ipv6Hint(Vec::new())]),
        Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: 6
        }))
    );
    assert_eq!(
        encode_err(vec![SvcParam::DohPath("/no-var".to_owned())]),
        Err(DnsError::Wire(DnsWireKind::InvalidSvcbParamValue {
            key: 7
        }))
    );
    assert_eq!(
        encode_err(vec![SvcParam::Unknown {
            key: SvcParamKey::PORT,
            value: vec![0, 53],
        }]),
        Err(DnsError::Wire(DnsWireKind::SvcbKnownKeyAsUnknown {
            key: 3
        }))
    );
    assert_eq!(
        encode_err(vec![SvcParam::Unknown {
            key: key_65333,
            value: vec![0u8; usize::from(u16::MAX) + 1],
        }]),
        Err(DnsError::Wire(DnsWireKind::MessageTooLarge {
            len: usize::from(u16::MAX) + 1,
            max: usize::from(u16::MAX),
        }))
    );

    assert_eq!(
        encode_err(vec![SvcParam::Alpn(vec![vec![b'a'; 255]; 260])]),
        Err(DnsError::Wire(DnsWireKind::MessageTooLarge {
            len: 260 * 256,
            max: usize::from(u16::MAX),
        }))
    );

    // Pre-validation leaves the output buffer untouched on encode error (both single-param
    // overflow and cumulative RDATA overflow across multiple individually valid params).
    let mut untouched = vec![0xAA, 0xBB];
    let oversized_param = SvcbRecord {
        priority: 1,
        target_name: Name::root(),
        params: vec![
            SvcParam::Port(443),
            SvcParam::Unknown {
                key: key_65333,
                value: vec![0u8; usize::from(u16::MAX) + 1],
            },
        ],
    };
    assert_eq!(
        super::svcb::encode_svcb_rdata(&oversized_param, &mut untouched),
        Err(DnsError::Wire(DnsWireKind::MessageTooLarge {
            len: usize::from(u16::MAX) + 1,
            max: usize::from(u16::MAX),
        }))
    );
    assert_eq!(untouched, vec![0xAA, 0xBB]);

    let two_large = SvcbRecord {
        priority: 1,
        target_name: Name::root(),
        params: vec![
            SvcParam::Unknown {
                key: key_65333,
                value: vec![0x11; 40_000],
            },
            SvcParam::Unknown {
                key: key_65444,
                value: vec![0x22; 40_000],
            },
        ],
    };
    assert_eq!(
        super::svcb::encode_svcb_rdata(&two_large, &mut untouched),
        Err(DnsError::Wire(DnsWireKind::MessageTooLarge {
            len: 2 + 1 + 2 * (4 + 40_000),
            max: usize::from(u16::MAX),
        }))
    );
    assert_eq!(untouched, vec![0xAA, 0xBB]);
    assert_eq!(
        encode_single_svcb_rdata(RecordType::Svcb, &two_large),
        Err(DnsError::Wire(DnsWireKind::MessageTooLarge {
            len: 2 + 1 + 2 * (4 + 40_000),
            max: usize::from(u16::MAX),
        }))
    );

    // 6. Additional-section HTTPS/SVCB coexists cleanly with EDNS0 OPT and multicast cache_flush.
    let mut addl_hdr = Header::new_query(0x9462);
    addl_hdr.qr = true;
    addl_hdr.qdcount = 0;
    addl_hdr.ancount = 1;
    addl_hdr.arcount = 2;
    let addl_msg = Message {
        header: addl_hdr,
        questions: Vec::new(),
        answers: vec![
            Record::new(
                qname.clone(),
                DnsClass::In,
                300,
                Rdata::Https(SvcbRecord::alias(
                    Name::from_ascii("pool.example.net.").unwrap(),
                )),
            )
            .with_cache_flush(true),
        ],
        authorities: Vec::new(),
        additionals: vec![
            Record::new(
                Name::from_ascii("pool.example.net.").unwrap(),
                DnsClass::In,
                300,
                Rdata::Https(SvcbRecord {
                    priority: 1,
                    target_name: Name::root(),
                    params: vec![SvcParam::Alpn(vec![b"h3".to_vec()])],
                }),
            )
            .with_cache_flush(true),
        ],
        edns: Some(OptRecord::new(1232).with_dnssec_ok(true)),
    };
    let addl_wire = encode_message_compressed(&addl_msg, WireMode::Multicast).unwrap();
    let addl_dec = decode_message(&addl_wire, WireMode::Multicast).unwrap();
    assert_eq!(addl_dec, addl_msg);
    assert!(addl_dec.answers[0].cache_flush);
    assert!(addl_dec.additionals[0].cache_flush);
    assert_eq!(
        addl_dec.additionals[0].rdata.as_svcb().unwrap().alpn(),
        Some([b"h3".to_vec()].as_slice())
    );

    // 7. Resilient decoding turns malformed IN SVCB/HTTPS RDATA into
    //    `Rdata::MalformedSvcb`, while `encode_message` refuses to re-encode it.
    for rtype in [RecordType::Svcb, RecordType::Https] {
        let mut raw_msg = Message {
            header: Header {
                id: 0x9463,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                z: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qdcount: 1,
                ancount: 1,
                nscount: 0,
                arcount: 0,
            },
            questions: vec![Question::new(qname.clone(), rtype, DnsClass::In)],
            answers: vec![Record::new(
                qname.clone(),
                DnsClass::In,
                60,
                Rdata::Unknown {
                    rtype,
                    data: vec![0x00, 0x01], // truncated SVCB header (missing TargetName)
                },
            )],
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns: None,
        };
        let wire = encode_message(&raw_msg, WireMode::Unicast).unwrap();
        assert!(decode_message(&wire, WireMode::Unicast).is_err());
        let resilient = decode_message_resilient(&wire, WireMode::Unicast).unwrap();
        assert_eq!(resilient.answers[0].rdata, Rdata::MalformedSvcb { rtype });
        assert_eq!(resilient.answers[0].rtype(), rtype);
        raw_msg.answers[0].rdata = Rdata::MalformedSvcb { rtype };
        assert!(encode_message(&raw_msg, WireMode::Unicast).is_err());
    }
}

#[test]
fn mdns_nsec_wire_round_trips_compressed_and_survives_malformed_nsec() {
    //= references/rfc/rfc6762.txt#section-6.1
    //= type=test
    //# A Multicast DNS implementation MUST NOT ignore an entire message just
    //# because that message contains one or more NSEC record(s) that the
    //# Multicast DNS implementation cannot parse.
    //
    //= references/rfc/rfc6762.txt#section-18.14
    //= type=test
    //# Implementations receiving Multicast DNS messages MUST correctly
    //# decode compressed names appearing in the Question Section, and
    //# compressed names of resource records appearing in other sections.
    //
    //= references/rfc/rfc6762.txt#section-18.14
    //= type=test
    //# In addition, implementations MUST correctly decode compressed names
    //# appearing within the *rdata* of the rrtypes listed above.
    let owner = Name::from_ascii("printer.local.").unwrap();
    let nsec = NsecRecord::from_types(owner.clone(), &[RecordType::A, RecordType::Https]);
    assert!(nsec.contains_type(RecordType::A));
    assert!(nsec.contains_type(RecordType::Https));
    assert!(!nsec.contains_type(RecordType::Aaaa));
    assert!(!nsec.contains_type(RecordType::Nsec));

    let msg = Message {
        header: Header {
            id: 0x4242,
            qr: true,
            opcode: Opcode::Query,
            aa: true,
            tc: false,
            rd: false,
            ra: false,
            z: false,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qdcount: 1,
            ancount: 2,
            nscount: 0,
            arcount: 0,
        },
        questions: vec![Question::new(owner.clone(), RecordType::Aaaa, DnsClass::In)],
        answers: vec![
            Record::new(owner.clone(), DnsClass::In, 120, Rdata::Nsec(nsec.clone())),
            Record::new(
                owner.clone(),
                DnsClass::In,
                120,
                Rdata::A(Ipv4Addr::new(192, 168, 1, 50)),
            ),
        ],
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: None,
    };

    // Compressed Multicast encoding compresses NSEC's Next Domain Name and
    // decodes back to the exact `Rdata::Nsec` payload.
    let compressed = encode_message_compressed(&msg, WireMode::Multicast).unwrap();
    let uncompressed = encode_message(&msg, WireMode::Multicast).unwrap();
    assert!(compressed.len() < uncompressed.len());

    let decoded = decode_message(&compressed, WireMode::Multicast).unwrap();
    assert_eq!(decoded.answers[0].rdata, Rdata::Nsec(nsec));
    assert_eq!(
        decoded.answers[1].rdata,
        Rdata::A(Ipv4Addr::new(192, 168, 1, 50))
    );

    // Unicast decode keeps NSEC as opaque `Rdata::Unknown` so unicast behavior
    // stays unchanged.
    let decoded_unicast = decode_message(&uncompressed, WireMode::Unicast).unwrap();
    assert!(matches!(
        decoded_unicast.answers[0].rdata,
        Rdata::Unknown {
            rtype: RecordType::Nsec,
            ..
        }
    ));

    // Malformed NSEC bitmap (window len 0 / trailing zero byte) in Multicast
    // mode MUST fall back to `Rdata::Unknown` without dropping the rest of the
    // message.
    let mut bad_nsec_msg = msg.clone();
    bad_nsec_msg.answers[0] = Record::new(
        owner.clone(),
        DnsClass::In,
        120,
        Rdata::Unknown {
            rtype: RecordType::Nsec,
            data: vec![0x00, 0x00, 0x01, 0x00], // root name + window 0 + len 1 + trailing 0x00
        },
    );
    let bad_wire = encode_message(&bad_nsec_msg, WireMode::Multicast).unwrap();
    let survived = decode_message(&bad_wire, WireMode::Multicast).unwrap();
    assert!(matches!(
        survived.answers[0].rdata,
        Rdata::Unknown {
            rtype: RecordType::Nsec,
            ..
        }
    ));
    assert_eq!(
        survived.answers[1].rdata,
        Rdata::A(Ipv4Addr::new(192, 168, 1, 50))
    );

    // `clamp_ttl_secs` normalizes RFC 2181 §8 MSB-set TTLs to 0 and caps larger
    // TTLs at the supplied limit (RFC 6762 §6.7 10-second cap).
    let mut ttl_msg = msg;
    ttl_msg.answers[0].raw_ttl = 0x8000_003C; // MSB-set -> effective 0
    ttl_msg.answers[1].raw_ttl = 4500;
    ttl_msg.clamp_ttl_secs(10);
    assert_eq!(ttl_msg.answers[0].ttl(), 0);
    assert_eq!(ttl_msg.answers[1].ttl(), 10);

    // Multi-window NSEC (window 0 + window 1, RFC 4034 §4.1.2) round-trips
    // cleanly in compressed Multicast mode.
    let multi_nsec = NsecRecord::from_types(
        owner.clone(),
        &[
            RecordType::A,
            RecordType::Unknown(257),
            RecordType::Unknown(513),
        ],
    );
    assert!(multi_nsec.contains_type(RecordType::A));
    assert!(multi_nsec.contains_type(RecordType::Unknown(257)));
    assert!(multi_nsec.contains_type(RecordType::Unknown(513)));
    assert!(!multi_nsec.contains_type(RecordType::Unknown(258)));
    let multi_msg = Message {
        header: Header::new_query(0x4243),
        questions: vec![Question::new(owner.clone(), RecordType::Aaaa, DnsClass::In)],
        answers: vec![Record::new(
            owner.clone(),
            DnsClass::In,
            10,
            Rdata::Nsec(multi_nsec.clone()),
        )],
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: None,
    };
    let multi_wire = encode_message_compressed(&multi_msg, WireMode::Multicast).unwrap();
    let multi_dec = decode_message(&multi_wire, WireMode::Multicast).unwrap();
    assert_eq!(multi_dec.answers[0].rdata, Rdata::Nsec(multi_nsec));

    // `encode_message` rejects malformed NSEC Type Bit Maps (RFC 4034 §4.1.2)
    // with distinct structured `DnsWireKind` variants comparing unequal.
    let wrap_nsec = |nsec: NsecRecord| Message {
        header: Header::new_query(1),
        questions: Vec::new(),
        answers: vec![Record::new(
            owner.clone(),
            DnsClass::In,
            10,
            Rdata::Nsec(nsec),
        )],
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: None,
    };
    let err_empty_maps = encode_message(
        &wrap_nsec(NsecRecord {
            next_domain_name: owner.clone(),
            type_bit_maps: vec![],
        }),
        WireMode::Multicast,
    )
    .unwrap_err();
    assert_eq!(
        err_empty_maps,
        DnsError::Wire(DnsWireKind::NsecEmptyTypeBitMaps)
    );

    let err_empty_block = encode_message(
        &wrap_nsec(NsecRecord {
            next_domain_name: owner.clone(),
            type_bit_maps: vec![(0, vec![])],
        }),
        WireMode::Multicast,
    )
    .unwrap_err();
    assert_eq!(
        err_empty_block,
        DnsError::Wire(DnsWireKind::NsecInvalidBitmapBlock { window: 0, len: 0 })
    );

    let err_too_large = encode_message(
        &wrap_nsec(NsecRecord {
            next_domain_name: owner.clone(),
            type_bit_maps: vec![(0, vec![0x80; 33])],
        }),
        WireMode::Multicast,
    )
    .unwrap_err();
    assert_eq!(
        err_too_large,
        DnsError::Wire(DnsWireKind::NsecInvalidBitmapBlock { window: 0, len: 33 })
    );

    let err_trailing_zero = encode_message(
        &wrap_nsec(NsecRecord {
            next_domain_name: owner.clone(),
            type_bit_maps: vec![(0, vec![0x80, 0x00])],
        }),
        WireMode::Multicast,
    )
    .unwrap_err();
    assert_eq!(
        err_trailing_zero,
        DnsError::Wire(DnsWireKind::NsecInvalidBitmapBlock { window: 0, len: 2 })
    );

    let err_dup_window = encode_message(
        &wrap_nsec(NsecRecord {
            next_domain_name: owner.clone(),
            type_bit_maps: vec![(1, vec![0x80]), (1, vec![0x40])],
        }),
        WireMode::Multicast,
    )
    .unwrap_err();
    assert_eq!(
        err_dup_window,
        DnsError::Wire(DnsWireKind::NsecWindowsNotAscending {
            previous: 1,
            current: 1,
        })
    );

    let err_desc_window = encode_message(
        &wrap_nsec(NsecRecord {
            next_domain_name: owner.clone(),
            type_bit_maps: vec![(2, vec![0x80]), (1, vec![0x40])],
        }),
        WireMode::Multicast,
    )
    .unwrap_err();
    assert_eq!(
        err_desc_window,
        DnsError::Wire(DnsWireKind::NsecWindowsNotAscending {
            previous: 2,
            current: 1,
        })
    );

    // Multi-question Multicast DNS message with compressed Question Section
    // names (`printer.local.` + `scanner.local.` sharing `.local.`) decodes
    // cleanly per RFC 6762 §18.14.
    let scanner = Name::from_ascii("scanner.local.").unwrap();
    let multi_q = Message {
        header: Header {
            id: 0,
            qr: false,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: false,
            ra: false,
            z: false,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qdcount: 2,
            ancount: 0,
            nscount: 0,
            arcount: 0,
        },
        questions: vec![
            Question {
                qname: owner.clone(),
                qtype: RecordType::A,
                qclass: DnsClass::In,
                unicast_response: false,
            },
            Question {
                qname: scanner.clone(),
                qtype: RecordType::Aaaa,
                qclass: DnsClass::In,
                unicast_response: true,
            },
        ],
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: None,
    };
    let q_uncompressed = encode_message(&multi_q, WireMode::Multicast).unwrap();
    let q_compressed = encode_message_compressed(&multi_q, WireMode::Multicast).unwrap();
    assert!(
        q_compressed.len() < q_uncompressed.len(),
        "second multicast question must compress shared `.local.` suffix"
    );
    let q_decoded = decode_message(&q_compressed, WireMode::Multicast).unwrap();
    assert_eq!(q_decoded.questions.len(), 2);
    assert_eq!(q_decoded.questions[0].qname, owner);
    assert_eq!(q_decoded.questions[1].qname, scanner);
    assert!(q_decoded.questions[1].unicast_response);

    let distinct = [
        err_empty_maps.clone(),
        err_empty_block,
        err_too_large,
        err_trailing_zero,
        err_dup_window,
        err_desc_window,
    ];
    for (i, a) in distinct.iter().enumerate() {
        assert_eq!(a, &a.clone());
        for b in &distinct[i + 1..] {
            assert_ne!(a, b);
        }
    }
}
