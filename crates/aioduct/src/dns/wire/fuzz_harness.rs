#![allow(missing_docs)]

use std::net::{Ipv4Addr, Ipv6Addr};

use super::framing::{TCP_LENGTH_PREFIX_LEN, TcpFrameDecode, decode_tcp_frame, encode_tcp_frame};
use super::header::{HEADER_LEN, Opcode, decode_header};
use super::message::{
    Message, QueryOptions, build_query, decode_message, encode_message, encode_message_compressed,
    encode_query,
};
use super::name::{MAX_NAME_WIRE_LEN, Name};
use super::record::{
    DnsClass, EdnsOption, OptRecord, Question, Rdata, Record, RecordType, SoaRecord, WireMode,
    effective_ttl,
};
use super::validate::{negative_ttl, validate_response_matches_query};
use crate::dns::{DnsError, DnsResponseMismatchKind, DnsWireKind};

/// Structured fuzz input for DNS wire round-trip and invariant checks.
#[derive(Clone, Debug)]
pub struct StructuredWireInput {
    pub id: u16,
    pub multicast: bool,
    pub unicast_response: bool,
    pub cache_flush: bool,
    pub rd: bool,
    pub cd: bool,
    pub ad: bool,
    pub aa: bool,
    pub ra: bool,
    pub qname: String,
    pub qtype: u16,
    pub cname_target: String,
    pub ipv4: Ipv4Addr,
    pub ipv6: Ipv6Addr,
    pub soa_owner: String,
    pub soa_mname: String,
    pub soa_rname: String,
    pub soa_ttl: u32,
    pub soa_minimum: u32,
    pub answer_ttl: u32,
    pub unknown_rtype: u16,
    pub unknown_rdata: Vec<u8>,
    pub include_edns: bool,
    pub udp_payload_size: u16,
    pub extended_rcode: u8,
    pub dnssec_ok: bool,
    pub edns_opt_code: u16,
    pub edns_opt_data: Vec<u8>,
}

pub fn check_raw_packet(data: &[u8]) -> Result<(), String> {
    let header_res = decode_header(data);
    if data.len() < HEADER_LEN && header_res.is_ok() {
        return Err(format!(
            "decode_header succeeded on short buffer of len {}",
            data.len()
        ));
    }

    for mode in [WireMode::Unicast, WireMode::Multicast] {
        if let Ok(msg) = decode_message(data, mode) {
            verify_decoded_message(&msg, mode)?;
        }
    }
    Ok(())
}

pub fn check_tcp_framing(data: &[u8]) -> Result<(), String> {
    let mut offset = 0usize;
    while offset < data.len() {
        match decode_tcp_frame(&data[offset..]) {
            TcpFrameDecode::Incomplete { needed } => {
                if needed == 0 {
                    return Err("TcpFrameDecode::Incomplete returned needed == 0".to_owned());
                }
                break;
            }
            TcpFrameDecode::InvalidLength => {
                let prefix = data.get(offset..offset + TCP_LENGTH_PREFIX_LEN);
                if prefix != Some(&[0, 0]) {
                    return Err(format!(
                        "TcpFrameDecode::InvalidLength on non-zero prefix {prefix:?}"
                    ));
                }
                break;
            }
            TcpFrameDecode::Ready { frame, consumed } => {
                if frame.is_empty() || consumed != TCP_LENGTH_PREFIX_LEN + frame.len() {
                    return Err(format!(
                        "invalid TCP frame ready span: frame={}, consumed={consumed}",
                        frame.len()
                    ));
                }
                let reencoded = encode_tcp_frame(frame)
                    .map_err(|err| format!("re-encode TCP frame failed: {err}"))?;
                if reencoded.as_slice() != &data[offset..offset + consumed] {
                    return Err("TCP frame encode/decode mismatch".to_owned());
                }
                check_raw_packet(frame)?;
                offset += consumed;
            }
        }
    }
    Ok(())
}

pub fn check_name_from_ascii(input: &str) -> Result<(), String> {
    let Ok(name) = Name::from_ascii(input) else {
        return Ok(());
    };
    let wire = name.as_wire();
    if wire.is_empty() || wire.len() > MAX_NAME_WIRE_LEN {
        return Err(format!("invalid wire name len {}", wire.len()));
    }
    if !name.eq_exact_case(&name) || !name.eq_ignore_ascii_case(&name.to_lowercase()) {
        return Err("name reflexivity invariant violated".to_owned());
    }
    if !name.zone_of(&name) || !Name::root().zone_of(&name) {
        return Err("name zone ownership invariant violated".to_owned());
    }
    let fqdn = name.to_fqdn();
    let reparsed = Name::from_ascii(&fqdn)
        .map_err(|err| format!("re-parsing formatted FQDN `{fqdn}` failed: {err}"))?;
    if !reparsed.eq_exact_case(&name) {
        return Err(format!(
            "FQDN round-trip changed case: `{fqdn}` vs `{}`",
            reparsed.to_fqdn()
        ));
    }
    let mut packet = vec![0u8; HEADER_LEN];
    name.encode_uncompressed(&mut packet);
    let (decoded, next) = Name::decode_wire(&packet, HEADER_LEN, packet.len())
        .map_err(|err| format!("wire decode of encoded name failed: {err}"))?;
    if next != packet.len() || !decoded.eq_exact_case(&name) {
        return Err("wire name decode mismatch".to_owned());
    }
    Ok(())
}

pub fn check_structured_roundtrip(input: StructuredWireInput) -> Result<(), String> {
    let Ok(qname) = Name::from_ascii(&input.qname) else {
        return Ok(());
    };
    let Ok(cname_target) = Name::from_ascii(&input.cname_target) else {
        return Ok(());
    };
    let Ok(soa_owner) = Name::from_ascii(&input.soa_owner) else {
        return Ok(());
    };
    let Ok(soa_mname) = Name::from_ascii(&input.soa_mname) else {
        return Ok(());
    };
    let Ok(soa_rname) = Name::from_ascii(&input.soa_rname) else {
        return Ok(());
    };

    let mode = if input.multicast {
        WireMode::Multicast
    } else {
        WireMode::Unicast
    };
    let qtype = RecordType::from_u16(input.qtype);
    let qu = input.multicast && input.unicast_response;
    let flush = input.multicast && input.cache_flush;

    let edns = input.include_edns.then(|| {
        OptRecord::new(input.udp_payload_size)
            .with_extended_rcode(input.extended_rcode)
            .with_dnssec_ok(input.dnssec_ok)
            .with_option(EdnsOption {
                code: input.edns_opt_code,
                data: input.edns_opt_data.clone(),
            })
    });

    let opts = QueryOptions {
        rd: input.rd,
        cd: input.cd,
        ad: input.ad,
        edns: edns.clone(),
        mode,
        unicast_response: qu,
    };

    let query = build_query(input.id, qname.clone(), qtype, DnsClass::In, &opts);
    let query_wire = encode_query(input.id, &qname, qtype, DnsClass::In, &opts)
        .map_err(|err| format!("encode_query failed: {err}"))?;
    let decoded_query =
        decode_message(&query_wire, mode).map_err(|err| format!("decode query failed: {err}"))?;
    if decoded_query != query || !decoded_query.questions[0].qname.eq_exact_case(&qname) {
        return Err("query encode/decode round-trip mismatch".to_owned());
    }

    let tcp_query =
        encode_tcp_frame(&query_wire).map_err(|err| format!("encode_tcp_frame failed: {err}"))?;
    match decode_tcp_frame(&tcp_query) {
        TcpFrameDecode::Ready { frame, consumed }
            if frame == query_wire.as_slice() && consumed == tcp_query.len() => {}
        other => return Err(format!("unexpected TCP frame decode result: {other:?}")),
    }

    let mut resp_header = query.header;
    resp_header.qr = true;
    resp_header.aa = input.aa;
    resp_header.ra = input.ra;

    let unknown_rtype = match RecordType::from_u16(input.unknown_rtype) {
        RecordType::A
        | RecordType::Aaaa
        | RecordType::Cname
        | RecordType::Soa
        | RecordType::Opt => RecordType::Https,
        other => other,
    };

    let soa_record = Record::new(
        soa_owner.clone(),
        DnsClass::In,
        input.soa_ttl,
        Rdata::Soa(SoaRecord {
            mname: soa_mname,
            rname: soa_rname,
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: input.soa_minimum,
        }),
    )
    .with_cache_flush(flush);

    let mut answers = vec![
        Record::new(
            qname.clone(),
            DnsClass::In,
            input.answer_ttl,
            Rdata::Cname(cname_target.clone()),
        )
        .with_cache_flush(flush),
        Record::new(
            cname_target.clone(),
            DnsClass::In,
            input.answer_ttl,
            Rdata::A(input.ipv4),
        )
        .with_cache_flush(flush),
        Record::new(
            cname_target.clone(),
            DnsClass::In,
            input.answer_ttl,
            Rdata::Aaaa(input.ipv6),
        )
        .with_cache_flush(flush),
        Record::new(
            qname.clone(),
            DnsClass::In,
            input.answer_ttl,
            Rdata::Unknown {
                rtype: unknown_rtype,
                data: input.unknown_rdata,
            },
        )
        .with_cache_flush(flush),
    ];
    let authorities = vec![soa_record.clone()];
    resp_header.ancount = answers.len() as u16;
    resp_header.nscount = authorities.len() as u16;
    resp_header.arcount = u16::from(edns.is_some());

    // Normalize expected TTLs because RFC 2181 §8 clears MSB on transmit.
    for rr in &mut answers {
        rr.raw_ttl = rr.ttl();
    }
    let mut normalized_auth = authorities.clone();
    for rr in &mut normalized_auth {
        rr.raw_ttl = rr.ttl();
    }

    let response = Message {
        header: resp_header,
        questions: vec![Question {
            qname: qname.clone(),
            qtype,
            qclass: DnsClass::In,
            unicast_response: qu,
        }],
        answers,
        authorities: normalized_auth,
        additionals: Vec::new(),
        edns,
    };

    let wire_plain =
        encode_message(&response, mode).map_err(|err| format!("encode_message failed: {err}"))?;
    let wire_comp = encode_message_compressed(&response, mode)
        .map_err(|err| format!("encode_message_compressed failed: {err}"))?;
    let dec_plain = decode_message(&wire_plain, mode)
        .map_err(|err| format!("decode plain response failed: {err}"))?;
    let dec_comp = decode_message(&wire_comp, mode)
        .map_err(|err| format!("decode compressed response failed: {err}"))?;

    if dec_plain != response || dec_comp != response {
        return Err("structured response round-trip mismatch".to_owned());
    }
    if !dec_plain.questions[0].qname.eq_exact_case(&qname)
        || !dec_comp.questions[0].qname.eq_exact_case(&qname)
    {
        return Err("structured response lost 0x20 QNAME case".to_owned());
    }

    if let Err(err) = validate_response_matches_query(&query, &dec_comp) {
        return Err(format!("valid response failed RFC 5452 matching: {err}"));
    }

    let mut flipped_id = dec_comp.clone();
    flipped_id.header.id = flipped_id.header.id.wrapping_add(1);
    if !matches!(
        validate_response_matches_query(&query, &flipped_id),
        Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::IdMismatch { .. },
        ))
    ) {
        return Err("ID mismatch was not rejected".to_owned());
    }

    let mut flipped_opcode = dec_comp.clone();
    flipped_opcode.header.opcode = Opcode::Status;
    if !matches!(
        validate_response_matches_query(&query, &flipped_opcode),
        Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::OpcodeMismatch { .. },
        ))
    ) {
        return Err("Opcode mismatch was not rejected".to_owned());
    }

    let flipped_case_name = qname.apply_0x20_bits(&[0xFF]);
    let flipped_case_name = if flipped_case_name.eq_exact_case(&qname) {
        qname.apply_0x20_bits(&[0x00])
    } else {
        flipped_case_name
    };
    if !flipped_case_name.eq_exact_case(&qname) {
        let mut bad_case = dec_comp.clone();
        bad_case.questions[0].qname = flipped_case_name;
        if validate_response_matches_query(&query, &bad_case)
            != Err(DnsError::ResponseMismatch(
                DnsResponseMismatchKind::QnameCaseMismatch,
            ))
        {
            return Err("0x20 case mismatch was not distinguished".to_owned());
        }
    }

    let expected_neg = if soa_owner.zone_of(&qname) {
        Some(effective_ttl(input.soa_ttl).min(effective_ttl(input.soa_minimum)))
    } else {
        None
    };
    if negative_ttl(&soa_record, &qname) != expected_neg {
        return Err("RFC 2308 negative_ttl invariant violated".to_owned());
    }
    if let Some(opt) = &dec_comp.edns
        && opt.effective_udp_payload_size() < 512
    {
        return Err("EDNS effective UDP payload size fell below 512".to_owned());
    }

    Ok(())
}

fn verify_decoded_message(msg: &Message, mode: WireMode) -> Result<(), String> {
    let _ = msg.rcode();
    for q in &msg.questions {
        let _ = q.qname.to_fqdn();
        let _ = msg.negative_ttl(&q.qname);
    }
    let _ = validate_response_matches_query(msg, msg);

    for compress in [false, true] {
        let encoded = if compress {
            encode_message_compressed(msg, mode)
        } else {
            encode_message(msg, mode)
        };
        match encoded {
            Err(DnsError::Wire(DnsWireKind::MessageTooLarge { .. })) => continue,
            Err(err) => {
                return Err(format!(
                    "re-encoding decoded message (compress={compress}, mode={mode:?}) failed: {err}"
                ));
            }
            Ok(wire) => {
                let redecoded = decode_message(&wire, mode).map_err(|err| {
                    format!(
                        "re-decoding re-encoded message (compress={compress}, mode={mode:?}) failed: {err}"
                    )
                })?;
                verify_equivalent(msg, &redecoded)?;
            }
        }
    }
    Ok(())
}

fn verify_equivalent(orig: &Message, roundtrip: &Message) -> Result<(), String> {
    if orig.header.id != roundtrip.header.id
        || orig.header.qr != roundtrip.header.qr
        || orig.header.opcode != roundtrip.header.opcode
        || orig.header.aa != roundtrip.header.aa
        || orig.header.tc != roundtrip.header.tc
        || orig.header.rd != roundtrip.header.rd
        || orig.header.ra != roundtrip.header.ra
        || orig.header.z != roundtrip.header.z
        || orig.header.ad != roundtrip.header.ad
        || orig.header.cd != roundtrip.header.cd
        || orig.header.rcode != roundtrip.header.rcode
        || orig.rcode() != roundtrip.rcode()
        || orig.edns != roundtrip.edns
    {
        return Err("header or EDNS mismatch after round-trip".to_owned());
    }

    if orig.questions.len() != roundtrip.questions.len() {
        return Err("question count mismatch after round-trip".to_owned());
    }
    for (a, b) in orig.questions.iter().zip(&roundtrip.questions) {
        if a != b || !a.qname.eq_exact_case(&b.qname) {
            return Err("question mismatch or lost case after round-trip".to_owned());
        }
    }

    for (lhs, rhs) in [
        (&orig.answers, &roundtrip.answers),
        (&orig.authorities, &roundtrip.authorities),
        (&orig.additionals, &roundtrip.additionals),
    ] {
        if lhs.len() != rhs.len() {
            return Err("record section count mismatch after round-trip".to_owned());
        }
        for (a, b) in lhs.iter().zip(rhs) {
            if !a.name.eq_exact_case(&b.name)
                || a.class != b.class
                || a.cache_flush != b.cache_flush
                || a.ttl() != b.ttl()
                || a.rdata != b.rdata
            {
                return Err("record mismatch after round-trip".to_owned());
            }
            match (&a.rdata, &b.rdata) {
                (Rdata::Cname(na), Rdata::Cname(nb)) if !na.eq_exact_case(nb) => {
                    return Err("CNAME target lost case after round-trip".to_owned());
                }
                (Rdata::Soa(sa), Rdata::Soa(sb))
                    if !sa.mname.eq_exact_case(&sb.mname) || !sa.rname.eq_exact_case(&sb.rname) =>
                {
                    return Err("SOA name lost case after round-trip".to_owned());
                }
                _ => {}
            }
        }
    }

    Ok(())
}
