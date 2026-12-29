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
    DnsClass, EdnsOption, NsecRecord, OptRecord, Question, Rdata, Record, RecordType, SoaRecord,
    WireMode, effective_ttl,
};
use super::svcb::{SvcParam, SvcParamKey, SvcbRecord, decode_svcb_rdata, encode_svcb_rdata};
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
    pub svcb_priority: u16,
    pub svcb_use_https: bool,
    pub svcb_root_target: bool,
    pub svcb_param_mask: u16,
    pub svcb_port: u16,
    pub svcb_unknown_key: u16,
    pub svcb_dohpath_variant: u8,
    pub svcb_alpn_extra: Vec<u8>,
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

/// Directly exercise SVCB and HTTPS RDATA decoding, round-trip re-encoding, and
/// semantic getters against arbitrary fuzz bytes.
pub fn check_svcb_rdata(data: &[u8]) -> Result<(), String> {
    let owner = Name::from_ascii("owner.example.test.")
        .map_err(|err| format!("static owner name failed: {err}"))?;
    for rtype in [RecordType::Svcb, RecordType::Https] {
        let Ok(decoded) = decode_svcb_rdata(data, rtype, 0, data.len()) else {
            continue;
        };
        verify_svcb_invariants(&decoded, &owner)?;

        let mut reencoded = Vec::new();
        encode_svcb_rdata(&decoded, &mut reencoded)
            .map_err(|err| format!("re-encoding decoded SVCB RDATA failed: {err}"))?;
        if reencoded != data {
            return Err("SVCB RDATA canonical re-encoding differed from wire bytes".to_owned());
        }
        let redecoded = decode_svcb_rdata(&reencoded, rtype, 0, reencoded.len())
            .map_err(|err| format!("re-decoding re-encoded SVCB RDATA failed: {err}"))?;
        if redecoded != decoded || !redecoded.target_name.eq_exact_case(&decoded.target_name) {
            return Err("SVCB RDATA decode/encode/decode mismatch".to_owned());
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
        | RecordType::Opt
        | RecordType::Nsec
        | RecordType::Svcb
        | RecordType::Https => RecordType::Unknown(65_280),
        other => other,
    };

    // RFC 9848 Figure 1 valid 0xfe0d ECHConfigList (74 bytes).
    const SAMPLE_ECH: &[u8] = &[
        0x00, 0x48, 0xfe, 0x0d, 0x00, 0x44, 0x01, 0x00, 0x20, 0x00, 0x20, 0x1d, 0x77, 0xeb, 0x1c,
        0x52, 0x2d, 0x08, 0x60, 0x5b, 0x17, 0x9d, 0x42, 0x14, 0xee, 0x4a, 0x36, 0x35, 0xdf, 0x7e,
        0x17, 0xc3, 0x36, 0xea, 0x90, 0x06, 0x65, 0x5a, 0x73, 0xfc, 0xaa, 0xd6, 0x3e, 0x00, 0x04,
        0x00, 0x01, 0x00, 0x01, 0x64, 0x15, b'e', b'c', b'h', b'-', b's', b'i', b't', b'e', b's',
        b'.', b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'n', b'e', b't', 0x00, 0x00,
    ];
    const DOH_TEMPLATES: &[&str] = &[
        "/dns-query{?dns}",
        "/q{?dns}",
        "/{?dns}",
        "/dns-query?v=1{&dns}",
        "{/dns}/query",
    ];

    let mask = input.svcb_param_mask;
    let allow_alias_inconsistent = input.svcb_priority == 0 && (mask & 0x0200) != 0;
    let include_no_default_alpn = (mask & 0x02) != 0;
    let include_alpn = (mask & 0x01) != 0 || (include_no_default_alpn && !allow_alias_inconsistent);
    let include_port = (mask & 0x04) != 0;
    let include_ipv4 = (mask & 0x08) != 0;
    let include_ech = (mask & 0x10) != 0;
    let include_ipv6 = (mask & 0x20) != 0;
    let include_dohpath = (mask & 0x40) != 0;
    let include_unknown = (mask & 0x80) != 0;
    let include_mandatory = (mask & 0x100) != 0;
    let partial_mandatory = (mask & 0x0400) != 0;
    let multi_entry_ech = (mask & 0x0800) != 0;

    let unknown_param_key = {
        let clamped = input.svcb_unknown_key.clamp(8, 65_534);
        SvcParamKey::from_u16(clamped).map_err(|err| format!("unknown key failed: {err}"))?
    };

    let mut svcb_params = Vec::new();
    let mut present_keys = Vec::new();
    if include_alpn {
        present_keys.push(SvcParamKey::ALPN);
    }
    if include_no_default_alpn {
        present_keys.push(SvcParamKey::NO_DEFAULT_ALPN);
    }
    if include_port {
        present_keys.push(SvcParamKey::PORT);
    }
    if include_ipv4 {
        present_keys.push(SvcParamKey::IPV4HINT);
    }
    if include_ech {
        present_keys.push(SvcParamKey::ECH);
    }
    if include_ipv6 {
        present_keys.push(SvcParamKey::IPV6HINT);
    }
    if include_dohpath {
        present_keys.push(SvcParamKey::DOHPATH);
    }
    if include_unknown {
        present_keys.push(unknown_param_key);
    }

    if include_mandatory {
        let mut mandatory_keys: Vec<SvcParamKey> = if partial_mandatory {
            present_keys.iter().step_by(2).copied().collect()
        } else {
            present_keys.clone()
        };
        if allow_alias_inconsistent && mandatory_keys.is_empty() {
            mandatory_keys.push(unknown_param_key);
        }
        if !mandatory_keys.is_empty() {
            svcb_params.push(SvcParam::Mandatory(mandatory_keys));
        }
    }
    if include_alpn {
        let mut alpns = vec![b"h3".to_vec(), b"f\\oo,bar".to_vec()];
        if !input.svcb_alpn_extra.is_empty() && input.svcb_alpn_extra.len() <= usize::from(u8::MAX)
        {
            alpns.push(input.svcb_alpn_extra.clone());
        }
        svcb_params.push(SvcParam::Alpn(alpns));
    }
    if include_no_default_alpn {
        svcb_params.push(SvcParam::NoDefaultAlpn);
    }
    if include_port {
        svcb_params.push(SvcParam::Port(input.svcb_port));
    }
    if include_ipv4 {
        svcb_params.push(SvcParam::Ipv4Hint(vec![input.ipv4, Ipv4Addr::LOCALHOST]));
    }
    if include_ech {
        let ech_bytes = if multi_entry_ech {
            let mut multi = Vec::with_capacity(SAMPLE_ECH.len() + 5);
            let total_list_len = (SAMPLE_ECH.len() - 2 + 5) as u16;
            multi.extend_from_slice(&total_list_len.to_be_bytes());
            multi.extend_from_slice(&SAMPLE_ECH[2..]);
            multi.extend_from_slice(&[0xfe, 0xff, 0x00, 0x01, 0x42]);
            multi
        } else {
            SAMPLE_ECH.to_vec()
        };
        svcb_params.push(SvcParam::Ech(ech_bytes));
    }
    if include_ipv6 {
        svcb_params.push(SvcParam::Ipv6Hint(vec![input.ipv6, Ipv6Addr::LOCALHOST]));
    }
    if include_dohpath {
        let tpl = DOH_TEMPLATES[usize::from(input.svcb_dohpath_variant) % DOH_TEMPLATES.len()];
        svcb_params.push(SvcParam::DohPath(tpl.to_owned()));
    }
    if include_unknown {
        svcb_params.push(SvcParam::Unknown {
            key: unknown_param_key,
            value: input.edns_opt_data.clone(),
        });
    }

    let svcb_target = if input.svcb_root_target {
        Name::root()
    } else {
        cname_target.clone()
    };
    let svcb_primary = SvcbRecord {
        priority: input.svcb_priority,
        target_name: svcb_target,
        params: svcb_params,
    };
    let svcb_secondary = SvcbRecord::alias(qname.clone());
    let (primary_rdata, secondary_rdata) = if input.svcb_use_https {
        (Rdata::Https(svcb_primary), Rdata::Svcb(svcb_secondary))
    } else {
        (Rdata::Svcb(svcb_primary), Rdata::Https(svcb_secondary))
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
        Record::new(qname.clone(), DnsClass::In, input.answer_ttl, primary_rdata)
            .with_cache_flush(flush),
        Record::new(
            qname.clone(),
            DnsClass::In,
            input.answer_ttl,
            secondary_rdata,
        )
        .with_cache_flush(flush),
    ];
    if input.multicast {
        answers.push(
            Record::new(
                qname.clone(),
                DnsClass::In,
                input.answer_ttl,
                Rdata::Nsec(NsecRecord {
                    next_domain_name: qname.clone(),
                    type_bit_maps: vec![(0, vec![0x40]), (1, vec![0x40])],
                }),
            )
            .with_cache_flush(flush),
        );
    }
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
    verify_equivalent(&response, &dec_plain)?;
    verify_equivalent(&response, &dec_comp)?;
    for rr in &dec_comp.answers {
        if let Some(svcb) = rr.rdata.as_svcb() {
            verify_svcb_invariants(svcb, &rr.name)?;
        }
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
    for rr in msg
        .answers
        .iter()
        .chain(&msg.authorities)
        .chain(&msg.additionals)
    {
        if let Some(svcb) = rr.rdata.as_svcb() {
            verify_svcb_invariants(svcb, &rr.name)?;
        }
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
                (Rdata::Nsec(na), Rdata::Nsec(nb))
                    if !na.next_domain_name.eq_exact_case(&nb.next_domain_name) =>
                {
                    return Err("NSEC next_domain_name lost case after round-trip".to_owned());
                }
                (Rdata::Svcb(sa), Rdata::Svcb(sb)) | (Rdata::Https(sa), Rdata::Https(sb))
                    if !sa.target_name.eq_exact_case(&sb.target_name) =>
                {
                    return Err("SVCB/HTTPS target_name lost case after round-trip".to_owned());
                }
                _ => {}
            }
        }
    }

    Ok(())
}

fn verify_svcb_invariants(rec: &SvcbRecord, owner: &Name) -> Result<(), String> {
    if rec.is_alias_mode() {
        let expected_target = (!rec.target_name.is_root()).then_some(&rec.target_name);
        if rec.effective_target(owner) != expected_target {
            return Err("AliasMode effective_target mismatch".to_owned());
        }
        if !rec.service_params().is_empty()
            || rec.mandatory().is_some()
            || rec.alpn().is_some()
            || rec.no_default_alpn()
            || rec.port().is_some()
            || rec.ipv4_hints().is_some()
            || rec.ech().is_some()
            || rec.ipv6_hints().is_some()
            || rec.dohpath().is_some()
            || rec.supports_mandatory_keys(&[SvcParamKey::ALPN, SvcParamKey::PORT], &[])
        {
            return Err("AliasMode failed to ignore SvcParams semantically".to_owned());
        }
    } else {
        let expected_target = if rec.target_name.is_root() {
            owner
        } else {
            &rec.target_name
        };
        if rec.effective_target(owner) != Some(expected_target) {
            return Err("ServiceMode effective_target mismatch".to_owned());
        }
        if rec.no_default_alpn() && rec.alpn().is_none() {
            return Err("ServiceMode decoded no-default-alpn without alpn".to_owned());
        }
        if let Some(mandatory_keys) = rec.mandatory() {
            for &key in mandatory_keys {
                if rec.param(key).is_none() {
                    return Err(format!("ServiceMode missing mandatory key {key}"));
                }
            }
        }
        let present_keys: Vec<SvcParamKey> =
            rec.service_params().iter().map(SvcParam::key).collect();
        if !rec.supports_mandatory_keys(
            &present_keys,
            &[SvcParamKey::PORT, SvcParamKey::NO_DEFAULT_ALPN],
        ) {
            return Err("ServiceMode supports_mandatory_keys rejected full key set".to_owned());
        }
    }
    Ok(())
}
