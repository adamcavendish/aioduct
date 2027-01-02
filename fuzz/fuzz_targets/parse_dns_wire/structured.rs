use std::cmp::Ordering;
use std::iter;
use std::net::{Ipv4Addr, Ipv6Addr};

use aioduct::__fuzz::dns_wire::{
    DNSKEY_PROTOCOL_DNSSEC, DnsClass, DnskeyRecord, DsRecord, EdnsOption, Message, NSEC3_HASH_SHA1,
    Name, Nsec3ParamRecord, Nsec3Record, NsecRecord, Opcode, OptRecord, QueryOptions, Question,
    Rdata, Record, RecordType, RrsigRecord, SoaRecord, SvcParam, SvcParamKey, SvcbRecord,
    TcpFrameDecode, WireMode, build_query, build_type_bit_maps, decode_message, decode_tcp_frame,
    effective_ttl, encode_message, encode_message_compressed, encode_query,
    encode_rrsig_signed_data, encode_tcp_frame, is_known_typed_rtype, negative_ttl,
    validate_response_matches_query,
};
use aioduct::dns::{DnsError, DnsResponseMismatchKind};

use crate::raw_and_rdata::{verify_equivalent, verify_svcb_invariants};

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
    pub dnskey_flags: u16,
    pub dnskey_algorithm: u8,
    pub dnskey_pubkey: Vec<u8>,
    pub rrsig_labels_offset: u8,
    pub rrsig_inception: u32,
    pub rrsig_expiration: u32,
    pub nsec3_flags: u8,
    pub nsec3_iterations: u16,
    pub nsec3_salt: Vec<u8>,
    pub nsec3_populated: bool,
    pub use_wildcard_owner: bool,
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

    let candidate = RecordType::from_u16(input.unknown_rtype);
    let unknown_rtype =
        if candidate == RecordType::Opt || is_known_typed_rtype(DnsClass::In, candidate) {
            RecordType::Unknown(65_280)
        } else {
            candidate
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
            mname: soa_mname.clone(),
            rname: soa_rname,
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: input.soa_minimum,
        }),
    )
    .with_cache_flush(flush);

    let dnskey = DnskeyRecord {
        flags: input.dnskey_flags,
        protocol: DNSKEY_PROTOCOL_DNSSEC,
        algorithm: input.dnskey_algorithm,
        public_key: input.dnskey_pubkey,
    };
    let ds = DsRecord {
        key_tag: dnskey.key_tag(),
        algorithm: dnskey.algorithm,
        digest_type: 2,
        digest: vec![0x11; 32],
    };
    let signed_owner = if input.use_wildcard_owner {
        Name::from_labels(iter::once(&b"*"[..]).chain(qname.labels().skip(1)))
            .unwrap_or_else(|_| qname.clone())
    } else {
        qname.clone()
    };
    let effective_owner_labels = signed_owner.dnssec_label_count() as u8;
    let rrsig_labels = effective_owner_labels.saturating_sub(input.rrsig_labels_offset);
    let rrsig_a = RrsigRecord {
        type_covered: RecordType::A,
        algorithm: dnskey.algorithm,
        labels: rrsig_labels,
        orig_ttl: 300,
        expiration: input.rrsig_expiration,
        inception: input.rrsig_inception,
        key_tag: dnskey.key_tag(),
        signer_name: soa_owner.clone(),
        signature: vec![0x55; 64],
    };
    let _ = rrsig_a.is_valid_at(u64::from(input.rrsig_inception));
    let _ = rrsig_a.remaining_validity_secs(u64::from(input.rrsig_inception));
    let salt: Vec<u8> = input.nsec3_salt.into_iter().take(255).collect();
    let nsec3_bitmaps = if input.nsec3_populated {
        build_type_bit_maps(&[RecordType::A, RecordType::Ns, RecordType::Rrsig])
    } else {
        Vec::new()
    };
    let nsec3_record = Nsec3Record {
        hash_algorithm: NSEC3_HASH_SHA1,
        flags: input.nsec3_flags,
        iterations: input.nsec3_iterations,
        salt: salt.clone(),
        next_hashed_owner_name: vec![0x22; 20],
        type_bit_maps: nsec3_bitmaps,
    };
    let nsec3_param = Nsec3ParamRecord {
        hash_algorithm: NSEC3_HASH_SHA1,
        flags: input.nsec3_flags,
        iterations: input.nsec3_iterations,
        salt,
    };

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
            soa_owner.clone(),
            DnsClass::In,
            input.answer_ttl,
            Rdata::Ns(soa_mname.clone()),
        )
        .with_cache_flush(flush),
        Record::new(
            qname.clone(),
            DnsClass::In,
            input.answer_ttl,
            Rdata::Ptr(cname_target.clone()),
        )
        .with_cache_flush(flush),
        Record::new(
            soa_owner.clone(),
            DnsClass::In,
            input.answer_ttl,
            Rdata::Dname(cname_target.clone()),
        )
        .with_cache_flush(flush),
        Record::new(
            soa_owner.clone(),
            DnsClass::In,
            input.answer_ttl,
            Rdata::Dnskey(dnskey),
        )
        .with_cache_flush(flush),
        Record::new(
            soa_owner.clone(),
            DnsClass::In,
            input.answer_ttl,
            Rdata::Ds(ds),
        )
        .with_cache_flush(flush),
        Record::new(
            qname.clone(),
            DnsClass::In,
            input.answer_ttl,
            Rdata::Rrsig(rrsig_a.clone()),
        )
        .with_cache_flush(flush),
        Record::new(
            qname.clone(),
            DnsClass::In,
            input.answer_ttl,
            Rdata::Nsec(NsecRecord {
                next_domain_name: cname_target.clone(),
                type_bit_maps: vec![(0, vec![0x40]), (1, vec![0x40])],
            }),
        )
        .with_cache_flush(flush),
        Record::new(
            qname.clone(),
            DnsClass::In,
            input.answer_ttl,
            Rdata::Nsec3(nsec3_record),
        )
        .with_cache_flush(flush),
        Record::new(
            soa_owner.clone(),
            DnsClass::In,
            input.answer_ttl,
            Rdata::Nsec3Param(nsec3_param),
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

    // Verify canonical ordering antisymmetry, Eq consistency, and transitivity
    // across generated names.
    let names = [&qname, &cname_target, &soa_owner, &signed_owner];
    for &a in &names {
        for &b in &names {
            let ab = a.cmp_canonical(b);
            let ba = b.cmp_canonical(a);
            if ab != ba.reverse() {
                return Err("Name::cmp_canonical violated antisymmetry".to_owned());
            }
            if (ab == Ordering::Equal) != (a == b) {
                return Err("Name::cmp_canonical disagreed with Eq".to_owned());
            }
            for &c in &names {
                let bc = b.cmp_canonical(c);
                let ac = a.cmp_canonical(c);
                if ab != Ordering::Greater && bc != Ordering::Greater && ac == Ordering::Greater {
                    return Err("Name::cmp_canonical violated transitivity".to_owned());
                }
            }
        }
    }

    // Verify RRSIG signed-data ordering, wildcard synthesis, and duplicate
    // removal invariance.
    let rr_a1 = Record::new(signed_owner.clone(), DnsClass::In, 10, Rdata::A(input.ipv4));
    let rr_a2 = Record::new(
        signed_owner.clone(),
        DnsClass::In,
        20,
        Rdata::A(Ipv4Addr::new(
            input.ipv4.octets()[0].wrapping_add(1),
            input.ipv4.octets()[1],
            input.ipv4.octets()[2],
            input.ipv4.octets()[3],
        )),
    );
    let tbs_fwd =
        encode_rrsig_signed_data(&signed_owner, DnsClass::In, &rrsig_a, &[&rr_a1, &rr_a2])
            .map_err(|err| format!("encode_rrsig_signed_data fwd failed: {err}"))?;
    let tbs_rev_dup = encode_rrsig_signed_data(
        &signed_owner,
        DnsClass::In,
        &rrsig_a,
        &[&rr_a2, &rr_a1, &rr_a1],
    )
    .map_err(|err| format!("encode_rrsig_signed_data rev+dup failed: {err}"))?;
    if tbs_fwd != tbs_rev_dup {
        return Err("encode_rrsig_signed_data was not order/dedup invariant".to_owned());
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
