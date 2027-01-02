use std::cmp::Ordering;
use std::net::Ipv4Addr;

use aioduct::__fuzz::dns_wire::{
    DnsClass, HEADER_LEN, MAX_NAME_WIRE_LEN, Message, Name, Rdata, Record, RecordType, SvcParam,
    SvcParamKey, SvcbRecord, TCP_LENGTH_PREFIX_LEN, TcpFrameDecode, WireMode, decode_dnskey_rdata,
    decode_ds_rdata, decode_header, decode_message, decode_message_resilient,
    decode_nsec_rdata_unicast, decode_nsec3_rdata, decode_nsec3param_rdata, decode_rrsig_rdata,
    decode_svcb_rdata, decode_tcp_frame, encode_canonical_rdata, encode_dnskey_rdata,
    encode_ds_rdata, encode_message, encode_message_compressed, encode_nsec_rdata_uncompressed,
    encode_nsec3_rdata, encode_nsec3param_rdata, encode_rrsig_rdata, encode_rrsig_signed_data,
    encode_svcb_rdata, encode_tcp_frame, is_known_typed_rtype, is_untyped_rfc4034_canonical_rtype,
    validate_response_matches_query,
};
use aioduct::dns::{DnsError, DnsWireKind};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FuzzDecodeMode {
    Strict,
    Resilient,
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
            verify_decoded_message(&msg, mode, FuzzDecodeMode::Strict)?;
        }
        if let Ok(msg) = decode_message_resilient(data, mode) {
            verify_decoded_message(&msg, mode, FuzzDecodeMode::Resilient)?;
        }
    }
    Ok(())
}

fn verify_rdata_roundtrip<T: PartialEq>(
    label: &str,
    raw: &[u8],
    decoded: &T,
    encode: impl FnOnce(&T, &mut Vec<u8>) -> Result<(), DnsError>,
    decode: impl FnOnce(&[u8]) -> Result<T, DnsError>,
) -> Result<T, String> {
    let mut reencoded = Vec::new();
    encode(decoded, &mut reencoded)
        .map_err(|err| format!("re-encoding decoded {label} failed: {err}"))?;
    if reencoded != raw {
        return Err(format!(
            "{label} RDATA re-encoding differed from wire bytes"
        ));
    }
    let redecoded =
        decode(&reencoded).map_err(|err| format!("re-decoding {label} failed: {err}"))?;
    if &redecoded != decoded {
        return Err(format!("{label} decode/encode/decode mismatch"));
    }
    Ok(redecoded)
}

/// Directly exercise DNSSEC RDATA decoding (`DNSKEY`, `DS`, `RRSIG`, unicast
/// `NSEC`, `NSEC3`, `NSEC3PARAM`), canonical re-encoding, key tag, serial
/// validity, and signing-input construction against arbitrary fuzz bytes.
pub fn check_dnssec_rdata(data: &[u8]) -> Result<(), String> {
    let owner = Name::from_ascii("Owner.Example.Test.")
        .map_err(|err| format!("static owner name failed: {err}"))?;

    if let Ok(dnskey) = decode_dnskey_rdata(data) {
        let redecoded = verify_rdata_roundtrip(
            "DNSKEY",
            data,
            &dnskey,
            encode_dnskey_rdata,
            decode_dnskey_rdata,
        )?;
        let tag = dnskey.key_tag();
        if tag != redecoded.key_tag() {
            return Err("DNSKEY key_tag was not deterministic".to_owned());
        }
        let _ = (
            dnskey.is_zone_key(),
            dnskey.is_sep(),
            dnskey.is_revoked(),
            dnskey.is_valid_zone_signing_key(),
        );
        let ds_input = dnskey.ds_digest_input(&owner);
        if ds_input.len() != owner.as_wire().len() + data.len() {
            return Err("DNSKEY ds_digest_input length mismatch".to_owned());
        }
        let mut canon = Vec::new();
        encode_canonical_rdata(DnsClass::In, &Rdata::Dnskey(dnskey), &mut canon)
            .map_err(|err| format!("DNSKEY canonical encode failed: {err}"))?;
        if canon != data {
            return Err("DNSKEY canonical encoding differed from wire bytes".to_owned());
        }
    }

    if let Ok(ds) = decode_ds_rdata(data) {
        let _ = verify_rdata_roundtrip("DS", data, &ds, encode_ds_rdata, decode_ds_rdata)?;
    }

    if let Ok(rrsig) = decode_rrsig_rdata(data, 0, data.len()) {
        let redecoded = verify_rdata_roundtrip("RRSIG", data, &rrsig, encode_rrsig_rdata, |buf| {
            decode_rrsig_rdata(buf, 0, buf.len())
        })?;
        if !redecoded.signer_name.eq_exact_case(&rrsig.signer_name) {
            return Err("RRSIG signer_name lost case on round-trip".to_owned());
        }
        for sample_now in [
            u64::from(rrsig.inception),
            u64::from(rrsig.expiration),
            u64::from(rrsig.inception.wrapping_sub(1)),
            u64::from(rrsig.expiration.wrapping_add(1)),
        ] {
            if rrsig.is_valid_at(sample_now) != rrsig.remaining_validity_secs(sample_now).is_some()
            {
                return Err("RRSIG is_valid_at disagreed with remaining_validity_secs".to_owned());
            }
        }
        let mut canon = Vec::new();
        encode_canonical_rdata(DnsClass::In, &Rdata::Rrsig(rrsig.clone()), &mut canon)
            .map_err(|err| format!("RRSIG canonical encode failed: {err}"))?;
        if canon.len() != data.len() {
            return Err("RRSIG canonical encoding changed byte length".to_owned());
        }
        if rrsig.type_covered == RecordType::A {
            let rr = Record::new(
                owner.clone(),
                DnsClass::In,
                60,
                Rdata::A(Ipv4Addr::new(192, 0, 2, 1)),
            );
            let res = encode_rrsig_signed_data(&owner, DnsClass::In, &rrsig, &[&rr]);
            if usize::from(rrsig.labels) <= owner.dnssec_label_count() {
                if res.is_err() {
                    return Err(format!(
                        "encode_rrsig_signed_data failed on valid A RRset: {res:?}"
                    ));
                }
            } else if !matches!(
                res,
                Err(DnsError::Wire(DnsWireKind::RrsigLabelsExceedOwner { .. }))
            ) {
                return Err(format!(
                    "encode_rrsig_signed_data expected RrsigLabelsExceedOwner, got {res:?}"
                ));
            }
        }
    }

    if let Ok(nsec) = decode_nsec_rdata_unicast(data, 0, data.len()) {
        let redecoded =
            verify_rdata_roundtrip("NSEC", data, &nsec, encode_nsec_rdata_uncompressed, |buf| {
                decode_nsec_rdata_unicast(buf, 0, buf.len())
            })?;
        if !redecoded
            .next_domain_name
            .eq_exact_case(&nsec.next_domain_name)
        {
            return Err("NSEC next_domain_name lost case on round-trip".to_owned());
        }
        let mut canon = Vec::new();
        encode_canonical_rdata(DnsClass::In, &Rdata::Nsec(nsec), &mut canon)
            .map_err(|err| format!("NSEC canonical encode failed: {err}"))?;
        if canon != data {
            return Err("NSEC canonical encoding must preserve Next Domain Name case".to_owned());
        }
    }

    if let Ok(nsec3) = decode_nsec3_rdata(data) {
        let _ = verify_rdata_roundtrip(
            "NSEC3",
            data,
            &nsec3,
            encode_nsec3_rdata,
            decode_nsec3_rdata,
        )?;
        let _ = nsec3.is_opt_out();
        let _ = nsec3.has_unknown_flags();
        let _ = nsec3.contains_type(RecordType::A);
        let _ = nsec3.has_any_non_pseudo_type();
    }

    if let Ok(param) = decode_nsec3param_rdata(data) {
        let _ = verify_rdata_roundtrip(
            "NSEC3PARAM",
            data,
            &param,
            encode_nsec3param_rdata,
            decode_nsec3param_rdata,
        )?;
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
    if name.cmp_canonical(&name) != Ordering::Equal
        || name.cmp_canonical(&name.to_lowercase()) != Ordering::Equal
    {
        return Err("name canonical ordering reflexivity invariant violated".to_owned());
    }
    let effective_labels = name.dnssec_label_count();
    if effective_labels <= usize::from(u8::MAX) {
        for k in 0..=effective_labels {
            let Some(reconstructed) = name.canonical_owner_for_rrsig_labels(k as u8) else {
                return Err(format!(
                    "canonical_owner_for_rrsig_labels({k}) failed for `{}` (effective_labels={effective_labels})",
                    name.to_fqdn()
                ));
            };
            if k == effective_labels {
                if reconstructed.as_wire() != name.to_lowercase().as_wire() {
                    return Err("canonical_owner_for_rrsig_labels exact match mismatch".to_owned());
                }
            } else if reconstructed.labels().next() != Some(b"*".as_slice())
                || reconstructed.dnssec_label_count() != k
            {
                return Err(format!(
                    "canonical_owner_for_rrsig_labels({k}) produced invalid wildcard `{}`",
                    reconstructed.to_fqdn()
                ));
            }
        }
        if effective_labels < usize::from(u8::MAX)
            && name
                .canonical_owner_for_rrsig_labels((effective_labels + 1) as u8)
                .is_some()
        {
            return Err(
                "canonical_owner_for_rrsig_labels accepted labels > owner labels".to_owned(),
            );
        }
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

fn verify_decoded_message(
    msg: &Message,
    mode: WireMode,
    decode_mode: FuzzDecodeMode,
) -> Result<(), String> {
    let _ = msg.rcode();
    for q in &msg.questions {
        let _ = q.qname.to_fqdn();
        let _ = msg.negative_ttl(&q.qname);
    }
    let mut skip_roundtrip = false;
    for rr in msg
        .answers
        .iter()
        .chain(&msg.authorities)
        .chain(&msg.additionals)
    {
        if let Some(svcb) = rr.rdata.as_svcb() {
            verify_svcb_invariants(svcb, &rr.name)?;
        }
        match &rr.rdata {
            Rdata::MalformedSvcb { .. } => {
                skip_roundtrip = true;
            }
            Rdata::Unknown {
                rtype: RecordType::Nsec,
                ..
            } if mode == WireMode::Multicast => {
                // RFC 6762 §6.1 malformed Multicast NSEC fallback preserves raw
                // wire bytes that may contain offset-dependent invalid pointers;
                // expanding earlier names on re-encode can shift offsets and turn
                // an invalid pointer into a valid backward pointer.
                skip_roundtrip = true;
            }
            Rdata::Dnskey(key) => {
                let _ = (
                    key.key_tag(),
                    key.is_zone_key(),
                    key.is_sep(),
                    key.is_revoked(),
                    key.is_valid_zone_signing_key(),
                );
                let _ = key.ds_digest_input(&rr.name);
            }
            Rdata::Rrsig(sig) => {
                let _ = sig.is_valid_at(u64::from(sig.inception));
            }
            Rdata::Nsec(nsec) => {
                let _ = nsec.contains_type(RecordType::A);
                let _ = nsec.has_any_non_pseudo_type();
            }
            Rdata::Nsec3(nsec3) => {
                let _ = nsec3.contains_type(RecordType::A);
                let _ = nsec3.has_any_non_pseudo_type();
            }
            _ => {}
        }

        let mut canon = Vec::new();
        let canon_res = encode_canonical_rdata(rr.class, &rr.rdata, &mut canon);
        match &rr.rdata {
            Rdata::MalformedSvcb { data, .. } => {
                if data.len() <= usize::from(u16::MAX) {
                    if canon_res.is_err() || canon != *data {
                        return Err(format!(
                            "encode_canonical_rdata must emit exact wire bytes for MalformedSvcb: {canon_res:?}"
                        ));
                    }
                } else if canon_res.is_ok() {
                    return Err(
                        "encode_canonical_rdata accepted oversized MalformedSvcb".to_owned()
                    );
                }
            }
            Rdata::Unknown { rtype, .. } if is_known_typed_rtype(rr.class, *rtype) => {
                if !matches!(
                    canon_res,
                    Err(DnsError::Wire(DnsWireKind::OpaqueKnownRdata { .. }))
                ) {
                    return Err(format!(
                        "encode_canonical_rdata must reject opaque known RR {rtype:?}: {canon_res:?}"
                    ));
                }
            }
            Rdata::Unknown { rtype, .. } if is_untyped_rfc4034_canonical_rtype(*rtype) => {
                if !matches!(
                    canon_res,
                    Err(DnsError::Wire(
                        DnsWireKind::UnsupportedCanonicalRdata { .. }
                    ))
                ) {
                    return Err(format!(
                        "encode_canonical_rdata must fail closed on untyped RFC 4034 legacy RR {rtype:?}: {canon_res:?}"
                    ));
                }
            }
            _ => {
                canon_res.map_err(|err| {
                    format!("canonical RDATA encoding failed on decoded RR: {err}")
                })?;
            }
        }
    }
    let _ = validate_response_matches_query(msg, msg);

    if skip_roundtrip {
        return Ok(());
    }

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
                    "re-encoding decoded message (compress={compress}, mode={mode:?}, decode_mode={decode_mode:?}) failed: {err}"
                ));
            }
            Ok(wire) => {
                let redecoded = match decode_mode {
                    FuzzDecodeMode::Strict => decode_message(&wire, mode),
                    FuzzDecodeMode::Resilient => decode_message_resilient(&wire, mode),
                }
                .map_err(|err| {
                    format!(
                        "re-decoding re-encoded message (compress={compress}, mode={mode:?}, decode_mode={decode_mode:?}) failed: {err}"
                    )
                })?;
                verify_equivalent(msg, &redecoded)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn verify_equivalent(orig: &Message, roundtrip: &Message) -> Result<(), String> {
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
                (Rdata::Ns(na), Rdata::Ns(nb)) if !na.eq_exact_case(nb) => {
                    return Err("NS target lost case after round-trip".to_owned());
                }
                (Rdata::Cname(na), Rdata::Cname(nb)) if !na.eq_exact_case(nb) => {
                    return Err("CNAME target lost case after round-trip".to_owned());
                }
                (Rdata::Ptr(na), Rdata::Ptr(nb)) if !na.eq_exact_case(nb) => {
                    return Err("PTR target lost case after round-trip".to_owned());
                }
                (Rdata::Dname(na), Rdata::Dname(nb)) if !na.eq_exact_case(nb) => {
                    return Err("DNAME target lost case after round-trip".to_owned());
                }
                (Rdata::Soa(sa), Rdata::Soa(sb))
                    if !sa.mname.eq_exact_case(&sb.mname) || !sa.rname.eq_exact_case(&sb.rname) =>
                {
                    return Err("SOA name lost case after round-trip".to_owned());
                }
                (Rdata::Rrsig(ra), Rdata::Rrsig(rb))
                    if !ra.signer_name.eq_exact_case(&rb.signer_name) =>
                {
                    return Err("RRSIG signer_name lost case after round-trip".to_owned());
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

pub(crate) fn verify_svcb_invariants(rec: &SvcbRecord, owner: &Name) -> Result<(), String> {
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
