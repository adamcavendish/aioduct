use std::net::Ipv4Addr;
use std::slice;

use aioduct::__fuzz::dns_machine::time::UnixTime;
use aioduct::__fuzz::dns_machine::wire::{
    DNSKEY_FLAG_REVOKE, DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE, DNSKEY_PROTOCOL_DNSSEC, DnsClass,
    DnskeyRecord, DsRecord, Message, NSEC3_FLAG_OPT_OUT, NSEC3_HASH_SHA1, Name, Nsec3Record,
    NsecRecord, Rcode, Rdata, Record, RecordType, RrsigRecord, WireMode, decode_message,
    decode_message_resilient,
};
use aioduct::__fuzz::dnssec::{
    BogusReason, CanonicalName, DNSSEC_ALG_ECDSAP256SHA256, DNSSEC_ALG_ED25519,
    DNSSEC_ALG_RSASHA256, DS_DIGEST_SHA1, DS_DIGEST_SHA256, DS_DIGEST_SHA384, DnskeyAuthOutcome,
    DnssecAction, DnssecValidatorMachine, DsSelection, MockDnssecCrypto, Nsec3DelegationOutcome,
    Nsec3HashBudget, Nsec3ProofOutcome, Nsec3VerifyCtx, NsecDelegationOutcome, NsecProofOutcome,
    RSA_MAX_MODULUS_BITS, RSA_MIN_MODULUS_BITS, RrsetTarget, RrsigBudget, RrsigVerifyOutcome,
    SecurityStatus, TrustAnchor, TrustAnchorStore, ValidationLimits, VerifiedNsec, VerifiedNsec3,
    VerifyCtx, WildcardPolicy, ZoneTrustSnapshot, check_rrsig_time_window, compute_ds_digest,
    ct_eq, decode_base32hex, decode_base32hex_sha1, encode_base32hex,
    find_nsec_wildcard_proof_entry, is_supported_signing_algorithm, next_closer_name, nsec_covers,
    nsec3_hash, parse_rsa_dnskey_components, select_preferred_ds_records,
    verify_dnskey_rrset_against_ds, verify_dnskey_rrset_against_trust_anchors,
    verify_nsec_insecure_delegation, verify_nsec_nodata, verify_nsec_nxdomain,
    verify_nsec3_insecure_delegation, verify_nsec3_nodata, verify_nsec3_nxdomain,
    verify_nsec3_wildcard_expansion, verify_rrset_signatures,
};

use crate::common::*;

pub(crate) fn check_dnssec_helpers(data: &[u8]) -> Result<(), String> {
    // 1. Base32hex roundtrip invariant on arbitrary raw bytes.
    let capped = &data[..data.len().min(64)];
    let encoded = encode_base32hex(capped);
    if !capped.is_empty() {
        let decoded = decode_base32hex(encoded.as_bytes());
        if decoded.as_deref() != Some(capped) {
            return Err("base32hex uppercase roundtrip mismatch".to_owned());
        }
        let lower_decoded = decode_base32hex(encoded.to_ascii_lowercase().as_bytes());
        if lower_decoded.as_deref() != Some(capped) {
            return Err("base32hex lowercase roundtrip mismatch".to_owned());
        }
    }
    let _ = decode_base32hex(capped);
    let _ = decode_base32hex_sha1(capped);
    if let Some(sha1_bytes) = capped.first_chunk::<20>() {
        let sha1_encoded = encode_base32hex(sha1_bytes);
        if decode_base32hex_sha1(sha1_encoded.as_bytes()).as_ref() != Some(sha1_bytes) {
            return Err("base32hex SHA-1 roundtrip mismatch".to_owned());
        }
    }

    // 2. Constant-time byte comparison reflexivity and symmetry.
    if !ct_eq(capped, capped) {
        return Err("ct_eq failed reflexivity".to_owned());
    }
    let mid = capped.len() / 2;
    let (lhs, rhs) = capped.split_at(mid);
    if ct_eq(lhs, rhs) != (lhs == rhs) || ct_eq(lhs, rhs) != ct_eq(rhs, lhs) {
        return Err("ct_eq disagreed with slice equality".to_owned());
    }

    // 3. RSA DNSKEY component parser invariant.
    if let Some((n, e)) = parse_rsa_dnskey_components(data) {
        if n.is_empty() || n[0] == 0 {
            return Err("RSA modulus has empty or leading-zero slice".to_owned());
        }
        if e.is_empty() || e[0] == 0 {
            return Err("RSA exponent has empty or leading-zero slice".to_owned());
        }
        let mod_bits = (n.len() - 1) * 8 + (8 - n[0].leading_zeros() as usize);
        if !(RSA_MIN_MODULUS_BITS..=RSA_MAX_MODULUS_BITS).contains(&mod_bits) {
            return Err(format!("RSA modulus bit length out of range: {mod_bits}"));
        }
    }

    // 4. DS selection never selects unsupported algorithms or mixes SHA-1 with SHA-2.
    let mut ds_storage = Vec::new();
    for chunk in data.chunks(6).take(16) {
        if chunk.len() >= 5 {
            ds_storage.push(DsRecord {
                key_tag: u16::from_be_bytes([chunk[0], chunk[1]]),
                algorithm: chunk[2],
                digest_type: chunk[3],
                digest: chunk[4..].to_vec(),
            });
        }
    }
    if let DsSelection::Selected(selected) = select_preferred_ds_records(&ds_storage) {
        if selected.is_empty() {
            return Err("select_preferred_ds_records returned Selected([])".to_owned());
        }
        let has_sha2 = selected.iter().any(|ds| ds.digest_alg.is_sha2());
        if has_sha2
            && selected
                .iter()
                .any(|ds| ds.record.digest_type == DS_DIGEST_SHA1)
        {
            return Err("SHA-1 DS retained alongside SHA-2 DS".to_owned());
        }
        if selected
            .iter()
            .any(|ds| !is_supported_signing_algorithm(ds.record.algorithm))
        {
            return Err("select_preferred_ds_records retained unsupported algorithm".to_owned());
        }
    }

    // 5. TrustAnchorStore lookup, DS digest computation, and CanonicalName ordering.
    let mut cur = Cursor::new(data);
    let crypto = MockDnssecCrypto::strict();
    let mut store = if cur.bool() {
        TrustAnchorStore::iana_root()
    } else {
        TrustAnchorStore::empty()
    };
    let anchor_zone = pick_name(cur.u8());
    let alg = pick_signing_alg(cur.u8());
    let digest_type = pick_digest_type(cur.u8());
    let key = make_dnskey(cur.u16(), alg, cur.u8());
    if let Some(digest) = compute_ds_digest(&crypto, &anchor_zone, &key, digest_type) {
        let expected_len = match digest_type {
            DS_DIGEST_SHA1 => 20,
            DS_DIGEST_SHA256 => 32,
            DS_DIGEST_SHA384 => 48,
            _ => return Err("compute_ds_digest returned digest for unknown type".to_owned()),
        };
        if digest.len() != expected_len {
            return Err("compute_ds_digest length mismatch".to_owned());
        }
        let ds = DsRecord {
            key_tag: key.key_tag(),
            algorithm: alg,
            digest_type,
            digest,
        };
        store.insert(TrustAnchor::from_ds(anchor_zone.clone(), ds));
        if store.anchors_at(&anchor_zone, DnsClass::In).is_none() {
            return Err("inserted DS anchor missing from anchors_at".to_owned());
        }
    } else {
        store.insert(TrustAnchor::from_dnskey(anchor_zone.clone(), key));
    }
    let query_name = pick_name(cur.u8());
    if let Some((found_zone, anchors)) = store.closest_enclosing(&query_name, DnsClass::In)
        && (anchors.is_empty() || !query_name.is_subdomain_of(found_zone))
    {
        return Err("closest_enclosing returned invalid ancestor zone".to_owned());
    }
    let c1 = CanonicalName::new(&anchor_zone);
    let c2 = CanonicalName::new(&query_name);
    if c1.cmp(&c2) != c2.cmp(&c1).reverse() {
        return Err("CanonicalName ordering violated antisymmetry".to_owned());
    }

    // 6. RRSIG time window checks including pre-epoch and RFC 1982 wraparound.
    let inception = cur.u32();
    let expiration = cur.u32();
    let now_secs = if cur.bool() {
        -1i64
    } else {
        i64::from(cur.u32())
    };
    let rrsig = RrsigRecord {
        type_covered: RecordType::A,
        algorithm: DNSSEC_ALG_ED25519,
        labels: 2,
        orig_ttl: 300,
        expiration,
        inception,
        key_tag: 0,
        signer_name: Name::root(),
        signature: Vec::new(),
    };
    let time_res = check_rrsig_time_window(&rrsig, UnixTime::from_secs(now_secs));
    if now_secs < 0 && time_res != Err(BogusReason::ClockBeforeUnixEpoch) {
        return Err("pre-epoch check_rrsig_time_window did not return ClockBeforeUnixEpoch".into());
    }
    if inception == expiration.wrapping_add(0x8000_0000) && now_secs >= 0 && time_res.is_ok() {
        return Err("ambiguous RFC 1982 half-ring window accepted".to_owned());
    }
    Ok(())
}

/// Fuzz the full [`DnssecValidatorMachine`] with raw wire packets split into
/// an initial response plus up to 8 scripted sub-query replies.
pub(crate) fn check_dnssec_validator_wire(data: &[u8]) -> Result<(), String> {
    if data.len() < 12 {
        return Ok(());
    }

    let mode = data[0];
    let accept_all_supported = (mode & 0x01) != 0;
    let now_raw = i64::from(u32::from_be_bytes([data[1], data[2], data[3], data[4]]));
    let now = if (mode & 0x02) != 0 {
        UnixTime::from_secs(-1)
    } else {
        UnixTime::from_secs(now_raw)
    };
    let max_nsec3_iters = u16::from(data[5] % 16);
    let resilient_decode = (mode & 0x08) != 0;
    let qtype = match data[6] % 9 {
        0 => RecordType::A,
        1 => RecordType::Aaaa,
        2 => RecordType::Cname,
        3 => RecordType::Dname,
        4 => RecordType::Ds,
        5 => RecordType::Dnskey,
        6 => RecordType::Nsec,
        7 => RecordType::Any,
        _ => RecordType::Rrsig,
    };

    let decode_pkt = |bytes: &[u8]| {
        if resilient_decode {
            decode_message_resilient(bytes, WireMode::Unicast)
        } else {
            decode_message(bytes, WireMode::Unicast)
        }
    };

    // Split remaining bytes into length-prefixed DNS wire packets.
    let mut cursor = 7usize;
    let mut packets: Vec<Message> = Vec::new();
    while cursor + 2 <= data.len() && packets.len() < 9 {
        let len = usize::from(u16::from_be_bytes([data[cursor], data[cursor + 1]]));
        cursor += 2;
        let end = cursor.saturating_add(len).min(data.len());
        if let Ok(msg) = decode_pkt(&data[cursor..end]) {
            packets.push(msg);
        }
        cursor = end;
    }
    if packets.is_empty() {
        // Fall back to decoding the entire tail as a single packet.
        if let Ok(msg) = decode_pkt(&data[7..]) {
            packets.push(msg);
        } else {
            return Ok(());
        }
    }

    let initial = packets.remove(0);
    let qname = initial
        .questions
        .first()
        .map(|q| q.qname.clone())
        .unwrap_or_else(|| Name::from_ascii("www.example.com.").unwrap_or_else(|_| Name::root()));

    let crypto = if accept_all_supported {
        MockDnssecCrypto::permissive()
    } else {
        MockDnssecCrypto::strict()
    };

    // Build a trust anchor store anchored at root `"."` using a deterministic
    // key plus any root DNSKEY found in the fuzzed packets so the fuzzer can
    // penetrate deep into chain validation and NSEC/NSEC3 proof checks.
    let mut anchors = TrustAnchorStore::empty();
    let root = Name::root();
    let fallback_key = DnskeyRecord {
        flags: DNSKEY_FLAG_ZONE,
        protocol: DNSKEY_PROTOCOL_DNSSEC,
        algorithm: match mode % 3 {
            0 => DNSSEC_ALG_ED25519,
            1 => DNSSEC_ALG_ECDSAP256SHA256,
            _ => DNSSEC_ALG_RSASHA256,
        },
        public_key: vec![0x42; 32],
    };
    if let Some(digest) = compute_ds_digest(&crypto, &root, &fallback_key, DS_DIGEST_SHA256) {
        anchors.insert(TrustAnchor::from_ds(
            root.clone(),
            DsRecord {
                key_tag: fallback_key.key_tag(),
                algorithm: fallback_key.algorithm,
                digest_type: DS_DIGEST_SHA256,
                digest,
            },
        ));
    }
    if (mode & 0x04) != 0 {
        for pkt in &packets {
            for rr in &pkt.answers {
                if rr.name.is_root()
                    && let Rdata::Dnskey(key) = &rr.rdata
                    && key.is_valid_zone_signing_key()
                {
                    anchors.insert(TrustAnchor::from_dnskey(root.clone(), key.clone()));
                }
            }
        }
    }

    let mut limits = ValidationLimits::default();
    limits.nsec3.max_iterations = max_nsec3_iters;
    limits.nsec3.max_hash_ops = 128;
    limits.max_subqueries = 12;

    let initial_tc = initial.header.tc;
    let initial_rcode = initial.rcode();
    let mut machine = DnssecValidatorMachine::start(
        qname,
        qtype,
        DnsClass::In,
        initial,
        anchors,
        &ZoneTrustSnapshot::empty(),
        limits,
    );

    let mut packet_idx = 0usize;
    let mut finished = None;
    for _ in 0..32 {
        match machine.step(now, &crypto) {
            DnssecAction::Finished(report) => {
                finished = Some(report);
                break;
            }
            DnssecAction::Query { name, rtype } => {
                if let Some(reply) = packets.get(packet_idx) {
                    packet_idx += 1;
                    machine.on_response(&name, rtype, reply, now, &crypto);
                } else {
                    machine.on_subquery_failed();
                }
            }
        }
    }

    let Some(report) = finished else {
        return Err("DnssecValidatorMachine failed to terminate within 32 steps".to_owned());
    };
    if now < UnixTime::UNIX_EPOCH {
        if report.status != SecurityStatus::Bogus(BogusReason::ClockBeforeUnixEpoch) {
            return Err(format!(
                "expected ClockBeforeUnixEpoch for pre-epoch clock, got {:?}",
                report.status
            ));
        }
    } else if initial_tc {
        if report.status != SecurityStatus::Bogus(BogusReason::TruncatedMessage) {
            return Err(format!(
                "expected TruncatedMessage for TC=1, got {:?}",
                report.status
            ));
        }
    } else if !matches!(
        initial_rcode,
        Rcode::NoError | Rcode::NxDomain | Rcode::YxDomain
    ) {
        if report.status
            != SecurityStatus::Bogus(BogusReason::UnexpectedRcode(initial_rcode.raw_u16()))
        {
            return Err(format!(
                "expected UnexpectedRcode({}), got {:?}",
                initial_rcode.raw_u16(),
                report.status
            ));
        }
    } else if qtype == RecordType::Rrsig
        && report.status
            != SecurityStatus::Bogus(BogusReason::UnsignableQueryType(RecordType::Rrsig.to_u16()))
    {
        return Err(format!(
            "expected UnsignableQueryType(RRSIG), got {:?}",
            report.status
        ));
    }
    Ok(())
}

/// Fuzz NSEC interval, ENT, wildcard, ancestor-delegation, and insecure
/// delegation proof routines directly (RFC 4035 §5.4, RFC 6840 §§4.1–4.4).
pub(crate) fn check_dnssec_nsec_direct(data: &[u8]) -> Result<(), String> {
    let mut cur = Cursor::new(data);
    let zone = pick_name(cur.u8());
    let qname = pick_name(cur.u8());
    let wildcard_src = pick_name(cur.u8());
    let qtype = pick_rtype(cur.u8());
    let count = usize::from(cur.u8() % 6) + 1;

    let mut owned: Vec<(Name, NsecRecord, u32)> = Vec::with_capacity(count);
    for _ in 0..count {
        let owner = pick_name(cur.u8());
        let next = pick_name(cur.u8());
        let types = pick_bitmap(cur.u16());
        let _ = nsec_covers(&zone, &owner, &next, &qname);
        owned.push((owner, NsecRecord::from_types(next, &types), 300));
    }
    let verified: Vec<VerifiedNsec<'_>> = owned
        .iter()
        .map(|(owner, record, ttl)| VerifiedNsec {
            owner,
            record,
            ttl: *ttl,
        })
        .collect();

    if let Some(nc) = next_closer_name(&qname, &zone) {
        if !nc.is_subdomain_of(&zone) || nc.label_count() != zone.label_count() + 1 {
            return Err("next_closer_name returned invalid child label depth".to_owned());
        }
    } else if qname.is_strict_subdomain_of(&zone) {
        return Err("next_closer_name returned None for strict subdomain".to_owned());
    }

    let nx = verify_nsec_nxdomain(&zone, &qname, &verified);
    if !qname.is_subdomain_of(&zone) && nx == NsecProofOutcome::Proven {
        return Err("verify_nsec_nxdomain proved out-of-zone qname".to_owned());
    }
    if nx == NsecProofOutcome::Proven && verified.iter().any(|entry| *entry.owner == qname) {
        return Err("verify_nsec_nxdomain proved name matching existing NSEC owner".to_owned());
    }

    let nodata = verify_nsec_nodata(&zone, &qname, qtype, &verified);
    if !qname.is_subdomain_of(&zone) && nodata == NsecProofOutcome::Proven {
        return Err("verify_nsec_nodata proved out-of-zone qname".to_owned());
    }
    if nodata == NsecProofOutcome::Proven
        && matches!(
            qtype,
            RecordType::Any | RecordType::Nsec | RecordType::Rrsig
        )
        && verified.iter().any(|entry| *entry.owner == qname)
    {
        return Err("verify_nsec_nodata proved ANY/NSEC/RRSIG at direct owner".to_owned());
    }

    if let Some(entry) = find_nsec_wildcard_proof_entry(&zone, &qname, &wildcard_src, &verified)
        && let Some(encloser) = wildcard_src.parent()
        && let Some(nc) = next_closer_name(&qname, &encloser)
        && (*entry.owner == nc || entry.record.next_domain_name.is_strict_subdomain_of(&nc))
    {
        return Err("wildcard NSEC proof matched next_closer or ENT".to_owned());
    }

    let deleg = verify_nsec_insecure_delegation(&zone, &qname, &verified);
    if deleg == NsecDelegationOutcome::UnsignedDelegation {
        if !qname.is_strict_subdomain_of(&zone) {
            return Err("unsigned delegation proved at non-strict subdomain".to_owned());
        }
        let matching = verified.iter().find(|entry| *entry.owner == qname);
        let Some(entry) = matching else {
            return Err("unsigned delegation proved without matching NSEC".to_owned());
        };
        if entry.record.contains_type(RecordType::Ds)
            || entry.record.contains_type(RecordType::Soa)
            || entry.record.contains_type(RecordType::Cname)
            || !entry.record.contains_type(RecordType::Ns)
        {
            return Err("unsigned delegation violated RFC 6840 §4.4 bitmap rules".to_owned());
        }
    }
    Ok(())
}

/// Fuzz NSEC3 hashing, base32hex owner matching, closest-encloser proofs,
/// Opt-Out handling, RFC 9276 iteration limits, and hash work budgets.
pub(crate) fn check_dnssec_nsec3_direct(data: &[u8]) -> Result<(), String> {
    let mut cur = Cursor::new(data);
    let crypto = MockDnssecCrypto::strict();
    let zone = pick_name(cur.u8());
    let qname = pick_name(cur.u8());
    let wildcard_src = pick_name(cur.u8());
    let qtype = pick_rtype(cur.u8());
    let base_iters = u16::from(cur.u8() % 14);
    let max_iters = u16::from(cur.u8() % 10);
    let max_hash_ops = usize::from(cur.u8() % 96) + 4;
    let salt_len = usize::from(cur.u8() % 8);
    let salt = cur.take_slice(salt_len).to_vec();
    let record_count = usize::from(cur.u8() % 5) + 1;

    let mut hash_budget = Nsec3HashBudget {
        max_iterations: max_iters.max(base_iters),
        max_hash_ops: 256,
        used_hash_ops: 0,
    };
    let anchor_hash = nsec3_hash(&crypto, &zone, &salt, base_iters, &mut hash_budget).ok();
    let qname_hash = nsec3_hash(&crypto, &qname, &salt, base_iters, &mut hash_budget).ok();
    let parent_q = qname.parent().unwrap_or_else(Name::root);
    let ce_hash = nsec3_hash(&crypto, &parent_q, &salt, base_iters, &mut hash_budget).ok();

    let mut owned: Vec<(Name, Nsec3Record, u32)> = Vec::with_capacity(record_count);
    for idx in 0..record_count {
        let mode = cur.u8();
        let owner_digest = match mode % 5 {
            0 => anchor_hash.unwrap_or([idx as u8; 20]),
            1 => qname_hash.unwrap_or([idx as u8; 20]),
            2 => ce_hash.unwrap_or([idx as u8; 20]),
            3 => {
                let mut d = anchor_hash.unwrap_or([0; 20]);
                d[0] = d[0].wrapping_add(cur.u8());
                d
            }
            _ => {
                let mut d = [0u8; 20];
                for byte in &mut d {
                    *byte = cur.u8();
                }
                d
            }
        };
        let next_digest = match (mode >> 3) % 4 {
            0 => qname_hash.unwrap_or([0xFF; 20]).to_vec(),
            1 => anchor_hash.unwrap_or([0x01; 20]).to_vec(),
            2 => owner_digest.to_vec(),
            _ => {
                let mut d = owner_digest;
                d[0] = d[0].wrapping_add(1);
                d.to_vec()
            }
        };
        let owner = if (mode & 0x80) != 0 {
            pick_name(cur.u8())
        } else {
            make_nsec3_owner(&zone, &owner_digest).unwrap_or_else(|| zone.clone())
        };
        let flags = if (mode & 0x40) != 0 {
            NSEC3_FLAG_OPT_OUT
        } else {
            0
        };
        let hash_alg = if (mode & 0x20) != 0 {
            cur.u8()
        } else {
            NSEC3_HASH_SHA1
        };
        let iters = if (mode & 0x10) != 0 {
            u16::from(cur.u8() % 20)
        } else {
            base_iters
        };
        let types = pick_bitmap(cur.u16());
        owned.push((
            owner,
            make_nsec3_record(hash_alg, flags, iters, salt.clone(), next_digest, &types),
            300,
        ));
    }

    let verified: Vec<VerifiedNsec3<'_>> = owned
        .iter()
        .map(|(owner, record, ttl)| VerifiedNsec3 {
            owner,
            record,
            ttl: *ttl,
        })
        .collect();
    let max_seen_iters = verified
        .iter()
        .map(|entry| entry.record.iterations)
        .max()
        .unwrap_or(0);
    let all_opt_out = verified.iter().all(|entry| entry.record.is_opt_out());

    let mut budget = Nsec3HashBudget {
        max_iterations: max_iters,
        max_hash_ops,
        used_hash_ops: 0,
    };
    let mut ctx = Nsec3VerifyCtx::new(&crypto, &mut budget);
    let nx = verify_nsec3_nxdomain(&zone, &qname, &verified, &mut ctx);
    if let Nsec3ProofOutcome::ExcessiveIterations { iterations, max } = nx
        && (iterations <= max || max_seen_iters <= max_iters)
    {
        return Err("NSEC3 NXDOMAIN reported spurious ExcessiveIterations".to_owned());
    }
    if all_opt_out && nx == Nsec3ProofOutcome::ProvenSecure {
        return Err("all-Opt-Out NSEC3 NXDOMAIN returned ProvenSecure".to_owned());
    }
    if budget.used_hash_ops > max_hash_ops {
        return Err("NSEC3 NXDOMAIN exceeded hash budget".to_owned());
    }

    let mut budget = Nsec3HashBudget {
        max_iterations: max_iters,
        max_hash_ops,
        used_hash_ops: 0,
    };
    let mut ctx = Nsec3VerifyCtx::new(&crypto, &mut budget);
    let nd = verify_nsec3_nodata(&zone, &qname, qtype, &verified, &mut ctx);
    if let Nsec3ProofOutcome::ExcessiveIterations { iterations, max } = nd
        && (iterations <= max || max_seen_iters <= max_iters)
    {
        return Err("NSEC3 NODATA reported spurious ExcessiveIterations".to_owned());
    }
    if budget.used_hash_ops > max_hash_ops {
        return Err("NSEC3 NODATA exceeded hash budget".to_owned());
    }

    let mut budget = Nsec3HashBudget {
        max_iterations: max_iters,
        max_hash_ops,
        used_hash_ops: 0,
    };
    let mut ctx = Nsec3VerifyCtx::new(&crypto, &mut budget);
    let (wc_out, wc_owners) =
        verify_nsec3_wildcard_expansion(&zone, &qname, &wildcard_src, &verified, &mut ctx);
    if matches!(
        wc_out,
        Nsec3ProofOutcome::ProvenSecure | Nsec3ProofOutcome::ProvenOptOut
    ) && wc_owners.is_empty()
    {
        return Err("NSEC3 wildcard proof succeeded without owner names".to_owned());
    }
    if all_opt_out && wc_out == Nsec3ProofOutcome::ProvenSecure {
        return Err("all-Opt-Out NSEC3 wildcard returned ProvenSecure".to_owned());
    }

    let mut budget = Nsec3HashBudget {
        max_iterations: max_iters,
        max_hash_ops,
        used_hash_ops: 0,
    };
    let mut ctx = Nsec3VerifyCtx::new(&crypto, &mut budget);
    let deleg = verify_nsec3_insecure_delegation(&zone, &qname, &verified, &mut ctx);
    if let Nsec3DelegationOutcome::ExcessiveIterations { iterations, max } = deleg
        && (iterations <= max || max_seen_iters <= max_iters)
    {
        return Err("NSEC3 delegation reported spurious ExcessiveIterations".to_owned());
    }
    if budget.used_hash_ops > max_hash_ops {
        return Err("NSEC3 delegation exceeded hash budget".to_owned());
    }
    Ok(())
}

/// Fuzz RRSIG signature verification, wildcard policies, KeyTrap budgets,
/// TTL clamping, and DNSKEY authentication against DS and trust anchors.
pub(crate) fn check_dnssec_rrsig_and_dnskey_auth(data: &[u8]) -> Result<(), String> {
    let mut cur = Cursor::new(data);
    let permissive = cur.bool();
    let crypto = if permissive {
        MockDnssecCrypto::permissive()
    } else {
        MockDnssecCrypto::strict()
    };
    let zone = Name::from_ascii("example.com.").unwrap_or_else(|_| Name::root());
    let owner = pick_name(cur.u8());
    let alg = pick_signing_alg(cur.u8());
    let key_flags = match cur.u8() % 4 {
        0 => DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP,
        1 => DNSKEY_FLAG_ZONE,
        2 => DNSKEY_FLAG_ZONE | DNSKEY_FLAG_REVOKE,
        _ => 0,
    };
    let key = make_dnskey(key_flags, alg, cur.u8());
    let extra_key_count = usize::from(cur.u8() % 6);
    let mut keys = vec![key.clone()];
    for i in 0..extra_key_count {
        keys.push(make_dnskey(
            DNSKEY_FLAG_ZONE,
            pick_signing_alg(cur.u8()),
            cur.u8().wrapping_add(i as u8),
        ));
    }

    let now_secs = 1_700_000_000u32;
    let now = UnixTime::from_secs(i64::from(now_secs));
    let rr_ttl = 100 + u32::from(cur.u16() % 500);
    let orig_ttl = 100 + u32::from(cur.u16() % 500);
    let rrsig_ttl = 100 + u32::from(cur.u16() % 500);
    let inception = now_secs.wrapping_sub(u32::from(cur.u16()));
    let expiration = now_secs.wrapping_add(u32::from(cur.u16()) + 60);
    let tamper_sig = cur.bool();
    let forbid_wc = cur.bool();
    let wc_policy = if forbid_wc {
        WildcardPolicy::Forbid
    } else {
        WildcardPolicy::Allow
    };
    let labels = match cur.u8() % 4 {
        0 => owner.dnssec_label_count() as u8,
        1 => owner.dnssec_label_count().saturating_sub(1) as u8,
        2 => 1,
        _ => cur.u8() % 8,
    };

    let a_rr = in_rr(&owner, rr_ttl, Rdata::A(Ipv4Addr::new(203, 0, 113, 1)));
    let mut sig_records = Vec::new();
    let signer_zone = if cur.bool() {
        zone.clone()
    } else {
        pick_name(cur.u8())
    };
    if let Some(mut sig_rr) = sign_rrset(
        SignParams {
            zone: &signer_zone,
            key: &key,
            owner: &owner,
            orig_ttl,
            rrsig_ttl,
            labels,
            inception,
            expiration,
        },
        slice::from_ref(&a_rr),
    ) {
        if tamper_sig
            && let Rdata::Rrsig(rrsig) = &mut sig_rr.rdata
            && let Some(first) = rrsig.signature.first_mut()
        {
            *first ^= 0x5A;
        }
        sig_records.push(sig_rr);
    }
    let extra_sigs = usize::from(cur.u8() % 6);
    for _ in 0..extra_sigs {
        if let Some(sig_rr) = sign_rrset(
            SignParams {
                zone: &zone,
                key: &keys[usize::from(cur.u8()) % keys.len()],
                owner: &owner,
                orig_ttl,
                rrsig_ttl,
                labels,
                inception: now_secs.wrapping_sub(u32::from(cur.u16())),
                expiration: now_secs.wrapping_add(u32::from(cur.u16())),
            },
            slice::from_ref(&a_rr),
        ) {
            sig_records.push(sig_rr);
        }
    }

    let max_total = usize::from(cur.u8() % 12) + 1;
    let mut budget = RrsigBudget {
        max_sig_checks_per_rrset: usize::from(cur.u8() % 6) + 1,
        max_total_sig_checks: max_total,
        max_dnskeys_per_zone: usize::from(cur.u8() % 6) + 1,
        max_rrsigs_per_rrset: usize::from(cur.u8() % 6) + 1,
        total_sig_checks: 0,
    };
    let mut ctx = VerifyCtx::new(now, &crypto, &mut budget);
    let outcome = verify_rrset_signatures(
        RrsetTarget {
            owner: &owner,
            class: DnsClass::In,
            rtype: RecordType::A,
        },
        &[&a_rr],
        &sig_records,
        &zone,
        &keys,
        wc_policy,
        &mut ctx,
    );
    if budget.total_sig_checks > max_total {
        return Err("verify_rrset_signatures exceeded max_total_sig_checks".to_owned());
    }
    if let RrsigVerifyOutcome::Verified(meta) = outcome {
        if forbid_wc && meta.wildcard_source.is_some() {
            return Err("WildcardPolicy::Forbid accepted wildcard RRSIG".to_owned());
        }
        let max_ttl = rr_ttl.min(orig_ttl).min(rrsig_ttl);
        if meta.clamped_ttl > max_ttl {
            return Err(format!(
                "clamped TTL {} exceeded bound {}",
                meta.clamped_ttl, max_ttl
            ));
        }
    }

    // DNSKEY authentication against DS and direct trust anchors.
    let dnskey_rrs: Vec<Record> = keys
        .iter()
        .map(|k| in_rr(&zone, 300, Rdata::Dnskey(k.clone())))
        .collect();
    let mut dnskey_answers = dnskey_rrs.clone();
    if let Some(mut sig_rr) = sign_rrset(
        SignParams {
            zone: &zone,
            key: &key,
            owner: &zone,
            orig_ttl: 300,
            rrsig_ttl: 300,
            labels: zone.dnssec_label_count() as u8,
            inception,
            expiration,
        },
        &dnskey_rrs,
    ) {
        if tamper_sig
            && let Rdata::Rrsig(rrsig) = &mut sig_rr.rdata
            && let Some(first) = rrsig.signature.first_mut()
        {
            *first ^= 0xA5;
        }
        dnskey_answers.push(sig_rr);
    }

    let ds_alg = pick_digest_type(cur.u8());
    let mut ds_list = Vec::new();
    if let Some(digest) = compute_ds_digest(&crypto, &zone, &key, ds_alg) {
        ds_list.push(DsRecord {
            key_tag: key.key_tag(),
            algorithm: key.algorithm,
            digest_type: ds_alg,
            digest,
        });
    } else {
        ds_list.push(DsRecord {
            key_tag: key.key_tag(),
            algorithm: key.algorithm,
            digest_type: ds_alg,
            digest: vec![0x11; 20],
        });
    }
    if cur.bool()
        && let Some(digest) = compute_ds_digest(&crypto, &zone, &key, DS_DIGEST_SHA1)
    {
        ds_list.push(DsRecord {
            key_tag: key.key_tag(),
            algorithm: key.algorithm,
            digest_type: DS_DIGEST_SHA1,
            digest,
        });
    }

    let mut ds_budget = RrsigBudget::default();
    let mut ds_ctx = VerifyCtx::new(now, &crypto, &mut ds_budget);
    let ds_auth =
        verify_dnskey_rrset_against_ds(&zone, DnsClass::In, &dnskey_answers, &ds_list, &mut ds_ctx);
    if !is_supported_signing_algorithm(key.algorithm)
        && ds_list.iter().all(|ds| ds.algorithm == key.algorithm)
        && matches!(ds_auth, DnskeyAuthOutcome::Secure(_))
    {
        return Err("unsupported DS algorithm authenticated as Secure".to_owned());
    }

    let mut anchors = Vec::new();
    for ds in &ds_list {
        anchors.push(TrustAnchor::from_ds(zone.clone(), ds.clone()));
    }
    if cur.bool() {
        anchors.push(TrustAnchor::from_dnskey(zone.clone(), key));
    }
    let mut ta_budget = RrsigBudget::default();
    let mut ta_ctx = VerifyCtx::new(now, &crypto, &mut ta_budget);
    let _ = verify_dnskey_rrset_against_trust_anchors(
        &zone,
        DnsClass::In,
        &dnskey_answers,
        &anchors,
        &mut ta_ctx,
    );
    Ok(())
}
