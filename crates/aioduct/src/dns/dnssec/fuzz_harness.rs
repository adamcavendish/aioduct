//! Deterministic fuzz harness for the pure Sans-IO DNSSEC validator engine.
//!
//! Uses [`MockDnssecCrypto`] (pure-Rust FIPS 180-4 SHA-1 + `crate::sha256` +
//! deterministic mock signature oracle) so libFuzzer exercises NSEC, NSEC3,
//! RRSIG time/budget logic, CNAME/DNAME chains, and trust-chain walks without
//! FFI overhead.

#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, Ipv6Addr};
use std::slice;
use std::sync::Arc;

use super::algorithms::{
    DNSSEC_ALG_ECDSAP256SHA256, DNSSEC_ALG_ECDSAP384SHA384, DNSSEC_ALG_ED25519,
    DNSSEC_ALG_RSASHA256, DNSSEC_ALG_RSASHA512, DS_DIGEST_SHA1, DS_DIGEST_SHA256, DS_DIGEST_SHA384,
    DsSelection, MockDnssecCrypto, RSA_MAX_MODULUS_BITS, RSA_MIN_MODULUS_BITS, ct_eq,
    is_supported_signing_algorithm, parse_rsa_dnskey_components, select_preferred_ds_records,
};
use super::nsec::{
    NsecDelegationOutcome, NsecProofOutcome, VerifiedNsec, find_nsec_wildcard_proof_entry,
    next_closer_name, nsec_covers, verify_nsec_insecure_delegation, verify_nsec_nodata,
    verify_nsec_nxdomain,
};
use super::nsec3::{
    Nsec3DelegationOutcome, Nsec3HashBudget, Nsec3ProofOutcome, Nsec3VerifyCtx, VerifiedNsec3,
    decode_base32hex, decode_base32hex_sha1, encode_base32hex, nsec3_hash,
    verify_nsec3_insecure_delegation, verify_nsec3_nodata, verify_nsec3_nxdomain,
    verify_nsec3_wildcard_expansion,
};
use super::rrsig::{
    DnskeyAuthOutcome, RrsetTarget, RrsigBudget, RrsigVerifyOutcome, VerifyCtx, WildcardPolicy,
    check_rrsig_time_window, verify_dnskey_rrset_against_ds,
    verify_dnskey_rrset_against_trust_anchors, verify_rrset_signatures,
};
use super::trust_anchor::{TrustAnchor, TrustAnchorStore, compute_ds_digest};
use super::validator::{DnssecAction, DnssecValidatorMachine, ValidationLimits, ZoneTrustSnapshot};
use super::{BogusReason, CanonicalName, InsecureReason, SecurityStatus};
use crate::core::time::UnixTime;
use crate::dns::wire::{
    DNSKEY_FLAG_REVOKE, DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE, DNSKEY_PROTOCOL_DNSSEC, DnsClass,
    DnskeyRecord, DsRecord, Header, Message, NSEC3_FLAG_OPT_OUT, NSEC3_HASH_SHA1, Name,
    Nsec3Record, NsecRecord, Opcode, Question, Rcode, Rdata, Record, RecordType, RrsigRecord,
    SoaRecord, WireMode, decode_message, decode_message_resilient, encode_rrsig_signed_data,
};

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn u8(&mut self) -> u8 {
        let Some(&b) = self.bytes.get(self.pos) else {
            return 0;
        };
        self.pos += 1;
        b
    }

    fn bool(&mut self) -> bool {
        (self.u8() & 1) != 0
    }

    fn u16(&mut self) -> u16 {
        u16::from_be_bytes([self.u8(), self.u8()])
    }

    fn u32(&mut self) -> u32 {
        u32::from_be_bytes([self.u8(), self.u8(), self.u8(), self.u8()])
    }

    fn take(&mut self, max_len: usize) -> &'a [u8] {
        let avail = self.bytes.len().saturating_sub(self.pos);
        let len = max_len.min(avail);
        let start = self.pos;
        self.pos += len;
        &self.bytes[start..start + len]
    }
}

fn pick_name(idx: u8) -> Name {
    let ascii = match idx % 16 {
        0 => ".",
        1 => "com.",
        2 => "example.com.",
        3 => "a.example.com.",
        4 => "b.example.com.",
        5 => "c.d.example.com.",
        6 => "d.example.com.",
        7 => "m.example.com.",
        8 => "sub.example.com.",
        9 => "www.example.com.",
        10 => "z.example.com.",
        11 => "*.example.com.",
        12 => "*.d.example.com.",
        13 => "unsigned.com.",
        14 => "target.net.",
        _ => "outside.org.",
    };
    Name::from_ascii(ascii).unwrap_or_else(|_| Name::root())
}

fn pick_rtype(idx: u8) -> RecordType {
    match idx % 12 {
        0 => RecordType::A,
        1 => RecordType::Aaaa,
        2 => RecordType::Ns,
        3 => RecordType::Cname,
        4 => RecordType::Soa,
        5 => RecordType::Dname,
        6 => RecordType::Ds,
        7 => RecordType::Rrsig,
        8 => RecordType::Nsec,
        9 => RecordType::Dnskey,
        10 => RecordType::Nsec3,
        _ => RecordType::Any,
    }
}

fn pick_bitmap(bits: u16) -> Vec<RecordType> {
    let mut types = Vec::new();
    const ALL: [RecordType; 11] = [
        RecordType::A,
        RecordType::Aaaa,
        RecordType::Ns,
        RecordType::Cname,
        RecordType::Soa,
        RecordType::Dname,
        RecordType::Ds,
        RecordType::Rrsig,
        RecordType::Nsec,
        RecordType::Dnskey,
        RecordType::Txt,
    ];
    for (i, ty) in ALL.into_iter().enumerate() {
        if (bits & (1u16 << i)) != 0 {
            types.push(ty);
        }
    }
    types
}

fn pick_signing_alg(idx: u8) -> u8 {
    match idx % 10 {
        0 => DNSSEC_ALG_RSASHA256,
        1 => DNSSEC_ALG_RSASHA512,
        2 => DNSSEC_ALG_ECDSAP256SHA256,
        3 => DNSSEC_ALG_ECDSAP384SHA384,
        4 => DNSSEC_ALG_ED25519,
        5 => 1,
        6 => 3,
        7 => 5,
        8 => 7,
        _ => 16,
    }
}

fn pick_digest_type(idx: u8) -> u8 {
    match idx % 5 {
        0 => DS_DIGEST_SHA1,
        1 => DS_DIGEST_SHA256,
        2 => DS_DIGEST_SHA384,
        3 => 3,
        _ => 99,
    }
}

fn mock_sign_raw(algorithm: u8, public_key: &[u8], signed_data: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + public_key.len() + signed_data.len());
    buf.push(algorithm);
    buf.extend_from_slice(public_key);
    buf.extend_from_slice(signed_data);
    crate::sha256::compute(&buf).to_vec()
}

fn in_rr(owner: &Name, ttl: u32, rdata: Rdata) -> Record {
    Record {
        name: owner.clone(),
        class: DnsClass::In,
        cache_flush: false,
        raw_ttl: ttl,
        rdata,
    }
}

fn make_dnskey(flags: u16, algorithm: u8, seed: u8) -> DnskeyRecord {
    DnskeyRecord {
        flags,
        protocol: DNSKEY_PROTOCOL_DNSSEC,
        algorithm,
        public_key: vec![seed; 32],
    }
}

struct SignParams<'a> {
    zone: &'a Name,
    key: &'a DnskeyRecord,
    owner: &'a Name,
    orig_ttl: u32,
    rrsig_ttl: u32,
    labels: u8,
    inception: u32,
    expiration: u32,
}

fn sign_rrset(params: SignParams<'_>, rrset: &[Record]) -> Option<Record> {
    let SignParams {
        zone,
        key,
        owner,
        orig_ttl,
        rrsig_ttl,
        labels,
        inception,
        expiration,
    } = params;
    let first = rrset.first()?;
    let mut rrsig = RrsigRecord {
        type_covered: first.rtype(),
        algorithm: key.algorithm,
        labels,
        orig_ttl,
        expiration,
        inception,
        key_tag: key.key_tag(),
        signer_name: zone.to_lowercase(),
        signature: Vec::new(),
    };
    let refs: Vec<&Record> = rrset.iter().collect();
    let signed_data = encode_rrsig_signed_data(owner, DnsClass::In, &rrsig, &refs).ok()?;
    rrsig.signature = mock_sign_raw(key.algorithm, &key.public_key, &signed_data);
    Some(in_rr(owner, rrsig_ttl, Rdata::Rrsig(rrsig)))
}

fn make_soa(owner: &Name) -> Record {
    in_rr(
        owner,
        300,
        Rdata::Soa(SoaRecord {
            mname: pick_name(3),
            rname: pick_name(4),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 300,
        }),
    )
}

fn make_response(
    qname: &Name,
    qtype: RecordType,
    qclass: DnsClass,
    rcode: Rcode,
    answers: Vec<Record>,
    authorities: Vec<Record>,
) -> Message {
    Message {
        header: Header {
            id: 0x1234,
            qr: true,
            opcode: Opcode::Query,
            aa: true,
            tc: false,
            rd: true,
            ra: true,
            z: false,
            ad: false,
            cd: true,
            rcode,
            qdcount: 1,
            ancount: answers.len() as u16,
            nscount: authorities.len() as u16,
            arcount: 0,
        },
        questions: vec![Question {
            qname: qname.clone(),
            qtype,
            qclass,
            unicast_response: false,
        }],
        answers,
        authorities,
        additionals: Vec::new(),
        edns: None,
    }
}

fn make_nsec3_owner(zone: &Name, digest: &[u8; 20]) -> Option<Name> {
    let label = encode_base32hex(digest);
    zone.prepend_label(label.as_bytes()).ok()
}

fn make_nsec3_record(
    hash_algorithm: u8,
    flags: u8,
    iterations: u16,
    salt: Vec<u8>,
    next_hashed_owner_name: Vec<u8>,
    types: &[RecordType],
) -> Nsec3Record {
    Nsec3Record {
        hash_algorithm,
        flags,
        iterations,
        salt,
        next_hashed_owner_name,
        type_bit_maps: NsecRecord::from_types(Name::root(), types).type_bit_maps,
    }
}

/// Fuzz base32hex codec, RSA DNSKEY parser, DS selection, constant-time
/// equality, trust-anchor lookup, canonical name ordering, and RRSIG time
/// window invariants on arbitrary bytes.
pub fn check_dnssec_helpers(data: &[u8]) -> Result<(), String> {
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
pub fn check_dnssec_validator_wire(data: &[u8]) -> Result<(), String> {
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
pub fn check_dnssec_nsec_direct(data: &[u8]) -> Result<(), String> {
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
pub fn check_dnssec_nsec3_direct(data: &[u8]) -> Result<(), String> {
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
    let salt = cur.take(salt_len).to_vec();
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
pub fn check_dnssec_rrsig_and_dnskey_auth(data: &[u8]) -> Result<(), String> {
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

struct FuzzHierarchy {
    root_ksk: DnskeyRecord,
    root_zsk: DnskeyRecord,
    com_ksk: DnskeyRecord,
    com_zsk: DnskeyRecord,
    ex_ksk: DnskeyRecord,
    ex_zsk: DnskeyRecord,
    net_ksk: DnskeyRecord,
    net_zsk: DnskeyRecord,
    now: UnixTime,
    inception: u32,
    expiration: u32,
    crypto: MockDnssecCrypto,
}

impl FuzzHierarchy {
    fn new(now_secs: u32) -> Self {
        Self {
            root_ksk: make_dnskey(DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP, DNSSEC_ALG_ED25519, 1),
            root_zsk: make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, 2),
            com_ksk: make_dnskey(DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP, DNSSEC_ALG_ED25519, 3),
            com_zsk: make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, 4),
            ex_ksk: make_dnskey(DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP, DNSSEC_ALG_ED25519, 5),
            ex_zsk: make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, 6),
            net_ksk: make_dnskey(DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP, DNSSEC_ALG_ED25519, 7),
            net_zsk: make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, 8),
            now: UnixTime::from_secs(i64::from(now_secs)),
            inception: now_secs.saturating_sub(10_000),
            expiration: now_secs.saturating_add(100_000),
            crypto: MockDnssecCrypto::strict(),
        }
    }

    fn root_anchors(&self) -> TrustAnchorStore {
        let mut store = TrustAnchorStore::empty();
        let root = Name::root();
        if let Some(digest) =
            compute_ds_digest(&self.crypto, &root, &self.root_ksk, DS_DIGEST_SHA256)
        {
            store.insert(TrustAnchor::from_ds(
                root,
                DsRecord {
                    key_tag: self.root_ksk.key_tag(),
                    algorithm: self.root_ksk.algorithm,
                    digest_type: DS_DIGEST_SHA256,
                    digest,
                },
            ));
        }
        store
    }

    fn sign(
        &self,
        zone: &Name,
        key: &DnskeyRecord,
        owner: &Name,
        ttl: u32,
        labels: u8,
        rrset: &[Record],
    ) -> Record {
        sign_rrset(
            SignParams {
                zone,
                key,
                owner,
                orig_ttl: ttl,
                rrsig_ttl: ttl,
                labels,
                inception: self.inception,
                expiration: self.expiration,
            },
            rrset,
        )
        .unwrap_or_else(|| in_rr(owner, ttl, Rdata::A(Ipv4Addr::UNSPECIFIED)))
    }

    fn dnskey_response(&self, zone: &Name, ksk: &DnskeyRecord, zsk: &DnskeyRecord) -> Message {
        let rrset = vec![
            in_rr(zone, 3600, Rdata::Dnskey(ksk.clone())),
            in_rr(zone, 3600, Rdata::Dnskey(zsk.clone())),
        ];
        let sig = self.sign(
            zone,
            ksk,
            zone,
            3600,
            zone.dnssec_label_count() as u8,
            &rrset,
        );
        let mut answers = rrset;
        answers.push(sig);
        make_response(
            zone,
            RecordType::Dnskey,
            DnsClass::In,
            Rcode::NoError,
            answers,
            Vec::new(),
        )
    }

    fn ds_response(
        &self,
        parent: &Name,
        parent_zsk: &DnskeyRecord,
        child: &Name,
        child_ksk: &DnskeyRecord,
        corrupt_digest: bool,
    ) -> Message {
        let mut digest =
            compute_ds_digest(&self.crypto, child, child_ksk, DS_DIGEST_SHA256).unwrap_or_default();
        if corrupt_digest && let Some(b) = digest.first_mut() {
            *b ^= 0xFF;
        }
        let ds = DsRecord {
            key_tag: child_ksk.key_tag(),
            algorithm: child_ksk.algorithm,
            digest_type: DS_DIGEST_SHA256,
            digest,
        };
        let rr = in_rr(child, 1800, Rdata::Ds(ds));
        let sig = self.sign(
            parent,
            parent_zsk,
            child,
            1800,
            child.dnssec_label_count() as u8,
            slice::from_ref(&rr),
        );
        make_response(
            child,
            RecordType::Ds,
            DnsClass::In,
            Rcode::NoError,
            vec![rr, sig],
            Vec::new(),
        )
    }

    fn unsigned_ds_nsec(&self, parent: &Name, parent_zsk: &DnskeyRecord, child: &Name) -> Message {
        let nsec = in_rr(
            child,
            600,
            Rdata::Nsec(NsecRecord::from_types(
                parent.clone(),
                &[RecordType::Ns, RecordType::Nsec, RecordType::Rrsig],
            )),
        );
        let sig = self.sign(
            parent,
            parent_zsk,
            child,
            600,
            child.dnssec_label_count() as u8,
            slice::from_ref(&nsec),
        );
        make_response(
            child,
            RecordType::Ds,
            DnsClass::In,
            Rcode::NoError,
            Vec::new(),
            vec![make_soa(parent), nsec, sig],
        )
    }

    fn in_zone_ds_nsec(&self, parent: &Name, parent_zsk: &DnskeyRecord, node: &Name) -> Message {
        let nsec = in_rr(
            node,
            600,
            Rdata::Nsec(NsecRecord::from_types(
                parent.clone(),
                &[RecordType::A, RecordType::Nsec, RecordType::Rrsig],
            )),
        );
        let sig = self.sign(
            parent,
            parent_zsk,
            node,
            600,
            node.dnssec_label_count() as u8,
            slice::from_ref(&nsec),
        );
        make_response(
            node,
            RecordType::Ds,
            DnsClass::In,
            Rcode::NoError,
            Vec::new(),
            vec![make_soa(parent), nsec, sig],
        )
    }

    fn unsigned_ds_nsec3_opt_out(
        &self,
        parent: &Name,
        parent_zsk: &DnskeyRecord,
        child: &Name,
        iters: u16,
    ) -> Message {
        let mut budget = Nsec3HashBudget {
            max_iterations: 20,
            max_hash_ops: 256,
            used_hash_ops: 0,
        };
        let parent_h = nsec3_hash(&self.crypto, parent, b"", iters, &mut budget).unwrap_or([0; 20]);
        let child_h = nsec3_hash(&self.crypto, child, b"", iters, &mut budget).unwrap_or([1; 20]);
        let parent_owner = make_nsec3_owner(parent, &parent_h).unwrap_or_else(|| parent.clone());
        let cover_owner = make_nsec3_owner(parent, &parent_h).unwrap_or_else(|| parent.clone());
        let nsec3 = in_rr(
            &cover_owner,
            600,
            Rdata::Nsec3(make_nsec3_record(
                NSEC3_HASH_SHA1,
                NSEC3_FLAG_OPT_OUT,
                iters,
                Vec::new(),
                parent_h.to_vec(),
                &[RecordType::Soa, RecordType::Ns, RecordType::Dnskey],
            )),
        );
        let _ = (parent_owner, child_h);
        let sig = self.sign(
            parent,
            parent_zsk,
            &cover_owner,
            600,
            cover_owner.dnssec_label_count() as u8,
            slice::from_ref(&nsec3),
        );
        make_response(
            child,
            RecordType::Ds,
            DnsClass::In,
            Rcode::NoError,
            Vec::new(),
            vec![make_soa(parent), nsec3, sig],
        )
    }

    fn serve_subquery(
        &self,
        name: &Name,
        rtype: RecordType,
        corrupt_ds: bool,
        use_opt_out: bool,
        nsec3_iters: u16,
    ) -> Message {
        let root = Name::root();
        let com = Name::from_ascii("com.").unwrap_or_else(|_| Name::root());
        let ex = Name::from_ascii("example.com.").unwrap_or_else(|_| Name::root());
        let net = Name::from_ascii("net.").unwrap_or_else(|_| Name::root());
        let unsigned = Name::from_ascii("unsigned.com.").unwrap_or_else(|_| Name::root());
        match (name.to_fqdn().as_str(), rtype) {
            (".", RecordType::Dnskey) => {
                self.dnskey_response(&root, &self.root_ksk, &self.root_zsk)
            }
            ("com.", RecordType::Ds) => {
                self.ds_response(&root, &self.root_zsk, &com, &self.com_ksk, false)
            }
            ("com.", RecordType::Dnskey) => {
                self.dnskey_response(&com, &self.com_ksk, &self.com_zsk)
            }
            ("example.com.", RecordType::Ds) => {
                self.ds_response(&com, &self.com_zsk, &ex, &self.ex_ksk, corrupt_ds)
            }
            ("example.com.", RecordType::Dnskey) => {
                self.dnskey_response(&ex, &self.ex_ksk, &self.ex_zsk)
            }
            ("net.", RecordType::Ds) => {
                self.ds_response(&root, &self.root_zsk, &net, &self.net_ksk, false)
            }
            ("net.", RecordType::Dnskey) => {
                self.dnskey_response(&net, &self.net_ksk, &self.net_zsk)
            }
            ("unsigned.com.", RecordType::Ds) => {
                if use_opt_out {
                    self.unsigned_ds_nsec3_opt_out(&com, &self.com_zsk, &unsigned, nsec3_iters)
                } else {
                    self.unsigned_ds_nsec(&com, &self.com_zsk, &unsigned)
                }
            }
            _ => {
                if name.is_subdomain_of(&net) {
                    self.in_zone_ds_nsec(&net, &self.net_zsk, name)
                } else if name.is_subdomain_of(&ex) {
                    self.in_zone_ds_nsec(&ex, &self.ex_zsk, name)
                } else {
                    self.in_zone_ds_nsec(&com, &self.com_zsk, name)
                }
            }
        }
    }
}

/// Fuzz the full [`DnssecValidatorMachine`] with a signed multi-tier zone
/// hierarchy covering positive A/AAAA/NSEC/ANY, wildcards, NXDOMAIN/NODATA
/// (NSEC and NSEC3/Opt-Out), CNAME chains, DNAME/YXDOMAIN synthesis, cached
/// `ZoneTrustSnapshot`, clock jumps, subquery failures, and mismatched replies.
pub fn check_dnssec_validator_structured(data: &[u8]) -> Result<(), String> {
    let mut cur = Cursor::new(data);
    let scenario = cur.u8() % 22;
    let flags = cur.u8();
    if scenario >= 12 {
        return run_structured_subquery_scenario(scenario, flags, cur.u8());
    }
    let corrupt_sig = (flags & 0x01) != 0;
    let corrupt_ds = (flags & 0x02) != 0;
    let use_opt_out = (flags & 0x04) != 0;
    let preload_cache = (flags & 0x08) != 0;
    let clock_step = cur.u8() % 4;
    let fail_subquery_at = if (flags & 0x10) != 0 {
        Some(usize::from(cur.u8() % 6))
    } else {
        None
    };
    let mismatch_subquery = (flags & 0x20) != 0;
    let nsec3_iters = u16::from(cur.u8() % 12);
    let qclass = if (flags & 0x40) != 0 {
        DnsClass::Any
    } else {
        DnsClass::In
    };

    let h = FuzzHierarchy::new(1_700_000_000);
    let ex = Name::from_ascii("example.com.").unwrap_or_else(|_| Name::root());
    let net = Name::from_ascii("net.").unwrap_or_else(|_| Name::root());
    let www = Name::from_ascii("www.example.com.").unwrap_or_else(|_| Name::root());
    let alias = Name::from_ascii("alias.example.com.").unwrap_or_else(|_| Name::root());
    let target = Name::from_ascii("target.net.").unwrap_or_else(|_| Name::root());
    let unsigned = Name::from_ascii("www.unsigned.com.").unwrap_or_else(|_| Name::root());
    let missing = Name::from_ascii("missing.example.com.").unwrap_or_else(|_| Name::root());
    let old_owner = Name::from_ascii("old.example.com.").unwrap_or_else(|_| Name::root());
    let dname_q = Name::from_ascii("sub.old.example.com.").unwrap_or_else(|_| Name::root());
    let dname_target = Name::from_ascii("sub.net.").unwrap_or_else(|_| Name::root());

    let (qname, qtype, initial) = match scenario {
        0 => {
            // Positive A with signed RRSIG (optional stripped/corrupted sig).
            let a_rr = in_rr(&www, 300, Rdata::A(Ipv4Addr::new(203, 0, 113, 10)));
            let mut answers = vec![a_rr.clone()];
            if !corrupt_sig {
                answers.push(h.sign(&ex, &h.ex_zsk, &www, 300, 3, slice::from_ref(&a_rr)));
            }
            (
                www,
                RecordType::A,
                make_response(
                    &Name::from_ascii("www.example.com.").unwrap_or_else(|_| Name::root()),
                    RecordType::A,
                    qclass,
                    Rcode::NoError,
                    answers,
                    Vec::new(),
                ),
            )
        }
        1 => {
            // Positive AAAA + QTYPE=ANY.
            let aaaa = in_rr(&www, 240, Rdata::Aaaa(Ipv6Addr::LOCALHOST));
            let sig = h.sign(&ex, &h.ex_zsk, &www, 240, 3, slice::from_ref(&aaaa));
            let qt = if (flags & 0x80) != 0 {
                RecordType::Any
            } else {
                RecordType::Aaaa
            };
            (
                www.clone(),
                qt,
                make_response(
                    &www,
                    qt,
                    qclass,
                    Rcode::NoError,
                    vec![aaaa, sig],
                    Vec::new(),
                ),
            )
        }
        2 => {
            // Answer NSEC partitioning (apex / delegation / in-zone).
            let nsec_types = match flags & 0x03 {
                0 => &[RecordType::Soa, RecordType::Ns, RecordType::Nsec][..],
                1 => &[RecordType::Ns, RecordType::Nsec][..],
                _ => &[RecordType::A, RecordType::Nsec][..],
            };
            let nsec = in_rr(
                &www,
                300,
                Rdata::Nsec(NsecRecord::from_types(ex.clone(), nsec_types)),
            );
            let sig = h.sign(&ex, &h.ex_zsk, &www, 300, 3, slice::from_ref(&nsec));
            (
                www.clone(),
                RecordType::Nsec,
                make_response(
                    &www,
                    RecordType::Nsec,
                    qclass,
                    Rcode::NoError,
                    vec![nsec, sig],
                    Vec::new(),
                ),
            )
        }
        3 => {
            // Wildcard expansion with NSEC proof.
            let a_rr = in_rr(&www, 300, Rdata::A(Ipv4Addr::new(198, 51, 100, 5)));
            let a_sig = h.sign(&ex, &h.ex_zsk, &www, 300, 2, slice::from_ref(&a_rr));
            let cover = in_rr(
                &ex,
                300,
                Rdata::Nsec(NsecRecord::from_types(
                    ex.clone(),
                    &[RecordType::Soa, RecordType::Ns],
                )),
            );
            let cover_sig = h.sign(&ex, &h.ex_zsk, &ex, 300, 2, slice::from_ref(&cover));
            let auth = if corrupt_sig {
                Vec::new()
            } else {
                vec![cover, cover_sig]
            };
            (
                www.clone(),
                RecordType::A,
                make_response(
                    &www,
                    RecordType::A,
                    qclass,
                    Rcode::NoError,
                    vec![a_rr, a_sig],
                    auth,
                ),
            )
        }
        4 => {
            // NSEC NXDOMAIN (apex single-name covering zone).
            let nsec = in_rr(
                &ex,
                300,
                Rdata::Nsec(NsecRecord::from_types(
                    ex.clone(),
                    &[RecordType::Soa, RecordType::Ns, RecordType::Nsec],
                )),
            );
            let sig = h.sign(&ex, &h.ex_zsk, &ex, 300, 2, slice::from_ref(&nsec));
            (
                missing.clone(),
                RecordType::A,
                make_response(
                    &missing,
                    RecordType::A,
                    qclass,
                    Rcode::NxDomain,
                    Vec::new(),
                    vec![make_soa(&ex), nsec, sig],
                ),
            )
        }
        5 => {
            // NSEC NODATA.
            let types = if corrupt_sig {
                &[RecordType::A, RecordType::Cname, RecordType::Nsec][..]
            } else {
                &[RecordType::A, RecordType::Nsec][..]
            };
            let nsec = in_rr(
                &www,
                300,
                Rdata::Nsec(NsecRecord::from_types(ex.clone(), types)),
            );
            let sig = h.sign(&ex, &h.ex_zsk, &www, 300, 3, slice::from_ref(&nsec));
            (
                www.clone(),
                RecordType::Aaaa,
                make_response(
                    &www,
                    RecordType::Aaaa,
                    qclass,
                    Rcode::NoError,
                    Vec::new(),
                    vec![make_soa(&ex), nsec, sig],
                ),
            )
        }
        6 => {
            // NSEC3 NXDOMAIN / Opt-Out / iteration cap.
            let mut hb = Nsec3HashBudget {
                max_iterations: 20,
                max_hash_ops: 256,
                used_hash_ops: 0,
            };
            let ex_h = nsec3_hash(&h.crypto, &ex, b"", nsec3_iters, &mut hb).unwrap_or([0; 20]);
            let owner = make_nsec3_owner(&ex, &ex_h).unwrap_or_else(|| ex.clone());
            let nsec3_flags = if use_opt_out { NSEC3_FLAG_OPT_OUT } else { 0 };
            let nsec3 = in_rr(
                &owner,
                300,
                Rdata::Nsec3(make_nsec3_record(
                    NSEC3_HASH_SHA1,
                    nsec3_flags,
                    nsec3_iters,
                    Vec::new(),
                    ex_h.to_vec(),
                    &[RecordType::Soa, RecordType::Ns],
                )),
            );
            let sig = h.sign(
                &ex,
                &h.ex_zsk,
                &owner,
                300,
                owner.dnssec_label_count() as u8,
                slice::from_ref(&nsec3),
            );
            (
                missing.clone(),
                RecordType::A,
                make_response(
                    &missing,
                    RecordType::A,
                    qclass,
                    Rcode::NxDomain,
                    Vec::new(),
                    vec![make_soa(&ex), nsec3, sig],
                ),
            )
        }
        7 => {
            // Cross-zone CNAME -> signed target.net. (or referral / insecure target).
            let dest = if use_opt_out {
                unsigned.clone()
            } else {
                target.clone()
            };
            let cname = in_rr(&alias, 200, Rdata::Cname(dest.clone()));
            let cname_sig = h.sign(&ex, &h.ex_zsk, &alias, 200, 3, slice::from_ref(&cname));
            let mut answers = vec![cname, cname_sig];
            if !corrupt_sig {
                let a_rr = in_rr(&dest, 120, Rdata::A(Ipv4Addr::new(203, 0, 113, 42)));
                answers.push(a_rr.clone());
                if !use_opt_out {
                    answers.push(h.sign(&net, &h.net_zsk, &dest, 120, 2, slice::from_ref(&a_rr)));
                }
            }
            (
                alias.clone(),
                RecordType::A,
                make_response(
                    &alias,
                    RecordType::A,
                    qclass,
                    Rcode::NoError,
                    answers,
                    Vec::new(),
                ),
            )
        }
        8 => {
            // CNAME loop / excessive hops.
            let c1 = in_rr(&alias, 200, Rdata::Cname(www.clone()));
            let c1s = h.sign(&ex, &h.ex_zsk, &alias, 200, 3, slice::from_ref(&c1));
            let c2 = in_rr(&www, 200, Rdata::Cname(alias.clone()));
            let c2s = h.sign(&ex, &h.ex_zsk, &www, 200, 3, slice::from_ref(&c2));
            (
                alias.clone(),
                RecordType::A,
                make_response(
                    &alias,
                    RecordType::A,
                    qclass,
                    Rcode::NoError,
                    vec![c1, c1s, c2, c2s],
                    Vec::new(),
                ),
            )
        }
        9 => {
            // DNAME synthesis (valid or tampered CNAME).
            let dname = in_rr(&old_owner, 300, Rdata::Dname(net.clone()));
            let dname_sig = h.sign(&ex, &h.ex_zsk, &old_owner, 300, 3, slice::from_ref(&dname));
            let synth_dest = if corrupt_sig {
                missing.clone()
            } else {
                dname_target.clone()
            };
            let synth = in_rr(&dname_q, 0, Rdata::Cname(synth_dest));
            let a_rr = in_rr(&dname_target, 180, Rdata::A(Ipv4Addr::new(203, 0, 113, 77)));
            let a_sig = h.sign(
                &net,
                &h.net_zsk,
                &dname_target,
                180,
                2,
                slice::from_ref(&a_rr),
            );
            (
                dname_q.clone(),
                RecordType::A,
                make_response(
                    &dname_q,
                    RecordType::A,
                    qclass,
                    Rcode::NoError,
                    vec![dname, dname_sig, synth, a_rr, a_sig],
                    Vec::new(),
                ),
            )
        }
        10 => {
            // YXDOMAIN DNAME overflow.
            let long_target = Name::from_ascii(&format!(
                "{}.{}.{}.net.",
                "a".repeat(62),
                "b".repeat(62),
                "c".repeat(62)
            ))
            .unwrap_or_else(|_| net.clone());
            let yx_q = Name::from_ascii(&format!(
                "{}.{}.old.example.com.",
                "x".repeat(40),
                "y".repeat(40)
            ))
            .unwrap_or_else(|_| dname_q.clone());
            let dname = in_rr(&old_owner, 300, Rdata::Dname(long_target));
            let dname_sig = h.sign(&ex, &h.ex_zsk, &old_owner, 300, 3, slice::from_ref(&dname));
            (
                yx_q.clone(),
                RecordType::A,
                make_response(
                    &yx_q,
                    RecordType::A,
                    qclass,
                    Rcode::YxDomain,
                    vec![dname, dname_sig],
                    Vec::new(),
                ),
            )
        }
        _ => {
            // Unsigned delegation query.
            let a_rr = in_rr(&unsigned, 300, Rdata::A(Ipv4Addr::new(198, 51, 100, 1)));
            (
                unsigned.clone(),
                RecordType::A,
                make_response(
                    &unsigned,
                    RecordType::A,
                    qclass,
                    Rcode::NoError,
                    vec![a_rr],
                    Vec::new(),
                ),
            )
        }
    };

    let mut snapshot = ZoneTrustSnapshot::empty();
    if preload_cache {
        snapshot.insert(
            Name::root(),
            DnsClass::In,
            super::ZoneTrust::Secure(super::ValidatedZoneKeys {
                keys: Arc::from([h.root_ksk.clone(), h.root_zsk.clone()]),
                ttl: 3600,
                sig_remaining_secs: 100_000,
            }),
        );
    }

    let mut limits = ValidationLimits::default();
    limits.nsec3.max_iterations = 8;
    limits.nsec3.max_hash_ops = 128;

    let mut machine = DnssecValidatorMachine::start(
        qname,
        qtype,
        qclass,
        initial,
        h.root_anchors(),
        &snapshot,
        limits,
    );

    let mut now = h.now;
    let mut query_count = 0usize;
    let mut finished = None;
    // Allow up to `DEFAULT_MAX_SUBQUERIES` (32) queries plus terminal steps.
    for _ in 0..40 {
        match machine.step(now, &h.crypto) {
            DnssecAction::Finished(report) => {
                finished = Some(report);
                break;
            }
            DnssecAction::Query { name, rtype } => {
                if fail_subquery_at == Some(query_count) {
                    machine.on_subquery_failed();
                } else {
                    let reply =
                        h.serve_subquery(&name, rtype, corrupt_ds, use_opt_out, nsec3_iters);
                    let resp_rtype = if mismatch_subquery && query_count == 0 {
                        RecordType::Txt
                    } else {
                        rtype
                    };
                    machine.on_response(&name, resp_rtype, &reply, now, &h.crypto);
                }
                query_count += 1;
                now = match clock_step {
                    1 => UnixTime::from_secs(now.seconds().saturating_add(500)),
                    2 => UnixTime::from_secs(now.seconds().saturating_sub(10)),
                    3 => UnixTime::from_secs(now.seconds().saturating_add(200_000)),
                    _ => now,
                };
            }
        }
    }

    let Some(report) = finished else {
        return Err("structured DnssecValidatorMachine failed to terminate in 40 steps".to_owned());
    };
    if qclass == DnsClass::Any
        && report.status
            != SecurityStatus::Bogus(BogusReason::UnsignableQueryClass(qclass.to_u16()))
    {
        return Err(format!(
            "expected UnsignableQueryClass for ANY, got {:?}",
            report.status
        ));
    }
    if qclass == DnsClass::In
        && scenario == 0
        && !corrupt_sig
        && !corrupt_ds
        && clock_step == 0
        && fail_subquery_at.is_none()
        && !mismatch_subquery
        && !matches!(report.status, SecurityStatus::Secure(_))
    {
        return Err(format!(
            "valid positive chain did not validate Secure: {:?}",
            report.status
        ));
    }
    if qclass == DnsClass::In
        && scenario == 8
        && !corrupt_ds
        && fail_subquery_at.is_none()
        && !mismatch_subquery
        && report.status != SecurityStatus::Bogus(BogusReason::InvalidCnameChain)
    {
        return Err(format!(
            "CNAME loop did not fail with InvalidCnameChain: {:?}",
            report.status
        ));
    }
    let _ = InsecureReason::UnsignedDelegation;
    Ok(())
}

fn run_structured_subquery_scenario(scenario: u8, flags: u8, extra: u8) -> Result<(), String> {
    let h = FuzzHierarchy::new(1_700_000_000);
    let root = Name::root();
    let com = Name::from_ascii("com.").unwrap_or_else(|_| Name::root());
    let ex = Name::from_ascii("example.com.").unwrap_or_else(|_| Name::root());
    let www = Name::from_ascii("www.example.com.").unwrap_or_else(|_| Name::root());
    let net = Name::from_ascii("net.").unwrap_or_else(|_| Name::root());
    let target = Name::from_ascii("target.net.").unwrap_or_else(|_| Name::root());
    let mid = Name::from_ascii("mid.example.com.").unwrap_or_else(|_| Name::root());
    let leaf = Name::from_ascii("sub.mid.example.com.").unwrap_or_else(|_| Name::root());
    let alt = Name::from_ascii("alt.com.").unwrap_or_else(|_| Name::root());
    let long_target = Name::from_ascii(&format!(
        "{}.{}.{}.net.",
        "a".repeat(62),
        "b".repeat(62),
        "c".repeat(62)
    ))
    .unwrap_or_else(|_| net.clone());
    let long_prefix_name = |base: &Name| {
        Name::from_ascii(&format!(
            "{}.{}.{}",
            "x".repeat(45),
            "y".repeat(45),
            base.to_fqdn()
        ))
        .unwrap_or_else(|_| base.clone())
    };
    let overflow_zone =
        Name::from_ascii(&format!("{}.com.", "x".repeat(63))).unwrap_or_else(|_| com.clone());
    let overflow_zone_fqdn = overflow_zone.to_fqdn();
    let overflow_q =
        Name::from_ascii(&format!("www.{overflow_zone_fqdn}")).unwrap_or_else(|_| www.clone());
    let (qname, qtype, initial) = if scenario == 15 {
        // Sign with `ex_zsk` (not `com_zsk`) so the validator skips the
        // optimistic `com.` fast path and actually issues `ChildDs` for
        // `overflow_zone`.
        let ov_a = in_rr(&overflow_q, 300, Rdata::A(Ipv4Addr::new(203, 0, 113, 15)));
        let ov_sig = h.sign(
            &ex,
            &h.ex_zsk,
            &overflow_q,
            300,
            overflow_q.dnssec_label_count() as u8,
            slice::from_ref(&ov_a),
        );
        (
            overflow_q.clone(),
            RecordType::A,
            make_response(
                &overflow_q,
                RecordType::A,
                DnsClass::In,
                Rcode::NoError,
                vec![ov_a, ov_sig],
                Vec::new(),
            ),
        )
    } else if scenario == 16 {
        // Sign with `ex_zsk` (not `com_zsk`) so `ChildDs` for `example.com.`
        // always executes `answer_chain_reaches_yxdomain_overflow`.
        let a_rr = in_rr(&www, 300, Rdata::A(Ipv4Addr::new(203, 0, 113, 16)));
        let a_sig = h.sign(&ex, &h.ex_zsk, &www, 300, 3, slice::from_ref(&a_rr));
        (
            www.clone(),
            RecordType::A,
            make_response(
                &www,
                RecordType::A,
                DnsClass::In,
                Rcode::NoError,
                vec![a_rr, a_sig],
                Vec::new(),
            ),
        )
    } else if scenario == 18 {
        // Sign with `mid` (not `ex_zsk`) so the validator skips the optimistic
        // `example.com.` fast path and always issues `ChildDs` for
        // `mid.example.com.`.
        let leaf_a = in_rr(&leaf, 300, Rdata::A(Ipv4Addr::new(203, 0, 113, 20)));
        let leaf_sig = h.sign(&mid, &h.ex_zsk, &leaf, 300, 4, slice::from_ref(&leaf_a));
        (
            leaf.clone(),
            RecordType::A,
            make_response(
                &leaf,
                RecordType::A,
                DnsClass::In,
                Rcode::NoError,
                vec![leaf_a, leaf_sig],
                Vec::new(),
            ),
        )
    } else {
        let a_rr = in_rr(&www, 300, Rdata::A(Ipv4Addr::new(203, 0, 113, 10)));
        let a_sig = h.sign(&ex, &h.ex_zsk, &www, 300, 3, slice::from_ref(&a_rr));
        (
            www.clone(),
            RecordType::A,
            make_response(
                &www,
                RecordType::A,
                DnsClass::In,
                Rcode::NoError,
                vec![a_rr, a_sig],
                Vec::new(),
            ),
        )
    };

    let mut limits = ValidationLimits::default();
    limits.nsec3.max_iterations = 4;
    limits.nsec3.max_hash_ops = 128;
    if scenario == 20 {
        if (flags & 0x01) != 0 {
            limits.max_chain_depth = 1;
        } else {
            limits.max_subqueries = 2;
        }
    }

    let mut machine = DnssecValidatorMachine::start(
        qname,
        qtype,
        DnsClass::In,
        initial,
        h.root_anchors(),
        &ZoneTrustSnapshot::empty(),
        limits,
    );

    let mut now = h.now;
    let mut finished = None;
    let mode = extra % 4;
    let mut ds_queries_seen = 0usize;

    for _ in 0..40 {
        match machine.step(now, &h.crypto) {
            DnssecAction::Finished(report) => {
                finished = Some(report);
                break;
            }
            DnssecAction::Query { name, rtype } => {
                let mut next_now = now;
                let reply = match (scenario, name.to_fqdn().as_str(), rtype) {
                    // 12: Non-NOERROR AnchorDnskey or ChildDnskey RCODE.
                    (12, ".", RecordType::Dnskey) if (flags & 0x01) == 0 => make_response(
                        &root,
                        RecordType::Dnskey,
                        DnsClass::In,
                        if (flags & 0x02) != 0 {
                            Rcode::ServFail
                        } else {
                            Rcode::NxDomain
                        },
                        Vec::new(),
                        Vec::new(),
                    ),
                    (12, "com.", RecordType::Dnskey) if (flags & 0x01) != 0 => make_response(
                        &com,
                        RecordType::Dnskey,
                        DnsClass::In,
                        if (flags & 0x02) != 0 {
                            Rcode::ServFail
                        } else {
                            Rcode::NxDomain
                        },
                        Vec::new(),
                        Vec::new(),
                    ),
                    // 13: Positive ChildDs edge cases.
                    (13, "com.", RecordType::Ds) => match mode {
                        0 => {
                            let ds = DsRecord {
                                key_tag: h.com_ksk.key_tag(),
                                algorithm: h.com_ksk.algorithm,
                                digest_type: DS_DIGEST_SHA256,
                                digest: compute_ds_digest(
                                    &h.crypto,
                                    &com,
                                    &h.com_ksk,
                                    DS_DIGEST_SHA256,
                                )
                                .unwrap_or_default(),
                            };
                            let rr = in_rr(&com, 1800, Rdata::Ds(ds));
                            make_response(
                                &com,
                                RecordType::Ds,
                                DnsClass::In,
                                Rcode::NxDomain,
                                vec![rr],
                                Vec::new(),
                            )
                        }
                        1 => {
                            // Only unsupported DS algorithm -> Insecure(UnsupportedAlgorithmOrDigest).
                            let ds = DsRecord {
                                key_tag: 1,
                                algorithm: 5, // RSA/SHA-1 unsupported
                                digest_type: DS_DIGEST_SHA1,
                                digest: vec![0xAA; 20],
                            };
                            let rr = in_rr(&com, 1800, Rdata::Ds(ds));
                            let sig =
                                h.sign(&root, &h.root_zsk, &com, 1800, 1, slice::from_ref(&rr));
                            make_response(
                                &com,
                                RecordType::Ds,
                                DnsClass::In,
                                Rcode::NoError,
                                vec![rr, sig],
                                Vec::new(),
                            )
                        }
                        2 => {
                            // Time-invalid RRSIG on DS -> SignatureTimeInvalid preserved.
                            let ds = DsRecord {
                                key_tag: h.com_ksk.key_tag(),
                                algorithm: h.com_ksk.algorithm,
                                digest_type: DS_DIGEST_SHA256,
                                digest: vec![0x11; 32],
                            };
                            let rr = in_rr(&com, 1800, Rdata::Ds(ds));
                            let sig = sign_rrset(
                                SignParams {
                                    zone: &root,
                                    key: &h.root_zsk,
                                    owner: &com,
                                    orig_ttl: 1800,
                                    rrsig_ttl: 1800,
                                    labels: 1,
                                    inception: 100,
                                    expiration: 200,
                                },
                                slice::from_ref(&rr),
                            )
                            .unwrap_or_else(|| in_rr(&com, 1800, Rdata::A(Ipv4Addr::UNSPECIFIED)));
                            make_response(
                                &com,
                                RecordType::Ds,
                                DnsClass::In,
                                Rcode::NoError,
                                vec![rr, sig],
                                Vec::new(),
                            )
                        }
                        _ => {
                            // Bad signature on DS -> collapsed to InvalidDsProof.
                            let ds = DsRecord {
                                key_tag: h.com_ksk.key_tag(),
                                algorithm: h.com_ksk.algorithm,
                                digest_type: DS_DIGEST_SHA256,
                                digest: vec![0x22; 32],
                            };
                            let rr = in_rr(&com, 1800, Rdata::Ds(ds));
                            let mut sig =
                                h.sign(&root, &h.root_zsk, &com, 1800, 1, slice::from_ref(&rr));
                            if let Rdata::Rrsig(ref mut r) = sig.rdata
                                && let Some(b) = r.signature.first_mut()
                            {
                                *b ^= 0xFF;
                            }
                            make_response(
                                &com,
                                RecordType::Ds,
                                DnsClass::In,
                                Rcode::NoError,
                                vec![rr, sig],
                                Vec::new(),
                            )
                        }
                    },
                    // 14: ChildDs signed DNAME redirect (NOERROR valid / bad synth / bad sig).
                    (14, "example.com.", RecordType::Ds) => {
                        let dname = in_rr(&com, 300, Rdata::Dname(net.clone()));
                        let mut dname_sig =
                            h.sign(&com, &h.com_zsk, &com, 300, 1, slice::from_ref(&dname));
                        if mode == 2
                            && let Rdata::Rrsig(ref mut r) = dname_sig.rdata
                            && let Some(b) = r.signature.first_mut()
                        {
                            *b ^= 0x55;
                        }
                        let synth_dest = if mode == 1 {
                            alt.clone()
                        } else {
                            Name::from_ascii("example.net.").unwrap_or_else(|_| net.clone())
                        };
                        let synth = in_rr(&ex, 0, Rdata::Cname(synth_dest));
                        make_response(
                            &ex,
                            RecordType::Ds,
                            DnsClass::In,
                            Rcode::NoError,
                            vec![dname, dname_sig, synth],
                            Vec::new(),
                        )
                    }
                    // 15: ChildDs signed DNAME with RCODE=YXDOMAIN direct overflow.
                    (15, qn, RecordType::Ds) if qn == overflow_zone_fqdn.as_str() => {
                        let dname = in_rr(&com, 300, Rdata::Dname(long_target.clone()));
                        let dname_sig =
                            h.sign(&com, &h.com_zsk, &com, 300, 1, slice::from_ref(&dname));
                        let mut ans = vec![dname, dname_sig];
                        if mode == 1 {
                            // Extra CNAME invalidates direct_overflow check.
                            ans.push(in_rr(&overflow_zone, 0, Rdata::Cname(alt.clone())));
                        }
                        make_response(
                            &overflow_zone,
                            RecordType::Ds,
                            DnsClass::In,
                            Rcode::YxDomain,
                            ans,
                            Vec::new(),
                        )
                    }
                    // 16: Multi-hop RCODE=YXDOMAIN chain in ChildDs.
                    (16, "example.com.", RecordType::Ds) => {
                        let hop_mid = long_prefix_name(&alt);
                        match mode {
                            0 => {
                                // DNAME -> valid synth CNAME -> downstream overflowing DNAME.
                                let d1 = in_rr(&com, 300, Rdata::Dname(hop_mid.clone()));
                                let d1s =
                                    h.sign(&com, &h.com_zsk, &com, 300, 1, slice::from_ref(&d1));
                                let synth_target = ex
                                    .synthesize_dname_target(&com, &hop_mid)
                                    .ok()
                                    .flatten()
                                    .unwrap_or_else(|| hop_mid.clone());
                                let synth = in_rr(&ex, 0, Rdata::Cname(synth_target));
                                let d2 = in_rr(&alt, 300, Rdata::Dname(long_target.clone()));
                                make_response(
                                    &ex,
                                    RecordType::Ds,
                                    DnsClass::In,
                                    Rcode::YxDomain,
                                    vec![d1, d1s, synth, d2],
                                    Vec::new(),
                                )
                            }
                            1 => {
                                // CNAME -> CNAME -> overflowing DNAME.
                                let c1 = in_rr(&ex, 300, Rdata::Cname(mid.clone()));
                                let c1s =
                                    h.sign(&com, &h.com_zsk, &ex, 300, 2, slice::from_ref(&c1));
                                let c2 = in_rr(&mid, 300, Rdata::Cname(hop_mid.clone()));
                                let d2 = in_rr(&alt, 300, Rdata::Dname(long_target.clone()));
                                make_response(
                                    &ex,
                                    RecordType::Ds,
                                    DnsClass::In,
                                    Rcode::YxDomain,
                                    vec![c1, c1s, c2, d2],
                                    Vec::new(),
                                )
                            }
                            2 => {
                                // Spurious YXDOMAIN: CNAME -> non-overflowing target.
                                let c1 = in_rr(&ex, 300, Rdata::Cname(target.clone()));
                                let c1s =
                                    h.sign(&com, &h.com_zsk, &ex, 300, 2, slice::from_ref(&c1));
                                make_response(
                                    &ex,
                                    RecordType::Ds,
                                    DnsClass::In,
                                    Rcode::YxDomain,
                                    vec![c1, c1s],
                                    Vec::new(),
                                )
                            }
                            _ => {
                                // Conflicting CNAMEs under YXDOMAIN -> InvalidDsProof.
                                let c1 = in_rr(&ex, 300, Rdata::Cname(target.clone()));
                                let c2 = in_rr(&ex, 300, Rdata::Cname(alt.clone()));
                                make_response(
                                    &ex,
                                    RecordType::Ds,
                                    DnsClass::In,
                                    Rcode::YxDomain,
                                    vec![c1, c2],
                                    Vec::new(),
                                )
                            }
                        }
                    }
                    (16, "www.example.com.", RecordType::Ds) => {
                        h.in_zone_ds_nsec(&com, &h.com_zsk, &www)
                    }
                    // 17: ChildDs signed CNAME redirect (NOERROR / NXDOMAIN / bad sig).
                    (17, "example.com.", RecordType::Ds) => {
                        let c1 = in_rr(&ex, 300, Rdata::Cname(target.clone()));
                        let mut c1s = h.sign(&com, &h.com_zsk, &ex, 300, 2, slice::from_ref(&c1));
                        if mode == 2
                            && let Rdata::Rrsig(ref mut r) = c1s.rdata
                            && let Some(b) = r.signature.first_mut()
                        {
                            *b ^= 0x33;
                        }
                        let rc = if mode == 1 {
                            Rcode::NxDomain
                        } else {
                            Rcode::NoError
                        };
                        make_response(
                            &ex,
                            RecordType::Ds,
                            DnsClass::In,
                            rc,
                            vec![c1, c1s],
                            Vec::new(),
                        )
                    }
                    // 18: ChildDs wildcard-expanded signed CNAME (NSEC / Opt-Out NSEC3 / missing proof).
                    (18, "mid.example.com.", RecordType::Ds) => {
                        let c1 = in_rr(&mid, 300, Rdata::Cname(target.clone()));
                        let c1s = h.sign(&ex, &h.ex_zsk, &mid, 300, 2, slice::from_ref(&c1));
                        let auth = match mode {
                            0 => {
                                // Valid NSEC covering `mid.example.com.` (apex -> apex wraps full zone).
                                let nsec = in_rr(
                                    &ex,
                                    300,
                                    Rdata::Nsec(NsecRecord::from_types(
                                        ex.clone(),
                                        &[RecordType::Soa, RecordType::Ns],
                                    )),
                                );
                                let ns =
                                    h.sign(&ex, &h.ex_zsk, &ex, 300, 2, slice::from_ref(&nsec));
                                vec![nsec, ns]
                            }
                            1 => {
                                // Opt-Out NSEC3 covering next closer -> LearnedInsecure(UnsignedDelegation).
                                let mut hb = Nsec3HashBudget {
                                    max_iterations: 4,
                                    max_hash_ops: 64,
                                    used_hash_ops: 0,
                                };
                                let ex_h =
                                    nsec3_hash(&h.crypto, &ex, b"", 0, &mut hb).unwrap_or([0; 20]);
                                let owner =
                                    make_nsec3_owner(&ex, &ex_h).unwrap_or_else(|| ex.clone());
                                let nsec3 = in_rr(
                                    &owner,
                                    300,
                                    Rdata::Nsec3(make_nsec3_record(
                                        NSEC3_HASH_SHA1,
                                        NSEC3_FLAG_OPT_OUT,
                                        0,
                                        Vec::new(),
                                        ex_h.to_vec(),
                                        &[RecordType::Soa, RecordType::Ns, RecordType::Dnskey],
                                    )),
                                );
                                let ns = h.sign(
                                    &ex,
                                    &h.ex_zsk,
                                    &owner,
                                    300,
                                    owner.dnssec_label_count() as u8,
                                    slice::from_ref(&nsec3),
                                );
                                vec![nsec3, ns]
                            }
                            _ => Vec::new(), // Missing wildcard proof -> Bogus.
                        };
                        make_response(
                            &mid,
                            RecordType::Ds,
                            DnsClass::In,
                            Rcode::NoError,
                            vec![c1, c1s],
                            auth,
                        )
                    }
                    // 19: ChildDs unexpected RCODE and denial failure paths.
                    (19, "example.com.", RecordType::Ds) => match mode {
                        0 => make_response(
                            &ex,
                            RecordType::Ds,
                            DnsClass::In,
                            Rcode::ServFail,
                            Vec::new(),
                            Vec::new(),
                        ),
                        1 => make_response(
                            &ex,
                            RecordType::Ds,
                            DnsClass::In,
                            Rcode::NoError,
                            Vec::new(),
                            Vec::new(),
                        ),
                        2 => {
                            let nsec = in_rr(
                                &ex,
                                300,
                                Rdata::Nsec(NsecRecord::from_types(
                                    com.clone(),
                                    &[RecordType::Ns, RecordType::Nsec],
                                )),
                            );
                            let mut sig =
                                h.sign(&com, &h.com_zsk, &ex, 300, 2, slice::from_ref(&nsec));
                            if let Rdata::Rrsig(ref mut r) = sig.rdata
                                && let Some(b) = r.signature.first_mut()
                            {
                                *b ^= 0x77;
                            }
                            make_response(
                                &ex,
                                RecordType::Ds,
                                DnsClass::In,
                                Rcode::NoError,
                                Vec::new(),
                                vec![make_soa(&com), nsec, sig],
                            )
                        }
                        _ => {
                            let nsec3 = in_rr(
                                &ex,
                                300,
                                Rdata::Nsec3(make_nsec3_record(
                                    NSEC3_HASH_SHA1,
                                    NSEC3_FLAG_OPT_OUT,
                                    99, // exceeds max_iterations=4
                                    Vec::new(),
                                    vec![0x01; 20],
                                    &[RecordType::Ns],
                                )),
                            );
                            let sig =
                                h.sign(&com, &h.com_zsk, &ex, 300, 2, slice::from_ref(&nsec3));
                            make_response(
                                &ex,
                                RecordType::Ds,
                                DnsClass::In,
                                Rcode::NoError,
                                Vec::new(),
                                vec![make_soa(&com), nsec3, sig],
                            )
                        }
                    },
                    // 21: Clock step backward / ancestor expiration during ChildDs / ChildDnskey.
                    (21, "com.", RecordType::Ds) => {
                        if (flags & 0x01) == 0 {
                            next_now = if (flags & 0x02) != 0 {
                                UnixTime::from_secs(now.seconds().saturating_sub(50))
                            } else {
                                UnixTime::from_secs(now.seconds().saturating_add(200_000))
                            };
                        }
                        h.serve_subquery(&name, rtype, false, false, 0)
                    }
                    (21, "com.", RecordType::Dnskey) => {
                        if (flags & 0x01) != 0 {
                            next_now = if (flags & 0x02) != 0 {
                                UnixTime::from_secs(now.seconds().saturating_sub(50))
                            } else {
                                UnixTime::from_secs(now.seconds().saturating_add(200_000))
                            };
                        }
                        h.serve_subquery(&name, rtype, false, false, 0)
                    }
                    _ => h.serve_subquery(&name, rtype, false, false, 0),
                };
                if rtype == RecordType::Ds {
                    ds_queries_seen += 1;
                }
                now = next_now;
                machine.on_response(&name, rtype, &reply, now, &h.crypto);
            }
        }
    }

    let Some(report) = finished else {
        return Err(format!(
            "subquery scenario {scenario} (flags={flags:#x} mode={mode}) failed to terminate"
        ));
    };
    let _ = ds_queries_seen;
    match scenario {
        12 if !matches!(
            report.status,
            SecurityStatus::Bogus(BogusReason::DnskeyAuthenticationFailed)
        ) =>
        {
            Err(format!(
                "scenario 12 expected DnskeyAuthenticationFailed, got {:?}",
                report.status
            ))
        }
        13 if mode == 0
            && !matches!(
                report.status,
                SecurityStatus::Bogus(BogusReason::InvalidDsProof)
            ) =>
        {
            Err(format!(
                "scenario 13 mode=0 expected InvalidDsProof, got {:?}",
                report.status
            ))
        }
        13 if mode == 1
            && !matches!(
                report.status,
                SecurityStatus::Insecure(InsecureReason::UnsupportedAlgorithmOrDigest)
            ) =>
        {
            Err(format!(
                "scenario 13 mode=1 expected UnsupportedAlgorithmOrDigest, got {:?}",
                report.status
            ))
        }
        13 if mode == 2
            && !matches!(
                report.status,
                SecurityStatus::Bogus(BogusReason::SignatureTimeInvalid)
            ) =>
        {
            Err(format!(
                "scenario 13 mode=2 expected SignatureTimeInvalid, got {:?}",
                report.status
            ))
        }
        13 if mode == 3
            && !matches!(
                report.status,
                SecurityStatus::Bogus(BogusReason::InvalidDsProof)
            ) =>
        {
            Err(format!(
                "scenario 13 mode=3 expected InvalidDsProof, got {:?}",
                report.status
            ))
        }
        14 if (mode == 1 || mode == 2)
            && !matches!(
                report.status,
                SecurityStatus::Bogus(BogusReason::InvalidDsProof)
            ) =>
        {
            Err(format!(
                "scenario 14 mode={mode} expected InvalidDsProof, got {:?}",
                report.status
            ))
        }
        15 if mode == 1
            && !matches!(
                report.status,
                SecurityStatus::Bogus(BogusReason::InvalidDsProof)
            ) =>
        {
            Err(format!(
                "scenario 15 mode=1 expected InvalidDsProof, got {:?}",
                report.status
            ))
        }
        15 if mode != 1
            && (ds_queries_seen < 2
                || matches!(
                    report.status,
                    SecurityStatus::Bogus(BogusReason::InvalidDsProof)
                )) =>
        {
            Err(format!(
                "scenario 15 mode={mode} expected ChildDs InZone (ds_queries={ds_queries_seen}), got {:?}",
                report.status
            ))
        }
        16 if mode <= 1
            && (ds_queries_seen < 2
                || matches!(
                    report.status,
                    SecurityStatus::Bogus(BogusReason::InvalidDsProof)
                )) =>
        {
            Err(format!(
                "scenario 16 mode={mode} expected ChildDs InZone (ds_queries={ds_queries_seen}), got {:?}",
                report.status
            ))
        }
        16 if mode >= 2
            && !matches!(
                report.status,
                SecurityStatus::Bogus(BogusReason::InvalidDsProof)
            ) =>
        {
            Err(format!(
                "scenario 16 mode={mode} expected InvalidDsProof, got {:?}",
                report.status
            ))
        }
        17 if mode == 2
            && !matches!(
                report.status,
                SecurityStatus::Bogus(BogusReason::InvalidDsProof)
            ) =>
        {
            Err(format!(
                "scenario 17 mode=2 expected InvalidDsProof, got {:?}",
                report.status
            ))
        }
        18 if mode == 0
            && (ds_queries_seen < 3
                || matches!(
                    report.status,
                    SecurityStatus::Bogus(BogusReason::InvalidDsProof)
                )) =>
        {
            Err(format!(
                "scenario 18 mode=0 expected ChildDs InZone (ds_queries={ds_queries_seen}), got {:?}",
                report.status
            ))
        }
        18 if mode == 1
            && !matches!(
                report.status,
                SecurityStatus::Insecure(InsecureReason::UnsignedDelegation)
            ) =>
        {
            Err(format!(
                "scenario 18 mode=1 expected UnsignedDelegation, got {:?}",
                report.status
            ))
        }
        18 if mode >= 2 && !matches!(report.status, SecurityStatus::Bogus(_)) => Err(format!(
            "scenario 18 mode={mode} expected Bogus, got {:?}",
            report.status
        )),
        19 if mode <= 1
            && !matches!(
                report.status,
                SecurityStatus::Bogus(BogusReason::InvalidDsProof)
            ) =>
        {
            Err(format!(
                "scenario 19 mode={mode} expected InvalidDsProof, got {:?}",
                report.status
            ))
        }
        19 if !matches!(report.status, SecurityStatus::Bogus(_)) => Err(format!(
            "scenario 19 mode={mode} expected Bogus, got {:?}",
            report.status
        )),
        20 if !matches!(
            report.status,
            SecurityStatus::Bogus(BogusReason::ChainBudgetExceeded)
        ) =>
        {
            Err(format!(
                "scenario 20 expected ChainBudgetExceeded, got {:?}",
                report.status
            ))
        }
        21 if !matches!(report.status, SecurityStatus::Bogus(_)) => Err(format!(
            "scenario 21 expected Bogus on clock jump, got {:?}",
            report.status
        )),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structured_subquery_scenarios_cover_all_paths() {
        for scenario in 12u8..=21 {
            for flags in [0u8, 1, 2, 3] {
                for extra in 0u8..=3 {
                    check_dnssec_validator_structured(&[scenario, flags, extra]).unwrap_or_else(
                        |err| {
                            panic!(
                                "subquery scenario={scenario} flags={flags:#x} extra={extra} failed: {err}"
                            )
                        },
                    );
                }
            }
        }
    }
}
