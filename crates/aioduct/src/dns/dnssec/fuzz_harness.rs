//! Deterministic fuzz harness for the pure Sans-IO DNSSEC validator engine.
//!
//! Uses [`MockDnssecCrypto`] (pure-Rust FIPS 180-4 SHA-1 + `crate::sha256` +
//! deterministic mock signature oracle) so libFuzzer exercises NSEC, NSEC3,
//! RRSIG time/budget logic, CNAME/DNAME chains, and trust-chain walks without
//! FFI overhead.

#![forbid(unsafe_code)]

use super::algorithms::{
    DNSSEC_ALG_ECDSAP256SHA256, DNSSEC_ALG_ED25519, DNSSEC_ALG_RSASHA256, DS_DIGEST_SHA1,
    DS_DIGEST_SHA256, DsSelection, MockDnssecCrypto, RSA_MAX_MODULUS_BITS, RSA_MIN_MODULUS_BITS,
    parse_rsa_dnskey_components, select_preferred_ds_records,
};
use super::nsec3::{decode_base32hex, decode_base32hex_sha1, encode_base32hex};
use super::trust_anchor::{TrustAnchor, TrustAnchorStore, compute_ds_digest};
use super::validator::{DnssecAction, DnssecValidatorMachine, ValidationLimits, ZoneTrustSnapshot};
use super::{BogusReason, SecurityStatus};
use crate::core::time::UnixTime;
use crate::dns::wire::{
    DNSKEY_FLAG_ZONE, DNSKEY_PROTOCOL_DNSSEC, DnsClass, DnskeyRecord, DsRecord, Message, Name,
    Rcode, Rdata, RecordType, WireMode, decode_message, decode_message_resilient,
};

/// Fuzz base32hex codec, RSA DNSKEY parser, and DS selection invariants on
/// arbitrary bytes.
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

    // 2. RSA DNSKEY component parser invariant.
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

    // 3. DS selection never selects unsupported algorithms or mixes SHA-1 with SHA-2.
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
