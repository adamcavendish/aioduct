#![no_main]

mod raw_and_rdata;
mod structured;

use std::net::{Ipv4Addr, Ipv6Addr};

use aioduct::__fuzz::doh3_proto::{
    DohRequestPhase, FUZZ_H3_REQUEST_REJECTED_CODE, RetryDisposition, check_doh3_proto,
    classify_doh3_stream_reset_retry,
};
use aioduct::__fuzz::doq_proto::check_doq_proto;
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

use crate::raw_and_rdata::{
    check_dnssec_rdata, check_name_from_ascii, check_raw_packet, check_svcb_rdata,
    check_tcp_framing,
};
use crate::structured::{StructuredWireInput, check_structured_roundtrip};

const MAX_INPUT_LEN: usize = 8192;
const LABEL_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    let raw_res = check_raw_packet(data);
    assert!(
        raw_res.is_ok(),
        "raw DNS wire invariant failed: {raw_res:?}"
    );

    let svcb_res = check_svcb_rdata(data);
    assert!(
        svcb_res.is_ok(),
        "raw SVCB/HTTPS RDATA invariant failed: {svcb_res:?}"
    );

    let dnssec_res = check_dnssec_rdata(data);
    assert!(
        dnssec_res.is_ok(),
        "raw DNSSEC RDATA invariant failed: {dnssec_res:?}"
    );

    let tcp_res = check_tcp_framing(data);
    assert!(
        tcp_res.is_ok(),
        "DNS TCP framing invariant failed: {tcp_res:?}"
    );

    let doq_res = check_doq_proto(data);
    assert!(
        doq_res.is_ok(),
        "DoQ protocol framing/padding invariant failed: {doq_res:?}"
    );

    let doh3_head = check_doh3_proto(data).unwrap_or_else(|err| {
        panic!("DoH3 protocol framing/control/response invariant failed: {err}");
    });
    check_doh3_stream_reset_invariants(data, doh3_head);

    if let Ok(text) = std::str::from_utf8(data) {
        let res = check_name_from_ascii(text);
        assert!(res.is_ok(), "DNS name ASCII invariant failed: {res:?}");
    }

    fuzz_structured(data);
});

fn check_doh3_stream_reset_invariants(data: &[u8], received_response_head: bool) {
    let phase = if received_response_head {
        DohRequestPhase::AfterHeaders
    } else {
        DohRequestPhase::BeforeHeaders
    };
    let mut raw_code_bytes = [0u8; 8];
    let copy_len = data.len().min(8);
    raw_code_bytes[..copy_len].copy_from_slice(&data[..copy_len]);
    let raw_code = u64::from_be_bytes(raw_code_bytes);
    let rejected_retry = classify_doh3_stream_reset_retry(FUZZ_H3_REQUEST_REJECTED_CODE, phase);
    let expected_rejected = if received_response_head {
        RetryDisposition::Terminal
    } else {
        RetryDisposition::Retryable
    };
    assert_eq!(
        rejected_retry, expected_rejected,
        "DoH3 H3_REQUEST_REJECTED retry classification disagreed with decoded header phase"
    );
    if raw_code != FUZZ_H3_REQUEST_REJECTED_CODE {
        assert_eq!(
            classify_doh3_stream_reset_retry(raw_code, phase),
            RetryDisposition::Terminal,
            "non-H3_REQUEST_REJECTED DoH3 stream reset was marked retryable"
        );
    }
}

fn fuzz_structured(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(input) = build_structured_input(&mut u) else {
        return;
    };
    let res = check_structured_roundtrip(input);
    assert!(
        res.is_ok(),
        "structured DNS wire round-trip invariant failed: {res:?}"
    );
}

fn build_structured_input(u: &mut Unstructured<'_>) -> arbitrary::Result<StructuredWireInput> {
    let base_zone = gen_domain(u, 1..=2)?;
    let q_prefix = gen_label(u, 1..=10)?;
    let qname = format!("{q_prefix}.{base_zone}.");
    let cname_target = format!("{}.{base_zone}.", gen_label(u, 1..=8)?);

    let soa_owner = if u.arbitrary::<bool>()? {
        format!("{base_zone}.")
    } else {
        gen_domain(u, 1..=2)?
    };
    let soa_mname = format!("ns1.{base_zone}.");
    let soa_rname = format!("hostmaster.{base_zone}.");

    let unknown_len = u.int_in_range(0usize..=64)?;
    let mut unknown_rdata = vec![0u8; unknown_len];
    u.fill_buffer(&mut unknown_rdata)?;

    let edns_opt_len = u.int_in_range(0usize..=32)?;
    let mut edns_opt_data = vec![0u8; edns_opt_len];
    u.fill_buffer(&mut edns_opt_data)?;

    let ipv4_bytes: [u8; 4] = u.arbitrary()?;
    let ipv6_bytes: [u8; 16] = u.arbitrary()?;

    let svcb_priority = match u.int_in_range(0u8..=3)? {
        0 => 0,
        1 => 1,
        2 => u16::MAX,
        _ => u.arbitrary()?,
    };
    let svcb_alpn_len = u.int_in_range(0usize..=32)?;
    let mut svcb_alpn_extra = vec![0u8; svcb_alpn_len];
    u.fill_buffer(&mut svcb_alpn_extra)?;

    let dnskey_pubkey_len = u.int_in_range(0usize..=64)?;
    let mut dnskey_pubkey = vec![0u8; dnskey_pubkey_len];
    u.fill_buffer(&mut dnskey_pubkey)?;
    let dnskey_algorithm = match u.int_in_range(0u8..=3)? {
        0 => 1,  // RSA/MD5 (RFC 6840 §5.5 key tag)
        1 => 8,  // RSASHA256
        2 => 13, // ECDSAP256SHA256
        _ => u.arbitrary()?,
    };
    let nsec3_salt_len = u.int_in_range(0usize..=16)?;
    let mut nsec3_salt = vec![0u8; nsec3_salt_len];
    u.fill_buffer(&mut nsec3_salt)?;

    Ok(StructuredWireInput {
        id: u.arbitrary()?,
        multicast: u.arbitrary()?,
        unicast_response: u.arbitrary()?,
        cache_flush: u.arbitrary()?,
        rd: u.arbitrary()?,
        cd: u.arbitrary()?,
        ad: u.arbitrary()?,
        aa: u.arbitrary()?,
        ra: u.arbitrary()?,
        qname,
        qtype: u.arbitrary()?,
        cname_target,
        ipv4: Ipv4Addr::from(ipv4_bytes),
        ipv6: Ipv6Addr::from(ipv6_bytes),
        soa_owner,
        soa_mname,
        soa_rname,
        soa_ttl: u.arbitrary()?,
        soa_minimum: u.arbitrary()?,
        answer_ttl: u.arbitrary()?,
        unknown_rtype: u.arbitrary()?,
        unknown_rdata,
        include_edns: u.arbitrary()?,
        udp_payload_size: u.arbitrary()?,
        extended_rcode: u.arbitrary()?,
        dnssec_ok: u.arbitrary()?,
        edns_opt_code: u.arbitrary()?,
        edns_opt_data,
        svcb_priority,
        svcb_use_https: u.arbitrary()?,
        svcb_root_target: u.arbitrary()?,
        svcb_param_mask: u.arbitrary()?,
        svcb_port: u.arbitrary()?,
        svcb_unknown_key: u.arbitrary()?,
        svcb_dohpath_variant: u.arbitrary()?,
        svcb_alpn_extra,
        dnskey_flags: u.arbitrary()?,
        dnskey_algorithm,
        dnskey_pubkey,
        rrsig_labels_offset: u.int_in_range(0u8..=3)?,
        rrsig_inception: u.arbitrary()?,
        rrsig_expiration: u.arbitrary()?,
        nsec3_flags: u.arbitrary()?,
        nsec3_iterations: u.arbitrary()?,
        nsec3_salt,
        nsec3_populated: u.arbitrary()?,
        use_wildcard_owner: u.arbitrary()?,
    })
}

fn gen_domain(
    u: &mut Unstructured<'_>,
    label_count: std::ops::RangeInclusive<usize>,
) -> arbitrary::Result<String> {
    let count = u.int_in_range(label_count)?;
    let mut labels = Vec::with_capacity(count);
    for _ in 0..count {
        labels.push(gen_label(u, 1..=12)?);
    }
    Ok(labels.join("."))
}

fn gen_label(
    u: &mut Unstructured<'_>,
    len_range: std::ops::RangeInclusive<usize>,
) -> arbitrary::Result<String> {
    let len = u.int_in_range(len_range)?;
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let idx = u.int_in_range(0..=LABEL_ALPHABET.len() - 1)?;
        out.push(char::from(LABEL_ALPHABET[idx]));
    }
    Ok(out)
}
