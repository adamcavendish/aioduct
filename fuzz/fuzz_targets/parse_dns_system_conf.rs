#![no_main]

use std::net::{Ipv4Addr, Ipv6Addr};

use aioduct::__fuzz::dns_system_conf::{
    StructuredSystemConfInput, check_raw_all, check_structured,
};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 8192;
const LABEL_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-";
const ZONE_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_-";

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    let raw_res = check_raw_all(data);
    assert!(
        raw_res.is_ok(),
        "raw DNS system_conf invariant failed: {raw_res:?}"
    );

    fuzz_structured(data);
});

fn fuzz_structured(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(input) = build_structured_input(&mut u) else {
        return;
    };
    let res = check_structured(input);
    assert!(
        res.is_ok(),
        "structured DNS system_conf invariant failed: {res:?}"
    );
}

fn build_structured_input(
    u: &mut Unstructured<'_>,
) -> arbitrary::Result<StructuredSystemConfInput> {
    let ipv4_a = non_unspecified_ipv4(u)?;
    let ipv4_b = non_unspecified_ipv4(u)?;
    let ipv6_a = non_special_ipv6(u)?;
    let ipv6_b = non_special_ipv6(u)?;

    // Generate 1..=10 search domains so Kubernetes-style >6 domain / >255 byte lists are exercised.
    let search_count = u.int_in_range(1usize..=10)?;
    let mut search_domains = Vec::with_capacity(search_count);
    for idx in 0..search_count {
        let base = gen_domain(u, 2..=4)?;
        let trailing = if u.arbitrary::<bool>()? { "." } else { "" };
        search_domains.push(format!("ns-{idx}.{base}{trailing}"));
    }

    let single_domain = gen_domain(u, 2..=3)?;
    let macos_filename = gen_domain(u, 2..=3)?;
    let macos_explicit_domain = if u.arbitrary::<bool>()? {
        Some(gen_domain(u, 2..=3)?)
    } else {
        None
    };
    let macos_search_order = if u.arbitrary::<bool>()? {
        Some(u.int_in_range(0u32..=1000)?)
    } else {
        None
    };

    let zone_id = gen_string(u, ZONE_ALPHABET, 1..=8)?;
    let nss_unknown_module = format!("mod_{}", gen_string(u, ZONE_ALPHABET, 1..=8)?);
    let host_name = gen_domain(u, 2..=3)?;
    let host_alias = format!("alias-{}", gen_string(u, ZONE_ALPHABET, 1..=8)?);

    Ok(StructuredSystemConfInput {
        use_bom: u.arbitrary()?,
        use_crlf: u.arbitrary()?,
        ipv4_a,
        ipv4_b,
        ipv6_a,
        ipv6_b,
        zone_id,
        custom_port: u.arbitrary()?,
        override_port: u.arbitrary()?,
        ndots: u.int_in_range(0u32..=32)?,
        timeout_secs: u.int_in_range(0u64..=120)?,
        options_timeout_secs: u.int_in_range(0u64..=120)?,
        attempts: u.int_in_range(0u32..=20)?,
        rotate: u.arbitrary()?,
        edns0: u.arbitrary()?,
        use_vc: u.arbitrary()?,
        trust_ad: u.arbitrary()?,
        no_aaaa: u.arbitrary()?,
        no_reload: u.arbitrary()?,
        domain_wins_over_search: u.arbitrary()?,
        search_domains,
        single_domain,
        lookup_bind_first: u.arbitrary()?,
        include_openbsd_lookup: u.arbitrary()?,
        use_stub_nameserver: u.arbitrary()?,
        nss_files_first: u.arbitrary()?,
        nss_has_resolve: u.arbitrary()?,
        nss_has_non_default_action: u.arbitrary()?,
        nss_unknown_module,
        macos_filename,
        macos_explicit_domain,
        macos_search_order,
        macos_mdns: u.arbitrary()?,
        win_metric_a: u.int_in_range(0u32..=100)?,
        win_metric_b: u.int_in_range(0u32..=100)?,
        win_sep_idx: u.arbitrary()?,
        host_name,
        host_alias,
    })
}

fn non_unspecified_ipv4(u: &mut Unstructured<'_>) -> arbitrary::Result<Ipv4Addr> {
    let mut octets: [u8; 4] = u.arbitrary()?;
    if octets == [0, 0, 0, 0] || octets == [10, 255, 255, 1] {
        octets = [192, 0, 2, 53];
    }
    Ok(Ipv4Addr::from(octets))
}

fn non_special_ipv6(u: &mut Unstructured<'_>) -> arbitrary::Result<Ipv6Addr> {
    let mut segs: [u16; 8] = u.arbitrary()?;
    let addr = Ipv6Addr::from(segs);
    // Keep away from ::, ::ffff:0.0.0.0, and fec0::/10 so structured tests can
    // assert retention cleanly.
    if std::net::IpAddr::V6(addr).to_canonical().is_unspecified() || (segs[0] & 0xffc0) == 0xfec0 {
        segs[0] = 0x2001;
        segs[1] = 0x0db8;
        segs[7] = 1;
    }
    Ok(Ipv6Addr::from(segs))
}

fn gen_domain(
    u: &mut Unstructured<'_>,
    label_count: std::ops::RangeInclusive<usize>,
) -> arbitrary::Result<String> {
    let count = u.int_in_range(label_count)?;
    let mut labels = Vec::with_capacity(count);
    for _ in 0..count {
        labels.push(gen_string(u, LABEL_ALPHABET, 1..=12)?);
    }
    Ok(labels.join("."))
}

fn gen_string(
    u: &mut Unstructured<'_>,
    alphabet: &[u8],
    len_range: std::ops::RangeInclusive<usize>,
) -> arbitrary::Result<String> {
    let len = u.int_in_range(len_range)?;
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let idx = u.int_in_range(0..=alphabet.len() - 1)?;
        out.push(char::from(alphabet[idx]));
    }
    Ok(out)
}
