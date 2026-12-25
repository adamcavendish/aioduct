#![allow(missing_docs)]
#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use super::assemble_unix_snapshot;
use super::macos_resolver::{
    RawScDynamicStoreDns, parse_macos_resolver_file, parse_sc_dynamic_store_dns, sort_domain_routes,
};
use super::nsswitch::parse_nsswitch_hosts;
use super::resolv_conf::parse_resolv_conf;
use super::windows_parse::{
    WindowsAdapterDns, build_windows_search_domains, decode_utf16_nul_terminated,
    extract_windows_name_servers, is_deprecated_site_local_ipv6, parse_windows_search_list,
};
use crate::AddressFamily;
use crate::dns::addr_select::{
    AddressSelectionPolicy, MAX_SCOPE_VALUE, SourceAddressInfo, SourceMobility,
    normalize_probe_target, sort_destinations, source_info_from_probed_local,
};
use crate::dns::config::{
    DEFAULT_DNS_PORT, DomainRoute, LookupSource, MAX_ATTEMPTS, MAX_NDOTS, MAX_TIMEOUT_SECS,
    NameServer, NameServerProtocol, canonicalize_domain, parse_ip_stripping_zone,
    parse_nameserver_addr,
};
use crate::dns::hosts::HostsTable;

/// Structured fuzz input exercising all system DNS configuration parsers and
/// their cross-module invariants.
#[derive(Clone, Debug)]
pub struct StructuredSystemConfInput {
    pub use_bom: bool,
    pub use_crlf: bool,
    pub ipv4_a: Ipv4Addr,
    pub ipv4_b: Ipv4Addr,
    pub ipv6_a: Ipv6Addr,
    pub ipv6_b: Ipv6Addr,
    pub zone_id: String,
    pub custom_port: u16,
    pub override_port: u16,
    pub ndots: u32,
    pub timeout_secs: u64,
    pub options_timeout_secs: u64,
    pub attempts: u32,
    pub rotate: bool,
    pub edns0: bool,
    pub use_vc: bool,
    pub trust_ad: bool,
    pub no_aaaa: bool,
    pub no_reload: bool,
    pub domain_wins_over_search: bool,
    pub search_domains: Vec<String>,
    pub single_domain: String,
    pub lookup_bind_first: bool,
    pub include_openbsd_lookup: bool,
    pub use_stub_nameserver: bool,
    pub nss_files_first: bool,
    pub nss_has_resolve: bool,
    pub nss_has_non_default_action: bool,
    pub nss_unknown_module: String,
    pub macos_filename: String,
    pub macos_explicit_domain: Option<String>,
    pub macos_search_order: Option<u32>,
    pub macos_mdns: bool,
    pub win_metric_a: u32,
    pub win_metric_b: u32,
    pub win_sep_idx: u8,
    pub host_name: String,
    pub host_alias: String,
}

pub fn check_raw_all(data: &[u8]) -> Result<(), String> {
    let hosts = HostsTable::parse_lossy(data);
    verify_hosts_table(&hosts, data)?;

    // Exercise UTF-16 NUL-terminated decoder on arbitrary byte pairs.
    let utf16_units: Vec<u16> = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&chunk| u16::from_le_bytes(chunk))
        .collect();
    let decoded_utf16 = decode_utf16_nul_terminated(&utf16_units);
    if decoded_utf16.contains('\0') {
        return Err("decode_utf16_nul_terminated retained a NUL character".to_owned());
    }

    if let Ok(text) = std::str::from_utf8(data) {
        check_raw_text(text, hosts.clone())?;
    }
    let lossy = String::from_utf8_lossy(data);
    check_raw_text(&lossy, hosts)?;

    Ok(())
}

fn check_raw_text(text: &str, hosts: HostsTable) -> Result<(), String> {
    let resolv = parse_resolv_conf(text);
    if resolv.options.ndots > MAX_NDOTS {
        return Err(format!(
            "resolv ndots exceeded max: {}",
            resolv.options.ndots
        ));
    }
    if resolv.options.attempts == 0 || resolv.options.attempts > MAX_ATTEMPTS {
        return Err(format!(
            "resolv attempts out of range: {}",
            resolv.options.attempts
        ));
    }
    if resolv.options.timeout < Duration::from_secs(1)
        || resolv.options.timeout > Duration::from_secs(MAX_TIMEOUT_SECS)
    {
        return Err(format!(
            "resolv timeout out of range: {:?}",
            resolv.options.timeout
        ));
    }
    verify_unique(&resolv.name_servers, "resolv name_servers")?;
    for ns in &resolv.name_servers {
        if ns.addr.port() == 0 || ns.addr.ip().to_canonical().is_unspecified() {
            return Err(format!("resolv parsed invalid nameserver: {:?}", ns.addr));
        }
    }
    verify_canonical_unique_domains(&resolv.search, "resolv search")?;
    if let Some(ref explicit) = resolv.explicit_lookup_order {
        if explicit.is_empty() || explicit.len() > 2 {
            return Err(format!("invalid explicit_lookup_order: {explicit:?}"));
        }
        verify_unique(explicit, "resolv explicit_lookup_order")?;
        if resolv.options.lookup_order != *explicit {
            return Err(
                "resolv explicit_lookup_order disagrees with options.lookup_order".to_owned(),
            );
        }
    }

    if let Some(nss) = parse_nsswitch_hosts(text) {
        if nss.lookup_order.len() > 2 {
            return Err(format!("nss lookup_order too long: {:?}", nss.lookup_order));
        }
        verify_unique(&nss.lookup_order, "nss lookup_order")?;
    }

    let snap = assemble_unix_snapshot(text, hosts, Some(text), Some(text));
    if !snap.topology_matches(&snap) {
        return Err("SystemConfigSnapshot::topology_matches is not reflexive".to_owned());
    }
    if snap.topology_fingerprint() != snap.topology_fingerprint() {
        return Err("SystemConfigSnapshot::topology_fingerprint is non-deterministic".to_owned());
    }

    // Exercise RFC 6724 gai.conf parser & two-pass destination sorting invariants.
    let policy = AddressSelectionPolicy::parse_gai_conf(text);
    let sample_addrs: Vec<SocketAddr> = vec![
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 9, 0, 0, 0, 0, 1)),
            443,
        ),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 443),
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1)),
            443,
        ),
        SocketAddr::new(
            IpAddr::V6(Ipv4Addr::new(198, 51, 100, 1).to_ipv6_mapped()),
            443,
        ),
        SocketAddr::new(
            IpAddr::V6(Ipv4Addr::new(203, 0, 113, 1).to_ipv6_mapped()),
            443,
        ),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)), 443),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)), 443),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0xfd11, 0, 0, 0, 0, 0, 0, 1)), 443),
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2002, 0xc633, 0x6401, 0, 0, 0, 0, 1)),
            443,
        ),
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0, 0x4136, 0xe378, 0, 0, 0, 1)),
            443,
        ),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 1)), 443),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x3ffe, 0, 0, 0, 0, 0, 0, 1)), 443),
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0xc000, 0x0201)),
            443,
        ),
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0xc000, 0x0201)),
            443,
        ),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 443),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 443),
        SocketAddr::new(IpAddr::V6(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped()), 443),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)), 443),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)), 443),
        // Duplicate destination verifies multiset preservation.
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 443),
    ];
    for &addr in &sample_addrs {
        if policy.scope(addr.ip()) > MAX_SCOPE_VALUE {
            return Err(format!("RFC 6724 scope exceeded 0x0F for {addr}"));
        }
        if let Some(target) = normalize_probe_target(addr)
            && (target.port() == 0 || target.ip().to_canonical().is_unspecified())
        {
            return Err(format!(
                "normalize_probe_target produced invalid target {target}"
            ));
        }
        if let Some(probed) = source_info_from_probed_local(addr.ip(), addr.ip())
            && (probed.addr.to_canonical().is_unspecified()
                || probed.addr.to_canonical().is_multicast())
        {
            return Err(format!(
                "source_info_from_probed_local accepted forbidden source {:?}",
                probed.addr
            ));
        }
    }
    let source_for = |idx: usize, dst: SocketAddr| -> Option<SourceAddressInfo> {
        if idx % 7 == 0 {
            return None;
        }
        match dst.ip() {
            IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => Some(SourceAddressInfo::from_ip(
                IpAddr::V6(Ipv4Addr::new(198, 51, 100, 2).to_ipv6_mapped()),
            )),
            IpAddr::V6(v6) if v6.is_loopback() => Some(SourceAddressInfo {
                mobility: SourceMobility::HomeAndCareOf,
                ..SourceAddressInfo::from_ip(IpAddr::V6(Ipv6Addr::LOCALHOST))
            }),
            IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80 => Some(SourceAddressInfo {
                deprecated: true,
                mobility: SourceMobility::CareOf,
                ..SourceAddressInfo::from_ip(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2)))
            }),
            IpAddr::V6(v6) if (v6.segments()[0] & 0xfe00) == 0xfc00 => Some(SourceAddressInfo {
                mobility: SourceMobility::Home,
                encapsulated: true,
                ..SourceAddressInfo::from_ip(IpAddr::V6(Ipv6Addr::new(0xfd11, 0, 0, 0, 0, 0, 0, 2)))
            }),
            IpAddr::V6(v6) if v6.segments()[0] == 0x2002 => Some(SourceAddressInfo {
                mobility: SourceMobility::CareOf,
                ..SourceAddressInfo::from_ip(IpAddr::V6(Ipv6Addr::new(
                    0x2002, 0xc633, 0x6401, 0, 0, 0, 0, 2,
                )))
            }),
            IpAddr::V6(_) => Some(SourceAddressInfo::from_ip(IpAddr::V6(Ipv6Addr::new(
                0x2001, 0xdb8, 1, 0, 0, 0, 0, 2,
            )))),
            IpAddr::V4(v4) if v4.is_loopback() => {
                Some(SourceAddressInfo::from_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)))
            }
            IpAddr::V4(_) => Some(SourceAddressInfo::from_ip(IpAddr::V4(Ipv4Addr::new(
                198, 51, 100, 2,
            )))),
        }
    };
    let mut sorted_once = sample_addrs.clone();
    sort_destinations(&mut sorted_once, &policy, |_, dst| source_for(1, dst));
    let mut sorted_twice = sorted_once.clone();
    sort_destinations(&mut sorted_twice, &policy, |_, dst| source_for(1, dst));
    if sorted_once != sorted_twice {
        return Err("RFC 6724 sort_destinations is not idempotent".to_owned());
    }
    // Also exercise None (unreachable) mix.
    let mut sorted_mixed = sample_addrs.clone();
    sort_destinations(&mut sorted_mixed, &policy, source_for);
    let mut expected_set = sample_addrs;
    let mut actual_set = sorted_once;
    expected_set.sort_unstable();
    actual_set.sort_unstable();
    if expected_set != actual_set {
        return Err("RFC 6724 sort_destinations did not preserve address multiset".to_owned());
    }
    let mut actual_mixed_set = sorted_mixed;
    actual_mixed_set.sort_unstable();
    if expected_set != actual_mixed_set {
        return Err(
            "RFC 6724 sort_destinations with unreachable entries did not preserve multiset"
                .to_owned(),
        );
    }

    let first_line = text.lines().next().unwrap_or("");
    for filename in ["corp.example", first_line] {
        if let Some(parsed) = parse_macos_resolver_file(filename, text) {
            verify_canonical_domain(&parsed.route.domain, "macos route domain")?;
            verify_unique(&parsed.route.name_servers, "macos name_servers")?;
            for ns in &parsed.route.name_servers {
                if ns.addr.port() == 0 || ns.addr.ip().to_canonical().is_unspecified() {
                    return Err(format!("macos parsed invalid nameserver: {:?}", ns.addr));
                }
                let expected_proto = if parsed.options.use_vc {
                    NameServerProtocol::Tcp
                } else {
                    NameServerProtocol::Udp
                };
                if ns.protocol != expected_proto {
                    return Err("macos nameserver protocol disagrees with use_vc".to_owned());
                }
            }
            verify_canonical_unique_domains(&parsed.search, "macos search")?;
            if let Some(timeout) = parsed.route.timeout
                && (timeout < Duration::from_secs(1)
                    || timeout > Duration::from_secs(MAX_TIMEOUT_SECS))
            {
                return Err(format!("macos timeout out of range: {timeout:?}"));
            }
        }
    }

    let win_search = parse_windows_search_list(text);
    verify_canonical_unique_domains(&win_search, "windows search list")?;

    for token in text.split_ascii_whitespace().take(64) {
        if let Some(ip) = parse_ip_stripping_zone(token) {
            if token.contains('%') && !ip.is_ipv6() {
                return Err(format!("IPv4 accepted with zone suffix: {token:?}"));
            }
            if parse_nameserver_addr(token, 0).is_some() {
                return Err(format!(
                    "parse_nameserver_addr accepted default_port=0 for bare IP: {token:?}"
                ));
            }
        }
        if let Some(sock) = parse_nameserver_addr(token, DEFAULT_DNS_PORT)
            && sock.port() == 0
        {
            return Err(format!("parse_nameserver_addr returned port 0: {token:?}"));
        }
        if let Some(canon) = canonicalize_domain(token) {
            verify_canonical_domain(&canon, "canonicalize_domain")?;
        }
    }

    Ok(())
}

fn verify_hosts_table(hosts: &HostsTable, raw: &[u8]) -> Result<(), String> {
    let host_count = hosts.len();
    if hosts.is_empty() != (host_count == 0) {
        return Err("HostsTable::is_empty disagrees with len()".to_owned());
    }
    let probe_text = String::from_utf8_lossy(raw);
    let probes = [
        "localhost",
        "LOCALHOST.",
        "example.com",
        probe_text.lines().next().unwrap_or(""),
    ];
    for probe in probes {
        let ips = hosts.lookup_ips(probe);
        let sock_all = hosts.lookup(probe, 80);
        if ips.is_some() != sock_all.is_some() {
            return Err("HostsTable::lookup_ips disagrees with lookup".to_owned());
        }
        if let Some(ips) = ips {
            verify_unique(ips, "HostsTable ips")?;
            if let Some(v4) = hosts.lookup_with_family(probe, 80, AddressFamily::Ipv4Only) {
                verify_unique(&v4, "HostsTable Ipv4Only")?;
                if !v4.iter().all(SocketAddr::is_ipv4) {
                    return Err("HostsTable Ipv4Only returned non-IPv4".to_owned());
                }
            }
            if let Some(v6) = hosts.lookup_with_family(probe, 80, AddressFamily::Ipv6Only) {
                verify_unique(&v6, "HostsTable Ipv6Only")?;
                if !v6
                    .iter()
                    .all(|addr| addr.is_ipv6() && addr.ip().to_canonical().is_ipv6())
                {
                    return Err(
                        "HostsTable Ipv6Only returned non-IPv6 or IPv4-mapped IPv6".to_owned()
                    );
                }
            }
        }
    }
    Ok(())
}

pub fn check_structured(input: StructuredSystemConfInput) -> Result<(), String> {
    let nl = if input.use_crlf { "\r\n" } else { "\n" };
    let bom = if input.use_bom { "\u{feff}" } else { "" };

    check_structured_resolv_and_nss(&input, bom, nl)?;
    check_structured_macos(&input, bom, nl)?;
    check_structured_windows(&input)?;
    check_structured_hosts(&input, bom, nl)?;

    Ok(())
}

fn check_structured_resolv_and_nss(
    input: &StructuredSystemConfInput,
    bom: &str,
    nl: &str,
) -> Result<(), String> {
    let ns1_ip = if input.use_stub_nameserver {
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53))
    } else {
        IpAddr::V4(input.ipv4_a)
    };
    let port = if input.custom_port == 0 {
        5353
    } else {
        input.custom_port
    };

    let mut resolv_text = format!("{bom}# generated resolv.conf{nl}; semicolon comment{nl}");
    resolv_text.push_str(&format!("nameserver {ns1_ip} # primary{nl}"));
    resolv_text.push_str(&format!("nameserver {ns1_ip} ; duplicate{nl}"));
    resolv_text.push_str(&format!(
        "nameserver {}%{} # v6 zoned{nl}",
        input.ipv6_a, input.zone_id
    ));
    resolv_text.push_str(&format!("nameserver [{}]:{port}{nl}", input.ipv6_b));
    resolv_text.push_str(&format!(
        "nameserver {}:0 # port 0 ignored{nl}",
        input.ipv4_b
    ));

    let search_line = format!("search {}{nl}", input.search_domains.join(" "));
    let domain_line = format!("domain {}.{nl}", input.single_domain.to_ascii_uppercase());
    if input.domain_wins_over_search {
        resolv_text.push_str(&search_line);
        resolv_text.push_str(&domain_line);
    } else {
        resolv_text.push_str(&domain_line);
        resolv_text.push_str(&search_line);
    }

    let mut opt_tokens = vec![
        format!("ndots:{}", input.ndots),
        format!("timeout:{}", input.timeout_secs),
        format!("attempts:{}", input.attempts),
    ];
    if input.rotate {
        opt_tokens.push("rotate".to_owned());
    }
    if input.edns0 {
        opt_tokens.push("edns0".to_owned());
    }
    if input.use_vc {
        opt_tokens.push("use-vc".to_owned());
    }
    if input.trust_ad {
        opt_tokens.push("trust-ad".to_owned());
    }
    if input.no_aaaa {
        opt_tokens.push("no-aaaa".to_owned());
    }
    if input.no_reload {
        opt_tokens.push("no-reload".to_owned());
    }
    resolv_text.push_str(&format!("options {}{nl}", opt_tokens.join(" ")));

    if input.include_openbsd_lookup {
        if input.lookup_bind_first {
            resolv_text.push_str(&format!("lookup BIND file yp{nl}"));
        } else {
            resolv_text.push_str(&format!("lookup file BIND yp{nl}"));
        }
    }

    let parsed = parse_resolv_conf(&resolv_text);

    // Verify expected deduplicated nameserver list.
    let mut expected_ns = Vec::new();
    for sock in [
        SocketAddr::new(ns1_ip, DEFAULT_DNS_PORT),
        SocketAddr::new(IpAddr::V6(input.ipv6_a), DEFAULT_DNS_PORT),
        SocketAddr::new(IpAddr::V6(input.ipv6_b), port),
    ] {
        if let Ok(server) = NameServer::udp(sock)
            && !expected_ns.contains(&server)
        {
            expected_ns.push(server);
        }
    }
    if parsed.name_servers != expected_ns {
        return Err(format!(
            "structured resolv name_servers mismatch: got {:?}, expected {:?}",
            parsed.name_servers, expected_ns
        ));
    }

    // Verify search vs domain last-directive-wins and no 6-domain/255-byte truncation.
    let mut expected_search = Vec::new();
    if input.domain_wins_over_search {
        if let Some(d) = canonicalize_domain(&input.single_domain) {
            expected_search.push(d);
        }
    } else {
        for raw in &input.search_domains {
            if let Some(d) = canonicalize_domain(raw)
                && !expected_search.contains(&d)
            {
                expected_search.push(d);
            }
        }
    }
    if parsed.search != expected_search {
        return Err(format!(
            "structured resolv search mismatch: got {:?}, expected {:?}",
            parsed.search, expected_search
        ));
    }

    // Verify clamped numeric options and flags.
    let expected_ndots = input.ndots.min(u32::from(MAX_NDOTS)) as u8;
    let expected_timeout = Duration::from_secs(input.timeout_secs.clamp(1, MAX_TIMEOUT_SECS));
    let expected_attempts = input.attempts.clamp(1, u32::from(MAX_ATTEMPTS)) as u8;
    if parsed.options.ndots != expected_ndots
        || parsed.options.timeout != expected_timeout
        || parsed.options.attempts != expected_attempts
        || parsed.options.rotate != input.rotate
        || parsed.options.use_vc != input.use_vc
        || parsed.options.trust_ad != input.trust_ad
        || parsed.options.no_aaaa != input.no_aaaa
        || parsed.options.no_reload != input.no_reload
    {
        return Err("structured resolv options mismatch".to_owned());
    }

    // Build nsswitch.conf with backslash continuation, comments, actions, and second hosts line.
    let mut nss_tokens: Vec<String> = Vec::new();
    if input.nss_files_first {
        nss_tokens.push("files".to_owned());
        if input.nss_has_non_default_action {
            nss_tokens.push("[NOTFOUND = return]".to_owned());
        } else {
            nss_tokens.push("[SUCCESS=return NOTFOUND=continue]".to_owned());
        }
        if input.nss_has_resolve {
            nss_tokens.push("resolve [!UNAVAIL=return]".to_owned());
        }
        nss_tokens.push("dns".to_owned());
    } else {
        if input.nss_has_resolve {
            nss_tokens.push("resolve [!UNAVAIL=return]".to_owned());
        }
        nss_tokens.push("dns".to_owned());
        nss_tokens.push("files".to_owned());
    }
    nss_tokens.push(input.nss_unknown_module.clone());

    let split_at = nss_tokens.len() / 2;
    let first_half = nss_tokens[..split_at].join(" ");
    let second_half = nss_tokens[split_at..].join(" ");
    let nss_text = format!(
        "{bom}# nsswitch.conf{nl}passwd: files{nl}hosts: {first_half} \\{nl}       {second_half} # inline{nl}hosts: dns files{nl}"
    );

    let parsed_nss = parse_nsswitch_hosts(&nss_text)
        .ok_or_else(|| "structured nsswitch failed to parse hosts line".to_owned())?;
    let expected_nss_order = if input.nss_files_first {
        vec![LookupSource::Files, LookupSource::Dns]
    } else {
        vec![LookupSource::Dns, LookupSource::Files]
    };
    if parsed_nss.lookup_order != expected_nss_order {
        return Err(format!(
            "structured nss lookup_order mismatch: got {:?}, expected {:?}",
            parsed_nss.lookup_order, expected_nss_order
        ));
    }

    // Verify assemble_unix_snapshot precedence rules including structured gai.conf.
    let gai_text = format!(
        "{bom}reload yes{nl}precedence ::ffff:0:0/96 100{nl}precedence {}/128 80{nl}scopev4 {}/32 2{nl}",
        input.ipv6_a, input.ipv4_a
    );
    let snap = assemble_unix_snapshot(
        &resolv_text,
        HostsTable::default(),
        Some(&nss_text),
        Some(&gai_text),
    );
    if snap
        .config
        .address_selection_policy()
        .precedence(IpAddr::V6(input.ipv6_a))
        != 80
    {
        return Err(
            "assemble_unix_snapshot did not apply structured gai.conf precedence".to_owned(),
        );
    }
    if input.include_openbsd_lookup {
        let expected_openbsd = if input.lookup_bind_first {
            vec![LookupSource::Dns, LookupSource::Files]
        } else {
            vec![LookupSource::Files, LookupSource::Dns]
        };
        if snap.config.options.lookup_order != expected_openbsd {
            return Err("OpenBSD lookup did not take precedence over nsswitch".to_owned());
        }
    } else if snap.config.options.lookup_order != expected_nss_order {
        return Err("assemble_unix_snapshot did not apply nsswitch lookup_order".to_owned());
    }

    Ok(())
}

fn check_structured_macos(
    input: &StructuredSystemConfInput,
    bom: &str,
    nl: &str,
) -> Result<(), String> {
    let default_port = if input.custom_port == 0 {
        8600
    } else {
        input.custom_port
    };
    let override_port = if input.override_port == 0 {
        5353
    } else {
        input.override_port
    };

    let mut text = format!("{bom}# macOS resolver file{nl}");
    if let Some(ref dom) = input.macos_explicit_domain {
        text.push_str(&format!("domain {dom}.{nl}"));
    }
    // Place nameservers BEFORE `port` to verify file-level port applies retroactively.
    text.push_str(&format!("nameserver {}{nl}", input.ipv4_a));
    text.push_str(&format!("nameserver {}.{override_port}{nl}", input.ipv4_b));
    text.push_str(&format!(
        "nameserver {}%{}.{override_port}{nl}",
        input.ipv6_a, input.zone_id
    ));
    text.push_str(&format!(
        "nameserver [{}]:{override_port}{nl}",
        input.ipv6_b
    ));
    text.push_str(&format!("port {default_port}{nl}"));
    if let Some(order) = input.macos_search_order {
        text.push_str(&format!("search_order {order}{nl}"));
    }
    text.push_str(&format!("timeout {}{nl}", input.timeout_secs));
    let mut opts = vec![format!("timeout:{}", input.options_timeout_secs)];
    if input.use_vc {
        opts.push("usevc".to_owned());
    }
    if input.macos_mdns {
        opts.push("mdns".to_owned());
    }
    text.push_str(&format!("options {}{nl}", opts.join(" ")));

    let parsed = parse_macos_resolver_file(&input.macos_filename, &text)
        .ok_or_else(|| "structured macOS resolver file failed to parse".to_owned())?;

    let expected_domain = input
        .macos_explicit_domain
        .as_deref()
        .and_then(canonicalize_domain)
        .or_else(|| canonicalize_domain(&input.macos_filename))
        .ok_or_else(|| "expected valid canonical macOS domain".to_owned())?;
    if parsed.route.domain != expected_domain {
        return Err("macOS resolver domain precedence mismatch".to_owned());
    }
    if parsed.is_mdns != input.macos_mdns {
        return Err("macOS resolver mdns flag mismatch".to_owned());
    }
    if parsed.route.search_order != input.macos_search_order {
        return Err("macOS resolver search_order mismatch".to_owned());
    }
    let expected_timeout = Duration::from_secs(input.timeout_secs.clamp(1, MAX_TIMEOUT_SECS));
    if parsed.route.timeout != Some(expected_timeout) {
        return Err("macOS resolver top-level timeout did not override options timeout".to_owned());
    }

    let mut expected_ns = Vec::new();
    for sock in [
        SocketAddr::new(IpAddr::V4(input.ipv4_a), default_port),
        SocketAddr::new(IpAddr::V4(input.ipv4_b), override_port),
        SocketAddr::new(IpAddr::V6(input.ipv6_a), override_port),
        SocketAddr::new(IpAddr::V6(input.ipv6_b), override_port),
    ] {
        let server = if input.use_vc {
            NameServer::tcp(sock)
        } else {
            NameServer::udp(sock)
        };
        if let Ok(server) = server
            && !expected_ns.contains(&server)
        {
            expected_ns.push(server);
        }
    }
    if parsed.route.name_servers != expected_ns {
        return Err(format!(
            "macOS resolver nameserver mismatch: got {:?}, expected {:?}",
            parsed.route.name_servers, expected_ns
        ));
    }

    // Exercise sort_domain_routes determinism.
    let mut routes = vec![
        DomainRoute {
            domain: "z.example".to_owned(),
            name_servers: vec![],
            search_order: None,
            timeout: None,
        },
        parsed.route.clone(),
        DomainRoute {
            domain: "a.example".to_owned(),
            name_servers: vec![],
            search_order: Some(0),
            timeout: None,
        },
    ];
    sort_domain_routes(&mut routes);
    for pair in routes.windows(2) {
        let left_key = (pair[0].search_order.unwrap_or(u32::MAX), &pair[0].domain);
        let right_key = (pair[1].search_order.unwrap_or(u32::MAX), &pair[1].domain);
        if left_key > right_key {
            return Err("sort_domain_routes produced out-of-order routes".to_owned());
        }
    }

    // Exercise SCDynamicStore normalizer.
    let raw_sc = RawScDynamicStoreDns {
        server_addresses: vec![
            input.ipv4_a.to_string(),
            format!("{}%{}", input.ipv6_a, input.zone_id),
            input.ipv4_a.to_string(),
        ],
        server_port: Some(input.custom_port),
        search_domains: input.search_domains.clone(),
        domain_name: Some(input.single_domain.clone()),
    };
    let parsed_sc = parse_sc_dynamic_store_dns(&raw_sc);
    let expected_sc_port = if input.custom_port == 0 {
        DEFAULT_DNS_PORT
    } else {
        input.custom_port
    };
    for ns in &parsed_sc.name_servers {
        if ns.addr.port() != expected_sc_port {
            return Err("SCDynamicStore server_port normalization mismatch".to_owned());
        }
    }

    Ok(())
}

fn check_structured_windows(input: &StructuredSystemConfInput) -> Result<(), String> {
    let deprecated_site_local: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfec0, 0, 0, 0xffff, 0, 0, 0, 1));
    let link_local: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
    let ula: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 53));

    if !is_deprecated_site_local_ipv6(deprecated_site_local)
        || is_deprecated_site_local_ipv6(link_local)
        || is_deprecated_site_local_ipv6(ula)
    {
        return Err("RFC 3879 site-local IPv6 classifier invariant violated".to_owned());
    }

    let adapters = vec![
        WindowsAdapterDns {
            is_up: false,
            ipv4_metric: 1,
            ipv6_metric: 1,
            if_index: 1,
            dns_servers: vec![IpAddr::V4(Ipv4Addr::new(10, 255, 255, 1))],
            dns_suffix: Some("down.example".to_owned()),
            extra_dns_suffixes: vec![],
        },
        WindowsAdapterDns {
            is_up: true,
            ipv4_metric: input.win_metric_a,
            ipv6_metric: 0,
            if_index: 5,
            dns_servers: vec![
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                deprecated_site_local,
                IpAddr::V4(input.ipv4_a),
                link_local,
            ],
            dns_suffix: Some(input.single_domain.to_ascii_uppercase()),
            extra_dns_suffixes: vec!["extra.example".to_owned()],
        },
        WindowsAdapterDns {
            is_up: true,
            ipv4_metric: input.win_metric_b,
            ipv6_metric: input.win_metric_b,
            if_index: 2,
            dns_servers: vec![
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                ula,
                IpAddr::V4(input.ipv4_b),
            ],
            dns_suffix: Some("vpn.example.".to_owned()),
            extra_dns_suffixes: vec![],
        },
    ];

    let servers = extract_windows_name_servers(&adapters);
    verify_unique(&servers, "windows name_servers")?;
    for ns in &servers {
        if ns.addr.ip().is_unspecified()
            || is_deprecated_site_local_ipv6(ns.addr.ip())
            || ns.addr.ip() == IpAddr::V4(Ipv4Addr::new(10, 255, 255, 1))
        {
            return Err(format!(
                "windows failed to filter forbidden IP: {:?}",
                ns.addr
            ));
        }
    }

    let sep = match input.win_sep_idx % 3 {
        0 => ",",
        1 => ";",
        _ => " ",
    };
    let raw_list = input.search_domains.join(sep);
    let parsed_list = parse_windows_search_list(&raw_list);
    verify_canonical_unique_domains(&parsed_list, "structured windows search_list")?;

    let combined = build_windows_search_domains(
        Some(&raw_list),
        Some(&raw_list.to_ascii_uppercase()),
        Some(&input.single_domain),
        Some("dhcp.example"),
        &adapters,
    );
    verify_canonical_unique_domains(&combined, "structured windows combined search")?;
    if combined.iter().any(|d| d == "down.example") {
        return Err("windows included down adapter suffix in search domains".to_owned());
    }

    Ok(())
}

fn check_structured_hosts(
    input: &StructuredSystemConfInput,
    bom: &str,
    nl: &str,
) -> Result<(), String> {
    let mut raw = Vec::new();
    raw.extend_from_slice(bom.as_bytes());
    raw.extend_from_slice(b"# non-utf8 comment: \xff\xfe");
    raw.extend_from_slice(nl.as_bytes());
    raw.extend_from_slice(
        format!(
            "{}\t{} {} # inline{nl}",
            input.ipv4_a,
            input.host_name.to_ascii_uppercase(),
            input.host_alias
        )
        .as_bytes(),
    );
    raw.extend_from_slice(
        format!(
            "{}%{} {}.{nl}",
            input.ipv6_a, input.zone_id, input.host_name
        )
        .as_bytes(),
    );
    raw.extend_from_slice(format!("{} {}{nl}", input.ipv4_a, input.host_name).as_bytes());

    let table = HostsTable::parse_lossy(&raw);
    let ips = table
        .lookup_ips(&input.host_name)
        .ok_or_else(|| "structured hosts entry not found".to_owned())?;
    let expected = vec![IpAddr::V4(input.ipv4_a), IpAddr::V6(input.ipv6_a)];
    if ips != expected.as_slice() {
        return Err(format!(
            "structured hosts lookup_ips mismatch: got {ips:?}, expected {expected:?}"
        ));
    }
    let with_dot = table.lookup_ips(&format!("{}.", input.host_name.to_ascii_uppercase()));
    if with_dot != Some(expected.as_slice()) {
        return Err("structured hosts case/trailing-dot lookup mismatch".to_owned());
    }
    let mut expected_v4 = vec![SocketAddr::new(IpAddr::V4(input.ipv4_a), 443)];
    if let Some(mapped_v4) = input.ipv6_a.to_ipv4_mapped()
        && mapped_v4 != input.ipv4_a
    {
        expected_v4.push(SocketAddr::new(IpAddr::V4(mapped_v4), 443));
    }
    let v4_only = table.lookup_with_family(&input.host_name, 443, AddressFamily::Ipv4Only);
    if v4_only.as_deref() != Some(expected_v4.as_slice()) {
        return Err(format!(
            "structured hosts Ipv4Only mismatch: got {v4_only:?}, expected {:?}",
            Some(expected_v4)
        ));
    }
    let expected_v6 = if input.ipv6_a.to_ipv4_mapped().is_some() {
        None
    } else {
        Some(vec![SocketAddr::new(IpAddr::V6(input.ipv6_a), 443)])
    };
    let v6_only = table.lookup_with_family(&input.host_name, 443, AddressFamily::Ipv6Only);
    if v6_only != expected_v6 {
        return Err(format!(
            "structured hosts Ipv6Only mismatch: got {v6_only:?}, expected {expected_v6:?}"
        ));
    }

    Ok(())
}

fn verify_unique<T: PartialEq + std::fmt::Debug>(items: &[T], label: &str) -> Result<(), String> {
    for (idx, item) in items.iter().enumerate() {
        if items[idx + 1..].contains(item) {
            return Err(format!("duplicate entry in {label}: {item:?}"));
        }
    }
    Ok(())
}

fn verify_canonical_domain(domain: &str, label: &str) -> Result<(), String> {
    if canonicalize_domain(domain).as_deref() != Some(domain) {
        return Err(format!("non-canonical domain in {label}: {domain:?}"));
    }
    if domain.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(format!("uppercase domain in {label}: {domain:?}"));
    }
    Ok(())
}

fn verify_canonical_unique_domains(domains: &[String], label: &str) -> Result<(), String> {
    verify_unique(domains, label)?;
    for domain in domains {
        verify_canonical_domain(domain, label)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_input(ipv4_a: Ipv4Addr, ipv6_a: Ipv6Addr) -> StructuredSystemConfInput {
        StructuredSystemConfInput {
            use_bom: true,
            use_crlf: false,
            ipv4_a,
            ipv4_b: Ipv4Addr::new(198, 51, 100, 53),
            ipv6_a,
            ipv6_b: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2),
            zone_id: "eth0".to_owned(),
            custom_port: 5353,
            override_port: 8600,
            ndots: 2,
            timeout_secs: 5,
            options_timeout_secs: 3,
            attempts: 2,
            rotate: false,
            edns0: true,
            use_vc: false,
            trust_ad: false,
            no_aaaa: false,
            no_reload: false,
            domain_wins_over_search: false,
            search_domains: vec!["ns-0.corp.example".to_owned()],
            single_domain: "corp.example".to_owned(),
            lookup_bind_first: false,
            include_openbsd_lookup: false,
            use_stub_nameserver: false,
            nss_files_first: true,
            nss_has_resolve: false,
            nss_has_non_default_action: false,
            nss_unknown_module: "mod_custom".to_owned(),
            macos_filename: "corp.example".to_owned(),
            macos_explicit_domain: None,
            macos_search_order: Some(10),
            macos_mdns: false,
            win_metric_a: 10,
            win_metric_b: 20,
            win_sep_idx: 0,
            host_name: "service.example".to_owned(),
            host_alias: "alias-svc".to_owned(),
        }
    }

    #[test]
    fn structured_harness_accepts_ipv4_mapped_ipv6_distinct_and_colliding() {
        let distinct_mapped = sample_input(
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(255, 255, 255, 255).to_ipv6_mapped(),
        );
        assert_eq!(check_structured(distinct_mapped), Ok(()));

        let colliding_mapped = sample_input(
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped(),
        );
        assert_eq!(check_structured(colliding_mapped), Ok(()));

        let native_v6 = sample_input(
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
        );
        assert_eq!(check_structured(native_v6), Ok(()));
    }
}
