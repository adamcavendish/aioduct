//! Pure Sans-IO parsing, filtering, and ordering helpers for Windows DNS
//! configuration.
//!
//! Kept platform-independent so RFC 3879 site-local filtering, interface metric
//! sorting, and registry search-list deduplication are verified by unit tests
//! on every host OS.

#![forbid(unsafe_code)]

use std::net::{IpAddr, SocketAddr};

use crate::dns::config::{DEFAULT_DNS_PORT, NameServer, canonicalize_domain, push_unique};

/// Snapshot of DNS-relevant fields extracted from one Windows
/// `IP_ADAPTER_ADDRESSES` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WindowsAdapterDns {
    /// Whether `OperStatus == IfOperStatusUp`.
    pub(crate) is_up: bool,
    /// IPv4 interface metric (`Ipv4Metric`).
    pub(crate) ipv4_metric: u32,
    /// IPv6 interface metric (`Ipv6Metric`).
    pub(crate) ipv6_metric: u32,
    /// Stable OS interface index used for deterministic tie-breaking.
    pub(crate) if_index: u32,
    /// DNS server addresses reported on this adapter, in adapter order.
    pub(crate) dns_servers: Vec<IpAddr>,
    /// Primary per-adapter DNS suffix (`DnsSuffix`).
    pub(crate) dns_suffix: Option<String>,
    /// Additional per-adapter DNS suffixes (`FirstDnsSuffix`).
    pub(crate) extra_dns_suffixes: Vec<String>,
}

impl WindowsAdapterDns {
    /// Returns the lowest active family metric for this adapter, treating `0`
    /// (disabled or unassigned family on Windows) as `u32::MAX`.
    fn effective_min_metric(&self) -> u32 {
        effective_metric(self.ipv4_metric).min(effective_metric(self.ipv6_metric))
    }
}

/// Normalizes a Windows per-family interface metric where `0` denotes a
/// disabled or unassigned family, mapping `0` to `u32::MAX` so disabled
/// families never outrank active interfaces.
fn effective_metric(metric: u32) -> u32 {
    if metric == 0 { u32::MAX } else { metric }
}

/// Returns `true` if `addr` falls within the deprecated IPv6 site-local unicast
/// prefix `fec0::/10` (RFC 3879 §4).
///
/// Windows injects legacy site-local placeholder DNS addresses
/// (`fec0:0:0:ffff::1`, `::2`, `::3`) on interfaces without IPv6 DNS servers.
/// Filtering the entire `fec0::/10` prefix prevents dead-server stalls while
/// preserving link-local (`fe80::/10`) and ULA (`fc00::/7`) addresses.
pub(crate) fn is_deprecated_site_local_ipv6(addr: IpAddr) -> bool {
    //= references/rfc/rfc3879.txt#section-4
    //# This document formally deprecates the IPv6 site-local unicast prefix
    //# defined in [RFC3513], i.e., 1111111011 binary or FEC0::/10.  The
    //# special behavior of this prefix MUST no longer be supported in new
    //# implementations.
    match addr {
        IpAddr::V4(_) => false,
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfec0,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ServerRank {
    family_metric: u32,
    adapter_min_metric: u32,
    if_index: u32,
    adapter_idx: usize,
    server_idx: usize,
}

/// Extracts, filters, sorts, and deduplicates upstream DNS servers from
/// Windows adapters.
///
/// - Drops adapters that are not `IfOperStatusUp`.
/// - Drops unspecified addresses (`0.0.0.0`, `::`) and RFC 3879 deprecated
///   site-local IPv6 addresses (`fec0::/10`).
/// - Orders servers by ascending family-appropriate interface metric
///   (`ipv4_metric` for IPv4 servers, `ipv6_metric` for IPv6 servers), breaking
///   ties deterministically by `min(ipv4_metric, ipv6_metric)`, `if_index`,
///   adapter enumeration order, and per-adapter server order.
pub(crate) fn extract_windows_name_servers(adapters: &[WindowsAdapterDns]) -> Vec<NameServer> {
    let mut ranked: Vec<(ServerRank, IpAddr)> = Vec::new();

    for (adapter_idx, adapter) in adapters.iter().enumerate() {
        if !adapter.is_up {
            continue;
        }
        let adapter_min_metric = adapter.effective_min_metric();
        for (server_idx, &ip) in adapter.dns_servers.iter().enumerate() {
            if ip.to_canonical().is_unspecified() || is_deprecated_site_local_ipv6(ip) {
                continue;
            }
            let family_metric = match ip {
                IpAddr::V4(_) => effective_metric(adapter.ipv4_metric),
                IpAddr::V6(_) => effective_metric(adapter.ipv6_metric),
            };
            ranked.push((
                ServerRank {
                    family_metric,
                    adapter_min_metric,
                    if_index: adapter.if_index,
                    adapter_idx,
                    server_idx,
                },
                ip,
            ));
        }
    }

    ranked.sort_by_key(|(rank, _)| *rank);

    let mut servers = Vec::new();
    for (_, ip) in ranked {
        if let Ok(ns) = NameServer::udp(SocketAddr::new(ip, DEFAULT_DNS_PORT))
            && !servers.contains(&ns)
        {
            servers.push(ns);
        }
    }
    servers
}

/// Parses a Windows registry `SearchList` string (comma-, semicolon-, or
/// whitespace-separated) into canonicalized, deduplicated search domains.
pub(crate) fn parse_windows_search_list(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for token in raw.split(|c: char| c == ',' || c == ';' || c.is_ascii_whitespace()) {
        if let Some(domain) = canonicalize_domain(token)
            && !out.contains(&domain)
        {
            out.push(domain);
        }
    }
    out
}

/// Combines Windows Group Policy `SearchList`, TCP/IP `SearchList`, primary
/// `Domain` / `DhcpDomain`, and active adapter `DnsSuffix` lists in priority
/// order with RFC 4343 ASCII case-insensitive deduplication.
pub(crate) fn build_windows_search_domains(
    gp_search_list: Option<&str>,
    tcpip_search_list: Option<&str>,
    domain: Option<&str>,
    dhcp_domain: Option<&str>,
    adapters: &[WindowsAdapterDns],
) -> Vec<String> {
    let mut result = Vec::new();

    if let Some(raw) = gp_search_list {
        for entry in parse_windows_search_list(raw) {
            push_unique(&mut result, entry);
        }
    }
    if let Some(raw) = tcpip_search_list {
        for entry in parse_windows_search_list(raw) {
            push_unique(&mut result, entry);
        }
    }
    for single in [domain, dhcp_domain].into_iter().flatten() {
        if let Some(canonical) = canonicalize_domain(single.trim()) {
            push_unique(&mut result, canonical);
        }
    }

    let mut active_adapters: Vec<(u32, u32, usize, &WindowsAdapterDns)> = adapters
        .iter()
        .enumerate()
        .filter(|(_, adapter)| adapter.is_up)
        .map(|(idx, adapter)| {
            (
                adapter.effective_min_metric(),
                adapter.if_index,
                idx,
                adapter,
            )
        })
        .collect();
    active_adapters.sort_by_key(|&(metric, if_index, idx, _)| (metric, if_index, idx));

    for (_, _, _, adapter) in active_adapters {
        if let Some(suffix) = adapter.dns_suffix.as_deref()
            && let Some(canonical) = canonicalize_domain(suffix.trim())
        {
            push_unique(&mut result, canonical);
        }
        for extra in &adapter.extra_dns_suffixes {
            if let Some(canonical) = canonicalize_domain(extra.trim()) {
                push_unique(&mut result, canonical);
            }
        }
    }

    result
}

/// Decodes a NUL-terminated UTF-16 slice (such as a Win32 registry `REG_SZ`
/// buffer or `IP_ADAPTER_DNS_SUFFIX::String`) without panicking on unpaired
/// surrogates.
pub(crate) fn decode_utf16_nul_terminated(units: &[u16]) -> String {
    let len = units
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(units.len());
    String::from_utf16_lossy(&units[..len])
}

#[cfg(test)]
mod tests {
    use super::*;

    //= references/rfc/rfc3879.txt#section-4
    //= type=test
    //# This document formally deprecates the IPv6 site-local unicast prefix
    //# defined in [RFC3513], i.e., 1111111011 binary or FEC0::/10.  The
    //# special behavior of this prefix MUST no longer be supported in new
    //# implementations.
    #[test]
    fn filters_full_rfc3879_site_local_prefix_without_affecting_neighbors() {
        assert!(is_deprecated_site_local_ipv6(
            "fec0:0:0:ffff::1".parse().unwrap()
        ));
        assert!(is_deprecated_site_local_ipv6(
            "fec0:0:0:ffff::2".parse().unwrap()
        ));
        assert!(is_deprecated_site_local_ipv6(
            "fec0:0:0:ffff::3".parse().unwrap()
        ));
        assert!(is_deprecated_site_local_ipv6("fec0::1".parse().unwrap()));
        assert!(is_deprecated_site_local_ipv6(
            "feff:ffff::1".parse().unwrap()
        ));

        // Boundaries just outside fec0::/10 MUST NOT be filtered.
        assert!(!is_deprecated_site_local_ipv6(
            "febf:ffff::1".parse().unwrap()
        ));
        assert!(!is_deprecated_site_local_ipv6("fe80::1".parse().unwrap()));
        assert!(!is_deprecated_site_local_ipv6("ff02::1".parse().unwrap()));
        assert!(!is_deprecated_site_local_ipv6("fd00::53".parse().unwrap()));
        assert!(!is_deprecated_site_local_ipv6(
            "2001:4860:4860::8888".parse().unwrap()
        ));
        assert!(!is_deprecated_site_local_ipv6("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn sorts_active_adapters_by_metric_and_filters_down_and_site_local() {
        let adapters = vec![
            WindowsAdapterDns {
                is_up: false,
                ipv4_metric: 1,
                ipv6_metric: 1,
                if_index: 1,
                dns_servers: vec!["10.255.0.1".parse().unwrap()],
                dns_suffix: Some("down.example".to_owned()),
                extra_dns_suffixes: vec![],
            },
            WindowsAdapterDns {
                is_up: true,
                ipv4_metric: 35,
                ipv6_metric: 10,
                if_index: 8,
                dns_servers: vec![
                    "192.168.1.1".parse().unwrap(),
                    "fec0:0:0:ffff::1".parse().unwrap(),
                    "fec0:0:0:ffff::2".parse().unwrap(),
                    "2001:4860:4860::8888".parse().unwrap(),
                    "0.0.0.0".parse().unwrap(),
                ],
                dns_suffix: Some("wifi.local".to_owned()),
                extra_dns_suffixes: vec![],
            },
            WindowsAdapterDns {
                is_up: true,
                ipv4_metric: 5,
                ipv6_metric: 500,
                if_index: 12,
                dns_servers: vec![
                    "10.10.0.53".parse().unwrap(),
                    "192.168.1.1".parse().unwrap(),
                ],
                dns_suffix: Some("vpn.corp.example".to_owned()),
                extra_dns_suffixes: vec![],
            },
            WindowsAdapterDns {
                is_up: true,
                ipv4_metric: 5,
                ipv6_metric: 5,
                if_index: 4,
                dns_servers: vec!["10.0.0.2".parse().unwrap()],
                dns_suffix: None,
                extra_dns_suffixes: vec![],
            },
        ];

        let servers = extract_windows_name_servers(&adapters);
        // Metric 5 tie: if_index 4 (10.0.0.2) before if_index 12 (10.10.0.53, 192.168.1.1);
        // then metric 10 IPv6 (2001:4860:4860::8888); duplicate 192.168.1.1 at metric 35 dropped;
        // down adapter, unspecified, and fec0::/10 dropped.
        assert_eq!(
            servers,
            vec![
                NameServer::udp("10.0.0.2:53".parse().unwrap()).unwrap(),
                NameServer::udp("10.10.0.53:53".parse().unwrap()).unwrap(),
                NameServer::udp("192.168.1.1:53".parse().unwrap()).unwrap(),
                NameServer::udp("[2001:4860:4860::8888]:53".parse().unwrap()).unwrap(),
            ]
        );
    }

    #[test]
    fn builds_and_deduplicates_windows_search_domains() {
        let adapters = vec![
            WindowsAdapterDns {
                is_up: false,
                ipv4_metric: 1,
                ipv6_metric: 1,
                if_index: 1,
                dns_servers: vec![],
                dns_suffix: Some("ignored-down.example".to_owned()),
                extra_dns_suffixes: vec![],
            },
            WindowsAdapterDns {
                is_up: true,
                ipv4_metric: 25,
                ipv6_metric: 25,
                if_index: 3,
                dns_servers: vec![],
                dns_suffix: Some("WIFI.EXAMPLE.".to_owned()),
                extra_dns_suffixes: vec!["shared.example".to_owned(), "extra.example".to_owned()],
            },
            WindowsAdapterDns {
                is_up: true,
                ipv4_metric: 5,
                ipv6_metric: 5,
                if_index: 9,
                dns_servers: vec![],
                dns_suffix: Some("vpn.example".to_owned()),
                extra_dns_suffixes: vec![],
            },
        ];

        let search = build_windows_search_domains(
            Some("GP.Example., shared.example"),
            Some("shared.example tcpip.example; other.example"),
            Some("DOMAIN.EXAMPLE"),
            Some("dhcp.example"),
            &adapters,
        );

        assert_eq!(
            search,
            vec![
                "gp.example".to_owned(),
                "shared.example".to_owned(),
                "tcpip.example".to_owned(),
                "other.example".to_owned(),
                "domain.example".to_owned(),
                "dhcp.example".to_owned(),
                "vpn.example".to_owned(),
                "wifi.example".to_owned(),
                "extra.example".to_owned(),
            ]
        );
    }

    #[test]
    fn disabled_zero_family_metric_never_outranks_active_vpn_adapter() {
        let wifi_ipv4_only = WindowsAdapterDns {
            is_up: true,
            ipv4_metric: 35,
            ipv6_metric: 0, // IPv6 disabled on Wi-Fi adapter
            if_index: 2,
            dns_servers: vec!["192.168.1.1".parse().unwrap()],
            dns_suffix: Some("wifi.local".to_owned()),
            extra_dns_suffixes: vec![],
        };
        let vpn_dual_stack = WindowsAdapterDns {
            is_up: true,
            ipv4_metric: 5,
            ipv6_metric: 5,
            if_index: 15,
            dns_servers: vec!["10.10.0.53".parse().unwrap()],
            dns_suffix: Some("vpn.corp.example".to_owned()),
            extra_dns_suffixes: vec![],
        };
        // Equal IPv4 metric (5), but tie-break `adapter_min_metric` must not
        // favor disabled IPv6 `0` over active dual-stack metric `5`.
        let tie_ipv4_only = WindowsAdapterDns {
            is_up: true,
            ipv4_metric: 5,
            ipv6_metric: 0,
            if_index: 20,
            dns_servers: vec!["10.20.0.53".parse().unwrap()],
            dns_suffix: Some("tie.example".to_owned()),
            extra_dns_suffixes: vec![],
        };

        let adapters = [wifi_ipv4_only, vpn_dual_stack, tie_ipv4_only];
        assert_eq!(
            extract_windows_name_servers(&adapters),
            vec![
                NameServer::udp("10.10.0.53:53".parse().unwrap()).unwrap(),
                NameServer::udp("10.20.0.53:53".parse().unwrap()).unwrap(),
                NameServer::udp("192.168.1.1:53".parse().unwrap()).unwrap(),
            ]
        );
        assert_eq!(
            build_windows_search_domains(None, None, None, None, &adapters),
            vec![
                "vpn.corp.example".to_owned(),
                "tie.example".to_owned(),
                "wifi.local".to_owned(),
            ]
        );
    }

    #[test]
    fn decodes_utf16_nul_terminated_safely() {
        let units: Vec<u16> = "corp.local\0trailing".encode_utf16().collect();
        assert_eq!(decode_utf16_nul_terminated(&units), "corp.local");

        let no_nul: Vec<u16> = "no-nul".encode_utf16().collect();
        assert_eq!(decode_utf16_nul_terminated(&no_nul), "no-nul");

        // Unpaired high surrogate replaced without panicking.
        let bad = [b'a' as u16, 0xD800, b'b' as u16, 0];
        assert_eq!(decode_utf16_nul_terminated(&bad), "a\u{FFFD}b");
    }
}
