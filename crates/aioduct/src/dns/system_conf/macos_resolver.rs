//! Pure Sans-IO parser for macOS `/etc/resolver/<domain>` files (`resolver(5)`).

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use super::resolv_conf::apply_option_token;
use crate::dns::config::{
    DEFAULT_DNS_PORT, DomainRoute, LookupOptions, MAX_TIMEOUT_SECS, NameServer, NameServerProtocol,
    canonicalize_domain, parse_ip_stripping_zone, parse_nameserver_addr,
};

/// Parsed content of a single macOS `/etc/resolver/<domain>` file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedMacOsResolverFile {
    /// Split-DNS routing rule produced from this file.
    pub(crate) route: DomainRoute,
    /// Optional `search` list declared in the file.
    pub(crate) search: Vec<String>,
    /// Cumulative `options` declared in the file.
    pub(crate) options: LookupOptions,
    /// Whether `options mdns` was specified (non-unicast mDNS client).
    pub(crate) is_mdns: bool,
}

/// Raw string/number values extracted from macOS `SCDynamicStore`
/// (`State:/Network/Global/DNS` and per-service DNS keys).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RawScDynamicStoreDns {
    /// Raw IP strings from `ServerAddresses` (may contain `%zone` suffixes).
    pub(crate) server_addresses: Vec<String>,
    /// Optional custom port from `ServerPort`.
    pub(crate) server_port: Option<u16>,
    /// Raw domain strings from `SearchDomains`.
    pub(crate) search_domains: Vec<String>,
    /// Optional primary domain from `DomainName`.
    pub(crate) domain_name: Option<String>,
    /// Raw domain strings from `SupplementalMatchDomains` on the global key.
    pub(crate) global_supplemental_domains: Vec<String>,
    /// Whether any `State:/Network/Service/.*/DNS` key has non-empty
    /// `SupplementalMatchDomains`.
    pub(crate) service_scoped_resolvers_detected: bool,
}

/// Normalized DNS settings parsed from [`RawScDynamicStoreDns`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ParsedScDynamicStoreDns {
    /// Deduplicated global upstream name servers in declaration order.
    pub(crate) name_servers: Vec<NameServer>,
    /// Deduplicated canonical search domains.
    pub(crate) search: Vec<String>,
    /// Whether supplemental or per-service scoped resolvers were detected.
    pub(crate) scoped_resolvers_detected: bool,
}

/// Parses and normalizes raw `SCDynamicStore` DNS fields into name servers,
/// search domains, and scoped-resolver policy detection.
pub(crate) fn parse_sc_dynamic_store_dns(raw: &RawScDynamicStoreDns) -> ParsedScDynamicStoreDns {
    let port = raw
        .server_port
        .filter(|&p| p != 0)
        .unwrap_or(DEFAULT_DNS_PORT);

    let mut name_servers = Vec::new();
    for entry in &raw.server_addresses {
        if let Some(ip) = parse_ip_stripping_zone(entry.trim()) {
            let server = NameServer::udp(SocketAddr::new(ip, port));
            if !name_servers.contains(&server) {
                name_servers.push(server);
            }
        }
    }

    let mut search = Vec::new();
    for entry in &raw.search_domains {
        if let Some(domain) = canonicalize_domain(entry.trim())
            && !search.contains(&domain)
        {
            search.push(domain);
        }
    }
    if search.is_empty()
        && let Some(raw_domain) = raw.domain_name.as_deref()
        && let Some(domain) = canonicalize_domain(raw_domain.trim())
    {
        search.push(domain);
    }

    let global_supplemental = raw
        .global_supplemental_domains
        .iter()
        .any(|entry| !entry.trim().is_empty());

    ParsedScDynamicStoreDns {
        name_servers,
        search,
        scoped_resolvers_detected: raw.service_scoped_resolvers_detected || global_supplemental,
    }
}

/// Parses one `/etc/resolver/<filename>` file per macOS `resolver(5)`.
///
/// - Uses `filename` as the default domain when no explicit `domain` directive
///   is present inside the file.
/// - Applies the file-level `port` directive (default `53`) to every
///   `nameserver` without an explicit per-server port override (including
///   Apple's trailing-dot syntax such as `10.0.0.17.55` and standard
///   `[ipv6]:port` / `ipv4:port`).
/// - Top-level `timeout <secs>` overrides `options timeout:<secs>` per
///   `resolver(5)`.
/// - Returns `None` if neither `domain` nor `filename` yields a valid domain.
pub(crate) fn parse_macos_resolver_file(
    filename: &str,
    input: &str,
) -> Option<ParsedMacOsResolverFile> {
    let mut explicit_domain: Option<String> = None;
    let mut raw_servers: Vec<(IpAddr, Option<u16>)> = Vec::new();
    let mut default_port: u16 = DEFAULT_DNS_PORT;
    let mut search: Vec<String> = Vec::new();
    let mut search_order: Option<u32> = None;
    let mut top_level_timeout: Option<Duration> = None;
    let mut options_timeout: Option<Duration> = None;
    let mut options = LookupOptions::default();
    let mut is_mdns = false;

    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    for raw_line in input.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("");
        let mut tokens = line.split_ascii_whitespace();
        let Some(keyword) = tokens.next() else {
            continue;
        };

        match keyword {
            "domain" => {
                if let Some(token) = tokens.next()
                    && let Some(domain) = canonicalize_domain(token)
                {
                    explicit_domain = Some(domain);
                }
            }
            "nameserver" => {
                if let Some(token) = tokens.next()
                    && let Some(parsed_ns) = parse_macos_nameserver_token(token)
                {
                    raw_servers.push(parsed_ns);
                }
            }
            "port" => {
                if let Some(token) = tokens.next()
                    && let Ok(port) = token.parse::<u16>()
                    && port != 0
                {
                    default_port = port;
                }
            }
            "search" => {
                search.clear();
                for token in tokens {
                    if let Some(domain) = canonicalize_domain(token)
                        && !search.contains(&domain)
                    {
                        search.push(domain);
                    }
                }
            }
            "search_order" => {
                if let Some(token) = tokens.next()
                    && let Ok(order) = token.parse::<u32>()
                {
                    search_order = Some(order);
                }
            }
            "timeout" => {
                if let Some(token) = tokens.next()
                    && let Ok(secs) = token.parse::<u64>()
                {
                    let clamped = secs.clamp(1, MAX_TIMEOUT_SECS);
                    top_level_timeout = Some(Duration::from_secs(clamped));
                }
            }
            "options" => {
                for token in tokens {
                    if token == "mdns" {
                        is_mdns = true;
                    } else if let Some(dur) = apply_option_token(token, &mut options) {
                        options_timeout = Some(dur);
                    }
                }
            }
            _ => {}
        }
    }

    let domain = explicit_domain.or_else(|| canonicalize_domain(filename))?;
    let protocol = if options.use_vc {
        NameServerProtocol::Tcp
    } else {
        NameServerProtocol::Udp
    };

    let mut name_servers = Vec::with_capacity(raw_servers.len());
    for (ip, override_port) in raw_servers {
        let port = override_port.unwrap_or(default_port);
        let server = NameServer::new(SocketAddr::new(ip, port), protocol.clone());
        if !name_servers.contains(&server) {
            name_servers.push(server);
        }
    }

    let timeout = top_level_timeout.or(options_timeout);

    Some(ParsedMacOsResolverFile {
        route: DomainRoute {
            domain,
            name_servers,
            search_order,
            timeout,
        },
        search,
        options,
        is_mdns,
    })
}

/// Sorts split-DNS domain routes deterministically by ascending `search_order`
/// (explicit values before `None`), then ascending canonical domain name.
pub(crate) fn sort_domain_routes(routes: &mut [DomainRoute]) {
    routes.sort_by(|left, right| {
        left.search_order
            .unwrap_or(u32::MAX)
            .cmp(&right.search_order.unwrap_or(u32::MAX))
            .then_with(|| left.domain.cmp(&right.domain))
    });
}

/// Parses a macOS `resolver(5)` `nameserver` token into `(ip, optional_port)`.
///
/// Accepts plain IPv4/IPv6 (with optional `%zone`), standard `[ipv6]:port` or
/// `ipv4:port`, and macOS `resolver(5)` trailing-dot port notation such as
/// `10.0.0.17.55`, `2001:db8::1.5353`, or `fe80::1%en0.5353`.
fn parse_macos_nameserver_token(token: &str) -> Option<(IpAddr, Option<u16>)> {
    // Plain IPv4 or IPv6 without zone or port (handles `::ffff:192.0.2.1` cleanly).
    if let Ok(ip) = token.parse::<IpAddr>() {
        return Some((ip, None));
    }

    // Standard bracketed IPv6 (`[addr]` / `[addr]:port`) or `ipv4:port`.
    if (token.starts_with('[') || (!token.contains('%') && token.contains(':')))
        && let Some(sock) = parse_nameserver_addr(token, DEFAULT_DNS_PORT)
    {
        let has_explicit_port = if let Some(rest) = token.strip_prefix('[') {
            rest.split_once(']')
                .is_some_and(|(_, tail)| tail.starts_with(':'))
        } else {
            true
        };
        return Some((sock.ip(), has_explicit_port.then_some(sock.port())));
    }

    // IPv6 with `%zone` and optional macOS trailing `.port` (`fe80::1%en0` or
    // `fe80::1%en0.5353`).
    if let Some((ip_part, zone_and_port)) = token.split_once('%') {
        if zone_and_port.is_empty()
            || zone_and_port
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return None;
        }
        let ip = ip_part.parse::<Ipv6Addr>().ok().map(IpAddr::V6)?;
        if let Some((zone, port_part)) = zone_and_port.rsplit_once('.') {
            if zone.is_empty() {
                return None;
            }
            let port = port_part.parse::<u16>().ok()?;
            if port == 0 {
                return None;
            }
            return Some((ip, Some(port)));
        }
        return Some((ip, None));
    }

    // macOS `resolver(5)` trailing-dot port syntax without `%zone`:
    // `10.0.0.17.55` or `2001:db8::1.5353`.
    let (ip_part, port_part) = token.rsplit_once('.')?;
    let port = port_part.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    let ip = ip_part.parse::<IpAddr>().ok()?;
    Some((ip, Some(port)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_resolver_file_with_filename_domain_port_and_dot_port_override() {
        // `port` appears AFTER `nameserver` and must apply to servers without an
        // explicit per-server port, while `10.0.0.17.55` and `fe80::1%en0.5353`
        // keep their per-server overrides.
        let input = "\u{feff}\
# Corporate split-DNS resolver
nameserver 10.0.0.10
nameserver 10.0.0.17.55
nameserver fe80::1%en0
nameserver fe80::1%en0.5353
nameserver fe80::1%en0.0
nameserver fe80::1%.5353
nameserver 2001:db8::1.5353
nameserver ::ffff:192.0.2.1
port 8600
search corp.example sub.corp.example
search_order 100
timeout 3
options ndots:2 timeout:9
";
        let parsed = parse_macos_resolver_file("Corp.Example", input).unwrap();
        assert!(!parsed.is_mdns);
        assert_eq!(parsed.route.domain, "corp.example");
        assert_eq!(parsed.route.search_order, Some(100));
        // Top-level `timeout 3` takes precedence over `options timeout:9`.
        assert_eq!(parsed.route.timeout, Some(Duration::from_secs(3)));
        assert_eq!(
            parsed.route.name_servers,
            vec![
                NameServer::udp("10.0.0.10:8600".parse().unwrap()),
                NameServer::udp("10.0.0.17:55".parse().unwrap()),
                NameServer::udp("[fe80::1]:8600".parse().unwrap()),
                NameServer::udp("[fe80::1]:5353".parse().unwrap()),
                NameServer::udp("[2001:db8::1]:5353".parse().unwrap()),
                NameServer::udp("[::ffff:192.0.2.1]:8600".parse().unwrap()),
            ]
        );
        assert_eq!(
            parsed.search,
            vec!["corp.example".to_owned(), "sub.corp.example".to_owned()]
        );
        assert_eq!(parsed.options.ndots, 2);
    }

    #[test]
    fn explicit_domain_overrides_filename_and_usevc_selects_tcp() {
        let input = "\
domain internal.corp.example.
nameserver 10.1.2.3
options usevc timeout:4
";
        let parsed = parse_macos_resolver_file("corp-primary", input).unwrap();
        assert_eq!(parsed.route.domain, "internal.corp.example");
        assert_eq!(
            parsed.route.name_servers,
            vec![NameServer::tcp("10.1.2.3:53".parse().unwrap())]
        );
        assert_eq!(parsed.route.timeout, Some(Duration::from_secs(4)));
    }

    #[test]
    fn detects_mdns_and_sorts_routes_deterministically() {
        let mdns = parse_macos_resolver_file("local", "options mdns\ntimeout 5\n").unwrap();
        assert!(mdns.is_mdns);
        assert!(mdns.route.name_servers.is_empty());

        let mut routes = vec![
            DomainRoute {
                domain: "z.example".to_owned(),
                name_servers: vec![NameServer::udp("10.0.0.1:53".parse().unwrap())],
                search_order: None,
                timeout: None,
            },
            DomainRoute {
                domain: "b.example".to_owned(),
                name_servers: vec![NameServer::udp("10.0.0.2:53".parse().unwrap())],
                search_order: Some(200),
                timeout: None,
            },
            DomainRoute {
                domain: "a.example".to_owned(),
                name_servers: vec![NameServer::udp("10.0.0.3:53".parse().unwrap())],
                search_order: Some(200),
                timeout: None,
            },
            DomainRoute {
                domain: "first.example".to_owned(),
                name_servers: vec![NameServer::udp("10.0.0.4:53".parse().unwrap())],
                search_order: Some(10),
                timeout: None,
            },
        ];

        sort_domain_routes(&mut routes);
        let domains: Vec<&str> = routes.iter().map(|r| r.domain.as_str()).collect();
        assert_eq!(
            domains,
            vec!["first.example", "a.example", "b.example", "z.example"]
        );
    }

    #[test]
    fn rejects_invalid_filename_without_explicit_domain() {
        assert!(parse_macos_resolver_file(".DS_Store", "nameserver 1.1.1.1").is_none());
        assert!(parse_macos_resolver_file("", "nameserver 1.1.1.1").is_none());
    }

    #[test]
    fn normalizes_sc_dynamic_store_global_dns_fields() {
        let raw = RawScDynamicStoreDns {
            server_addresses: vec![
                "10.0.0.1".to_owned(),
                "fe80::1%en0".to_owned(),
                "10.0.0.1".to_owned(),
                "bad-ip".to_owned(),
            ],
            server_port: Some(5353),
            search_domains: vec![],
            domain_name: Some("Corp.Example.".to_owned()),
            global_supplemental_domains: vec!["vpn.internal".to_owned()],
            service_scoped_resolvers_detected: false,
        };
        let parsed = parse_sc_dynamic_store_dns(&raw);
        assert_eq!(
            parsed.name_servers,
            vec![
                NameServer::udp("10.0.0.1:5353".parse().unwrap()),
                NameServer::udp("[fe80::1]:5353".parse().unwrap()),
            ]
        );
        assert_eq!(parsed.search, vec!["corp.example".to_owned()]);
        assert!(parsed.scoped_resolvers_detected);

        let with_search = RawScDynamicStoreDns {
            server_addresses: vec!["1.1.1.1".to_owned()],
            server_port: Some(0),
            search_domains: vec!["A.Example".to_owned(), "a.example.".to_owned()],
            domain_name: Some("fallback.example".to_owned()),
            global_supplemental_domains: vec!["  ".to_owned()],
            service_scoped_resolvers_detected: false,
        };
        let parsed2 = parse_sc_dynamic_store_dns(&with_search);
        assert_eq!(
            parsed2.name_servers,
            vec![NameServer::udp("1.1.1.1:53".parse().unwrap())]
        );
        assert_eq!(parsed2.search, vec!["a.example".to_owned()]);
        assert!(!parsed2.scoped_resolvers_detected);
    }
}
