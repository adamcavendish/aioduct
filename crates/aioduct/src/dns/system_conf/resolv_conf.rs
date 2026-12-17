//! Pure Sans-IO parser for Unix `/etc/resolv.conf` (`resolv.conf(5)`).

#![forbid(unsafe_code)]

#[cfg(any(
    all(
        unix,
        not(target_os = "macos"),
        not(target_os = "ios"),
        not(target_os = "android")
    ),
    test,
    feature = "__fuzz"
))]
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use crate::dns::config::{
    DEFAULT_DNS_PORT, LookupOptions, LookupSource, MAX_ATTEMPTS, MAX_NDOTS, MAX_TIMEOUT_SECS,
    NameServer, canonicalize_domain, parse_nameserver_addr,
};

/// `systemd-resolved` local DNS stub listener address (`stub-resolv.conf`).
#[cfg(any(
    all(
        unix,
        not(target_os = "macos"),
        not(target_os = "ios"),
        not(target_os = "android")
    ),
    test,
    feature = "__fuzz"
))]
const SYSTEMD_RESOLVED_STUB_IP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 53);

/// Parsed representation of `/etc/resolv.conf`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ParsedResolvConf {
    /// Upstream name servers in declaration order (deduplicated).
    pub(crate) name_servers: Vec<NameServer>,
    /// Search domain suffixes from the winning `search` or `domain` directive.
    pub(crate) search: Vec<String>,
    /// Cumulative stub resolver options from all `options` directives.
    pub(crate) options: LookupOptions,
    /// Explicit lookup order if an OpenBSD `lookup` directive was present.
    pub(crate) explicit_lookup_order: Option<Vec<LookupSource>>,
    /// Unrecognized tokens encountered in an OpenBSD `lookup` directive (for
    /// example `yp`).
    pub(crate) unknown_lookup_sources: Vec<String>,
}

/// Parses `/etc/resolv.conf` text without line-length truncation.
///
/// Honors `resolv.conf(5)` semantics:
/// - `#` and `;` start comments (full-line or inline).
/// - `domain` and `search` are mutually exclusive; the last directive wins.
/// - Arbitrarily long `search` lists (such as Kubernetes pods) are preserved
///   without truncating at 255 bytes or 6 domains.
/// - `options` lines are cumulative, with malformed values ignored and
///   out-of-range numeric values clamped safely.
/// - OpenBSD `lookup file bind` directives populate `explicit_lookup_order` and
///   `options.lookup_order`.
pub(crate) fn parse_resolv_conf(input: &str) -> ParsedResolvConf {
    let mut parsed = ParsedResolvConf::default();
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);

    for raw_line in input.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("");
        let mut tokens = line.split_ascii_whitespace();
        let Some(keyword) = tokens.next() else {
            continue;
        };

        match keyword {
            "nameserver" => {
                if let Some(token) = tokens.next()
                    && let Some(addr) = parse_nameserver_addr(token, DEFAULT_DNS_PORT)
                {
                    let server = NameServer::udp(addr);
                    if !parsed.name_servers.contains(&server) {
                        parsed.name_servers.push(server);
                    }
                }
            }
            "domain" => {
                // `domain` and `search` are mutually exclusive; last one wins.
                parsed.search.clear();
                if let Some(token) = tokens.next()
                    && let Some(domain) = canonicalize_domain(token)
                {
                    parsed.search.push(domain);
                }
            }
            "search" => {
                // `domain` and `search` are mutually exclusive; last one wins.
                parsed.search.clear();
                for token in tokens {
                    if let Some(domain) = canonicalize_domain(token)
                        && !parsed.search.contains(&domain)
                    {
                        parsed.search.push(domain);
                    }
                }
            }
            "lookup" => {
                let mut order = Vec::new();
                let mut unknown = Vec::new();
                for token in tokens {
                    if token.eq_ignore_ascii_case("file") {
                        if !order.contains(&LookupSource::Files) {
                            order.push(LookupSource::Files);
                        }
                    } else if token.eq_ignore_ascii_case("bind") {
                        if !order.contains(&LookupSource::Dns) {
                            order.push(LookupSource::Dns);
                        }
                    } else {
                        let lower = token.to_ascii_lowercase();
                        if !unknown.contains(&lower) {
                            unknown.push(lower);
                        }
                    }
                }
                if !order.is_empty() {
                    parsed.options.lookup_order = order.clone();
                    parsed.explicit_lookup_order = Some(order);
                }
                parsed.unknown_lookup_sources = unknown;
            }
            "options" => {
                for token in tokens {
                    let _ = apply_option_token(token, &mut parsed.options);
                }
            }
            _ => {}
        }
    }

    parsed
}

/// Applies one whitespace-separated `options` token to `options`.
///
/// Returns `Some(Duration)` when the token set a valid `timeout:<n>` option so
/// callers such as the macOS `/etc/resolver/*` parser can distinguish an
/// explicit `options timeout:<n>` from the default timeout.
pub(super) fn apply_option_token(token: &str, options: &mut LookupOptions) -> Option<Duration> {
    if let Some(val) = token.strip_prefix("ndots:") {
        if let Ok(parsed) = val.parse::<u32>() {
            options.ndots = parsed.min(u32::from(MAX_NDOTS)) as u8;
        }
        return None;
    }
    if let Some(val) = token.strip_prefix("timeout:") {
        if let Ok(parsed) = val.parse::<u64>() {
            let secs = parsed.clamp(1, MAX_TIMEOUT_SECS);
            let dur = Duration::from_secs(secs);
            options.timeout = dur;
            return Some(dur);
        }
        return None;
    }
    if let Some(val) = token.strip_prefix("attempts:") {
        if let Ok(parsed) = val.parse::<u32>() {
            options.attempts = parsed.clamp(1, u32::from(MAX_ATTEMPTS)) as u8;
        }
        return None;
    }

    match token {
        "rotate" => options.rotate = true,
        "edns0" => options.edns0 = true,
        "use-vc" | "usevc" => options.use_vc = true,
        "trust-ad" => options.trust_ad = true,
        "no-aaaa" => options.no_aaaa = true,
        "no-reload" => options.no_reload = true,
        _ => {}
    }
    None
}

/// Returns `true` if `addr` targets `systemd-resolved`'s local stub listener
/// (`127.0.0.53`).
#[cfg(any(
    all(
        unix,
        not(target_os = "macos"),
        not(target_os = "ios"),
        not(target_os = "android")
    ),
    test,
    feature = "__fuzz"
))]
pub(crate) fn is_systemd_resolved_stub_addr(addr: SocketAddr) -> bool {
    addr.ip() == IpAddr::V4(SYSTEMD_RESOLVED_STUB_IP)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kubernetes_long_search_list_and_options() {
        // Deliberately exceed 255 bytes and 6 search domains.
        let search_domains: Vec<String> = (0..10)
            .map(|i| format!("ns-{i}.svc.region-us-east-1.cluster.internal.example"))
            .collect();
        let search_line = format!("search {}", search_domains.join(" "));
        assert!(search_line.len() > 400);

        let input = format!(
            "\u{feff}\
# Kubernetes pod resolv.conf
; semicolon comment
{search_line}
nameserver 10.96.0.10 # kube-dns
nameserver 2001:4860:4860::8888 ; google v6
nameserver fe80::1%eth0
nameserver [2001:db8::53]:5353
nameserver 10.96.0.10 ; duplicate ignored
options ndots:5 timeout:2 attempts:3 rotate edns0 use-vc trust-ad no-aaaa no-reload
"
        );

        let parsed = parse_resolv_conf(&input);
        assert_eq!(parsed.search, search_domains);
        assert_eq!(
            parsed.name_servers,
            vec![
                NameServer::udp("10.96.0.10:53".parse().unwrap()),
                NameServer::udp("[2001:4860:4860::8888]:53".parse().unwrap()),
                NameServer::udp("[fe80::1]:53".parse().unwrap()),
                NameServer::udp("[2001:db8::53]:5353".parse().unwrap()),
            ]
        );
        assert_eq!(parsed.options.ndots, 5);
        assert_eq!(parsed.options.timeout, Duration::from_secs(2));
        assert_eq!(parsed.options.attempts, 3);
        assert!(parsed.options.rotate);
        assert!(parsed.options.edns0);
        assert!(parsed.options.use_vc);
        assert!(parsed.options.trust_ad);
        assert!(parsed.options.no_aaaa);
        assert!(parsed.options.no_reload);
        assert!(parsed.explicit_lookup_order.is_none());
    }

    #[test]
    fn last_of_domain_and_search_wins() {
        let search_then_domain = "\
search first.example second.example
domain WINNER.EXAMPLE.
";
        assert_eq!(
            parse_resolv_conf(search_then_domain).search,
            vec!["winner.example".to_owned()]
        );

        let domain_then_search = "\
domain old.example
search Alpha.Example. beta.example alpha.example
";
        assert_eq!(
            parse_resolv_conf(domain_then_search).search,
            vec!["alpha.example".to_owned(), "beta.example".to_owned()]
        );

        let cleared = "\
search a.example
domain .
";
        assert!(parse_resolv_conf(cleared).search.is_empty());
    }

    #[test]
    fn parses_openbsd_lookup_directive_and_unknown_tokens() {
        let parsed = parse_resolv_conf(
            "\
lookup bind file yp
nameserver 1.1.1.1
",
        );
        assert_eq!(
            parsed.explicit_lookup_order,
            Some(vec![LookupSource::Dns, LookupSource::Files])
        );
        assert_eq!(
            parsed.options.lookup_order,
            vec![LookupSource::Dns, LookupSource::Files]
        );
        assert_eq!(parsed.unknown_lookup_sources, vec!["yp".to_owned()]);
    }

    #[test]
    fn clamps_and_ignores_malformed_options_and_servers_without_panicking() {
        let input = "\
nameserver not-an-ip
nameserver fe80::1%
nameserver 127.0.0.1:0
nameserver 127.0.0.53
options ndots:999 timeout:0 attempts:99
options ndots:-1 timeout:abc attempts:xyz unknown-opt
options timeout:120
";
        let parsed = parse_resolv_conf(input);
        assert_eq!(
            parsed.name_servers,
            vec![NameServer::udp("127.0.0.53:53".parse().unwrap())]
        );
        assert!(is_systemd_resolved_stub_addr(parsed.name_servers[0].addr));
        assert_eq!(parsed.options.ndots, MAX_NDOTS);
        assert_eq!(
            parsed.options.timeout,
            Duration::from_secs(MAX_TIMEOUT_SECS)
        );
        assert_eq!(parsed.options.attempts, MAX_ATTEMPTS);

        // Zero ndots is valid and preserved.
        let zero_ndots = parse_resolv_conf("options ndots:0 timeout:0 attempts:0");
        assert_eq!(zero_ndots.options.ndots, 0);
        assert_eq!(zero_ndots.options.timeout, Duration::from_secs(1));
        assert_eq!(zero_ndots.options.attempts, 1);
    }
}
