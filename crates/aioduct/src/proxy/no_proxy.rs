use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Rules for bypassing the proxy for certain hosts.
#[derive(Clone, Debug, Default)]
pub struct NoProxy {
    rules: Vec<NoProxyRule>,
}

#[derive(Clone, Debug)]
enum NoProxyRule {
    Wildcard,
    Host {
        host: String,
        port: Option<u16>,
        include_exact: bool,
    },
    Ip {
        ip: IpAddr,
        port: Option<u16>,
    },
    Cidr {
        network: IpAddr,
        prefix: u8,
        port: Option<u16>,
    },
}

impl NoProxy {
    /// Parse a comma-separated list of no-proxy rules.
    ///
    /// Each rule can be:
    /// - A hostname: `example.com`
    /// - A domain suffix: `.example.com` (matches any subdomain)
    /// - A wildcard: `*` (matches everything)
    /// - An IP address: `127.0.0.1`
    /// - A CIDR: `10.0.0.0/8` or `2001:db8::/32`
    /// - A host with port: `example.com:8080` or `[2001:db8::1]:443`
    ///
    /// A single terminal DNS root dot is ignored in both rules and request hosts.
    pub fn new(rules: &str) -> Self {
        let rules = rules
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter_map(|rule| NoProxyRule::parse(&rule))
            .collect();
        Self { rules }
    }

    pub(super) fn from_env() -> Self {
        let val = std::env::var("NO_PROXY")
            .or_else(|_| std::env::var("no_proxy"))
            .unwrap_or_default();
        Self::new(&val)
    }

    /// Returns `true` if the given host (and optional port) matches any bypass rule.
    pub fn matches(&self, host: &str) -> bool {
        self.matches_with_port(host, None)
    }

    /// Returns `true` if the given host:port matches any bypass rule.
    pub(crate) fn matches_with_port(&self, host: &str, port: Option<u16>) -> bool {
        let normalized_host = host.to_ascii_lowercase();
        let Some((raw_host, host_port)) = split_host_port(&normalized_host) else {
            return false;
        };
        let port = port.or(host_port);

        if let Ok(ip) = raw_host.parse::<IpAddr>() {
            return self
                .rules
                .iter()
                .any(|rule| rule.matches(raw_host, port, Some(ip)));
        }

        let host = normalize_dns_root_dot(raw_host);
        if !is_valid_domain_name(host) || host.parse::<IpAddr>().is_ok() {
            return false;
        }

        self.rules.iter().any(|rule| rule.matches(host, port, None))
    }
}

impl NoProxyRule {
    fn parse(rule: &str) -> Option<Self> {
        if rule.is_empty() {
            return None;
        }
        if rule == "*" {
            return Some(Self::Wildcard);
        }

        let (raw_host, port) = split_host_port(rule)?;
        if raw_host.is_empty() {
            return None;
        }
        if let Ok(ip) = raw_host.parse::<IpAddr>() {
            return Some(Self::Ip { ip, port });
        }
        if raw_host.contains('/') {
            let (network, prefix) = parse_cidr(raw_host)?;
            return Some(Self::Cidr {
                network,
                prefix,
                port,
            });
        }

        let host = normalize_dns_root_dot(raw_host);
        let (include_exact, host) = match host.strip_prefix('.') {
            Some(stripped) => (false, stripped),
            None => (true, host),
        };
        if !is_valid_domain_name(host) || host.parse::<IpAddr>().is_ok() {
            return None;
        }

        Some(Self::Host {
            host: host.to_string(),
            port,
            include_exact,
        })
    }

    fn matches(&self, host: &str, port: Option<u16>, host_ip: Option<IpAddr>) -> bool {
        match self {
            Self::Wildcard => true,
            Self::Host {
                host: rule_host,
                port: rule_port,
                include_exact,
            } => {
                host_ip.is_none()
                    && port_matches(*rule_port, port)
                    && ((*include_exact && host == rule_host)
                        || host_is_subdomain_of(host, rule_host))
            }
            Self::Ip {
                ip,
                port: rule_port,
            } => port_matches(*rule_port, port) && host_ip.is_some_and(|host_ip| host_ip == *ip),
            Self::Cidr {
                network,
                prefix,
                port: rule_port,
            } => {
                port_matches(*rule_port, port)
                    && host_ip.is_some_and(|host_ip| ip_in_cidr(host_ip, *network, *prefix))
            }
        }
    }
}

fn port_matches(rule_port: Option<u16>, request_port: Option<u16>) -> bool {
    rule_port.is_none_or(|rule_port| Some(rule_port) == request_port)
}

fn host_is_subdomain_of(host: &str, domain: &str) -> bool {
    host.strip_suffix(domain)
        .is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('.'))
}

fn normalize_dns_root_dot(host: &str) -> &str {
    host.strip_suffix('.').unwrap_or(host)
}

fn is_valid_domain_name(host: &str) -> bool {
    !host.is_empty()
        && !host.contains('/')
        && !host.chars().any(char::is_whitespace)
        && !host.split('.').any(str::is_empty)
}

fn parse_strict_port(port: &str) -> Option<u16> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    port.parse::<u16>().ok()
}

fn is_ipv6_cidr(value: &str) -> bool {
    matches!(parse_cidr(value), Some((IpAddr::V6(_), _)))
}

fn split_host_port(value: &str) -> Option<(&str, Option<u16>)> {
    if let Some(rest) = value.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        if host.parse::<Ipv6Addr>().is_err() && !is_ipv6_cidr(host) {
            return None;
        }
        let port = if tail.is_empty() {
            None
        } else {
            let port_str = tail.strip_prefix(':')?;
            Some(parse_strict_port(port_str)?)
        };
        return Some((host, port));
    }

    if value.contains('[') || value.contains(']') {
        return None;
    }

    if value.contains(':') {
        if value.parse::<Ipv6Addr>().is_ok() || parse_cidr(value).is_some() {
            return Some((value, None));
        }
        if value.matches(':').count() == 1
            && let Some((host, port_str)) = value.rsplit_once(':')
            && !host.is_empty()
        {
            return Some((host, Some(parse_strict_port(port_str)?)));
        }
        return None;
    }

    Some((value, None))
}

fn parse_cidr(rule: &str) -> Option<(IpAddr, u8)> {
    let (network, prefix_str) = rule.split_once('/')?;
    let network = network.parse::<IpAddr>().ok()?;
    if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let prefix = prefix_str.parse::<u8>().ok()?;

    match network {
        IpAddr::V4(_) if prefix <= 32 => Some((network, prefix)),
        IpAddr::V6(_) if prefix <= 128 => Some((network, prefix)),
        _ => None,
    }
}

fn ip_in_cidr(ip: IpAddr, network: IpAddr, prefix: u8) -> bool {
    match (ip, network) {
        (IpAddr::V4(ip), IpAddr::V4(network)) => ipv4_in_cidr(ip, network, prefix),
        (IpAddr::V6(ip), IpAddr::V6(network)) => ipv6_in_cidr(ip, network, prefix),
        _ => false,
    }
}

fn ipv4_in_cidr(ip: Ipv4Addr, network: Ipv4Addr, prefix: u8) -> bool {
    if prefix > 32 {
        return false;
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    u32::from(ip) & mask == u32::from(network) & mask
}

fn ipv6_in_cidr(ip: Ipv6Addr, network: Ipv6Addr, prefix: u8) -> bool {
    if prefix > 128 {
        return false;
    }
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    u128::from(ip) & mask == u128::from(network) & mask
}

#[cfg(test)]
mod tests {
    use super::NoProxy;

    #[test]
    fn port_aware_matching_normalizes_one_terminal_dns_root_dot() {
        let no_proxy = NoProxy::new("internal.example:443");

        assert!(no_proxy.matches_with_port("internal.example.", Some(443)));
        assert!(!no_proxy.matches_with_port("internal.example.", Some(444)));
        assert!(!no_proxy.matches_with_port("internal.example..", Some(443)));
    }

    #[test]
    fn invalid_ports_and_bracketed_ipv6_garbage_are_rejected() {
        let rules = NoProxy::new(
            "[2001:db8::1]:99999, [2001:db8::1]:abc, [2001:db8::1]:, [2001:db8::1]junk, \
             [2001:db8::1]:+443, [2001:db8::]/32, [example.com]:443, \
             example.com:99999, example.com:abc, example.com:+443, :8080",
        );

        assert!(!rules.matches("2001:db8::1"));
        assert!(!rules.matches("[2001:db8::1]:443"));
        assert!(!rules.matches("2001:db8::"));
        assert!(!rules.matches("example.com"));
        assert!(!rules.matches("example.com:443"));
        assert!(!rules.matches("example.com:99999"));
        assert!(!rules.matches("example.com:abc"));

        let valid_v6 = NoProxy::new("2001:db8::1");
        assert!(valid_v6.matches("2001:db8::1"));
        assert!(valid_v6.matches("[2001:db8::1]"));
        assert!(valid_v6.matches("[2001:db8::1]:443"));
        assert!(!valid_v6.matches("[2001:db8::1]:99999"));
        assert!(!valid_v6.matches("[2001:db8::1]junk"));
    }

    #[test]
    fn invalid_cidr_prefixes_are_rejected_and_bounds_work() {
        let invalid = NoProxy::new(
            "10.0.0.0/33, 10.0.0.0/+8, 10.0.0.0/abc, 2001:db8::/129, 2001:db8::/+32, \
             [2001:db8::/129]:8443, [2001:db8::/+32]:8443, [10.0.0.0/8]:443, [2001:db8::/32]:99999",
        );
        assert!(!invalid.matches("10.0.0.1"));
        assert!(!invalid.matches("10.0.0.0/33"));
        assert!(!invalid.matches("2001:db8::1"));
        assert!(!invalid.matches("2001:db8::/129"));
        assert!(!invalid.matches_with_port("2001:db8::1", Some(8443)));
        assert!(!invalid.matches_with_port("10.0.0.1", Some(443)));

        let v6_cidr_port = NoProxy::new("[2001:db8::/32]:8443");
        assert!(v6_cidr_port.matches_with_port("2001:db8::1", Some(8443)));
        assert!(v6_cidr_port.matches("[2001:db8::1]:8443"));
        assert!(!v6_cidr_port.matches_with_port("2001:db8::1", Some(443)));
        assert!(!v6_cidr_port.matches("[2001:db8::/32]:8443"));

        let v4_all = NoProxy::new("0.0.0.0/0");
        assert!(v4_all.matches("192.0.2.1"));
        assert!(!v4_all.matches("2001:db8::1"));

        let v4_exact = NoProxy::new("192.0.2.5/32");
        assert!(v4_exact.matches("192.0.2.5"));
        assert!(!v4_exact.matches("192.0.2.6"));

        let v6_all = NoProxy::new("::/0");
        assert!(v6_all.matches("2001:db8::1"));
        assert!(!v6_all.matches("192.0.2.1"));

        let v6_exact = NoProxy::new("2001:db8::5/128");
        assert!(v6_exact.matches("2001:db8::5"));
        assert!(!v6_exact.matches("2001:db8::6"));
    }

    #[test]
    fn leading_dots_empty_labels_and_ip_suffix_isolation() {
        let dot_rule = NoProxy::new(".example.com");
        assert!(dot_rule.matches("sub.example.com"));
        assert!(!dot_rule.matches("example.com"));
        assert!(!dot_rule.matches(".example.com"));
        assert!(!dot_rule.matches("..example.com"));
        assert!(!dot_rule.matches("sub..example.com"));

        let double_dot_rule = NoProxy::new("..example.com, example.com.., foo..example.com, ., ,,");
        assert!(!double_dot_rule.matches("sub.example.com"));
        assert!(!double_dot_rule.matches("example.com"));

        // IP literals must never match domain suffix rules or strip DNS root dots.
        let ip_suffix = NoProxy::new("0.0.1, .0.0.1");
        assert!(!ip_suffix.matches("127.0.0.1"));

        let exact_ip = NoProxy::new("127.0.0.1");
        assert!(exact_ip.matches("127.0.0.1"));
        assert!(!exact_ip.matches("127.0.0.1."));

        // Matching uses ASCII case-insensitivity, not Unicode Kelvin sign folding.
        let ascii_case = NoProxy::new("example.com");
        assert!(ascii_case.matches("EXAMPLE.COM"));
        assert!(!ascii_case.matches("example.\u{212a}om"));
        assert!(!NoProxy::new("example.kom").matches("example.\u{212a}om"));
    }
}
