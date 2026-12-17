//! Pure Sans-IO parser and lookup table for `/etc/hosts` and Windows
//! `%SystemRoot%\System32\drivers\etc\hosts`.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::IpAddr;
#[cfg(any(test, feature = "__fuzz"))]
use std::net::SocketAddr;

#[cfg(any(test, feature = "__fuzz"))]
use super::config::push_unique;
use super::config::{canonicalize_domain, canonicalize_domain_cow, parse_ip_stripping_zone};
#[cfg(any(test, feature = "__fuzz"))]
use crate::AddressFamily;

/// Parsed static hostname-to-IP mapping table from a system `hosts` file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct HostsTable {
    entries: HashMap<String, Vec<IpAddr>>,
}

impl HostsTable {
    /// Parses a UTF-8 `hosts` file into a [`HostsTable`].
    ///
    /// Supports IPv4 and IPv6 addresses (stripping any `%zone` suffix before
    /// parsing), full-line and inline `#` comments, spaces/tabs/CRLF, multiple
    /// hostnames per line, optional trailing `.`, and RFC 4343 ASCII
    /// case-insensitive matching while preserving address insertion order.
    /// Malformed lines are skipped without panicking.
    pub(crate) fn parse(input: &str) -> Self {
        let mut entries: HashMap<String, Vec<IpAddr>> = HashMap::new();
        let input = input.strip_prefix('\u{feff}').unwrap_or(input);

        for raw_line in input.lines() {
            let line = raw_line.split('#').next().unwrap_or("");
            let mut tokens = line.split_ascii_whitespace();
            let Some(addr_token) = tokens.next() else {
                continue;
            };
            let Some(ip) = parse_ip_stripping_zone(addr_token) else {
                continue;
            };

            for host_token in tokens {
                let Some(canonical) = canonicalize_domain(host_token) else {
                    continue;
                };
                let addrs = entries.entry(canonical).or_default();
                if !addrs.contains(&ip) {
                    addrs.push(ip);
                }
            }
        }

        Self { entries }
    }

    /// Parses raw bytes from a `hosts` file using lossy UTF-8 conversion so
    /// non-UTF-8 comments or legacy encodings never fail or panic.
    pub(crate) fn parse_lossy(bytes: &[u8]) -> Self {
        let text = String::from_utf8_lossy(bytes);
        Self::parse(&text)
    }

    /// Returns `true` if no host entries were parsed.
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the number of canonical hostnames present in the table.
    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// Looks up all IP addresses recorded for `host` in insertion order.
    pub(crate) fn lookup_ips(&self, host: &str) -> Option<&[IpAddr]> {
        let canonical = canonicalize_domain_cow(host)?;
        self.entries.get(canonical.as_ref()).map(Vec::as_slice)
    }

    /// Looks up all socket addresses recorded for `host` with `port`, in
    /// insertion order.
    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn lookup(&self, host: &str, port: u16) -> Option<Vec<SocketAddr>> {
        let ips = self.lookup_ips(host)?;
        Some(ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect())
    }

    /// Looks up socket addresses for `host` with `port`, applying `family`
    /// filtering/preference and deduplicating canonicalized addresses while
    /// preserving first-seen order.
    ///
    /// Returns `None` if `host` is not in the table or if no recorded address
    /// matches `family`. Callers that need to distinguish "absent from hosts"
    /// from "present only in the other address family" should inspect
    /// [`Self::lookup_ips`].
    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn lookup_with_family(
        &self,
        host: &str,
        port: u16,
        family: AddressFamily,
    ) -> Option<Vec<SocketAddr>> {
        let addrs = self.lookup(host, port)?;
        let filtered = family.apply(addrs);
        let mut deduped = Vec::with_capacity(filtered.len());
        for addr in filtered {
            push_unique(&mut deduped, addr);
        }
        (!deduped.is_empty()).then_some(deduped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_ipv6_zones_comments_crlf_and_aliases() {
        let input = concat!(
            "\u{feff}# Leading BOM and comment\r\n",
            "127.0.0.1\tlocalhost localhost.localdomain # inline comment\r\n",
            "::1       LOCALHOST. ip6-localhost\r\n",
            "fe80::1%en0   link-peer.local\r\n",
            "10.0.0.1  web.example.com web\r\n",
            "10.0.0.2  WEB.EXAMPLE.COM.\r\n",
            "10.0.0.1  web.example.com  # duplicate IP ignored\r\n",
            "not-an-ip ignored.example\r\n",
            "fe80::2%  bad-zone.example\r\n",
            "127.0.0.1%eth0 bad-v4-zone.example\r\n",
            "   # whitespace comment\r\n",
            "192.0.2.9\r\n",
        );

        let table = HostsTable::parse(input);
        assert!(!table.is_empty());
        assert_eq!(table.len(), 6);

        assert_eq!(
            table.lookup("localhost", 8080),
            Some(vec![
                "127.0.0.1:8080".parse().unwrap(),
                "[::1]:8080".parse().unwrap(),
            ])
        );
        assert_eq!(
            table.lookup("localhost.localdomain", 80),
            Some(vec!["127.0.0.1:80".parse().unwrap()])
        );
        assert_eq!(
            table.lookup("ip6-localhost", 80),
            Some(vec!["[::1]:80".parse().unwrap()])
        );
        assert_eq!(
            table.lookup("web", 80),
            Some(vec!["10.0.0.1:80".parse().unwrap()])
        );
        assert_eq!(
            table.lookup("LOCALHOST.", 8080),
            Some(vec![
                "127.0.0.1:8080".parse().unwrap(),
                "[::1]:8080".parse().unwrap(),
            ])
        );
        assert_eq!(
            table.lookup("link-peer.local", 443),
            Some(vec!["[fe80::1]:443".parse().unwrap()])
        );
        assert_eq!(
            table.lookup("web.example.com", 80),
            Some(vec![
                "10.0.0.1:80".parse().unwrap(),
                "10.0.0.2:80".parse().unwrap(),
            ])
        );
        assert_eq!(table.lookup("ignored.example", 80), None);
        assert_eq!(table.lookup("bad-zone.example", 80), None);
        assert_eq!(table.lookup("bad-v4-zone.example", 80), None);
        assert_eq!(table.lookup("missing.example", 80), None);
    }

    #[test]
    fn family_filtering_and_preference_preserve_order() {
        let table = HostsTable::parse(
            "\
            10.0.0.1 dual.example
            2001:db8::1 dual.example
            10.0.0.2 dual.example
            2001:db8::2 dual.example
            192.0.2.1 v4only.example
            ",
        );

        assert_eq!(
            table.lookup_with_family("dual.example", 443, AddressFamily::Ipv4Only),
            Some(vec![
                "10.0.0.1:443".parse().unwrap(),
                "10.0.0.2:443".parse().unwrap(),
            ])
        );
        assert_eq!(
            table.lookup_with_family("dual.example", 443, AddressFamily::Ipv6Only),
            Some(vec![
                "[2001:db8::1]:443".parse().unwrap(),
                "[2001:db8::2]:443".parse().unwrap(),
            ])
        );
        assert_eq!(
            table.lookup_with_family("dual.example", 443, AddressFamily::PreferIpv6),
            Some(vec![
                "[2001:db8::1]:443".parse().unwrap(),
                "[2001:db8::2]:443".parse().unwrap(),
                "10.0.0.1:443".parse().unwrap(),
                "10.0.0.2:443".parse().unwrap(),
            ])
        );
        assert_eq!(
            table.lookup_with_family("v4only.example", 80, AddressFamily::Ipv6Only),
            None
        );
        // `lookup_ips` still distinguishes presence in the other family from absence.
        assert!(table.lookup_ips("v4only.example").is_some());
    }

    #[test]
    fn ipv4_mapped_ipv6_canonicalizes_and_deduplicates_under_address_families() {
        let table = HostsTable::parse(
            "\
            192.0.2.1 mapped.example
            ::ffff:255.255.255.255 mapped.example
            192.0.2.1 colliding.example
            ::ffff:192.0.2.1 colliding.example
            ::ffff:192.0.2.1 reverse.example
            192.0.2.2 reverse.example
            192.0.2.1 reverse.example
            ::ffff:255.255.255.255 mapped-only.example
            ::ffff:192.0.2.10 mixed.example
            2001:db8::1 mixed.example
            ",
        );

        // Non-colliding IPv4 + IPv4-mapped IPv6 (`::ffff:255.255.255.255`).
        assert_eq!(
            table.lookup_with_family("mapped.example", 443, AddressFamily::Any),
            Some(vec![
                "192.0.2.1:443".parse().unwrap(),
                "[::ffff:255.255.255.255]:443".parse().unwrap(),
            ])
        );
        assert_eq!(
            table.lookup_with_family("mapped.example", 443, AddressFamily::Ipv4Only),
            Some(vec![
                "192.0.2.1:443".parse().unwrap(),
                "255.255.255.255:443".parse().unwrap(),
            ])
        );
        assert_eq!(
            table.lookup_with_family("mapped.example", 443, AddressFamily::Ipv6Only),
            None
        );
        assert!(table.lookup_ips("mapped.example").is_some());

        // Colliding `192.0.2.1` + `::ffff:192.0.2.1`: `Any` keeps distinct raw
        // `IpAddr` variants; `Ipv4Only` deduplicates after canonicalization;
        // `Ipv6Only` excludes both.
        assert_eq!(
            table.lookup_with_family("colliding.example", 443, AddressFamily::Any),
            Some(vec![
                "192.0.2.1:443".parse().unwrap(),
                "[::ffff:192.0.2.1]:443".parse().unwrap(),
            ])
        );
        assert_eq!(
            table.lookup_with_family("colliding.example", 443, AddressFamily::Ipv4Only),
            Some(vec!["192.0.2.1:443".parse().unwrap()])
        );
        assert_eq!(
            table.lookup_with_family("colliding.example", 443, AddressFamily::Ipv6Only),
            None
        );

        // Reverse order (`::ffff:192.0.2.1`, `192.0.2.2`, `192.0.2.1`) preserves
        // first-seen canonical order when deduplicating.
        assert_eq!(
            table.lookup_with_family("reverse.example", 443, AddressFamily::Ipv4Only),
            Some(vec![
                "192.0.2.1:443".parse().unwrap(),
                "192.0.2.2:443".parse().unwrap(),
            ])
        );

        // Host with only an IPv4-mapped IPv6 entry.
        assert_eq!(
            table.lookup_with_family("mapped-only.example", 443, AddressFamily::Any),
            Some(vec!["[::ffff:255.255.255.255]:443".parse().unwrap()])
        );
        assert_eq!(
            table.lookup_with_family("mapped-only.example", 443, AddressFamily::Ipv4Only),
            Some(vec!["255.255.255.255:443".parse().unwrap()])
        );
        assert_eq!(
            table.lookup_with_family("mapped-only.example", 443, AddressFamily::Ipv6Only),
            None
        );

        // Mixed IPv4-mapped IPv6 + native IPv6 respects family filtering and preference.
        assert_eq!(
            table.lookup_with_family("mixed.example", 443, AddressFamily::Ipv4Only),
            Some(vec!["192.0.2.10:443".parse().unwrap()])
        );
        assert_eq!(
            table.lookup_with_family("mixed.example", 443, AddressFamily::Ipv6Only),
            Some(vec!["[2001:db8::1]:443".parse().unwrap()])
        );
        assert_eq!(
            table.lookup_with_family("mixed.example", 443, AddressFamily::PreferIpv6),
            Some(vec![
                "[2001:db8::1]:443".parse().unwrap(),
                "[::ffff:192.0.2.10]:443".parse().unwrap(),
            ])
        );
        assert_eq!(
            table.lookup_with_family("mixed.example", 443, AddressFamily::PreferIpv4),
            Some(vec![
                "[::ffff:192.0.2.10]:443".parse().unwrap(),
                "[2001:db8::1]:443".parse().unwrap(),
            ])
        );
    }

    #[test]
    fn handles_non_utf8_and_huge_malformed_lines_without_panicking() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"# Latin-1 comment: caf\xe9\n");
        raw.extend_from_slice(b"127.0.0.1 valid.test ");
        let junk_len = if cfg!(miri) { 4_096 } else { 100_000 };
        raw.extend_from_slice(&vec![b'a'; junk_len]);
        raw.extend_from_slice(b"\n\xff\xfe\xfd garbage\n");
        raw.extend_from_slice(b"::1 ok.test\n");

        let table = HostsTable::parse_lossy(&raw);
        assert_eq!(
            table.lookup("valid.test", 80),
            Some(vec!["127.0.0.1:80".parse().unwrap()])
        );
        assert_eq!(
            table.lookup("ok.test", 80),
            Some(vec!["[::1]:80".parse().unwrap()])
        );
    }
}
