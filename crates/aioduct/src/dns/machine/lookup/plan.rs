//! Lookup planning: IP literal detection, special-use domains (`.onion.`,
//! `.localhost.`), `ndots`/search-list expansion, `EndpointSelection` and
//! `no-aaaa` policy intersection, and static `HostsTable` matching.

#![forbid(unsafe_code)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::AddressSorter;
use crate::dns::config::{DnsConfig, LookupSource};
use crate::dns::hosts::HostsTable;
use crate::dns::wire::{Name, RecordType};
use crate::dns::{DnsError, DnsWireKind};
use crate::endpoint_discovery::types::{EndpointFamilies, EndpointSelection, EndpointView};
use crate::{AddressFamily, AioductError};

/// Parses a bare IPv4/IPv6 literal or bracketed IPv6 literal (`[::1]`).
///
/// Rejects trailing dots, zone IDs, and bracketed IPv4 strings.
pub(super) fn parse_ip_literal(raw: &str) -> Option<IpAddr> {
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Some(ip);
    }
    let inner = raw.strip_prefix('[')?.strip_suffix(']')?;
    inner.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
}

/// Returns `true` if `name` is `.onion.` or any subdomain thereof (RFC 7686 §2).
pub(super) fn is_onion(name: &Name) -> bool {
    name.labels()
        .last()
        .is_some_and(|label| label.eq_ignore_ascii_case(b"onion"))
}

/// Returns `true` if `name` is `localhost.` or any subdomain thereof
/// (RFC 6761 §6.3).
pub(super) fn is_localhost(name: &Name) -> bool {
    name.labels()
        .last()
        .is_some_and(|label| label.eq_ignore_ascii_case(b"localhost"))
}

/// Returns the [`EndpointFamilies`] discriminant for an address query type.
pub(super) const fn record_family(qtype: RecordType) -> EndpointFamilies {
    match qtype {
        RecordType::A => EndpointFamilies::Ipv4,
        _ => EndpointFamilies::Ipv6,
    }
}

/// Returns the ordered DNS address query types for `families` (`AAAA` before
/// `A` when dual-stack so IPv6 is initiated in parallel without delaying IPv4).
pub(super) fn query_types_for_families(families: EndpointFamilies) -> Vec<RecordType> {
    match families {
        EndpointFamilies::Both => vec![RecordType::Aaaa, RecordType::A],
        EndpointFamilies::Ipv6 => vec![RecordType::Aaaa],
        EndpointFamilies::Ipv4 => vec![RecordType::A],
    }
}

/// Deduplicates configured `lookup_order` while preserving first-seen source
/// priority.
pub(super) fn normalize_lookup_order(order: &[LookupSource]) -> Vec<LookupSource> {
    let mut normalized = Vec::with_capacity(order.len());
    for &source in order {
        if !normalized.contains(&source) {
            normalized.push(source);
        }
    }
    normalized
}

/// Computes the effective queried families and reported scope families under
/// `address_family`, `no_aaaa`, and optional `EndpointSelection`.
pub(super) fn plan_families(
    address_family: AddressFamily,
    no_aaaa: bool,
    selection: Option<&EndpointSelection>,
    current_view: &EndpointView,
) -> Result<(EndpointFamilies, EndpointFamilies), AioductError> {
    let resolver_families = if no_aaaa {
        EndpointFamilies::Ipv4
    } else {
        EndpointFamilies::Both
    };
    let requested = EndpointFamilies::from_policy(address_family);
    let Some(effective) = resolver_families.intersection(requested) else {
        return Err(incompatible_family_error());
    };

    let Some(selection) = selection else {
        return Ok((effective, effective));
    };

    let previous = selection
        .scope()
        .filter(|scope| scope.view == *current_view);
    if selection.is_pinned() && previous.is_none() {
        return Err(unavailable_pinned_scope_error());
    }

    if let Some(prev) = previous {
        let Some(query_families) = effective.intersection(prev.families) else {
            return Err(incompatible_family_error());
        };
        Ok((query_families, prev.families))
    } else {
        Ok((effective, effective))
    }
}

/// Expands a hostname into `(canonical_raw_name, ordered_candidates)` honoring
/// trailing dots, `ndots`, `search` domains, duplicate-suffix retention,
/// same-view pinned/refreshed FQDNs, `.onion.`, and `.localhost.`.
pub(super) fn plan_candidates(
    raw_host: &str,
    config: &DnsConfig,
    selection: Option<&EndpointSelection>,
    current_view: &EndpointView,
) -> Result<(Name, Vec<Name>), AioductError> {
    if let Some(selection) = selection {
        if let Some(scope) = selection.scope()
            && scope.view == *current_view
            && let Some(fqdn) = &scope.fqdn
        {
            let name = parse_lookup_name(fqdn)?;
            return Ok((name.clone(), vec![name]));
        }
        if selection.is_pinned() {
            return Err(unavailable_pinned_scope_error());
        }
    }

    let absolute = parse_lookup_name(raw_host)?;
    let explicit_fqdn = raw_host.ends_with('.');

    // Treat explicit FQDNs, `.onion.`, `.localhost.`, and multi-label
    // mDNS-routed names (such as `printer.local` or `1.2.254.169.in-addr.arpa`
    // without a trailing dot, RFC 6762 §§3, 4, 22.1) as complete names so
    // search-list expansion never leaks link-local queries to unicast DNS.
    if explicit_fqdn
        || is_onion(&absolute)
        || is_localhost(&absolute)
        || (absolute.label_count() >= 2 && config.is_mdns_routed(&absolute))
    {
        return Ok((absolute.clone(), vec![absolute]));
    }

    // Match deterministic search ordering: `dots >= ndots` tries the absolute
    // name first; `dots < ndots` tries search suffixes first. Duplicate search
    // suffixes retain their last occurrence so ordinary and discovery lookups
    // always select the exact same service.
    let dots = absolute.label_count().saturating_sub(1);
    let raw_first = dots >= usize::from(config.options.ndots);
    let mut names = Vec::with_capacity(config.search.len() + 1);
    if !raw_first {
        names.push(absolute.clone());
    }
    for raw_suffix in config.search.iter().rev() {
        let Ok(suffix) = Name::from_ascii(raw_suffix) else {
            continue;
        };
        if suffix.is_root() {
            continue;
        }
        let Some(candidate) = append_suffix(&absolute, &suffix) else {
            continue;
        };
        //= references/rfc/rfc6762.txt#section-21
        //# To avoid this, a host MUST NOT append the search suffix ".local.", if
        //# present, to any relative (partially qualified) host name containing
        //# two or more labels.
        if absolute.label_count() >= 2 && config.is_mdns_routed(&candidate) {
            continue;
        }
        if !names.contains(&candidate) {
            names.push(candidate);
        }
    }
    if raw_first {
        names.push(absolute.clone());
    }
    names.reverse();
    Ok((absolute, names))
}

/// Looks up matching static hosts entries across `raw_name` first and then
/// `candidates`, deduplicating and filtering by `allowed_families` without
/// sorting or applying cross-family preference reordering.
pub(super) fn lookup_hosts_raw_candidates(
    hosts: &HostsTable,
    raw_name: &Name,
    candidates: &[Name],
    port: u16,
    allowed_families: EndpointFamilies,
) -> Option<(Name, Vec<SocketAddr>)> {
    if hosts.is_empty() {
        return None;
    }

    if let Some(addrs) = lookup_hosts_single_raw(hosts, raw_name, port, allowed_families) {
        return Some((raw_name.clone(), addrs));
    }

    for candidate in candidates {
        if candidate == raw_name {
            continue;
        }
        if let Some(addrs) = lookup_hosts_single_raw(hosts, candidate, port, allowed_families) {
            return Some((candidate.clone(), addrs));
        }
    }

    None
}

fn lookup_hosts_single_raw(
    hosts: &HostsTable,
    name: &Name,
    port: u16,
    allowed_families: EndpointFamilies,
) -> Option<Vec<SocketAddr>> {
    let ips = hosts.lookup_ips(&name.to_fqdn())?;
    let mut addrs = Vec::with_capacity(ips.len());
    for &ip in ips {
        let filtered_ip = match allowed_families {
            EndpointFamilies::Both => Some(ip),
            EndpointFamilies::Ipv4 => {
                let canonical = ip.to_canonical();
                canonical.is_ipv4().then_some(canonical)
            }
            EndpointFamilies::Ipv6 => (ip.is_ipv6() && ip.to_canonical().is_ipv6()).then_some(ip),
        };
        if let Some(ip) = filtered_ip {
            push_unique_addr(&mut addrs, SocketAddr::new(ip, port));
        }
    }
    (!addrs.is_empty()).then_some(addrs)
}

/// Synthesizes raw RFC 6761 §6.3 local loopback addresses (`::1` / `127.0.0.1`)
/// matching `query_families` before address selection and family preference
/// ordering.
pub(super) fn localhost_raw_loopback_addrs(
    port: u16,
    query_families: EndpointFamilies,
) -> Vec<SocketAddr> {
    //= references/rfc/rfc6761.txt#section-6.3
    //# Name resolution APIs and libraries SHOULD recognize localhost
    //# names as special and SHOULD always return the IP loopback address
    //# for address queries and negative responses for all other query
    //# types.  Name resolution APIs SHOULD NOT send queries for
    //# localhost names to their configured caching DNS server(s).
    let mut addrs = Vec::with_capacity(2);
    if query_families.contains(EndpointFamilies::Ipv6) {
        addrs.push(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port));
    }
    if query_families.contains(EndpointFamilies::Ipv4) {
        addrs.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    addrs
}

/// Filters out families excluded by [`AddressFamily::Ipv4Only`] or
/// [`AddressFamily::Ipv6Only`] (canonicalizing IPv4-mapped addresses under
/// `Ipv4Only` before deduplication) and deduplicates `addrs` preserving
/// first-seen order without applying cross-family preference reordering yet.
pub(super) fn filter_allowed_family(
    addrs: Vec<SocketAddr>,
    address_family: AddressFamily,
) -> Vec<SocketAddr> {
    let filtered = match address_family {
        AddressFamily::Ipv4Only | AddressFamily::Ipv6Only => address_family.apply(addrs),
        AddressFamily::Any | AddressFamily::PreferIpv4 | AddressFamily::PreferIpv6 => addrs,
    };
    let mut deduped = Vec::with_capacity(filtered.len());
    for addr in filtered {
        push_unique_addr(&mut deduped, addr);
    }
    deduped
}

/// Deduplicates `addrs` (preserving first-seen order), invokes optional
/// `sorter`, and applies `address_family` filtering and preference.
pub(super) fn finalize_addresses(
    addrs: Vec<SocketAddr>,
    address_family: AddressFamily,
    sorter: Option<&dyn AddressSorter>,
) -> Vec<SocketAddr> {
    let mut deduped = filter_allowed_family(addrs, address_family);
    if let Some(sorter) = sorter {
        sorter.sort(&mut deduped);
    }
    //= references/rfc/rfc6724.txt#section-1
    //# The selection rules specified in this document MUST NOT be construed
    //# to override an application or upper layer's explicit choice of a
    //# legal destination or source address.
    address_family.apply(deduped)
}

/// Appends `addr` to `out` only if not already present, preserving order.
pub(super) fn push_unique_addr(out: &mut Vec<SocketAddr>, addr: SocketAddr) {
    if !out.contains(&addr) {
        out.push(addr);
    }
}

pub(super) fn parse_lookup_name(raw: &str) -> Result<Name, AioductError> {
    let name = Name::from_ascii(raw)?;
    if name.is_root() {
        return Err(AioductError::Dns(DnsError::Wire(
            DnsWireKind::RootDomainNotAllowed,
        )));
    }
    Ok(name.to_lowercase())
}

fn append_suffix(prefix: &Name, suffix: &Name) -> Option<Name> {
    Name::from_labels(prefix.labels().chain(suffix.labels()))
        .ok()
        .map(|name| name.to_lowercase())
}

pub(super) fn unavailable_pinned_scope_error() -> AioductError {
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "unavailable pinned DNS scope",
    )
    .into()
}

pub(super) fn incompatible_family_error() -> AioductError {
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "the client and resolver address-family policies do not overlap",
    )
    .into()
}

pub(super) fn onion_forbidden_error() -> AioductError {
    //= references/rfc/rfc7686.txt#section-2
    //# Applications that do not implement the Tor
    //# protocol SHOULD generate an error upon the use of .onion and
    //# SHOULD NOT perform a DNS lookup.
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "DNS lookup for .onion domain is forbidden (RFC 7686)",
    )
    .into()
}

pub(super) fn no_addresses_error(message: &str) -> AioductError {
    io::Error::new(io::ErrorKind::AddrNotAvailable, message).into()
}
