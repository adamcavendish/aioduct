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

    if explicit_fqdn || is_onion(&absolute) || is_localhost(&absolute) {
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
/// `candidates`, filtering by `allowed_families` and ordering by `sorter` and
/// `address_family`.
pub(super) fn lookup_hosts_candidates(
    hosts: &HostsTable,
    raw_name: &Name,
    candidates: &[Name],
    port: u16,
    address_family: AddressFamily,
    allowed_families: EndpointFamilies,
    sorter: Option<&dyn AddressSorter>,
) -> Option<(Name, Vec<SocketAddr>)> {
    if hosts.is_empty() {
        return None;
    }

    if let Some(addrs) = lookup_hosts_single(
        hosts,
        raw_name,
        port,
        address_family,
        allowed_families,
        sorter,
    ) {
        return Some((raw_name.clone(), addrs));
    }

    for candidate in candidates {
        if candidate == raw_name {
            continue;
        }
        if let Some(addrs) = lookup_hosts_single(
            hosts,
            candidate,
            port,
            address_family,
            allowed_families,
            sorter,
        ) {
            return Some((candidate.clone(), addrs));
        }
    }

    None
}

fn lookup_hosts_single(
    hosts: &HostsTable,
    name: &Name,
    port: u16,
    address_family: AddressFamily,
    allowed_families: EndpointFamilies,
    sorter: Option<&dyn AddressSorter>,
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
    if addrs.is_empty() {
        return None;
    }
    let ordered = finalize_addresses(addrs, address_family, sorter);
    (!ordered.is_empty()).then_some(ordered)
}

/// Synthesizes RFC 6761 §6.3 local loopback addresses (`127.0.0.1` / `::1`)
/// respecting `query_families`, `address_family`, and optional `sorter`.
pub(super) fn localhost_loopback_addrs(
    port: u16,
    address_family: AddressFamily,
    query_families: EndpointFamilies,
    sorter: Option<&dyn AddressSorter>,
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
    finalize_addresses(addrs, address_family, sorter)
}

/// Deduplicates `addrs` (preserving first-seen order), invokes optional
/// `sorter`, and applies `address_family` filtering and preference.
pub(super) fn finalize_addresses(
    addrs: Vec<SocketAddr>,
    address_family: AddressFamily,
    sorter: Option<&dyn AddressSorter>,
) -> Vec<SocketAddr> {
    let mut deduped = Vec::with_capacity(addrs.len());
    for addr in addrs {
        push_unique_addr(&mut deduped, addr);
    }
    if let Some(sorter) = sorter {
        sorter.sort(&mut deduped);
    }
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
