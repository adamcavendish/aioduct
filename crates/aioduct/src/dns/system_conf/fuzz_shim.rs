//! Thin internal re-export and forwarding facade for `parse_dns_system_conf`.
//!
//! Keeps `dns/config.rs`, `dns/addr_select.rs`, and `dns/hosts.rs` untouched by
//! forwarding crate-private helpers and field accessors through compact wrappers.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

pub use super::macos_resolver::{
    ParsedMacOsResolverFile, ParsedScDynamicStoreDns, RawScDynamicStoreDns,
    parse_macos_resolver_file, parse_sc_dynamic_store_dns, sort_domain_routes,
};
pub use super::nsswitch::{ParsedNsswitchHosts, parse_nsswitch_hosts};
pub use super::resolv_conf::{ParsedResolvConf, parse_resolv_conf};
pub use super::windows_parse::{
    WindowsAdapterDns, build_windows_search_domains, decode_utf16_nul_terminated,
    extract_windows_name_servers, is_deprecated_site_local_ipv6, parse_windows_search_list,
};
pub use crate::dns::addr_select::{AddressSelectionPolicy, SourceAddressInfo, SourceMobility};
pub use crate::dns::config::{
    DnsConfig, DomainRoute, LookupSource, NameServer, NameServerProtocol, SystemConfigSnapshot,
    canonicalize_domain,
};
pub use crate::dns::hosts::HostsTable;

pub const MAX_SCOPE_VALUE: u8 = crate::dns::addr_select::MAX_SCOPE_VALUE;
pub const DEFAULT_DNS_PORT: u16 = crate::dns::config::DEFAULT_DNS_PORT;
pub const MAX_NDOTS: u8 = crate::dns::config::MAX_NDOTS;
pub const MAX_TIMEOUT_SECS: u64 = crate::dns::config::MAX_TIMEOUT_SECS;
pub const MAX_ATTEMPTS: u8 = crate::dns::config::MAX_ATTEMPTS;

pub fn assemble_unix_snapshot(
    resolv_conf: &str,
    hosts: HostsTable,
    nsswitch: Option<&str>,
    gai_conf: Option<&str>,
) -> SystemConfigSnapshot {
    super::assemble_unix_snapshot(resolv_conf, hosts, nsswitch, gai_conf)
}

pub fn normalize_probe_target(destination: SocketAddr) -> Option<SocketAddr> {
    crate::dns::addr_select::normalize_probe_target(destination)
}

pub fn source_info_from_probed_local(
    local_ip: IpAddr,
    destination: IpAddr,
) -> Option<SourceAddressInfo> {
    crate::dns::addr_select::source_info_from_probed_local(local_ip, destination)
}

pub fn sort_destinations<F>(
    addrs: &mut [SocketAddr],
    policy: &AddressSelectionPolicy,
    source_for: F,
) where
    F: FnMut(usize, SocketAddr) -> Option<SourceAddressInfo>,
{
    crate::dns::addr_select::sort_destinations(addrs, policy, source_for);
}

pub fn parse_ip_stripping_zone(raw: &str) -> Option<IpAddr> {
    crate::dns::config::parse_ip_stripping_zone(raw)
}

pub fn parse_nameserver_addr(raw: &str, default_port: u16) -> Option<SocketAddr> {
    crate::dns::config::parse_nameserver_addr(raw, default_port)
}

pub fn nameserver_addr(ns: &NameServer) -> SocketAddr {
    ns.addr
}

pub fn nameserver_protocol(ns: &NameServer) -> NameServerProtocol {
    ns.protocol.clone()
}

pub fn domain_route_new(
    domain: String,
    name_servers: Vec<NameServer>,
    search_order: Option<u32>,
    timeout: Option<Duration>,
) -> DomainRoute {
    DomainRoute {
        domain,
        name_servers,
        search_order,
        timeout,
    }
}

pub fn domain_route_domain(route: &DomainRoute) -> &str {
    &route.domain
}

pub fn domain_route_name_servers(route: &DomainRoute) -> &[NameServer] {
    &route.name_servers
}

pub fn domain_route_search_order(route: &DomainRoute) -> Option<u32> {
    route.search_order
}

pub fn domain_route_timeout(route: &DomainRoute) -> Option<Duration> {
    route.timeout
}

pub fn config_lookup_order(config: &DnsConfig) -> &[LookupSource] {
    &config.options.lookup_order
}

pub fn snapshot_topology_matches(a: &SystemConfigSnapshot, b: &SystemConfigSnapshot) -> bool {
    a.topology_matches(b)
}

pub fn snapshot_topology_fingerprint_eq(
    a: &SystemConfigSnapshot,
    b: &SystemConfigSnapshot,
) -> bool {
    a.topology_fingerprint() == b.topology_fingerprint()
}
