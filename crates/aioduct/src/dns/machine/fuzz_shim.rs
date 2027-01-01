//! Thin `__fuzz` accessor/constructor shim for already-public DNS config types
//! whose fields and internal helpers remain `pub(crate)`.

#![forbid(unsafe_code)]
#![allow(missing_docs)]

use std::net::SocketAddr;
use std::time::Duration;

use crate::dns::addr_select::AddressSelectionPolicy;
use crate::dns::cache::{CacheScope, DEFAULT_MAX_ENTRIES};
use crate::dns::config::{
    DnsConfig, DnssecPolicy, DnssecTrustAnchor, DomainRoute, LookupOptions, MdnsPolicy, NameServer,
    NameServerProtocol,
};
use crate::dns::hosts::HostsTable;
use crate::dns::wire::Name;

#[derive(Clone, Debug)]
pub struct DnsConfigFields {
    pub name_servers: Vec<NameServer>,
    pub search: Vec<String>,
    pub domain_routes: Vec<DomainRoute>,
    pub options: LookupOptions,
    pub cache_max_entries: usize,
    pub address_selection: bool,
    pub address_selection_policy: AddressSelectionPolicy,
    pub mdns_policy: MdnsPolicy,
    pub dnssec_policy: DnssecPolicy,
    pub hosts: HostsTable,
}

impl Default for DnsConfigFields {
    fn default() -> Self {
        Self {
            name_servers: Vec::new(),
            search: Vec::new(),
            domain_routes: Vec::new(),
            options: LookupOptions::default(),
            cache_max_entries: DEFAULT_MAX_ENTRIES,
            address_selection: true,
            address_selection_policy: AddressSelectionPolicy::default(),
            mdns_policy: MdnsPolicy::Disabled,
            dnssec_policy: DnssecPolicy::Disabled,
            hosts: HostsTable::default(),
        }
    }
}

impl DnsConfigFields {
    pub fn build(self) -> DnsConfig {
        DnsConfig {
            name_servers: self.name_servers,
            search: self.search,
            domain_routes: self.domain_routes,
            options: self.options,
            cache_max_entries: self.cache_max_entries,
            address_selection: self.address_selection,
            address_selection_policy: self.address_selection_policy,
            mdns_policy: self.mdns_policy,
            dnssec_policy: self.dnssec_policy,
            dnssec_trust_anchors: None,
            hosts: self.hosts,
        }
    }
}

pub fn make_domain_route(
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

pub fn dns_config_name_servers(config: &DnsConfig) -> &[NameServer] {
    &config.name_servers
}

pub fn dns_config_search(config: &DnsConfig) -> &[String] {
    &config.search
}

pub fn dns_config_domain_routes(config: &DnsConfig) -> &[DomainRoute] {
    &config.domain_routes
}

pub fn dns_config_domain_routes_mut(config: &mut DnsConfig) -> &mut Vec<DomainRoute> {
    &mut config.domain_routes
}

pub fn dns_config_options(config: &DnsConfig) -> &LookupOptions {
    &config.options
}

pub fn dns_config_options_mut(config: &mut DnsConfig) -> &mut LookupOptions {
    &mut config.options
}

pub fn dns_config_address_selection(config: &DnsConfig) -> bool {
    config.address_selection
}

pub fn dns_config_route_scope(config: &DnsConfig, owner: &Name) -> CacheScope {
    config
        .route_for_name(owner)
        .map_or(CacheScope::Global, CacheScope::from_route)
}

pub fn domain_route_domain(route: &DomainRoute) -> &str {
    &route.domain
}

pub fn name_server_new(addr: SocketAddr, protocol: NameServerProtocol) -> NameServer {
    NameServer::new(addr, protocol)
}

pub fn name_server_mdns() -> NameServer {
    NameServer::mdns()
}

pub fn name_server_addr(server: &NameServer) -> SocketAddr {
    server.addr
}

pub fn name_server_trust_negative(server: &NameServer) -> bool {
    server.trust_negative_responses
}

pub fn name_server_is_encrypted(server: &NameServer) -> bool {
    server.is_encrypted()
}

pub fn name_server_is_doq(server: &NameServer) -> bool {
    server.is_doq()
}

pub fn dns_config_with_dnssec(config: DnsConfig, policy: DnssecPolicy) -> DnsConfig {
    config.with_dnssec(policy)
}

pub fn dns_config_with_dnssec_trust_anchors(
    config: DnsConfig,
    anchors: impl IntoIterator<Item = DnssecTrustAnchor>,
) -> DnsConfig {
    config.with_dnssec_trust_anchors(anchors)
}

pub fn dns_config_dnssec_validates_scope(config: &DnsConfig, scope: &CacheScope) -> bool {
    config.dnssec_validates_scope(scope)
}
