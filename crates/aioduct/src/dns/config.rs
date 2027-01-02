//! Core Sans-IO DNS resolver configuration types and topology fingerprinting.

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
use std::sync::OnceLock;
use std::time::Duration;

use super::addr_select::AddressSelectionPolicy;
use super::cache::{CacheScope, DEFAULT_MAX_ENTRIES};
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
use super::dnssec::{
    DS_DIGEST_SHA1, DS_DIGEST_SHA256, DS_DIGEST_SHA384, TrustAnchor, TrustAnchorKind,
    TrustAnchorStore, iana_root_anchors,
};
use super::hosts::HostsTable;
use super::mdns::{MDNS_IPV4_ADDR, is_mdns_name};
use super::wire::Name;
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
use super::wire::{
    DNSKEY_FLAG_REVOKE, DNSKEY_FLAG_ZONE, DNSKEY_PROTOCOL_DNSSEC, DnskeyRecord, DsRecord,
};
use crate::AioductError;
use crate::endpoint_discovery::types::EndpointView;

/// Default DNS UDP/TCP port (RFC 1035 §4.2).
pub(crate) const DEFAULT_DNS_PORT: u16 = 53;
/// Default DNS-over-TLS port (RFC 7858 §3.1).
pub(crate) const DEFAULT_DOT_PORT: u16 = 853;
/// Default DNS-over-HTTPS port (RFC 8484 §3).
pub(crate) const DEFAULT_DOH_PORT: u16 = 443;
/// Default DNS-over-QUIC port (RFC 9250 §4.1.1).
//= references/rfc/rfc9250.txt#section-4.1.1
//# By default, a DNS client desiring to use DoQ with a particular server
//# MUST establish a QUIC connection to UDP port 853 on the server,
//# unless there is a mutual agreement to use another port.
pub(crate) const DEFAULT_DOQ_PORT: u16 = 853;

/// Default `resolv.conf(5)` `ndots` threshold.
pub(crate) const DEFAULT_NDOTS: u8 = 1;
/// Maximum clamped `ndots` value (`RES_MAXNDOTS`).
pub(crate) const MAX_NDOTS: u8 = 15;
/// Default per-attempt query timeout (`RES_TIMEOUT`).
pub(crate) const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
/// Minimum clamped per-attempt query timeout (`1ms`) so zero-duration timeouts
/// cannot silently fail before transmitting a query.
const MIN_TIMEOUT: Duration = Duration::from_millis(1);
/// Maximum clamped per-attempt query timeout in seconds (`RES_MAXRETRANS`).
pub(crate) const MAX_TIMEOUT_SECS: u64 = 30;
/// Maximum clamped per-attempt query timeout duration (`30s`).
const MAX_TIMEOUT: Duration = Duration::from_secs(MAX_TIMEOUT_SECS);
/// Default query retry attempts per name server (`RES_DFLRETRY`).
pub(crate) const DEFAULT_ATTEMPTS: u8 = 2;
/// Maximum clamped query retry attempts (`RES_MAXRETRY`).
pub(crate) const MAX_ATTEMPTS: u8 = 5;

fn clamp_timeout(timeout: Duration) -> Duration {
    timeout.clamp(MIN_TIMEOUT, MAX_TIMEOUT)
}

/// Maximum length of a single DNS label in octets (RFC 1035 §2.3.4).
const MAX_DNS_LABEL_LEN: usize = 63;
/// Maximum dotted presentation length of a DNS domain name without a trailing
/// dot, corresponding to the 255-octet wire limit (RFC 1035 §2.3.4).
const MAX_DNS_DOMAIN_LEN: usize = 253;

/// Pre-validated TLS server name (DNS hostname or IP literal) parsed once at
/// [`NameServer`] construction and reused across DoT/DoH/DoH3/DoQ TLS handshakes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ValidatedTlsServerName {
    canonical: String,
    #[cfg(any(feature = "dot", feature = "doh"))]
    pki_name: rustls::pki_types::ServerName<'static>,
}

impl ValidatedTlsServerName {
    /// Return the canonical lowercase DNS hostname or canonical IP literal.
    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    /// Return a cloned `rustls::pki_types::ServerName<'static>` without
    /// re-parsing or re-validating on the query path.
    #[cfg(any(feature = "dot", feature = "doh"))]
    pub fn to_pki_server_name(&self) -> rustls::pki_types::ServerName<'static> {
        self.pki_name.clone()
    }
}

/// Pre-validated DNS-over-HTTPS / DNS-over-HTTP/3 endpoint components parsed
/// once at [`NameServer::doh`] / [`NameServer::doh3`] construction and reused
/// across every DoH/DoH3 exchange.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ValidatedDohEndpoint {
    pub normalized_url: String,
    pub tls_server_name: ValidatedTlsServerName,
    pub authority: String,
    pub host_header: http::HeaderValue,
    pub http1_uri: http::Uri,
    pub http2_uri: http::Uri,
}

/// Resolved routing target for a canonical wire domain name.
#[derive(Clone, Copy, Debug)]
pub(crate) enum DnsRouteTarget<'a> {
    /// Explicit split-DNS [`DomainRoute`] override (highest precedence).
    Domain(&'a DomainRoute),
    /// RFC 6762 Multicast DNS link-local route.
    Mdns,
    /// Global unicast/encrypted `name_servers` list.
    Global,
}

/// Transport protocol for an upstream DNS name server.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum NameServerProtocol {
    /// Standard DNS over UDP (RFC 1035 §4.2.1), with TCP fallback on truncation.
    Udp,
    /// DNS over TCP (RFC 7766).
    Tcp,
    /// DNS over TLS (RFC 7858).
    DoT {
        /// Pre-validated TLS server name (SNI / certificate identity) for verification.
        tls_server_name: Arc<ValidatedTlsServerName>,
    },
    /// DNS over HTTPS (RFC 8484, HTTP/2 or HTTP/1.1 over TLS).
    DoH {
        /// Pre-validated HTTPS endpoint URL, SNI, authority, and HTTP/1.1 + HTTP/2 URIs.
        endpoint: Arc<ValidatedDohEndpoint>,
    },
    /// DNS over HTTP/3 (RFC 8484 over RFC 9114 QUIC + HTTP/3).
    DoH3 {
        /// Pre-validated HTTPS endpoint URL, SNI, authority, and HTTP/3 request URI.
        endpoint: Arc<ValidatedDohEndpoint>,
    },
    /// DNS over QUIC (RFC 9250).
    DoQ {
        /// Pre-validated TLS server name (SNI / certificate identity) for verification.
        tls_server_name: Arc<ValidatedTlsServerName>,
    },
    /// Multicast DNS (RFC 6762 §5.1 one-shot over link-local UDP multicast).
    Mdns,
}

/// Configuration for a single upstream DNS name server.
///
/// Construct a UDP or TCP endpoint with [`NameServer::udp`] or
/// [`NameServer::tcp`], or an encrypted endpoint with `NameServer::dot` (with
/// the `dot` feature), `NameServer::doh` (with the `doh` feature),
/// `NameServer::doh3` (with the `doh3` feature), or `NameServer::doq` (with
/// the `doq` feature), and optionally configure whether negative answers
/// (`NXDOMAIN` / `NODATA`) from this server are trusted via
/// [`NameServer::with_trust_negative_responses`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NameServer {
    /// Target socket address (IP + port) of the upstream server.
    pub(crate) addr: SocketAddr,
    /// Wire/transport protocol used to talk to this server.
    pub(crate) protocol: NameServerProtocol,
    /// Whether authoritative negative responses (`NXDOMAIN` / `NODATA`) from
    /// this server short-circuit querying subsequent servers.
    pub(crate) trust_negative_responses: bool,
}

/// Validate that an upstream name server address has a non-zero port and a
/// concrete (non-unspecified) IP address (rejecting `0.0.0.0`, `::`, and
/// IPv4-mapped `::ffff:0.0.0.0`).
fn validate_nameserver_addr(addr: SocketAddr, transport: &str) -> Result<(), AioductError> {
    if addr.port() == 0 || addr.ip().to_canonical().is_unspecified() {
        return Err(AioductError::InvalidUrl(format!(
            "invalid {transport} name server address `{addr}`"
        )));
    }
    Ok(())
}

impl NameServer {
    /// Create a name server entry with the given address and protocol.
    pub(crate) fn new(addr: SocketAddr, protocol: NameServerProtocol) -> Self {
        Self {
            addr,
            protocol,
            trust_negative_responses: true,
        }
    }

    /// Create a standard UDP upstream name server entry (RFC 1035 §4.2.1),
    /// with automatic TCP fallback on truncated responses (`TC=1`).
    ///
    /// # Errors
    ///
    /// Returns [`AioductError::InvalidUrl`] if `addr` has port `0` or an
    /// unspecified IP address (including `0.0.0.0`, `::`, and
    /// `::ffff:0.0.0.0`).
    pub fn udp(addr: SocketAddr) -> Result<Self, AioductError> {
        validate_nameserver_addr(addr, "UDP")?;
        Ok(Self::new(addr, NameServerProtocol::Udp))
    }

    /// Create a TCP upstream name server entry (RFC 1035 §4.2.2, RFC 7766).
    ///
    /// # Errors
    ///
    /// Returns [`AioductError::InvalidUrl`] if `addr` has port `0` or an
    /// unspecified IP address (including `0.0.0.0`, `::`, and
    /// `::ffff:0.0.0.0`).
    pub fn tcp(addr: SocketAddr) -> Result<Self, AioductError> {
        validate_nameserver_addr(addr, "TCP")?;
        Ok(Self::new(addr, NameServerProtocol::Tcp))
    }

    /// Create a DNS-over-TLS upstream name server entry (RFC 7858).
    ///
    /// Requires the `dot` feature (and a `rustls` crypto provider). Connections
    /// always establish TLS immediately using ALPN `"dot"` and verify the
    /// server certificate against `tls_server_name` without falling back to
    /// cleartext DNS.
    ///
    /// # Errors
    ///
    /// Returns [`AioductError::InvalidUrl`] if `addr` has an unspecified IP,
    /// port `0`, or port `53` (forbidden by RFC 7858 §3.1), or if
    /// `tls_server_name` is empty or not a valid TLS server name (DNS name or
    /// IP address).
    #[cfg(feature = "dot")]
    pub fn dot(addr: SocketAddr, tls_server_name: impl AsRef<str>) -> Result<Self, AioductError> {
        //= references/rfc/rfc7858.txt#section-3.1
        //# By default, a DNS client desiring privacy from DNS over TLS from a
        //# particular server MUST establish a TCP connection to port 853 on the
        //# server, unless it has mutual agreement with its server to use a port
        //# other than port 853 for DNS over TLS.  Such another port MUST NOT be
        //# port 53 but MAY be from the "first-come, first-served" port range.
        validate_nameserver_addr(addr, "DoT")?;
        if addr.port() == DEFAULT_DNS_PORT {
            return Err(AioductError::InvalidUrl(
                "DNS-over-TLS must not use port 53 (RFC 7858 §3.1)".to_owned(),
            ));
        }
        let tls_server_name = Arc::new(parse_tls_server_name(tls_server_name.as_ref())?);
        Ok(Self::new(addr, NameServerProtocol::DoT { tls_server_name }))
    }

    /// Create a DNS-over-HTTPS upstream name server entry (RFC 8484).
    ///
    /// Requires the `doh` feature (and a `rustls` crypto provider). Queries are
    /// sent via `POST` with `Content-Type: application/dns-message` over HTTPS
    /// (preferring HTTP/2 with HTTP/1.1 fallback) to `addr`, verifying the TLS
    /// certificate against the host in `endpoint_url`.
    ///
    /// # Errors
    ///
    /// Returns [`AioductError::InvalidUrl`] if `addr` has an unspecified IP or
    /// port `0`, or if `endpoint_url` is not a valid `https://` URL without
    /// userinfo or fragments (RFC 8484 §5).
    #[cfg(feature = "doh")]
    pub fn doh(addr: SocketAddr, endpoint_url: impl AsRef<str>) -> Result<Self, AioductError> {
        validate_nameserver_addr(addr, "DoH")?;
        let endpoint = Arc::new(parse_doh_endpoint_url(endpoint_url.as_ref())?);
        Ok(Self::new(addr, NameServerProtocol::DoH { endpoint }))
    }

    /// Shared constructor for `NameServer::doh3` and `NameServer::doh3_for_test`.
    #[cfg(any(feature = "doh3", test))]
    fn build_doh3(addr: SocketAddr, endpoint_url: &str) -> Result<Self, AioductError> {
        validate_nameserver_addr(addr, "DoH3")?;
        let endpoint = Arc::new(parse_doh_endpoint_url(endpoint_url)?);
        Ok(Self::new(addr, NameServerProtocol::DoH3 { endpoint }))
    }

    /// Create a DNS-over-HTTP/3 upstream name server entry (RFC 8484 over
    /// RFC 9114 HTTP/3 and QUIC).
    ///
    /// Requires the `doh3` feature (and a `rustls` crypto provider). Queries
    /// are sent via HTTP/3 `POST` with `Content-Type: application/dns-message`
    /// over QUIC + TLS 1.3 using ALPN `"h3"` to `addr`, verifying the server
    /// certificate against the host in `endpoint_url`. Never silently falls
    /// back to TCP DoH or cleartext DNS; configure an explicit fallback list
    /// such as `[NameServer::doh3(..), NameServer::doh(..)]` if desired.
    ///
    /// # Errors
    ///
    /// Returns [`AioductError::InvalidUrl`] if `addr` has an unspecified IP or
    /// port `0`, or if `endpoint_url` is not a valid `https://` URL without
    /// userinfo or fragments (RFC 8484 §5).
    #[cfg(feature = "doh3")]
    pub fn doh3(addr: SocketAddr, endpoint_url: impl AsRef<str>) -> Result<Self, AioductError> {
        Self::build_doh3(addr, endpoint_url.as_ref())
    }

    /// Create a DNS-over-HTTP/3 name server entry in unit tests regardless of
    /// whether the `doh3` Cargo feature is enabled.
    #[cfg(test)]
    pub(crate) fn doh3_for_test(
        addr: SocketAddr,
        endpoint_url: impl AsRef<str>,
    ) -> Result<Self, AioductError> {
        Self::build_doh3(addr, endpoint_url.as_ref())
    }

    /// Shared constructor for `NameServer::doq` and `NameServer::doq_for_test`.
    #[cfg(any(feature = "doq", test))]
    fn build_doq(addr: SocketAddr, tls_server_name: &str) -> Result<Self, AioductError> {
        //= references/rfc/rfc9250.txt#section-4.1.1
        //# DoQ connections MUST NOT use UDP port 53.
        validate_nameserver_addr(addr, "DoQ")?;
        if addr.port() == DEFAULT_DNS_PORT {
            return Err(AioductError::InvalidUrl(
                "DNS-over-QUIC must not use UDP port 53 (RFC 9250 §4.1.1)".to_owned(),
            ));
        }
        let tls_server_name = Arc::new(parse_tls_server_name(tls_server_name)?);
        Ok(Self::new(addr, NameServerProtocol::DoQ { tls_server_name }))
    }

    /// Create a DNS-over-QUIC upstream name server entry (RFC 9250).
    ///
    /// Requires the `doq` feature (and a `rustls` crypto provider). Connections
    /// establish QUIC with TLS 1.3 immediately using ALPN `"doq"` and verify
    /// the server certificate against `tls_server_name` without falling back to
    /// cleartext DNS.
    ///
    /// # Errors
    ///
    /// Returns [`AioductError::InvalidUrl`] if `addr` has an unspecified IP,
    /// port `0`, or port `53` (forbidden by RFC 9250 §4.1.1), or if
    /// `tls_server_name` is empty or not a valid TLS server name (DNS name or
    /// IP address).
    #[cfg(feature = "doq")]
    pub fn doq(addr: SocketAddr, tls_server_name: impl AsRef<str>) -> Result<Self, AioductError> {
        Self::build_doq(addr, tls_server_name.as_ref())
    }

    /// Create a DNS-over-QUIC name server entry in unit tests regardless of
    /// whether the `doq` Cargo feature is enabled.
    #[cfg(test)]
    pub(crate) fn doq_for_test(
        addr: SocketAddr,
        tls_server_name: impl AsRef<str>,
    ) -> Result<Self, AioductError> {
        Self::build_doq(addr, tls_server_name.as_ref())
    }

    /// Create the standard RFC 6762 Multicast DNS server entry targeting the
    /// link-local multicast groups (`224.0.0.251:5353` and `[ff02::fb]:5353`).
    pub(crate) fn mdns() -> Self {
        Self {
            addr: MDNS_IPV4_ADDR,
            protocol: NameServerProtocol::Mdns,
            trust_negative_responses: false,
        }
    }

    /// Create an RFC 6762 Multicast DNS server entry directed at an explicit
    /// socket address (for deterministic loopback unit tests).
    #[cfg(all(test, feature = "dns", not(target_arch = "wasm32")))]
    pub(crate) fn mdns_at(addr: SocketAddr) -> Self {
        Self {
            addr,
            protocol: NameServerProtocol::Mdns,
            trust_negative_responses: false,
        }
    }

    /// Override whether negative responses (`NXDOMAIN` / `NODATA`) from this
    /// server are trusted.
    ///
    /// Defaults to `true`. When `false`, negative responses from this server
    /// do not short-circuit querying subsequent upstream servers and cannot
    /// withdraw endpoints during discovery.
    #[must_use = "returns the modified NameServer without mutating in place"]
    pub fn with_trust_negative_responses(mut self, trust: bool) -> Self {
        self.trust_negative_responses = trust;
        self
    }

    /// Return the target socket address of this upstream name server.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Return whether negative responses from this server are trusted.
    pub fn trust_negative_responses(&self) -> bool {
        self.trust_negative_responses
    }

    /// Return `true` if this server uses standard UDP transport (with TCP
    /// fallback on truncation).
    pub fn is_udp(&self) -> bool {
        matches!(self.protocol, NameServerProtocol::Udp)
    }

    /// Return `true` if this server uses TCP transport directly.
    pub fn is_tcp(&self) -> bool {
        matches!(self.protocol, NameServerProtocol::Tcp)
    }

    /// Return `true` if this server uses DNS-over-TLS (RFC 7858).
    pub fn is_dot(&self) -> bool {
        matches!(self.protocol, NameServerProtocol::DoT { .. })
    }

    /// Return `true` if this server uses DNS-over-HTTPS (RFC 8484, HTTP/2 or
    /// HTTP/1.1 over TLS).
    pub fn is_doh(&self) -> bool {
        matches!(self.protocol, NameServerProtocol::DoH { .. })
    }

    /// Return `true` if this server uses DNS-over-HTTP/3 (RFC 8484 over
    /// RFC 9114 HTTP/3 and QUIC).
    pub fn is_doh3(&self) -> bool {
        matches!(self.protocol, NameServerProtocol::DoH3 { .. })
    }

    /// Return `true` if this server uses DNS-over-QUIC (RFC 9250).
    pub fn is_doq(&self) -> bool {
        matches!(self.protocol, NameServerProtocol::DoQ { .. })
    }

    /// Return `true` if this server uses a cryptographically protected DNS
    /// transport (DoT, DoH, DoH3, or DoQ) per RFC 9460 §3.1.
    pub(crate) fn is_encrypted(&self) -> bool {
        matches!(
            self.protocol,
            NameServerProtocol::DoT { .. }
                | NameServerProtocol::DoH { .. }
                | NameServerProtocol::DoH3 { .. }
                | NameServerProtocol::DoQ { .. }
        )
    }

    /// Return the configured TLS server name when this server uses
    /// DNS-over-TLS (RFC 7858) or DNS-over-QUIC (RFC 9250).
    ///
    /// Returns `Some` for DoT and DoQ name servers and `None` for UDP, TCP,
    /// DoH, and DoH3 (for DoH and DoH3, the TLS certificate identity comes from
    /// the host in [`Self::doh_endpoint_url`]).
    pub fn tls_server_name(&self) -> Option<&str> {
        match &self.protocol {
            NameServerProtocol::DoT { tls_server_name } => Some(tls_server_name.as_str()),
            NameServerProtocol::DoQ { tls_server_name } => Some(tls_server_name.as_str()),
            NameServerProtocol::Udp
            | NameServerProtocol::Tcp
            | NameServerProtocol::DoH { .. }
            | NameServerProtocol::DoH3 { .. }
            | NameServerProtocol::Mdns => None,
        }
    }

    /// Return the configured HTTPS endpoint URL when this server uses
    /// DNS-over-HTTPS (RFC 8484) or DNS-over-HTTP/3 (RFC 8484 over HTTP/3).
    pub fn doh_endpoint_url(&self) -> Option<&str> {
        match &self.protocol {
            NameServerProtocol::DoH { endpoint } | NameServerProtocol::DoH3 { endpoint } => {
                Some(endpoint.normalized_url.as_str())
            }
            NameServerProtocol::Udp
            | NameServerProtocol::Tcp
            | NameServerProtocol::DoT { .. }
            | NameServerProtocol::DoQ { .. }
            | NameServerProtocol::Mdns => None,
        }
    }
}

/// A split-DNS routing rule assigning a domain subtree to specific upstream
/// name servers (for example macOS `/etc/resolver/<domain>` files).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DomainRoute {
    /// Canonical lowercase domain suffix without a leading or trailing dot.
    pub(crate) domain: String,
    /// Upstream name servers serving this domain subtree in priority order.
    pub(crate) name_servers: Vec<NameServer>,
    /// Optional resolver priority order (lower values take higher priority,
    /// matching macOS `resolver(5)` `search_order`).
    pub(crate) search_order: Option<u32>,
    /// Optional per-route query timeout override.
    pub(crate) timeout: Option<Duration>,
}

impl DomainRoute {
    /// Create a split-DNS routing rule matching `domain` and its subdomains.
    ///
    /// Canonicalizes `domain` under RFC 4343 §3 (ASCII lowercase, trimming an
    /// optional trailing `.`) and enforces RFC 1035 §2.3.4 label/length limits.
    ///
    /// # Errors
    ///
    /// Returns [`AioductError::InvalidUrl`] if `domain` is empty or not a
    /// syntactically valid DNS domain name, or if `name_servers` is empty.
    pub fn new(
        domain: impl AsRef<str>,
        name_servers: impl IntoIterator<Item = NameServer>,
    ) -> Result<Self, AioductError> {
        let raw = domain.as_ref();
        let domain = canonicalize_domain(raw)
            .ok_or_else(|| AioductError::InvalidUrl(format!("invalid DNS domain route `{raw}`")))?;
        let name_servers: Vec<NameServer> = name_servers.into_iter().collect();
        if name_servers.is_empty() {
            return Err(AioductError::InvalidUrl(format!(
                "DNS domain route `{domain}` requires at least one name server"
            )));
        }
        Ok(Self {
            domain,
            name_servers,
            search_order: None,
            timeout: None,
        })
    }

    /// Set the priority order for breaking ties between routes with equal
    /// domain suffix length (lower values win).
    #[must_use = "returns the modified DomainRoute without mutating in place"]
    pub fn with_search_order(mut self, order: u32) -> Self {
        self.search_order = Some(order);
        self
    }

    /// Override the per-attempt query timeout for lookups matching this route
    /// (clamped to `1ms..=30s`).
    #[must_use = "returns the modified DomainRoute without mutating in place"]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(clamp_timeout(timeout));
        self
    }

    /// Return the canonical lowercase domain suffix for this route.
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Return the upstream name servers serving this route in priority order.
    pub fn name_servers(&self) -> &[NameServer] {
        &self.name_servers
    }

    /// Return the optional priority order for tie-breaking equal-length routes.
    pub fn search_order(&self) -> Option<u32> {
        self.search_order
    }

    /// Return the optional per-route query timeout override.
    pub fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    /// Returns `true` if `host` equals `self.domain` or is a strict subdomain
    /// of `self.domain` under RFC 4343 §3 ASCII case-insensitive comparison.
    pub(crate) fn matches(&self, host: &str) -> bool {
        let Some(canonical) = canonicalize_domain_cow(host) else {
            return false;
        };
        domain_matches_suffix(&canonical, &self.domain)
    }
}

/// Resolution source consulted by the stub resolver.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LookupSource {
    /// Local static hosts table (`/etc/hosts` or Windows `hosts`).
    Files,
    /// Upstream DNS name servers.
    Dns,
}

/// Policy controlling Multicast DNS (RFC 6762) resolution for link-local
/// special-use domains.
///
/// Defaults to [`MdnsPolicy::Disabled`] (including on
/// [`DnsConfig::from_system`] and
/// [`DnsResolver::from_system`](super::DnsResolver::from_system)) so
/// Kubernetes (`*.svc.cluster.local.`) and enterprise unicast `.local` zones
/// are never intercepted unexpectedly.
///
/// When set to [`MdnsPolicy::Rfc6762`], queries for `.local.` (RFC 6762 §3)
/// and link-local reverse domains (`254.169.in-addr.arpa.` and
/// `[89ab].e.f.ip6.arpa.`, RFC 6762 §4) are sent via RFC 6762 §5.1 / §6.7
/// one-shot Multicast DNS across active IPv4 (`224.0.0.251:5353`) and IPv6
/// (`[ff02::fb]:5353`) multicast interfaces unless overridden by a matching
/// [`DomainRoute`], and never leak to configured unicast upstream servers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MdnsPolicy {
    /// Never route queries to Multicast DNS (default).
    #[default]
    Disabled,
    /// Route RFC 6762 §§3–4 link-local domains (`.local.`,
    /// `254.169.in-addr.arpa.`, and `[89ab].e.f.ip6.arpa.`) to Multicast DNS
    /// using RFC 6762 §5.1 / §6.7 one-shot queries.
    Rfc6762,
}

/// Policy controlling client-side DNSSEC cryptographic validation
/// (RFC 4033, RFC 4034, RFC 4035, RFC 5155, RFC 6840, RFC 9276).
///
/// Available on native targets when the `dnssec` Cargo feature is enabled
/// alongside a crypto provider (`rustls-ring` or `rustls-aws-lc-rs`).
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DnssecPolicy {
    /// Do not perform local DNSSEC cryptographic validation (default).
    ///
    /// Preserves existing resolver behavior with zero cryptographic overhead;
    /// upstream `AD` bits are honored only when [`DnsConfig::with_trust_ad`]
    /// is explicitly enabled.
    #[default]
    Disabled,
    /// Validate unicast and encrypted DNS responses locally against configured
    /// trust anchors (built-in IANA Root KSK-2017 and KSK-2024 by default).
    ///
    /// Sets EDNS0 `DO=1` and `CD=1` (RFC 4035 §3.2.2) on outbound queries,
    /// accepts `Secure` answers (marking `authenticated_data = true`) and
    /// provably `Insecure` answers (unsigned delegations, NSEC3 Opt-Out, or
    /// unsupported-only algorithms, with `authenticated_data = false`), and
    /// fails closed on `Bogus` responses with
    /// [`DnsError::DnssecValidation`](super::DnsError::DnssecValidation) after
    /// attempting any remaining upstream servers. Local `/etc/hosts`, IP
    /// literals, `.localhost.`, `.onion.`, and link-local mDNS
    /// (RFC 6762 §18.9) bypass DNSSEC validation.
    Validate,
}

/// A configured DNSSEC trust anchor binding an `IN`-class zone apex to either
/// a Delegation Signer (`DS`) digest (RFC 4034 §5) or a direct `DNSKEY`
/// (RFC 4035 §5.1).
///
/// Used with [`DnsConfig::with_dnssec_trust_anchors`] when
/// [`DnssecPolicy::Validate`] is active. By default, validation uses
/// [`DnssecTrustAnchor::iana_root`].
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DnssecTrustAnchor {
    zone_fqdn: String,
    anchor: TrustAnchor,
}

/// Pre-compiled DNSSEC trust anchor list paired with a shared
/// [`TrustAnchorStore`] so DNSSEC validation never rebuilds or deep-clones the
/// store on each query.
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
#[derive(Clone, Debug)]
pub(crate) struct ConfiguredTrustAnchors {
    anchors: Vec<DnssecTrustAnchor>,
    store: Arc<TrustAnchorStore>,
}

#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
impl ConfiguredTrustAnchors {
    fn from_iter(anchors: impl IntoIterator<Item = DnssecTrustAnchor>) -> Self {
        let anchors: Vec<DnssecTrustAnchor> = anchors.into_iter().collect();
        let mut store = TrustAnchorStore::empty();
        for anchor in &anchors {
            store.insert(anchor.anchor.clone());
        }
        Self {
            anchors,
            store: Arc::new(store),
        }
    }
}

#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
impl PartialEq for ConfiguredTrustAnchors {
    fn eq(&self, other: &Self) -> bool {
        self.anchors == other.anchors
    }
}

#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
impl Eq for ConfiguredTrustAnchors {}

#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
impl DnssecTrustAnchor {
    /// Maximum wire payload length permitted in a `DS` digest or `DNSKEY`
    /// public key (`u16::MAX - 4`, RFC 4034 §§2.1, 5.1).
    const MAX_PAYLOAD_LEN: usize = (u16::MAX as usize) - 4;

    /// Return the built-in `IN`-class IANA Root Zone Trust Anchors
    /// (KSK-2017 tag `20326` and KSK-2024 tag `38696`).
    pub fn iana_root() -> Vec<Self> {
        iana_root_anchors()
            .into_iter()
            .map(Self::from_internal)
            .collect()
    }

    fn from_internal(anchor: TrustAnchor) -> Self {
        let zone_fqdn = anchor.zone.to_fqdn();
        Self { zone_fqdn, anchor }
    }

    fn parse_zone(raw_zone: &str) -> Result<Name, AioductError> {
        Name::from_ascii(raw_zone)
            .map(|name| name.to_lowercase())
            .map_err(|err| AioductError::InvalidConfig {
                field: "zone",
                message: format!("invalid DNSSEC trust anchor zone `{raw_zone}`: {err}"),
            })
    }

    /// Construct an `IN`-class `DS`-backed DNSSEC trust anchor for `zone`
    /// (for example `"."` for the root zone or `"example.com."`).
    ///
    /// # Errors
    ///
    /// Returns [`AioductError::InvalidConfig`] if `zone` is not a valid DNS
    /// domain name, if `digest` is empty or exceeds DNS RDATA limits, or if
    /// `digest_type` is a known RFC digest (`1` = SHA-1, `2` = SHA-256,
    /// `4` = SHA-384) whose byte length does not match its standard digest
    /// width (`20`, `32`, or `48` bytes).
    pub fn from_ds(
        zone: impl AsRef<str>,
        key_tag: u16,
        algorithm: u8,
        digest_type: u8,
        digest: impl Into<Vec<u8>>,
    ) -> Result<Self, AioductError> {
        let parsed_zone = Self::parse_zone(zone.as_ref())?;
        let digest = digest.into();
        if digest.is_empty() || digest.len() > Self::MAX_PAYLOAD_LEN {
            return Err(AioductError::InvalidConfig {
                field: "digest",
                message: format!(
                    "DNSSEC DS digest length {} must be between 1 and {} bytes",
                    digest.len(),
                    Self::MAX_PAYLOAD_LEN
                ),
            });
        }
        let expected_len = match digest_type {
            DS_DIGEST_SHA1 => Some(20),
            DS_DIGEST_SHA256 => Some(32),
            DS_DIGEST_SHA384 => Some(48),
            _ => None,
        };
        if let Some(expected) = expected_len
            && digest.len() != expected
        {
            return Err(AioductError::InvalidConfig {
                field: "digest",
                message: format!(
                    "DNSSEC DS digest type {digest_type} requires {expected} bytes, got {}",
                    digest.len()
                ),
            });
        }
        Ok(Self::from_internal(TrustAnchor::from_ds(
            parsed_zone,
            DsRecord {
                key_tag,
                algorithm,
                digest_type,
                digest,
            },
        )))
    }

    /// Construct an `IN`-class direct `DNSKEY`-backed DNSSEC trust anchor for
    /// `zone` (RFC 4035 §5.1).
    ///
    /// # Errors
    ///
    /// Returns [`AioductError::InvalidConfig`] if `zone` is not a valid DNS
    /// domain name, `protocol` is not `3` (RFC 4034 §2.1.2), `flags` lacks the
    /// `ZONE` bit (`0x0100`) or has the `REVOKE` bit (`0x0080`) set, or
    /// `public_key` is empty or exceeds DNS RDATA limits.
    pub fn from_dnskey(
        zone: impl AsRef<str>,
        flags: u16,
        protocol: u8,
        algorithm: u8,
        public_key: impl Into<Vec<u8>>,
    ) -> Result<Self, AioductError> {
        let parsed_zone = Self::parse_zone(zone.as_ref())?;
        if protocol != DNSKEY_PROTOCOL_DNSSEC {
            return Err(AioductError::InvalidConfig {
                field: "protocol",
                message: format!(
                    "DNSSEC DNSKEY trust anchor protocol must be {DNSKEY_PROTOCOL_DNSSEC}, got {protocol}"
                ),
            });
        }
        if (flags & DNSKEY_FLAG_ZONE) == 0 {
            return Err(AioductError::InvalidConfig {
                field: "flags",
                message: format!(
                    "DNSSEC DNSKEY trust anchor flags 0x{flags:04x} must set the ZONE bit (0x0100)"
                ),
            });
        }
        if (flags & DNSKEY_FLAG_REVOKE) != 0 {
            return Err(AioductError::InvalidConfig {
                field: "flags",
                message: format!(
                    "DNSSEC DNSKEY trust anchor flags 0x{flags:04x} must not set the REVOKE bit (0x0080)"
                ),
            });
        }
        let public_key = public_key.into();
        if public_key.is_empty() || public_key.len() > Self::MAX_PAYLOAD_LEN {
            return Err(AioductError::InvalidConfig {
                field: "public_key",
                message: format!(
                    "DNSSEC DNSKEY public key length {} must be between 1 and {} bytes",
                    public_key.len(),
                    Self::MAX_PAYLOAD_LEN
                ),
            });
        }
        Ok(Self::from_internal(TrustAnchor::from_dnskey(
            parsed_zone,
            DnskeyRecord {
                flags,
                protocol,
                algorithm,
                public_key,
            },
        )))
    }

    /// Return the canonical lowercase FQDN of the anchored zone apex
    /// (for example `"."` or `"example.com."`).
    pub fn zone(&self) -> &str {
        &self.zone_fqdn
    }

    /// Return the 16-bit DNSSEC Key Tag of this trust anchor.
    pub fn key_tag(&self) -> u16 {
        match &self.anchor.kind {
            TrustAnchorKind::Ds(ds) => ds.key_tag,
            TrustAnchorKind::Dnskey(key) => key.key_tag(),
        }
    }

    /// Return the DNSSEC cryptographic algorithm number of this trust anchor.
    pub fn algorithm(&self) -> u8 {
        match &self.anchor.kind {
            TrustAnchorKind::Ds(ds) => ds.algorithm,
            TrustAnchorKind::Dnskey(key) => key.algorithm,
        }
    }
}

/// Stub resolver query options parsed from system configuration or supplied
/// explicitly.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LookupOptions {
    /// Minimum number of dots required before attempting an initial absolute
    /// query prior to applying search domains (`ndots`, default `1`).
    pub ndots: u8,
    /// Per-attempt query timeout (`timeout`, default `5s`).
    pub timeout: Duration,
    /// Number of attempts per name server (`attempts`, default `2`).
    pub attempts: u8,
    /// Round-robin name server selection across queries (`rotate`).
    pub rotate: bool,
    /// Advertise EDNS0 OPT records (`edns0`, default `true`).
    pub edns0: bool,
    /// Force TCP (`use-vc` / `usevc`) for all queries.
    pub use_vc: bool,
    /// Set/trust the Authenticated Data (AD) bit (`trust-ad`).
    pub trust_ad: bool,
    /// Suppress AAAA queries (`no-aaaa`).
    pub no_aaaa: bool,
    /// Disable automatic system configuration reloading (`no-reload`).
    pub no_reload: bool,
    /// Ordered list of lookup sources (default `[Files, Dns]`).
    pub lookup_order: Vec<LookupSource>,
}

impl Default for LookupOptions {
    fn default() -> Self {
        Self {
            ndots: DEFAULT_NDOTS,
            timeout: DEFAULT_TIMEOUT,
            attempts: DEFAULT_ATTEMPTS,
            rotate: false,
            edns0: true,
            use_vc: false,
            trust_ad: false,
            no_aaaa: false,
            no_reload: false,
            lookup_order: vec![LookupSource::Files, LookupSource::Dns],
        }
    }
}

/// Deterministic fingerprint of DNS upstream topology (`name_servers`,
/// `domain_routes`, and `mdns_policy`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct TopologyFingerprint(u64);

impl TopologyFingerprint {
    /// Returns the raw 64-bit fingerprint value.
    pub(crate) fn as_u64(self) -> u64 {
        self.0
    }
}

/// DNS stub resolver configuration: upstream name servers, search domains,
/// split-DNS routes, lookup options, cache capacity, and optional static hosts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsConfig {
    /// Primary upstream name servers in priority order.
    pub(crate) name_servers: Vec<NameServer>,
    /// Search domain suffixes in evaluation order.
    pub(crate) search: Vec<String>,
    /// Per-domain split-DNS routing rules (for example macOS `/etc/resolver/*`).
    pub(crate) domain_routes: Vec<DomainRoute>,
    /// Stub resolver lookup options.
    pub(crate) options: LookupOptions,
    /// Maximum cached positive and negative DNS entries (`0` disables caching).
    pub(crate) cache_max_entries: usize,
    /// Enable RFC 6724 §6 destination address selection with kernel route
    /// probing (`Source(D)`) when multiple addresses are returned (default `true`).
    pub(crate) address_selection: bool,
    /// RFC 6724 §2.1 address selection policy table and IPv4 scope rules.
    pub(crate) address_selection_policy: AddressSelectionPolicy,
    /// Multicast DNS (RFC 6762) policy for link-local special-use domains
    /// (default [`MdnsPolicy::Disabled`]).
    pub(crate) mdns_policy: MdnsPolicy,
    /// Client-side DNSSEC validation policy (default [`DnssecPolicy::Disabled`]).
    #[cfg(any(
        feature = "dnssec",
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    pub(crate) dnssec_policy: DnssecPolicy,
    /// Optional explicit DNSSEC trust anchors replacing the built-in IANA
    /// Root Trust Anchors (`None` uses [`DnssecTrustAnchor::iana_root`]).
    #[cfg(any(
        feature = "dnssec",
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    pub(crate) dnssec_trust_anchors: Option<ConfiguredTrustAnchors>,
    /// Optional static hosts entries attached to this configuration snapshot.
    pub(crate) hosts: HostsTable,
}

impl Default for DnsConfig {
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
            #[cfg(any(
                feature = "dnssec",
                feature = "__fuzz",
                all(test, not(target_arch = "wasm32"))
            ))]
            dnssec_policy: DnssecPolicy::Disabled,
            #[cfg(any(
                feature = "dnssec",
                feature = "__fuzz",
                all(test, not(target_arch = "wasm32"))
            ))]
            dnssec_trust_anchors: None,
            hosts: HostsTable::default(),
        }
    }
}

impl DnsConfig {
    /// Load a one-shot snapshot of the operating system's DNS configuration
    /// and hosts table.
    ///
    /// Unlike [`DnsResolver::from_system`](super::DnsResolver::from_system),
    /// passing a snapshot to [`DnsResolver::from_config`](super::DnsResolver::from_config)
    /// does not automatically reload when OS network settings change.
    ///
    /// # Errors
    ///
    /// Returns [`AioductError::Unsupported`] on operating systems without a
    /// native configuration reader (such as Android and iOS), or
    /// [`AioductError::Io`] if reading required OS configuration fails.
    #[cfg(all(not(target_arch = "wasm32"), any(feature = "dns", test)))]
    pub fn from_system() -> Result<Self, AioductError> {
        let mut snapshot = super::system_conf::load_system_conf()?;
        snapshot.config.hosts = snapshot.hosts;
        Ok(snapshot.config)
    }

    /// Create a configuration targeting the given upstream name servers with
    /// default stub resolver options and cache sizing.
    pub fn from_name_servers(servers: impl IntoIterator<Item = NameServer>) -> Self {
        Self {
            name_servers: servers.into_iter().collect(),
            ..Self::default()
        }
    }

    /// Replace the primary upstream name servers while preserving all other
    /// settings (such as OS hosts, search domains, split-DNS routes, and lookup
    /// options).
    ///
    /// Useful for overriding upstream servers on a [`DnsConfig::from_system`]
    /// snapshot while keeping local hosts entries and split-DNS routes.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(all(feature = "dns", not(target_arch = "wasm32")))]
    /// # fn main() -> Result<(), aioduct::AioductError> {
    /// use aioduct::dns::{DnsConfig, NameServer};
    ///
    /// let config = DnsConfig::from_system()?
    ///     .with_name_servers([NameServer::udp("1.1.1.1:53".parse().unwrap())?]);
    /// # let _ = config;
    /// # Ok(())
    /// # }
    /// # #[cfg(not(all(feature = "dns", not(target_arch = "wasm32"))))]
    /// # fn main() {}
    /// ```
    #[must_use = "returns the modified DnsConfig without mutating in place"]
    pub fn with_name_servers(mut self, name_servers: impl IntoIterator<Item = NameServer>) -> Self {
        self.name_servers = name_servers.into_iter().collect();
        self
    }

    /// Set the ordered list of search domain suffixes applied to unqualified
    /// hostnames.
    ///
    /// Each entry is canonicalized under RFC 4343 §3 (ASCII lowercase without
    /// a trailing dot); empty, root, or syntactically invalid entries are
    /// dropped, and duplicates are removed while preserving first-seen order.
    #[must_use = "returns the modified DnsConfig without mutating in place"]
    pub fn with_search(mut self, search: impl IntoIterator<Item = impl Into<String>>) -> Self {
        let mut normalized = Vec::new();
        for entry in search {
            let raw = entry.into();
            if let Some(canonical) = canonicalize_domain(&raw)
                && !normalized.contains(&canonical)
            {
                normalized.push(canonical);
            }
        }
        self.search = normalized;
        self
    }

    /// Append a split-DNS routing rule for a domain subtree.
    #[must_use = "returns the modified DnsConfig without mutating in place"]
    pub fn with_domain_route(mut self, route: DomainRoute) -> Self {
        self.domain_routes.push(route);
        self
    }

    /// Set the minimum number of dots required before attempting an absolute
    /// query prior to applying search domains (`ndots`, default `1`, clamped
    /// to `0..=15`).
    #[must_use = "returns the modified DnsConfig without mutating in place"]
    pub fn with_ndots(mut self, ndots: u8) -> Self {
        self.options.ndots = ndots.min(MAX_NDOTS);
        self
    }

    /// Set the per-attempt upstream query timeout (default `5s`, clamped to
    /// `1ms..=30s`).
    #[must_use = "returns the modified DnsConfig without mutating in place"]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.options.timeout = clamp_timeout(timeout);
        self
    }

    /// Set the number of query rounds attempted across configured name servers
    /// (default `2`, clamped to `1..=5`).
    #[must_use = "returns the modified DnsConfig without mutating in place"]
    pub fn with_attempts(mut self, attempts: u8) -> Self {
        self.options.attempts = attempts.clamp(1, MAX_ATTEMPTS);
        self
    }

    /// Enable or disable round-robin name server rotation across queries
    /// (default `false`).
    #[must_use = "returns the modified DnsConfig without mutating in place"]
    pub fn with_rotate(mut self, rotate: bool) -> Self {
        self.options.rotate = rotate;
        self
    }

    /// Enable or disable EDNS0 OPT records on outbound queries (default `true`).
    #[must_use = "returns the modified DnsConfig without mutating in place"]
    pub fn with_edns0(mut self, edns0: bool) -> Self {
        self.options.edns0 = edns0;
        self
    }

    /// Force DNS over TCP (`use-vc`) for all UDP-configured name servers
    /// (default `false`).
    #[must_use = "returns the modified DnsConfig without mutating in place"]
    pub fn with_use_vc(mut self, use_vc: bool) -> Self {
        self.options.use_vc = use_vc;
        self
    }

    /// Enable or disable setting the Authenticated Data (`AD`) bit on outbound
    /// queries and trusting the upstream `AD` bit (default `false`).
    ///
    /// When client-side DNSSEC validation (`DnssecPolicy::Validate`) is active,
    /// outbound queries force `AD=0`, `CD=1`, and `DO=1` and derive
    /// `authenticated_data` strictly from local cryptographic verification,
    /// superseding `trust_ad`.
    #[must_use = "returns the modified DnsConfig without mutating in place"]
    pub fn with_trust_ad(mut self, trust_ad: bool) -> Self {
        self.options.trust_ad = trust_ad;
        self
    }

    /// Suppress `AAAA` (IPv6) DNS queries (default `false`).
    #[must_use = "returns the modified DnsConfig without mutating in place"]
    pub fn with_no_aaaa(mut self, no_aaaa: bool) -> Self {
        self.options.no_aaaa = no_aaaa;
        self
    }

    /// Set the ordered resolution sources consulted during lookups (default
    /// `[LookupSource::Files, LookupSource::Dns]`).
    ///
    /// Duplicate entries are removed while preserving first-seen order. Passing
    /// an empty order resolves only IP literals and `.localhost.` (RFC 6761
    /// §6.3); all other hostnames fail without consulting files or DNS.
    #[must_use = "returns the modified DnsConfig without mutating in place"]
    pub fn with_lookup_order(mut self, order: impl IntoIterator<Item = LookupSource>) -> Self {
        let mut deduped = Vec::new();
        for source in order {
            if !deduped.contains(&source) {
                deduped.push(source);
            }
        }
        self.options.lookup_order = deduped;
        self
    }

    /// Set the maximum number of positive and negative entries kept in the
    /// resolver's in-memory cache (`0` disables caching; default `1024`).
    #[must_use = "returns the modified DnsConfig without mutating in place"]
    pub fn with_cache_max_entries(mut self, max_entries: usize) -> Self {
        self.cache_max_entries = max_entries;
        self
    }

    /// Enable or disable RFC 6724 §6 destination address selection (default
    /// `true`).
    ///
    /// When enabled and a lookup yields two or more addresses, the resolver
    /// probes the OS routing table for each destination's source address
    /// without transmitting network packets and orders destinations by RFC 6724
    /// §6 rules using [`Self::address_selection_policy`]. Explicit
    /// [`AddressFamily`](crate::AddressFamily) preferences (`PreferIpv4`,
    /// `PreferIpv6`, `Ipv4Only`, `Ipv6Only`) are never overridden by RFC 6724
    /// (RFC 6724 §1).
    #[must_use = "returns the modified DnsConfig without mutating in place"]
    pub fn with_address_selection(mut self, enabled: bool) -> Self {
        self.address_selection = enabled;
        self
    }

    /// Set a custom RFC 6724 §2.1 [`AddressSelectionPolicy`] table (for example
    /// parsed from `gai.conf(5)` text or built programmatically).
    #[must_use = "returns the modified DnsConfig without mutating in place"]
    pub fn with_address_selection_policy(mut self, policy: AddressSelectionPolicy) -> Self {
        self.address_selection_policy = policy;
        self
    }

    /// Configure Multicast DNS (RFC 6762) resolution policy (default
    /// [`MdnsPolicy::Disabled`]).
    ///
    /// When set to [`MdnsPolicy::Rfc6762`], lookups for `.local.` and
    /// link-local reverse domains (`254.169.in-addr.arpa.` and
    /// `[89ab].e.f.ip6.arpa.`) use RFC 6762 §5.1 / §6.7 one-shot Multicast DNS
    /// over active IPv4 (`224.0.0.251:5353`) and IPv6 (`[ff02::fb]:5353`)
    /// interfaces and never leak to configured unicast name servers. Explicit
    /// [`DomainRoute`] rules always take precedence over mDNS (for example to
    /// exempt `cluster.local` for unicast Kubernetes DNS while resolving
    /// sibling `.local` names over mDNS).
    #[must_use = "returns the modified DnsConfig without mutating in place"]
    pub fn with_mdns(mut self, policy: MdnsPolicy) -> Self {
        self.mdns_policy = policy;
        self
    }

    /// Configure client-side DNSSEC validation policy (default
    /// [`DnssecPolicy::Disabled`]).
    ///
    /// Requires the `dnssec` feature on native targets (paired with either
    /// `rustls-ring` or `rustls-aws-lc-rs`). When set to
    /// [`DnssecPolicy::Validate`], unicast and encrypted DNS lookups advertise
    /// EDNS0 `DO=1` and `CD=1`, verify cryptographic chains back to configured
    /// trust anchors (built-in IANA Root KSK-2017 and KSK-2024 by default),
    /// mark `Secure` answers as `authenticated_data = true`, allow provably
    /// `Insecure` zones with `authenticated_data = false`, and fail closed on
    /// `Bogus` responses after trying any remaining upstream servers.
    #[cfg(all(feature = "dnssec", not(target_arch = "wasm32")))]
    #[must_use = "returns the modified DnsConfig without mutating in place"]
    pub fn with_dnssec(mut self, policy: DnssecPolicy) -> Self {
        self.dnssec_policy = policy;
        self
    }

    /// Internal test/fuzz builder for [`DnssecPolicy`] when `dnssec` is not
    /// enabled (exercised with `MockDnssecCrypto` under Miri and libFuzzer).
    #[cfg(all(
        not(all(feature = "dnssec", not(target_arch = "wasm32"))),
        any(feature = "__fuzz", all(test, not(target_arch = "wasm32")))
    ))]
    #[must_use = "returns the modified DnsConfig without mutating in place"]
    pub(crate) fn with_dnssec(mut self, policy: DnssecPolicy) -> Self {
        self.dnssec_policy = policy;
        self
    }

    /// Override the DNSSEC trust anchors used when [`DnssecPolicy::Validate`]
    /// is enabled, replacing the default built-in IANA Root Trust Anchors.
    ///
    /// Combine custom private-zone anchors with [`DnssecTrustAnchor::iana_root`]
    /// if both public Internet zones and private islands should be validated.
    /// Passing an empty iterator replaces the built-in IANA Root Trust Anchors
    /// with zero anchors, causing every domain to validate as `Insecure`
    /// (`authenticated_data = false`).
    #[cfg(all(feature = "dnssec", not(target_arch = "wasm32")))]
    #[must_use = "returns the modified DnsConfig without mutating in place"]
    pub fn with_dnssec_trust_anchors(
        mut self,
        anchors: impl IntoIterator<Item = DnssecTrustAnchor>,
    ) -> Self {
        self.dnssec_trust_anchors = Some(ConfiguredTrustAnchors::from_iter(anchors));
        self
    }

    /// Internal test/fuzz trust-anchor override when `dnssec` is not enabled.
    #[cfg(all(
        not(all(feature = "dnssec", not(target_arch = "wasm32"))),
        any(feature = "__fuzz", all(test, not(target_arch = "wasm32")))
    ))]
    #[must_use = "returns the modified DnsConfig without mutating in place"]
    pub(crate) fn with_dnssec_trust_anchors(
        mut self,
        anchors: impl IntoIterator<Item = DnssecTrustAnchor>,
    ) -> Self {
        self.dnssec_trust_anchors = Some(ConfiguredTrustAnchors::from_iter(anchors));
        self
    }

    /// Parse static host entries in standard `hosts(5)` format into this
    /// configuration, replacing any prior hosts table.
    #[must_use = "returns the modified DnsConfig without mutating in place"]
    pub fn with_hosts_text(mut self, hosts: impl AsRef<str>) -> Self {
        self.hosts = HostsTable::parse(hosts.as_ref());
        self
    }

    /// Return the configured primary upstream name servers in priority order.
    pub fn name_servers(&self) -> &[NameServer] {
        &self.name_servers
    }

    /// Return the configured search domain suffixes in evaluation order.
    pub fn search(&self) -> &[String] {
        &self.search
    }

    /// Return the configured split-DNS domain routing rules.
    pub fn domain_routes(&self) -> &[DomainRoute] {
        &self.domain_routes
    }

    /// Return the configured `ndots` threshold.
    pub fn ndots(&self) -> u8 {
        self.options.ndots
    }

    /// Return the configured per-attempt upstream query timeout.
    pub fn timeout(&self) -> Duration {
        self.options.timeout
    }

    /// Return the configured number of query attempts per name server.
    pub fn attempts(&self) -> u8 {
        self.options.attempts
    }

    /// Return whether round-robin name server rotation is enabled.
    pub fn rotate(&self) -> bool {
        self.options.rotate
    }

    /// Return whether EDNS0 OPT records are enabled.
    pub fn edns0(&self) -> bool {
        self.options.edns0
    }

    /// Return whether TCP (`use-vc`) is forced for UDP-configured name servers.
    pub fn use_vc(&self) -> bool {
        self.options.use_vc
    }

    /// Return whether the Authenticated Data (`AD`) bit is requested.
    pub fn trust_ad(&self) -> bool {
        self.options.trust_ad
    }

    /// Return whether `AAAA` queries are suppressed.
    pub fn no_aaaa(&self) -> bool {
        self.options.no_aaaa
    }

    /// Return the ordered list of resolution sources.
    pub fn lookup_order(&self) -> &[LookupSource] {
        &self.options.lookup_order
    }

    /// Return the maximum number of cached positive and negative DNS entries
    /// (`0` indicates caching is disabled).
    pub fn cache_max_entries(&self) -> usize {
        self.cache_max_entries
    }

    /// Return whether RFC 6724 §6 destination address selection is enabled.
    pub fn address_selection(&self) -> bool {
        self.address_selection
    }

    /// Return the configured RFC 6724 §2.1 address selection policy table.
    pub fn address_selection_policy(&self) -> &AddressSelectionPolicy {
        &self.address_selection_policy
    }

    /// Return the configured Multicast DNS (RFC 6762) policy.
    pub fn mdns_policy(&self) -> MdnsPolicy {
        self.mdns_policy
    }

    /// Return the configured client-side DNSSEC validation policy.
    #[cfg(all(feature = "dnssec", not(target_arch = "wasm32")))]
    pub fn dnssec_policy(&self) -> DnssecPolicy {
        self.dnssec_policy
    }

    /// Internal test getter for [`DnssecPolicy`] when `dnssec` is not enabled.
    #[cfg(all(
        not(all(feature = "dnssec", not(target_arch = "wasm32"))),
        test,
        not(target_arch = "wasm32")
    ))]
    pub(crate) fn dnssec_policy(&self) -> DnssecPolicy {
        self.dnssec_policy
    }

    /// Return explicitly configured DNSSEC trust anchors, or `None` when the
    /// default built-in IANA Root Trust Anchors are active.
    #[cfg(all(feature = "dnssec", not(target_arch = "wasm32")))]
    pub fn dnssec_trust_anchors(&self) -> Option<&[DnssecTrustAnchor]> {
        self.dnssec_trust_anchors
            .as_ref()
            .map(|configured| configured.anchors.as_slice())
    }

    /// Internal test getter for trust anchors when `dnssec` is not enabled.
    #[cfg(all(
        not(all(feature = "dnssec", not(target_arch = "wasm32"))),
        test,
        not(target_arch = "wasm32")
    ))]
    pub(crate) fn dnssec_trust_anchors(&self) -> Option<&[DnssecTrustAnchor]> {
        self.dnssec_trust_anchors
            .as_ref()
            .map(|configured| configured.anchors.as_slice())
    }

    /// Return `true` when client-side DNSSEC cryptographic validation is active.
    pub(crate) const fn dnssec_validating(&self) -> bool {
        #[cfg(any(
            feature = "dnssec",
            feature = "__fuzz",
            all(test, not(target_arch = "wasm32"))
        ))]
        {
            matches!(self.dnssec_policy, DnssecPolicy::Validate)
        }
        #[cfg(not(any(
            feature = "dnssec",
            feature = "__fuzz",
            all(test, not(target_arch = "wasm32"))
        )))]
        {
            false
        }
    }

    /// Return `true` when client-side DNSSEC cryptographic validation is active
    /// for cache/routing scope `scope` (all unicast/split-DNS scopes, never mDNS).
    pub(crate) fn dnssec_validates_scope(&self, scope: &CacheScope) -> bool {
        self.dnssec_validating() && *scope != CacheScope::Mdns
    }

    /// Return `true` when `authenticated_data` on Answer-rank cache entries and
    /// service-binding answers is meaningful (either local DNSSEC validation or
    /// explicit `trust_ad`).
    pub(crate) const fn trusts_authenticated_data(&self) -> bool {
        self.options.trust_ad || self.dnssec_validating()
    }

    /// Return a shared handle to the effective [`TrustAnchorStore`] for this
    /// configuration (cached built-in IANA root anchors unless explicitly
    /// overridden).
    #[cfg(any(
        feature = "dnssec",
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    pub(crate) fn trust_anchor_store(&self) -> Arc<TrustAnchorStore> {
        static IANA_ROOT_STORE: OnceLock<Arc<TrustAnchorStore>> = OnceLock::new();
        match &self.dnssec_trust_anchors {
            None => {
                Arc::clone(IANA_ROOT_STORE.get_or_init(|| Arc::new(TrustAnchorStore::iana_root())))
            }
            Some(configured) => Arc::clone(&configured.store),
        }
    }

    /// Resolve routing precedence for wire domain `name` in a single scan:
    /// explicit [`DomainRoute`] > RFC 6762 Multicast DNS > global servers.
    pub(crate) fn route_target(&self, name: &Name) -> DnsRouteTarget<'_> {
        if let Some(route) = self.route_for_name(name) {
            DnsRouteTarget::Domain(route)
        } else if self.mdns_policy == MdnsPolicy::Rfc6762 && is_mdns_name(name) {
            DnsRouteTarget::Mdns
        } else {
            DnsRouteTarget::Global
        }
    }

    /// Return `true` when wire domain `name` routes to Multicast DNS under
    /// [`Self::mdns_policy`] (i.e. `MdnsPolicy::Rfc6762`, matches an RFC 6762
    /// §§3–4 link-local domain, and is not overridden by an explicit
    /// [`DomainRoute`]).
    pub(crate) fn is_mdns_routed(&self, name: &Name) -> bool {
        matches!(self.route_target(name), DnsRouteTarget::Mdns)
    }

    /// Returns the most specific matching split-DNS [`DomainRoute`] for wire
    /// domain [`Name`] `host`, matching whole wire labels ASCII
    /// case-insensitively without lossy string escaping or heap allocation
    /// (RFC 2181 §11).
    pub(crate) fn route_for_name(&self, host: &Name) -> Option<&DomainRoute> {
        if host.is_root() {
            return None;
        }
        let host_labels = host.label_count();
        let mut best: Option<&DomainRoute> = None;

        for route in &self.domain_routes {
            if !wire_name_matches_domain_route(host, host_labels, &route.domain) {
                continue;
            }
            if best.is_none_or(|current| should_prefer_route(route, current)) {
                best = Some(route);
            }
        }
        best
    }

    /// Return `true` when DNS queries for wire QNAME `name` use cryptographically
    /// protected DNS (`trust_ad`, client-side DNSSEC validation, or an encrypted
    /// DoT/DoH/DoQ server on the matching split-DNS route or fallback global
    /// name server list) per RFC 9460 §3.1.
    ///
    /// Names routed to link-local Multicast DNS (RFC 6762) are never
    /// cryptographically protected because mDNS runs over unencrypted link-local
    /// UDP multicast and forbids relying on the `AD` bit (RFC 6762 §18.9).
    #[cfg(any(feature = "dns", test))]
    pub(crate) fn is_qname_route_protected(&self, name: &Name) -> bool {
        let protected_policy = self.options.trust_ad || self.dnssec_validating();
        match self.route_target(name) {
            DnsRouteTarget::Domain(route) => {
                protected_policy || route.name_servers.iter().any(NameServer::is_encrypted)
            }
            DnsRouteTarget::Mdns => false,
            DnsRouteTarget::Global => {
                protected_policy || self.name_servers.iter().any(NameServer::is_encrypted)
            }
        }
    }

    /// Returns the most specific matching split-DNS [`DomainRoute`] for `host`,
    /// if any.
    ///
    /// Specificity is determined by the longest matching domain suffix, breaking
    /// ties by lowest `search_order` (with explicit values preceding `None`),
    /// then by declaration order.
    #[cfg(test)]
    fn route_for(&self, host: &str) -> Option<&DomainRoute> {
        let canonical = canonicalize_domain_cow(host)?;
        let mut best: Option<&DomainRoute> = None;

        for route in &self.domain_routes {
            if !domain_matches_suffix(&canonical, &route.domain) {
                continue;
            }
            if best.is_none_or(|current| should_prefer_route(route, current)) {
                best = Some(route);
            }
        }

        best
    }

    /// Returns `true` if `self` and `other` have identical upstream server
    /// lists, split-DNS domain routes, Multicast DNS policy, and DNSSEC
    /// validation configuration.
    pub(crate) fn topology_matches(&self, other: &Self) -> bool {
        let dnssec_matches = {
            #[cfg(any(
                feature = "dnssec",
                feature = "__fuzz",
                all(test, not(target_arch = "wasm32"))
            ))]
            {
                self.dnssec_policy == other.dnssec_policy
                    && self.dnssec_trust_anchors == other.dnssec_trust_anchors
            }
            #[cfg(not(any(
                feature = "dnssec",
                feature = "__fuzz",
                all(test, not(target_arch = "wasm32"))
            )))]
            {
                true
            }
        };
        self.name_servers == other.name_servers
            && self.domain_routes == other.domain_routes
            && self.mdns_policy == other.mdns_policy
            && dnssec_matches
    }

    /// Computes a deterministic fingerprint over `name_servers`,
    /// `domain_routes`, `mdns_policy`, and DNSSEC policy / trust anchors.
    pub(crate) fn topology_fingerprint(&self) -> TopologyFingerprint {
        let mut hasher = Fnv1a64::new();
        hasher.write_usize(self.name_servers.len());
        for ns in &self.name_servers {
            hasher.write_name_server(ns);
        }
        hasher.write_usize(self.domain_routes.len());
        for route in &self.domain_routes {
            hasher.write_str(&route.domain);
            hasher.write_usize(route.name_servers.len());
            for ns in &route.name_servers {
                hasher.write_name_server(ns);
            }
            match route.search_order {
                Some(order) => {
                    hasher.write_u8(1);
                    hasher.write_u32(order);
                }
                None => hasher.write_u8(0),
            }
            match route.timeout {
                Some(timeout) => {
                    hasher.write_u8(1);
                    hasher.write_u64(timeout.as_secs());
                    hasher.write_u32(timeout.subsec_nanos());
                }
                None => hasher.write_u8(0),
            }
        }
        hasher.write_u8(match self.mdns_policy {
            MdnsPolicy::Disabled => 0,
            MdnsPolicy::Rfc6762 => 1,
        });
        #[cfg(any(
            feature = "dnssec",
            feature = "__fuzz",
            all(test, not(target_arch = "wasm32"))
        ))]
        {
            hasher.write_u8(match self.dnssec_policy {
                DnssecPolicy::Disabled => 0,
                DnssecPolicy::Validate => 1,
            });
            match &self.dnssec_trust_anchors {
                None => hasher.write_u8(0),
                Some(configured) => {
                    hasher.write_u8(1);
                    hasher.write_usize(configured.anchors.len());
                    for anchor in &configured.anchors {
                        hasher.write_trust_anchor(anchor);
                    }
                }
            }
        }
        TopologyFingerprint(hasher.finish())
    }
}

/// Complete point-in-time snapshot of OS DNS configuration and hosts entries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SystemConfigSnapshot {
    /// Upstream DNS configuration and lookup options.
    pub config: DnsConfig,
    /// Parsed local hosts table (`/etc/hosts` or Windows `hosts`).
    pub hosts: HostsTable,
}

impl SystemConfigSnapshot {
    /// Returns `true` if the upstream nameserver list and split-DNS routes
    /// match `other`.
    pub(crate) fn topology_matches(&self, other: &Self) -> bool {
        self.config.topology_matches(&other.config)
    }

    /// Returns the deterministic topology fingerprint of this snapshot.
    pub(crate) fn topology_fingerprint(&self) -> TopologyFingerprint {
        self.config.topology_fingerprint()
    }
}

/// Atomic point-in-time snapshot of active system DNS configuration paired with
/// its topology generation and [`EndpointView`].
#[derive(Clone, Debug)]
pub struct CurrentSystemConfig {
    /// Active parsed system DNS configuration and hosts table.
    pub snapshot: Arc<SystemConfigSnapshot>,
    /// Stable view identity rotated whenever upstream `name_servers` or
    /// `domain_routes` change across a reload.
    pub view: EndpointView,
    /// Monotonically increasing topology generation incremented in lockstep
    /// with [`Self::view`] rotation.
    pub generation: u64,
}

/// Canonicalizes a DNS domain name or hostname according to RFC 4343 §3 (ASCII
/// case folding only) and RFC 1035 §2.3.4 label/length bounds.
///
/// Strips at most one trailing `.` and rejects empty strings, leading/trailing
/// empty labels, interior `..`, control/whitespace bytes, labels longer than 63
/// octets, and total names longer than 253 octets.
pub fn canonicalize_domain(raw: &str) -> Option<String> {
    canonicalize_domain_cow(raw).map(Cow::into_owned)
}

/// Allocation-free canonicalization when `raw` already has no uppercase ASCII
/// letters.
pub(crate) fn canonicalize_domain_cow(raw: &str) -> Option<Cow<'_, str>> {
    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    if !is_valid_domain_shape(trimmed) {
        return None;
    }
    if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Some(Cow::Owned(trimmed.to_ascii_lowercase()))
    } else {
        Some(Cow::Borrowed(trimmed))
    }
}

/// Appends `item` to `list` only if an equal element is not already present,
/// preserving first-seen insertion order.
pub(crate) fn push_unique<T: PartialEq>(list: &mut Vec<T>, item: T) {
    if !list.contains(&item) {
        list.push(item);
    }
}

fn is_valid_domain_shape(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > MAX_DNS_DOMAIN_LEN {
        return false;
    }
    if domain
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return false;
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > MAX_DNS_LABEL_LEN {
            return false;
        }
    }
    true
}

fn domain_matches_suffix(canonical_host: &str, canonical_suffix: &str) -> bool {
    if canonical_host == canonical_suffix {
        return true;
    }
    canonical_host
        .strip_suffix(canonical_suffix)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

fn wire_name_matches_domain_route(host: &Name, host_labels: usize, domain: &str) -> bool {
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    if domain.is_empty() {
        return false;
    }
    let route_labels = domain.split('.').count();
    if host_labels < route_labels {
        return false;
    }
    host.labels()
        .skip(host_labels - route_labels)
        .zip(domain.split('.'))
        .all(|(host_label, route_label)| host_label.eq_ignore_ascii_case(route_label.as_bytes()))
}

fn should_prefer_route(candidate: &DomainRoute, current: &DomainRoute) -> bool {
    let candidate_len = candidate.domain.len();
    let current_len = current.domain.len();
    if candidate_len != current_len {
        candidate_len > current_len
    } else {
        candidate.search_order.unwrap_or(u32::MAX) < current.search_order.unwrap_or(u32::MAX)
    }
}

/// Validates an ASCII DNS hostname against RFC 1035 / `rustls-pki-types`
/// `DnsName` rules (labels `1..=63` octets, total `<= 253` octets, ASCII
/// letters/digits/underscore/hyphen, no leading or trailing hyphens, and
/// non-all-numeric final label).
#[cfg(any(
    not(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3")),
    test
))]
fn is_valid_tls_dns_name(candidate: &str) -> bool {
    #[derive(Clone, Copy)]
    enum State {
        Start,
        Next,
        NumericOnly { len: usize },
        NextAfterNumericOnly,
        Subsequent { len: usize },
        Hyphen { len: usize },
    }

    if candidate.len() > MAX_DNS_DOMAIN_LEN {
        return false;
    }

    let mut state = State::Start;
    for &byte in candidate.as_bytes() {
        state = match (state, byte) {
            (
                State::Start | State::Next | State::NextAfterNumericOnly | State::Hyphen { .. },
                b'.',
            ) => {
                return false;
            }
            (State::Subsequent { .. }, b'.') => State::Next,
            (State::NumericOnly { .. }, b'.') => State::NextAfterNumericOnly,
            (State::Subsequent { len } | State::NumericOnly { len } | State::Hyphen { len }, _)
                if len >= MAX_DNS_LABEL_LEN =>
            {
                return false;
            }
            (State::Start | State::Next | State::NextAfterNumericOnly, b'0'..=b'9') => {
                State::NumericOnly { len: 1 }
            }
            (State::NumericOnly { len }, b'0'..=b'9') => State::NumericOnly { len: len + 1 },
            (
                State::Start | State::Next | State::NextAfterNumericOnly,
                b'a'..=b'z' | b'A'..=b'Z' | b'_',
            ) => State::Subsequent { len: 1 },
            (
                State::Subsequent { len } | State::NumericOnly { len } | State::Hyphen { len },
                b'-',
            ) => State::Hyphen { len: len + 1 },
            (
                State::Subsequent { len } | State::NumericOnly { len } | State::Hyphen { len },
                b'a'..=b'z' | b'A'..=b'Z' | b'_' | b'0'..=b'9',
            ) => State::Subsequent { len: len + 1 },
            _ => return false,
        };
    }

    !matches!(
        state,
        State::Start
            | State::Hyphen { .. }
            | State::NumericOnly { .. }
            | State::NextAfterNumericOnly
    )
}

/// Parses, normalizes, and caches a validated TLS server name (DNS hostname or
/// IP literal) once for DoT/DoH/DoQ configuration.
///
/// Unbrackets valid IPv6 literals (`[2001:db8::1]` -> `2001:db8::1`) and
/// strips at most one trailing dot from DNS hostnames so TLS SNI never carries
/// a trailing dot (RFC 6066 §3). Rejects empty strings, multiple trailing
/// dots, IP addresses with trailing dots, ports, paths, and invalid syntax.
pub fn parse_tls_server_name(raw: &str) -> Result<ValidatedTlsServerName, AioductError> {
    let unbracketed = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .filter(|s| s.parse::<Ipv6Addr>().is_ok())
        .unwrap_or(raw);

    let candidate = if let Some(stripped) = unbracketed.strip_suffix('.') {
        // Reject root-only ".", double trailing dots "a.b..", and IP literals with trailing dot.
        if stripped.is_empty()
            || stripped.ends_with('.')
            || stripped.parse::<IpAddr>().is_ok()
            || unbracketed.parse::<IpAddr>().is_ok()
        {
            return Err(AioductError::InvalidUrl(format!(
                "invalid DNS TLS server name `{raw}`"
            )));
        }
        stripped
    } else {
        unbracketed
    };

    #[cfg(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3"))]
    {
        let invalid = || AioductError::InvalidUrl(format!("invalid DNS TLS server name `{raw}`"));
        match rustls::pki_types::ServerName::try_from(candidate).map_err(|_| invalid())? {
            rustls::pki_types::ServerName::IpAddress(ip) => Ok(ValidatedTlsServerName {
                canonical: IpAddr::from(ip).to_string(),
                #[cfg(any(feature = "dot", feature = "doh"))]
                pki_name: rustls::pki_types::ServerName::IpAddress(ip),
            }),
            rustls::pki_types::ServerName::DnsName(dns) => {
                let lowered = dns.to_lowercase_owned();
                let canonical = lowered.as_ref().to_owned();
                Ok(ValidatedTlsServerName {
                    canonical,
                    #[cfg(any(feature = "dot", feature = "doh"))]
                    pki_name: rustls::pki_types::ServerName::DnsName(lowered),
                })
            }
            _ => Err(invalid()),
        }
    }

    #[cfg(not(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3")))]
    {
        if is_valid_tls_dns_name(candidate) {
            return Ok(ValidatedTlsServerName {
                canonical: candidate.to_ascii_lowercase(),
            });
        }
        if let Ok(ip) = candidate.parse::<IpAddr>() {
            return Ok(ValidatedTlsServerName {
                canonical: ip.to_string(),
            });
        }
        Err(AioductError::InvalidUrl(format!(
            "invalid DNS TLS server name `{raw}`"
        )))
    }
}

fn invalid_doh_url(context: &str, err: impl std::fmt::Display) -> AioductError {
    AioductError::InvalidUrl(format!("invalid DoH {context}: {err}"))
}

/// Validates and parses an `https://` DNS-over-HTTPS endpoint URL
/// (RFC 8484 §5), rejecting non-HTTPS schemes, userinfo, fragments, port `0`,
/// missing or invalid hosts, and malformed HTTP authorities or request targets.
pub fn parse_doh_endpoint_url(raw: &str) -> Result<ValidatedDohEndpoint, AioductError> {
    if raw
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(AioductError::InvalidUrl(format!(
            "DoH endpoint URL `{raw}` must not contain ASCII whitespace or control characters"
        )));
    }
    let parsed = url::Url::parse(raw).map_err(|err| invalid_doh_url("endpoint URL", err))?;

    //= references/rfc/rfc8484.txt#section-5
    //# This protocol MUST be used with the https URI scheme [RFC7230].
    if parsed.scheme() != "https" {
        return Err(AioductError::InvalidUrl(format!(
            "DoH endpoint URL must use the https scheme, got `{}`",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AioductError::InvalidUrl(
            "DoH endpoint URL must not include userinfo".to_owned(),
        ));
    }
    if parsed.fragment().is_some() {
        return Err(AioductError::InvalidUrl(
            "DoH endpoint URL must not include a fragment".to_owned(),
        ));
    }
    if parsed.port() == Some(0) {
        return Err(AioductError::InvalidUrl(
            "DoH endpoint URL port must be non-zero".to_owned(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| AioductError::InvalidUrl("DoH endpoint URL must include a host".into()))?;
    let tls_server_name = parse_tls_server_name(host)?;

    let authority_str = match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    let authority = http::uri::Authority::try_from(authority_str.as_str())
        .map_err(|err| invalid_doh_url("authority", err))?;
    let host_header = http::HeaderValue::from_str(&authority_str)
        .map_err(|err| invalid_doh_url("Host header", err))?;

    let path_and_query_str = match parsed.query() {
        Some(query) => format!("{}?{query}", parsed.path()),
        None => parsed.path().to_owned(),
    };
    let path_and_query = http::uri::PathAndQuery::try_from(path_and_query_str.as_str())
        .map_err(|err| invalid_doh_url("request target", err))?;

    let mut h1_parts = http::uri::Parts::default();
    h1_parts.path_and_query = Some(path_and_query.clone());
    let http1_uri = http::Uri::from_parts(h1_parts)
        .map_err(|err| invalid_doh_url("HTTP/1.1 request target", err))?;

    let mut h2_parts = http::uri::Parts::default();
    h2_parts.scheme = Some(http::uri::Scheme::HTTPS);
    h2_parts.authority = Some(authority);
    h2_parts.path_and_query = Some(path_and_query);
    let http2_uri = http::Uri::from_parts(h2_parts)
        .map_err(|err| invalid_doh_url("HTTP/2 request URI", err))?;

    Ok(ValidatedDohEndpoint {
        normalized_url: parsed.to_string(),
        tls_server_name,
        authority: authority_str,
        host_header,
        http1_uri,
        http2_uri,
    })
}

/// Parses an IPv4 or IPv6 address string, safely stripping an IPv6 `%zone`
/// scope identifier if present.
///
/// Rejects empty zone identifiers (`fe80::1%`) and IPv4 addresses with `%`.
pub(crate) fn parse_ip_stripping_zone(raw: &str) -> Option<IpAddr> {
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Some(ip);
    }
    let (addr_part, zone_part) = raw.split_once('%')?;
    if zone_part.is_empty()
        || zone_part
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    addr_part.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
}

/// Parses a nameserver endpoint token with a fallback `default_port`.
///
/// Accepts plain IPv4 (`1.1.1.1`), plain IPv6 (`2001:db8::1`), IPv6 with
/// `%zone` (`fe80::1%en0`), bracketed IPv6 (`[fe80::1%en0]` or
/// `[2001:db8::1]:5353`), and `ipv4:port` (`127.0.0.1:5353`). Rejects port `0`.
pub(crate) fn parse_nameserver_addr(raw: &str, default_port: u16) -> Option<SocketAddr> {
    if let Some(ip) = parse_ip_stripping_zone(raw) {
        if default_port == 0 {
            return None;
        }
        return Some(SocketAddr::new(ip, default_port));
    }

    if let Some(rest) = raw.strip_prefix('[') {
        let (addr_part, tail) = rest.split_once(']')?;
        let ip = parse_ip_stripping_zone(addr_part)?;
        if !ip.is_ipv6() {
            return None;
        }
        let port = if tail.is_empty() {
            default_port
        } else {
            let port_str = tail.strip_prefix(':')?;
            port_str.parse::<u16>().ok()?
        };
        if port == 0 {
            return None;
        }
        return Some(SocketAddr::new(ip, port));
    }

    if let Ok(v4) = raw.parse::<SocketAddrV4>() {
        if v4.port() == 0 {
            return None;
        }
        return Some(SocketAddr::V4(v4));
    }

    None
}

/// Deterministic 64-bit FNV-1a hasher for topology fingerprinting.
struct Fnv1a64(u64);

impl Fnv1a64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;

    fn new() -> Self {
        Self(Self::OFFSET_BASIS)
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 ^= u64::from(byte);
            self.0 = self.0.wrapping_mul(Self::PRIME);
        }
    }

    fn write_u8(&mut self, value: u8) {
        self.write_bytes(&[value]);
    }

    fn write_u16(&mut self, value: u16) {
        self.write_bytes(&value.to_le_bytes());
    }

    fn write_u32(&mut self, value: u32) {
        self.write_bytes(&value.to_le_bytes());
    }

    fn write_u64(&mut self, value: u64) {
        self.write_bytes(&value.to_le_bytes());
    }

    fn write_usize(&mut self, value: usize) {
        self.write_u64(value as u64);
    }

    fn write_str(&mut self, value: &str) {
        self.write_usize(value.len());
        self.write_bytes(value.as_bytes());
    }

    fn write_name_server(&mut self, ns: &NameServer) {
        match ns.addr {
            SocketAddr::V4(v4) => {
                self.write_u8(4);
                self.write_bytes(&v4.ip().octets());
                self.write_u16(v4.port());
            }
            SocketAddr::V6(v6) => {
                self.write_u8(6);
                self.write_bytes(&v6.ip().octets());
                self.write_u16(v6.port());
                self.write_u32(v6.flowinfo());
                self.write_u32(v6.scope_id());
            }
        }
        match &ns.protocol {
            NameServerProtocol::Udp => self.write_u8(1),
            NameServerProtocol::Tcp => self.write_u8(2),
            NameServerProtocol::DoT { tls_server_name } => {
                self.write_u8(3);
                self.write_str(tls_server_name.as_str());
            }
            NameServerProtocol::DoH { endpoint } => {
                self.write_u8(4);
                self.write_str(&endpoint.normalized_url);
            }
            NameServerProtocol::DoQ { tls_server_name } => {
                self.write_u8(5);
                self.write_str(tls_server_name.as_str());
            }
            NameServerProtocol::Mdns => self.write_u8(6),
            NameServerProtocol::DoH3 { endpoint } => {
                self.write_u8(7);
                self.write_str(&endpoint.normalized_url);
            }
        }
        self.write_u8(u8::from(ns.trust_negative_responses));
    }

    #[cfg(any(
        feature = "dnssec",
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    fn write_trust_anchor(&mut self, anchor: &DnssecTrustAnchor) {
        self.write_str(&anchor.zone_fqdn);
        self.write_u16(anchor.anchor.class.to_u16());
        match &anchor.anchor.kind {
            TrustAnchorKind::Ds(ds) => {
                self.write_u8(0);
                self.write_u16(ds.key_tag);
                self.write_u8(ds.algorithm);
                self.write_u8(ds.digest_type);
                self.write_usize(ds.digest.len());
                self.write_bytes(&ds.digest);
            }
            TrustAnchorKind::Dnskey(key) => {
                self.write_u8(1);
                self.write_u16(key.flags);
                self.write_u8(key.protocol);
                self.write_u8(key.algorithm);
                self.write_usize(key.public_key.len());
                self.write_bytes(&key.public_key);
            }
        }
    }

    fn finish(self) -> u64 {
        self.0
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
#[allow(missing_docs)]
pub(crate) mod fuzz_harness {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct FuzzDohEndpoint {
        pub normalized_url: String,
        pub tls_server_name: String,
        pub authority: String,
        pub http1_uri: String,
        pub http2_uri: String,
    }

    pub fn parse_tls_server_name(raw: &str) -> Result<String, String> {
        super::parse_tls_server_name(raw)
            .map(|validated| validated.as_str().to_owned())
            .map_err(|err| err.to_string())
    }

    pub fn parse_doh_endpoint_url(raw: &str) -> Result<FuzzDohEndpoint, String> {
        super::parse_doh_endpoint_url(raw)
            .map(|ep| FuzzDohEndpoint {
                normalized_url: ep.normalized_url,
                tls_server_name: ep.tls_server_name.as_str().to_owned(),
                authority: ep.authority,
                http1_uri: ep.http1_uri.to_string(),
                http2_uri: ep.http2_uri.to_string(),
            })
            .map_err(|err| err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV6};

    use super::*;
    use crate::dns::wire::{DNSKEY_FLAG_REVOKE, DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE, DnsClass};

    fn ns_udp(addr: &str) -> NameServer {
        NameServer::udp(addr.parse().unwrap()).unwrap()
    }

    #[test]
    fn lookup_options_defaults_match_spec() {
        let opts = LookupOptions::default();
        assert_eq!(opts.ndots, 1);
        assert_eq!(opts.timeout, Duration::from_secs(5));
        assert_eq!(opts.attempts, 2);
        assert!(!opts.rotate);
        assert!(opts.edns0);
        assert!(!opts.use_vc);
        assert!(!opts.trust_ad);
        assert!(!opts.no_aaaa);
        assert!(!opts.no_reload);
        assert_eq!(
            opts.lookup_order,
            vec![LookupSource::Files, LookupSource::Dns]
        );
    }

    #[test]
    fn name_server_constructors_and_protocols() {
        let udp = NameServer::udp("1.1.1.1:53".parse().unwrap())
            .unwrap()
            .with_trust_negative_responses(false);
        assert_eq!(udp.protocol, NameServerProtocol::Udp);
        assert!(!udp.trust_negative_responses);

        let tcp = NameServer::tcp("8.8.8.8:53".parse().unwrap()).unwrap();
        assert_eq!(tcp.protocol, NameServerProtocol::Tcp);
        assert!(tcp.trust_negative_responses);

        let dot_sni = Arc::new(parse_tls_server_name("cloudflare-dns.com").unwrap());
        let dot = NameServer::new(
            SocketAddr::new("1.1.1.1".parse().unwrap(), DEFAULT_DOT_PORT),
            NameServerProtocol::DoT {
                tls_server_name: Arc::clone(&dot_sni),
            },
        );
        assert_eq!(
            dot.protocol,
            NameServerProtocol::DoT {
                tls_server_name: dot_sni,
            }
        );
        assert!(dot.is_dot());
        assert!(!dot.is_doh());
        assert_eq!(dot.tls_server_name(), Some("cloudflare-dns.com"));
        assert_eq!(dot.doh_endpoint_url(), None);

        let doh_ep =
            Arc::new(parse_doh_endpoint_url("https://cloudflare-dns.com/dns-query").unwrap());
        let doh = NameServer::new(
            SocketAddr::new("1.1.1.1".parse().unwrap(), DEFAULT_DOH_PORT),
            NameServerProtocol::DoH {
                endpoint: Arc::clone(&doh_ep),
            },
        );
        assert_eq!(doh.protocol, NameServerProtocol::DoH { endpoint: doh_ep });
        assert!(doh.is_doh());
        assert!(!doh.is_dot());
        assert_eq!(doh.tls_server_name(), None);
        assert_eq!(
            doh.doh_endpoint_url(),
            Some("https://cloudflare-dns.com/dns-query")
        );

        //= references/rfc/rfc9250.txt#section-4.1.1
        //= type=test
        //# By default, a DNS client desiring to use DoQ with a particular server
        //# MUST establish a QUIC connection to UDP port 853 on the server,
        //# unless there is a mutual agreement to use another port.
        assert_eq!(DEFAULT_DOQ_PORT, 853);
        let doq = NameServer::doq_for_test(
            SocketAddr::new("9.9.9.9".parse().unwrap(), DEFAULT_DOQ_PORT),
            "DNS.Quad9.Net.",
        )
        .unwrap();
        assert_eq!(doq.addr().port(), 853);
        assert!(doq.is_doq());
        assert!(!doq.is_dot());
        assert!(!doq.is_doh());
        assert!(doq.is_encrypted());
        assert_eq!(doq.tls_server_name(), Some("dns.quad9.net"));
        assert_eq!(doq.doh_endpoint_url(), None);

        // RFC 9250 §4.1.1: DoQ must reject UDP port 53, port 0, unspecified IP, and invalid SNI.
        assert!(NameServer::doq_for_test("9.9.9.9:53".parse().unwrap(), "dns.quad9.net").is_err());
        assert!(NameServer::doq_for_test("9.9.9.9:0".parse().unwrap(), "dns.quad9.net").is_err());
        assert!(NameServer::doq_for_test("0.0.0.0:853".parse().unwrap(), "dns.quad9.net").is_err());
        assert!(NameServer::doq_for_test("9.9.9.9:853".parse().unwrap(), "bad/host").is_err());

        #[cfg(feature = "doq")]
        {
            let pub_doq = NameServer::doq("9.9.9.9:853".parse().unwrap(), "dns.quad9.net").unwrap();
            assert_eq!(pub_doq, doq);
            assert!(NameServer::doq("9.9.9.9:53".parse().unwrap(), "dns.quad9.net").is_err());
            let ip_doq =
                NameServer::doq("[2001:db8::53]:853".parse().unwrap(), "[2001:db8::53]").unwrap();
            assert_eq!(ip_doq.tls_server_name(), Some("2001:db8::53"));
        }
    }

    #[test]
    fn canonicalize_domain_enforces_rfc4343_and_rfc1035_bounds() {
        assert_eq!(
            canonicalize_domain("API.Example.COM.").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            canonicalize_domain("localhost").as_deref(),
            Some("localhost")
        );
        // RFC 4343 §3: non-ASCII characters are NOT case-folded.
        assert_eq!(
            canonicalize_domain("É.example").as_deref(),
            Some("É.example")
        );

        assert_eq!(canonicalize_domain(""), None);
        assert_eq!(canonicalize_domain("."), None);
        assert_eq!(canonicalize_domain(".example.com"), None);
        assert_eq!(canonicalize_domain("example..com"), None);
        assert_eq!(canonicalize_domain("example.com.."), None);
        assert_eq!(canonicalize_domain("bad host.example"), None);

        let max_label = "a".repeat(63);
        assert_eq!(
            canonicalize_domain(&max_label).as_deref(),
            Some(max_label.as_str())
        );
        let too_long_label = "a".repeat(64);
        assert_eq!(canonicalize_domain(&too_long_label), None);

        // 4 labels of 62 chars + 3 dots = 251 <= 253 (valid), + ".aa" = 254 (invalid).
        let base = format!(
            "{}.{}.{}.{}",
            "a".repeat(62),
            "b".repeat(62),
            "c".repeat(62),
            "d".repeat(62)
        );
        assert_eq!(base.len(), 251);
        assert!(canonicalize_domain(&format!("{base}.x")).is_some()); // 253
        assert!(canonicalize_domain(&format!("{base}.xx")).is_none()); // 254
    }

    #[test]
    fn parse_ip_and_nameserver_addr_handle_zones_and_ports() {
        assert_eq!(
            parse_ip_stripping_zone("fe80::1%en0"),
            Some("fe80::1".parse().unwrap())
        );
        assert_eq!(
            parse_ip_stripping_zone("fe80::1%14"),
            Some("fe80::1".parse().unwrap())
        );
        assert_eq!(parse_ip_stripping_zone("fe80::1%"), None);
        assert_eq!(parse_ip_stripping_zone("127.0.0.1%eth0"), None);

        assert_eq!(
            parse_nameserver_addr("1.1.1.1", 53),
            Some("1.1.1.1:53".parse().unwrap())
        );
        assert_eq!(
            parse_nameserver_addr("127.0.0.1:5353", 53),
            Some("127.0.0.1:5353".parse().unwrap())
        );
        assert_eq!(
            parse_nameserver_addr("[2001:4860:4860::8888]:5353", 53),
            Some("[2001:4860:4860::8888]:5353".parse().unwrap())
        );
        assert_eq!(
            parse_nameserver_addr("[fe80::1%en0]:5353", 53),
            Some("[fe80::1]:5353".parse().unwrap())
        );
        assert_eq!(
            parse_nameserver_addr("[fe80::1%en0]", 53),
            Some("[fe80::1]:53".parse().unwrap())
        );
        assert_eq!(parse_nameserver_addr("127.0.0.1:0", 53), None);
        assert_eq!(parse_nameserver_addr("[::1]:0", 53), None);
        assert_eq!(parse_nameserver_addr("1.1.1.1", 0), None);
    }

    #[test]
    fn domain_route_matching_and_precedence() {
        let broad = DomainRoute {
            domain: "example.com".to_owned(),
            name_servers: vec![ns_udp("10.0.0.1:53")],
            search_order: Some(100),
            timeout: None,
        };
        let specific_low = DomainRoute {
            domain: "corp.example.com".to_owned(),
            name_servers: vec![ns_udp("10.0.0.2:53")],
            search_order: Some(200),
            timeout: None,
        };
        let specific_high = DomainRoute {
            domain: "corp.example.com".to_owned(),
            name_servers: vec![ns_udp("10.0.0.3:53")],
            search_order: Some(50),
            timeout: Some(Duration::from_secs(2)),
        };

        assert!(broad.matches("EXAMPLE.COM."));
        assert!(broad.matches("api.example.com"));
        assert!(!broad.matches("notexample.com"));

        let cfg = DnsConfig {
            domain_routes: vec![broad, specific_low, specific_high],
            ..DnsConfig::default()
        };

        // Longest suffix wins over lower search_order on broader domain;
        // among equal suffixes, lower search_order wins.
        let matched = cfg.route_for("svc.CORP.example.com.").unwrap();
        assert_eq!(matched.name_servers, vec![ns_udp("10.0.0.3:53")]);

        let broad_match = cfg.route_for("www.example.com").unwrap();
        assert_eq!(broad_match.name_servers, vec![ns_udp("10.0.0.1:53")]);

        assert!(cfg.route_for("unrelated.org").is_none());

        // Wire-Name routing matches exact labels with identical precedence.
        let wire_root = Name::root();
        assert!(cfg.route_for_name(&wire_root).is_none());
        let wire_corp = Name::from_ascii("svc.CORP.example.com.").unwrap();
        assert_eq!(
            cfg.route_for_name(&wire_corp).unwrap().name_servers,
            vec![ns_udp("10.0.0.3:53")]
        );
        let wire_broad = Name::from_ascii("www.example.com.").unwrap();
        assert_eq!(
            cfg.route_for_name(&wire_broad).unwrap().name_servers,
            vec![ns_udp("10.0.0.1:53")]
        );
        let wire_other = Name::from_ascii("unrelated.org.").unwrap();
        assert!(cfg.route_for_name(&wire_other).is_none());

        // RFC 2181 §11: a wire label containing a literal dot (`a.corp`) must
        // NOT falsely match the multi-label suffix `corp.example.com`, while
        // still matching the exact parent labels `example.com`.
        let wire_escaped = Name::from_labels([
            b"a.corp".as_slice(),
            b"example".as_slice(),
            b"com".as_slice(),
        ])
        .unwrap();
        assert_eq!(
            cfg.route_for_name(&wire_escaped).unwrap().name_servers,
            vec![ns_udp("10.0.0.1:53")]
        );

        // Single-label TLD routes and trailing-dot routes match wire labels cleanly.
        let edge_cfg = DnsConfig {
            domain_routes: vec![
                DomainRoute {
                    domain: "internal".to_owned(),
                    name_servers: vec![ns_udp("10.0.0.4:53")],
                    search_order: None,
                    timeout: None,
                },
                DomainRoute {
                    domain: "trailing.example.com.".to_owned(),
                    name_servers: vec![ns_udp("10.0.0.5:53")],
                    search_order: None,
                    timeout: None,
                },
            ],
            ..DnsConfig::default()
        };
        assert_eq!(
            edge_cfg
                .route_for_name(&Name::from_ascii("svc.INTERNAL.").unwrap())
                .unwrap()
                .name_servers,
            vec![ns_udp("10.0.0.4:53")]
        );
        assert_eq!(
            edge_cfg
                .route_for_name(&Name::from_ascii("api.trailing.example.com.").unwrap())
                .unwrap()
                .name_servers,
            vec![ns_udp("10.0.0.5:53")]
        );
    }

    #[test]
    fn topology_fingerprint_tracks_nameservers_and_routes_only() {
        let mut a = SystemConfigSnapshot::default();
        a.config.name_servers = vec![ns_udp("1.1.1.1:53")];
        a.config.search = vec!["corp.local".to_owned()];

        let mut b = a.clone();
        // Changing search, options, or hosts does not alter upstream topology.
        b.config.search = vec!["other.local".to_owned()];
        b.config.options.ndots = 5;
        b.hosts = HostsTable::parse("127.0.0.1 demo");
        assert!(a.topology_matches(&b));
        assert_eq!(
            a.topology_fingerprint().as_u64(),
            b.topology_fingerprint().as_u64()
        );

        // Changing name servers or domain routes alters topology.
        let mut c = a.clone();
        c.config.name_servers.push(ns_udp("8.8.8.8:53"));
        assert!(!a.topology_matches(&c));
        assert_ne!(a.topology_fingerprint(), c.topology_fingerprint());

        let mut d = a.clone();
        d.config.domain_routes.push(DomainRoute {
            domain: "internal.test".to_owned(),
            name_servers: vec![ns_udp("10.0.0.53:53")],
            search_order: Some(10),
            timeout: None,
        });
        assert!(!a.topology_matches(&d));
        assert_ne!(a.topology_fingerprint(), d.topology_fingerprint());
    }

    #[test]
    fn name_server_udp_and_tcp_eagerly_reject_port_zero_and_unspecified_ips() {
        for bad_addr in [
            "127.0.0.1:0",
            "[::1]:0",
            "0.0.0.0:53",
            "[::]:53",
            "[::ffff:0.0.0.0]:53",
            "0.0.0.0:0",
            "[::]:0",
            "[::ffff:0.0.0.0]:0",
        ] {
            let parsed: SocketAddr = bad_addr.parse().unwrap();
            assert!(
                matches!(NameServer::udp(parsed), Err(AioductError::InvalidUrl(_))),
                "expected InvalidUrl for UDP addr {bad_addr}"
            );
            assert!(
                matches!(NameServer::tcp(parsed), Err(AioductError::InvalidUrl(_))),
                "expected InvalidUrl for TCP addr {bad_addr}"
            );
        }

        // Valid IPv4, IPv6, and non-unspecified IPv4-mapped IPv6 succeed.
        for good_addr in [
            "127.0.0.1:53",
            "[::1]:5353",
            "[::ffff:192.0.2.1]:53",
            "1.1.1.1:53",
        ] {
            let parsed: SocketAddr = good_addr.parse().unwrap();
            assert_eq!(NameServer::udp(parsed).unwrap().addr(), parsed);
            assert_eq!(NameServer::tcp(parsed).unwrap().addr(), parsed);
        }
    }

    #[test]
    fn public_config_builders_accessors_and_route_validation() {
        let udp = NameServer::udp(SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 53)))
            .unwrap()
            .with_trust_negative_responses(false);
        assert_eq!(
            udp.addr(),
            SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 53))
        );
        assert!(!udp.trust_negative_responses());
        assert!(udp.is_udp());
        assert!(!udp.is_tcp());
        assert!(!udp.is_dot());
        assert!(!udp.is_doh());
        assert_eq!(udp.tls_server_name(), None);
        assert_eq!(udp.doh_endpoint_url(), None);

        let tcp = NameServer::tcp(SocketAddr::from((Ipv4Addr::new(192, 0, 2, 2), 5353))).unwrap();
        assert_eq!(
            tcp.addr(),
            SocketAddr::from((Ipv4Addr::new(192, 0, 2, 2), 5353))
        );
        assert!(tcp.trust_negative_responses());
        assert!(tcp.is_tcp());
        assert!(!tcp.is_udp());
        assert!(!tcp.is_dot());
        assert!(!tcp.is_doh());
        assert_eq!(tcp.tls_server_name(), None);
        assert_eq!(tcp.doh_endpoint_url(), None);

        assert!(DomainRoute::new("", [tcp.clone()]).is_err());
        assert!(DomainRoute::new("corp.internal", []).is_err());
        let route = DomainRoute::new("Corp.Internal", [tcp.clone()])
            .unwrap()
            .with_search_order(10)
            .with_timeout(Duration::from_secs(3));
        assert_eq!(route.domain(), "corp.internal");
        assert_eq!(route.name_servers(), std::slice::from_ref(&tcp));
        assert_eq!(route.search_order(), Some(10));
        assert_eq!(route.timeout(), Some(Duration::from_secs(3)));

        // Route timeout clamps to `1ms..=30s`.
        let zero_route = DomainRoute::new("zero.test", [tcp.clone()])
            .unwrap()
            .with_timeout(Duration::ZERO);
        assert_eq!(zero_route.timeout(), Some(Duration::from_millis(1)));
        let max_route = DomainRoute::new("max.test", [tcp])
            .unwrap()
            .with_timeout(Duration::MAX);
        assert_eq!(max_route.timeout(), Some(Duration::from_secs(30)));

        let custom_policy = AddressSelectionPolicy::default()
            .with_precedence(Ipv4Addr::UNSPECIFIED.into(), 0, 100)
            .unwrap();
        let config = DnsConfig::from_name_servers([udp.clone()])
            .with_search(["", ".", "bad host", "SVC.LOCAL.", "svc.local", "corp.test."])
            .with_domain_route(route.clone())
            .with_ndots(2)
            .with_timeout(Duration::from_secs(4))
            .with_attempts(3)
            .with_rotate(true)
            .with_edns0(false)
            .with_use_vc(true)
            .with_trust_ad(true)
            .with_no_aaaa(true)
            .with_lookup_order([
                LookupSource::Dns,
                LookupSource::Dns,
                LookupSource::Files,
                LookupSource::Dns,
            ])
            .with_cache_max_entries(256)
            .with_address_selection(false)
            .with_address_selection_policy(custom_policy.clone())
            .with_hosts_text("127.0.0.1 demo.local\n");

        assert_eq!(config.name_servers(), &[udp]);
        assert_eq!(
            config.search(),
            &["svc.local".to_owned(), "corp.test".to_owned()]
        );
        assert_eq!(config.domain_routes(), &[route]);
        assert_eq!(config.ndots(), 2);
        assert_eq!(config.timeout(), Duration::from_secs(4));
        assert_eq!(config.attempts(), 3);
        assert!(config.rotate());
        assert!(!config.edns0());
        assert!(config.use_vc());
        assert!(config.trust_ad());
        assert!(config.no_aaaa());
        assert_eq!(
            config.lookup_order(),
            &[LookupSource::Dns, LookupSource::Files]
        );
        assert_eq!(config.cache_max_entries(), 256);
        assert!(!config.address_selection());
        assert_eq!(config.address_selection_policy(), &custom_policy);
        assert!(DnsConfig::default().address_selection());
        assert_eq!(
            DnsConfig::default().address_selection_policy(),
            &AddressSelectionPolicy::default()
        );

        // `with_name_servers` replaces primary upstream servers while preserving
        // hosts, search domains, split-DNS routes, cache capacity, address selection, and options.
        let replacement = NameServer::udp("9.9.9.9:53".parse().unwrap()).unwrap();
        let overridden = config.clone().with_name_servers([replacement.clone()]);
        assert_eq!(overridden.name_servers(), &[replacement]);
        assert_eq!(overridden.search(), config.search());
        assert_eq!(overridden.domain_routes(), config.domain_routes());
        assert_eq!(overridden.ndots(), config.ndots());
        assert_eq!(overridden.timeout(), config.timeout());
        assert_eq!(overridden.attempts(), config.attempts());
        assert_eq!(overridden.rotate(), config.rotate());
        assert_eq!(overridden.edns0(), config.edns0());
        assert_eq!(overridden.use_vc(), config.use_vc());
        assert_eq!(overridden.trust_ad(), config.trust_ad());
        assert_eq!(overridden.no_aaaa(), config.no_aaaa());
        assert_eq!(overridden.lookup_order(), config.lookup_order());
        assert_eq!(overridden.cache_max_entries(), config.cache_max_entries());
        assert_eq!(overridden.address_selection(), config.address_selection());
        assert_eq!(
            overridden.address_selection_policy(),
            config.address_selection_policy()
        );
        assert!(overridden.hosts.lookup("demo.local", 80).is_some());

        // Builder clamping parity with effective resolver bounds.
        let clamped_low = DnsConfig::default()
            .with_timeout(Duration::ZERO)
            .with_attempts(0)
            .with_lookup_order([]);
        assert_eq!(clamped_low.timeout(), Duration::from_millis(1));
        assert_eq!(clamped_low.attempts(), 1);
        assert!(clamped_low.lookup_order().is_empty());

        let clamped_high = DnsConfig::default()
            .with_ndots(200)
            .with_timeout(Duration::MAX)
            .with_attempts(255);
        assert_eq!(clamped_high.ndots(), MAX_NDOTS);
        assert_eq!(clamped_high.timeout(), Duration::from_secs(30));
        assert_eq!(clamped_high.attempts(), MAX_ATTEMPTS);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn dns_config_from_system_smoke() {
        let res = DnsConfig::from_system();
        #[cfg(any(
            target_os = "macos",
            target_os = "linux",
            target_os = "windows",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        {
            let config = res.expect("system DNS config should load on desktop/server OS");
            let _ = config.name_servers();
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "linux",
            target_os = "windows",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        )))]
        {
            assert!(matches!(res, Err(AioductError::Unsupported(_))));
        }
    }

    #[cfg(feature = "dot")]
    #[test]
    fn name_server_dot_validates_target_port_and_tls_server_name() {
        //= references/rfc/rfc7858.txt#section-3.1
        //= type=test
        //# By default, a DNS client desiring privacy from DNS over TLS from a
        //# particular server MUST establish a TCP connection to port 853 on the
        //# server, unless it has mutual agreement with its server to use a port
        //# other than port 853 for DNS over TLS.  Such another port MUST NOT be
        //# port 53 but MAY be from the "first-come, first-served" port range.
        let valid = NameServer::dot("1.1.1.1:853".parse().unwrap(), "cloudflare-dns.com.").unwrap();
        assert!(valid.is_dot());
        assert_eq!(valid.tls_server_name(), Some("cloudflare-dns.com"));
        assert_eq!(valid.doh_endpoint_url(), None);

        // ASCII case normalization matches URL host normalization so Eq/Hash/TopologyFingerprint agree.
        let mixed_case =
            NameServer::dot("1.1.1.1:853".parse().unwrap(), "CloudFlare-DNS.COM.").unwrap();
        assert_eq!(mixed_case, valid);
        assert_eq!(mixed_case.tls_server_name(), Some("cloudflare-dns.com"));

        let v6_bracketed = NameServer::dot(
            "[2001:4860:4860::8888]:853".parse().unwrap(),
            "[2001:4860:4860::8888]",
        )
        .unwrap();
        assert_eq!(v6_bracketed.tls_server_name(), Some("2001:4860:4860::8888"));

        // Non-canonical IPv6 literals canonicalize to the same ServerName string.
        let v6_expanded = NameServer::dot("[::1]:853".parse().unwrap(), "0:0:0:0:0:0:0:1").unwrap();
        let v6_canonical = NameServer::dot("[::1]:853".parse().unwrap(), "::1").unwrap();
        let v6_bracketed_expanded =
            NameServer::dot("[::1]:853".parse().unwrap(), "[0:0:0:0:0:0:0:1]").unwrap();
        assert_eq!(v6_expanded, v6_canonical);
        assert_eq!(v6_bracketed_expanded, v6_canonical);
        assert_eq!(v6_expanded.tls_server_name(), Some("::1"));

        let v4_ip = NameServer::dot("1.1.1.1:8853".parse().unwrap(), "1.1.1.1").unwrap();
        assert_eq!(v4_ip.tls_server_name(), Some("1.1.1.1"));

        // Port 53 is explicitly forbidden by RFC 7858 §3.1; port 0 and unspecified IPs (incl. IPv4-mapped) rejected.
        for bad_addr in [
            "1.1.1.1:53",
            "1.1.1.1:0",
            "0.0.0.0:853",
            "[::]:853",
            "[::ffff:0.0.0.0]:853",
        ] {
            assert!(
                matches!(
                    NameServer::dot(bad_addr.parse().unwrap(), "dns.example"),
                    Err(AioductError::InvalidUrl(_))
                ),
                "expected InvalidUrl for DoT addr {bad_addr}"
            );
        }

        for bad_name in [
            "",
            ".",
            "..",
            "dns.example..",
            "1.1.1.1.",
            "bad host",
            "dns.example:853",
            "https://dns.example",
            "[127.0.0.1]",
        ] {
            assert!(
                matches!(
                    NameServer::dot("1.1.1.1:853".parse().unwrap(), bad_name),
                    Err(AioductError::InvalidUrl(_))
                ),
                "expected InvalidUrl for DoT server name {bad_name:?}"
            );
        }
    }

    #[cfg(feature = "doh")]
    #[test]
    fn name_server_doh_enforces_https_scheme_and_url_hygiene() {
        //= references/rfc/rfc8484.txt#section-5
        //= type=test
        //# This protocol MUST be used with the https URI scheme [RFC7230].
        let default_path =
            NameServer::doh("1.1.1.1:443".parse().unwrap(), "https://cloudflare-dns.com").unwrap();
        assert!(default_path.is_doh());
        assert_eq!(
            default_path.doh_endpoint_url(),
            Some("https://cloudflare-dns.com/")
        );
        assert_eq!(default_path.tls_server_name(), None);

        let with_query = NameServer::doh(
            "127.0.0.1:8443".parse().unwrap(),
            "https://dns.test:8443/custom/dns-query?v=1",
        )
        .unwrap();
        assert_eq!(
            with_query.doh_endpoint_url(),
            Some("https://dns.test:8443/custom/dns-query?v=1")
        );

        let v6_url = NameServer::doh(
            "[2001:4860:4860::8888]:443".parse().unwrap(),
            "https://[2001:4860:4860::8888]/dns-query",
        )
        .unwrap();
        assert_eq!(
            v6_url.doh_endpoint_url(),
            Some("https://[2001:4860:4860::8888]/dns-query")
        );

        for bad_addr in [
            "1.1.1.1:0",
            "0.0.0.0:443",
            "[::]:443",
            "[::ffff:0.0.0.0]:443",
        ] {
            assert!(
                matches!(
                    NameServer::doh(
                        bad_addr.parse().unwrap(),
                        "https://cloudflare-dns.com/dns-query"
                    ),
                    Err(AioductError::InvalidUrl(_))
                ),
                "expected InvalidUrl for DoH addr {bad_addr}"
            );
        }

        for bad_url in [
            "http://cloudflare-dns.com/dns-query",
            "ftp://cloudflare-dns.com/dns-query",
            "not-a-url",
            "https://user:pass@cloudflare-dns.com/dns-query",
            "https://user@cloudflare-dns.com/dns-query",
            "https://cloudflare-dns.com/dns-query#frag",
            "https://cloudflare-dns.com:0/dns-query",
            "https://dns.ex\tample/dns-query",
            "https://dns.example/dns-\r\nquery",
            " https://dns.example/dns-query ",
        ] {
            assert!(
                matches!(
                    NameServer::doh("1.1.1.1:443".parse().unwrap(), bad_url),
                    Err(AioductError::InvalidUrl(_))
                ),
                "expected InvalidUrl for DoH URL {bad_url:?}"
            );
        }

        // Overlong request target (> u16::MAX) is rejected by PathAndQuery validation.
        let overlong = format!("https://cloudflare-dns.com/{}", "a".repeat(70_000));
        assert!(matches!(
            NameServer::doh("1.1.1.1:443".parse().unwrap(), &overlong),
            Err(AioductError::InvalidUrl(_))
        ));
    }

    #[test]
    fn name_server_doh3_enforces_https_scheme_url_hygiene_and_distinct_fingerprint() {
        //= references/rfc/rfc8484.txt#section-5
        //= type=test
        //# This protocol MUST be used with the https URI scheme [RFC7230].
        let default_path =
            NameServer::doh3_for_test("1.1.1.1:443".parse().unwrap(), "https://cloudflare-dns.com")
                .unwrap();
        assert!(default_path.is_doh3());
        assert!(!default_path.is_doh());
        assert!(!default_path.is_dot());
        assert!(!default_path.is_doq());
        assert!(default_path.is_encrypted());
        assert_eq!(
            default_path.doh_endpoint_url(),
            Some("https://cloudflare-dns.com/")
        );
        assert_eq!(default_path.tls_server_name(), None);

        #[cfg(feature = "doh3")]
        {
            let via_pub =
                NameServer::doh3("1.1.1.1:443".parse().unwrap(), "https://cloudflare-dns.com")
                    .unwrap();
            assert_eq!(via_pub, default_path);
        }

        // Unlike DoT/DoQ, DoH3 permits arbitrary non-zero ports including 53 (matching DoH).
        let port53 = NameServer::doh3_for_test(
            "127.0.0.1:53".parse().unwrap(),
            "https://dns.test:53/custom/dns-query?v=1",
        )
        .unwrap();
        assert!(port53.is_doh3());
        assert_eq!(
            port53.doh_endpoint_url(),
            Some("https://dns.test:53/custom/dns-query?v=1")
        );

        let v6_url = NameServer::doh3_for_test(
            "[2001:4860:4860::8888]:443".parse().unwrap(),
            "https://[2001:4860:4860::8888]/dns-query",
        )
        .unwrap();
        assert_eq!(
            v6_url.doh_endpoint_url(),
            Some("https://[2001:4860:4860::8888]/dns-query")
        );

        // Topology fingerprint distinguishes DoH3 from DoH on the exact same (addr, url).
        #[cfg(feature = "doh")]
        {
            let doh_same =
                NameServer::doh("1.1.1.1:443".parse().unwrap(), "https://cloudflare-dns.com")
                    .unwrap();
            let cfg_doh = DnsConfig::from_name_servers([doh_same]);
            let cfg_doh3 = DnsConfig::from_name_servers([default_path.clone()]);
            assert!(!cfg_doh.topology_matches(&cfg_doh3));
            assert_ne!(
                cfg_doh.topology_fingerprint(),
                cfg_doh3.topology_fingerprint()
            );
        }

        for bad_addr in [
            "1.1.1.1:0",
            "0.0.0.0:443",
            "[::]:443",
            "[::ffff:0.0.0.0]:443",
        ] {
            assert!(
                matches!(
                    NameServer::doh3_for_test(
                        bad_addr.parse().unwrap(),
                        "https://cloudflare-dns.com/dns-query"
                    ),
                    Err(AioductError::InvalidUrl(_))
                ),
                "expected InvalidUrl for DoH3 addr {bad_addr}"
            );
        }

        for bad_url in [
            "http://cloudflare-dns.com/dns-query",
            "ftp://cloudflare-dns.com/dns-query",
            "not-a-url",
            "https://user:pass@cloudflare-dns.com/dns-query",
            "https://user@cloudflare-dns.com/dns-query",
            "https://cloudflare-dns.com/dns-query#frag",
            "https://cloudflare-dns.com:0/dns-query",
            "https://dns.ex\tample/dns-query",
            "https://dns.example/dns-\r\nquery",
            " https://dns.example/dns-query ",
        ] {
            assert!(
                matches!(
                    NameServer::doh3_for_test("1.1.1.1:443".parse().unwrap(), bad_url),
                    Err(AioductError::InvalidUrl(_))
                ),
                "expected InvalidUrl for DoH3 URL {bad_url:?}"
            );
        }

        let overlong = format!("https://cloudflare-dns.com/{}", "a".repeat(70_000));
        assert!(matches!(
            NameServer::doh3_for_test("1.1.1.1:443".parse().unwrap(), &overlong),
            Err(AioductError::InvalidUrl(_))
        ));
    }

    #[cfg(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3"))]
    #[test]
    fn pure_tls_dns_name_validator_matches_rustls_pki_types() {
        let max_label = "a".repeat(63);
        let over_label = "a".repeat(64);
        let max_name = format!(
            "{}.{}.{}.{}",
            "a".repeat(62),
            "b".repeat(62),
            "c".repeat(62),
            "d".repeat(62)
        );
        let valid_253 = format!("{max_name}.x");
        let invalid_254 = format!("{max_name}.xx");

        for sample in [
            "",
            ".",
            "..",
            "example.com",
            "example.com.",
            "EXAMPLE.COM",
            "a-b.c_d.example",
            "123.example",
            "123-a.example",
            "1a.example",
            "123..example",
            "123.",
            "a.123.",
            "example.123",
            "123",
            "-leading.example",
            "trailing-.example",
            "a.-b.example",
            "a.b-.example",
            "a..b.example",
            "1.1.1.1",
            "2001:db8::1",
            "bad host",
            "example.com:443",
            "café.example",
            max_label.as_str(),
            over_label.as_str(),
            valid_253.as_str(),
            invalid_254.as_str(),
        ] {
            let pure_ok = is_valid_tls_dns_name(sample);
            let rustls_ok = rustls::pki_types::DnsName::try_from(sample).is_ok();
            assert_eq!(
                pure_ok, rustls_ok,
                "pure DNS name validator disagreed with rustls-pki-types for {sample:?}"
            );
        }
    }

    #[test]
    fn mdns_policy_defaults_disabled_and_participates_in_topology_and_protection() {
        let srv = NameServer::udp("192.0.2.53:53".parse().unwrap()).unwrap();
        let cfg_off = DnsConfig::from_name_servers([srv.clone()]);
        assert_eq!(cfg_off.mdns_policy(), MdnsPolicy::Disabled);
        assert!(!cfg_off.is_mdns_routed(&Name::from_ascii("printer.local.").unwrap()));

        let cfg_on = cfg_off.clone().with_mdns(MdnsPolicy::Rfc6762);
        assert_eq!(cfg_on.mdns_policy(), MdnsPolicy::Rfc6762);
        assert!(!cfg_off.topology_matches(&cfg_on));
        assert_ne!(
            cfg_off.topology_fingerprint(),
            cfg_on.topology_fingerprint()
        );
        assert!(cfg_on.is_mdns_routed(&Name::from_ascii("printer.local.").unwrap()));
        assert!(cfg_on.is_mdns_routed(&Name::from_ascii("1.2.254.169.in-addr.arpa.").unwrap()));
        assert!(cfg_on.is_mdns_routed(&Name::from_ascii("1.0.0.0.a.e.f.ip6.arpa.").unwrap()));
        assert!(!cfg_on.is_mdns_routed(&Name::from_ascii("example.com.").unwrap()));

        let cfg_override =
            cfg_on.with_domain_route(DomainRoute::new("cluster.local", [srv]).unwrap());
        assert!(!cfg_override.is_mdns_routed(&Name::from_ascii("api.svc.cluster.local.").unwrap()));
        assert!(cfg_override.is_mdns_routed(&Name::from_ascii("printer.local.").unwrap()));
    }

    #[test]
    fn dnssec_policy_trust_anchors_validation_topology_and_route_protection() {
        let srv = NameServer::udp("192.0.2.53:53".parse().unwrap()).unwrap();
        let cfg_off = DnsConfig::from_name_servers([srv.clone()]);
        assert_eq!(cfg_off.dnssec_policy(), DnssecPolicy::Disabled);
        assert!(cfg_off.dnssec_trust_anchors().is_none());
        assert!(!cfg_off.dnssec_validating());
        assert!(!cfg_off.trusts_authenticated_data());
        assert!(!cfg_off.is_qname_route_protected(&Name::from_ascii("www.example.com.").unwrap()));

        // Built-in IANA root trust anchors (KSK-2017 + KSK-2024).
        let iana = DnssecTrustAnchor::iana_root();
        assert_eq!(iana.len(), 2);
        assert_eq!(iana[0].zone(), ".");
        assert_eq!(iana[0].key_tag(), 20326);
        assert_eq!(iana[0].algorithm(), 8);
        assert_eq!(iana[1].zone(), ".");
        assert_eq!(iana[1].key_tag(), 38696);
        assert_eq!(iana[1].algorithm(), 8);

        // `DnssecTrustAnchor::from_ds` validation rules.
        let ds_sha256 =
            DnssecTrustAnchor::from_ds("Example.COM", 1234, 13, 2, vec![0xAA; 32]).unwrap();
        assert_eq!(ds_sha256.zone(), "example.com.");
        assert_eq!(ds_sha256.key_tag(), 1234);
        assert_eq!(ds_sha256.algorithm(), 13);

        let ds_sha1 = DnssecTrustAnchor::from_ds(".", 1, 8, 1, vec![0x11; 20]).unwrap();
        assert_eq!(ds_sha1.zone(), ".");
        let ds_sha384 = DnssecTrustAnchor::from_ds("corp.test.", 2, 14, 4, vec![0x22; 48]).unwrap();
        assert_eq!(ds_sha384.zone(), "corp.test.");
        // Unknown digest type with non-empty digest is accepted (RFC 6840 §5.2).
        let ds_unknown =
            DnssecTrustAnchor::from_ds("corp.test.", 3, 15, 99, vec![0x33; 16]).unwrap();
        assert_eq!(ds_unknown.algorithm(), 15);

        // Invalid DS inputs fail eagerly with AioductError::InvalidConfig.
        assert!(matches!(
            DnssecTrustAnchor::from_ds("", 1, 13, 2, vec![0xAA; 32]),
            Err(AioductError::InvalidConfig { field: "zone", .. })
        ));
        assert!(matches!(
            DnssecTrustAnchor::from_ds("bad..label", 1, 13, 2, vec![0xAA; 32]),
            Err(AioductError::InvalidConfig { field: "zone", .. })
        ));
        assert!(matches!(
            DnssecTrustAnchor::from_ds(".", 1, 13, 2, Vec::new()),
            Err(AioductError::InvalidConfig {
                field: "digest",
                ..
            })
        ));
        assert!(matches!(
            DnssecTrustAnchor::from_ds(".", 1, 8, 1, vec![0x11; 19]),
            Err(AioductError::InvalidConfig {
                field: "digest",
                ..
            })
        ));
        assert!(matches!(
            DnssecTrustAnchor::from_ds(".", 1, 13, 2, vec![0xAA; 31]),
            Err(AioductError::InvalidConfig {
                field: "digest",
                ..
            })
        ));
        assert!(matches!(
            DnssecTrustAnchor::from_ds(".", 1, 14, 4, vec![0x22; 47]),
            Err(AioductError::InvalidConfig {
                field: "digest",
                ..
            })
        ));

        // `DnssecTrustAnchor::from_dnskey` validation rules.
        let key_anchor = DnssecTrustAnchor::from_dnskey(
            "TEST.Example",
            DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP,
            3,
            15,
            vec![0x55; 32],
        )
        .unwrap();
        assert_eq!(key_anchor.zone(), "test.example.");
        assert_eq!(key_anchor.algorithm(), 15);
        assert_ne!(key_anchor.key_tag(), 0);

        // Reject missing ZONE flag, revoked key, wrong protocol, empty public key.
        assert!(DnssecTrustAnchor::from_dnskey(".", 0, 3, 15, vec![0x55; 32]).is_err());
        assert!(
            DnssecTrustAnchor::from_dnskey(
                ".",
                DNSKEY_FLAG_ZONE | DNSKEY_FLAG_REVOKE,
                3,
                15,
                vec![0x55; 32],
            )
            .is_err()
        );
        assert!(
            DnssecTrustAnchor::from_dnskey(".", DNSKEY_FLAG_ZONE, 2, 15, vec![0x55; 32]).is_err()
        );
        assert!(DnssecTrustAnchor::from_dnskey(".", DNSKEY_FLAG_ZONE, 3, 15, Vec::new()).is_err());

        // `DnsConfig::with_dnssec` + `with_dnssec_trust_anchors` participate in
        // topology fingerprinting, matching, and RFC 9460 §3.1 route protection.
        let cfg_val = cfg_off
            .clone()
            .with_dnssec(DnssecPolicy::Validate)
            .with_mdns(MdnsPolicy::Rfc6762);
        assert_eq!(cfg_val.dnssec_policy(), DnssecPolicy::Validate);
        assert!(cfg_val.dnssec_validating());
        assert!(cfg_val.trusts_authenticated_data());
        assert!(cfg_val.is_qname_route_protected(&Name::from_ascii("www.example.com.").unwrap()));
        // mDNS bypasses DNSSEC and is never cryptographically protected.
        assert!(!cfg_val.is_qname_route_protected(&Name::from_ascii("printer.local.").unwrap()));

        let cfg_custom = cfg_val
            .clone()
            .with_dnssec_trust_anchors([ds_sha256.clone(), key_anchor.clone()]);
        assert_eq!(cfg_custom.dnssec_trust_anchors().map(<[_]>::len), Some(2));
        assert!(!cfg_off.topology_matches(&cfg_val));
        assert_ne!(
            cfg_off.topology_fingerprint(),
            cfg_val.topology_fingerprint()
        );
        assert!(!cfg_val.topology_matches(&cfg_custom));
        assert_ne!(
            cfg_val.topology_fingerprint(),
            cfg_custom.topology_fingerprint()
        );

        let store_default = cfg_val.trust_anchor_store();
        assert!(
            store_default
                .anchors_at(&Name::root(), DnsClass::In)
                .is_some_and(|anchors| anchors.len() == 2)
        );
        let store_custom = cfg_custom.trust_anchor_store();
        assert!(
            store_custom
                .anchors_at(&Name::from_ascii("example.com.").unwrap(), DnsClass::In)
                .is_some()
        );
        let cfg_empty_anchors = cfg_val.clone().with_dnssec_trust_anchors([]);
        assert!(
            cfg_empty_anchors
                .trust_anchor_store()
                .closest_enclosing(&Name::from_ascii("www.example.com.").unwrap(), DnsClass::In)
                .is_none()
        );
    }

    #[test]
    fn topology_fingerprint_distinguishes_ipv6_scope_id_and_flowinfo() {
        let addr_if2 = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            53,
            0,
            2,
        ));
        let addr_if3 = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            53,
            0,
            3,
        ));
        let addr_flow = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            53,
            7,
            2,
        ));
        let cfg_if2 = DnsConfig::from_name_servers([NameServer::udp(addr_if2).unwrap()]);
        let cfg_if3 = DnsConfig::from_name_servers([NameServer::udp(addr_if3).unwrap()]);
        let cfg_flow = DnsConfig::from_name_servers([NameServer::udp(addr_flow).unwrap()]);

        assert!(!cfg_if2.topology_matches(&cfg_if3));
        assert_ne!(
            cfg_if2.topology_fingerprint(),
            cfg_if3.topology_fingerprint()
        );
        assert!(!cfg_if2.topology_matches(&cfg_flow));
        assert_ne!(
            cfg_if2.topology_fingerprint(),
            cfg_flow.topology_fingerprint()
        );
    }
}
