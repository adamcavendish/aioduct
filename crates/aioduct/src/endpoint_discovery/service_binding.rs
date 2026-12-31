//! Portable data types for RFC 9460 SVCB and HTTPS service-binding resolution.
//!
//! Kept free of native runtime dependencies so Sans-IO DNS state machines can
//! operate directly on these types across all targets including `wasm32`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use crate::AioductError;

/// Protocol binding type and Port Prefix Naming rule for a
/// [`ServiceBindingQuery`] (RFC 9460 §§2.3, 6, 9.1; RFC 9461 §3).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ServiceBindingScheme {
    /// HTTPS RR (`TYPE65`, RFC 9460 §9.1).
    ///
    /// When the query port is `None` or `Some(443)`, the initial QNAME is the
    /// service hostname itself. For any other port `P`, the initial QNAME is
    /// `_<P>._https.<host>`.
    Https,
    /// Generic SVCB RR (`TYPE64`, RFC 9460 §2.3).
    ///
    /// When the query port is `None` or equals `default_port`, the initial
    /// QNAME is `_<scheme>.<host>`. For any other port `P`, the initial QNAME
    /// is `_<P>._<scheme>.<host>`.
    ///
    /// Per RFC 9460 §9, `"http"` and `"https"` MUST use [`Self::Https`] rather
    /// than generic `SVCB`.
    Svcb {
        /// Scheme label (case-insensitive ASCII, normalized to lowercase; for
        /// example `"dns"` per RFC 9461 §3).
        scheme: String,
        /// Scheme default port, if any (for example `Some(53)` for `"dns"`).
        default_port: Option<u16>,
    },
}

impl ServiceBindingScheme {
    /// Validate scheme syntax and RFC 9460 §9 restrictions before performing
    /// static or DNS resolution.
    pub(crate) fn validate(&self) -> Result<(), AioductError> {
        match self {
            Self::Https => Ok(()),
            Self::Svcb { scheme, .. } => {
                let Some((&first, rest)) = scheme.as_bytes().split_first() else {
                    return Err(AioductError::InvalidConfig {
                        field: "service_binding.scheme",
                        message: "SVCB scheme must not be empty".to_owned(),
                    });
                };
                if scheme.len() > 62 {
                    return Err(AioductError::InvalidConfig {
                        field: "service_binding.scheme",
                        message: "SVCB scheme exceeds maximum Attrleaf label length (62 octets)"
                            .to_owned(),
                    });
                }
                if !first.is_ascii_alphabetic()
                    || !rest
                        .iter()
                        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
                {
                    return Err(AioductError::InvalidConfig {
                        field: "service_binding.scheme",
                        message: format!(
                            "invalid SVCB scheme `{scheme}`: expected RFC 3986 ASCII scheme syntax"
                        ),
                    });
                }

                //= references/rfc/rfc9460.txt#section-9
                //# To enable special handling for HTTP use cases, the HTTPS RR type is
                //# defined as a SVCB-compatible RR type, specific to the "https" and
                //# "http" schemes.  Clients MUST NOT perform SVCB queries or accept SVCB
                //# responses for "https" or "http" schemes.
                if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
                    return Err(AioductError::InvalidConfig {
                        field: "service_binding.scheme",
                        message: format!(
                            "RFC 9460 §9 forbids generic SVCB queries for `{scheme}`; use ServiceBindingQuery::https"
                        ),
                    });
                }

                Ok(())
            }
        }
    }
}

/// Parameters for an RFC 9460 SVCB or HTTPS service-binding lookup.
///
/// Construct a query with [`ServiceBindingQuery::https`] or
/// [`ServiceBindingQuery::svcb`] and optionally refine its
/// [`port`](Self::with_port), [`default_port`](Self::with_default_port), or
/// [`timeout`](Self::with_timeout).
///
/// When a resolver uses search-list expansion for unqualified names, Port
/// Prefix Naming labels (`_<port>._<scheme>`) are prepended to each expanded
/// candidate independently; callers requiring exact candidate alignment in
/// search-list environments should pass a canonical FQDN (trailing dot).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServiceBindingQuery {
    /// Service authority hostname (not an IP literal for DNS queries).
    pub host: String,
    /// Service authority port, when specified.
    ///
    /// For [`ServiceBindingScheme::Https`], `None` is treated as the default
    /// HTTPS port `443`.
    pub port: Option<u16>,
    /// Target RR type and Port Prefix Naming scheme.
    pub scheme: ServiceBindingScheme,
    /// Optional relative timeout for the lookup, anchored when driven on a runtime.
    ///
    /// `None` leaves the lookup unbounded; `Some(Duration::ZERO)` expires
    /// immediately on first poll.
    pub timeout: Option<Duration>,
}

impl ServiceBindingQuery {
    /// Create an HTTPS (`TYPE65`, RFC 9460 §9.1) service-binding query for
    /// `host` and authority `port`.
    pub fn https(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port: Some(port),
            scheme: ServiceBindingScheme::Https,
            timeout: None,
        }
    }

    /// Create a generic SVCB (`TYPE64`, RFC 9460 §2.3) service-binding query
    /// for `scheme` and `host` with no port prefix.
    ///
    /// Chain [`with_port`](Self::with_port) and
    /// [`with_default_port`](Self::with_default_port) to enable Port Prefix
    /// Naming (for example `scheme = "dns"`, `default_port = 53` per
    /// RFC 9461 §3).
    pub fn svcb(scheme: impl Into<String>, host: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            port: None,
            scheme: ServiceBindingScheme::Svcb {
                scheme: scheme.into(),
                default_port: None,
            },
            timeout: None,
        }
    }

    /// Set the authority port for this query.
    #[must_use = "returns the modified ServiceBindingQuery without mutating in place"]
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    /// Set the scheme's default port when querying generic
    /// [`ServiceBindingScheme::Svcb`].
    ///
    /// Ignored for [`ServiceBindingScheme::Https`], whose default port is
    /// fixed at `443` per RFC 9460 §9.1.
    #[must_use = "returns the modified ServiceBindingQuery without mutating in place"]
    pub fn with_default_port(mut self, default_port: u16) -> Self {
        if let ServiceBindingScheme::Svcb {
            default_port: slot, ..
        } = &mut self.scheme
        {
            *slot = Some(default_port);
        }
        self
    }

    /// Set a relative timeout for this query.
    #[must_use = "returns the modified ServiceBindingQuery without mutating in place"]
    pub fn with_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }
}

/// One resolved ServiceMode SVCB or HTTPS endpoint (RFC 9460 §§2.4.3, 3, 7, 8).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServiceEndpoint {
    /// Relative `SvcPriority` (`1..=65535`; smaller values are preferred).
    pub priority: u16,
    /// Effective canonical target FQDN (trailing dot, ASCII lowercase).
    ///
    /// Per RFC 9460 §2.5.2, a wire `TargetName` of `"."` has already been
    /// resolved to the record's owner name.
    pub target: String,
    /// Explicit `mandatory` `SvcParamKey` code points (key `0`, RFC 9460 §8)
    /// in strictly ascending wire order.
    pub mandatory: Vec<u16>,
    /// Advertised `alpn` protocol IDs (key `1`, RFC 9460 §7.1).
    ///
    /// Empty when the `alpn` parameter is absent (wire-format `alpn` values
    /// are non-empty per RFC 9460 §7.1.1).
    pub alpn: Vec<Vec<u8>>,
    /// Whether `no-default-alpn` (key `2`, RFC 9460 §7.1) is present.
    pub no_default_alpn: bool,
    /// Alternative endpoint port from `port` (key `3`, RFC 9460 §7.2), if
    /// present.
    pub port: Option<u16>,
    /// IPv4 address hints from `ipv4hint` (key `4`, RFC 9460 §7.3).
    pub ipv4_hints: Vec<Ipv4Addr>,
    /// Raw outer-framed `ECHConfigList` wire bytes from `ech` (key `5`,
    /// RFC 9848 §3), if present.
    pub ech: Option<Vec<u8>>,
    /// IPv6 address hints from `ipv6hint` (key `6`, RFC 9460 §7.3).
    pub ipv6_hints: Vec<Ipv6Addr>,
    /// Validated relative DoH URI Template from `dohpath` (key `7`,
    /// RFC 9461 §5), if present.
    pub dohpath: Option<String>,
    /// Preserved unrecognized or private-use `SvcParam` entries (`8..=65534`)
    /// in strictly ascending numeric key order (RFC 9460 §§2.2, 2.4.3, 4.3).
    pub unknown_params: Vec<(u16, Vec<u8>)>,
}

impl ServiceEndpoint {
    /// `SvcParamKey` `0`: `mandatory` (RFC 9460 §8).
    pub const KEY_MANDATORY: u16 = 0;
    /// `SvcParamKey` `1`: `alpn` (RFC 9460 §7.1).
    pub const KEY_ALPN: u16 = 1;
    /// `SvcParamKey` `2`: `no-default-alpn` (RFC 9460 §7.1).
    pub const KEY_NO_DEFAULT_ALPN: u16 = 2;
    /// `SvcParamKey` `3`: `port` (RFC 9460 §7.2).
    pub const KEY_PORT: u16 = 3;
    /// `SvcParamKey` `4`: `ipv4hint` (RFC 9460 §7.3).
    pub const KEY_IPV4HINT: u16 = 4;
    /// `SvcParamKey` `5`: `ech` (RFC 9848 §3).
    pub const KEY_ECH: u16 = 5;
    /// `SvcParamKey` `6`: `ipv6hint` (RFC 9460 §7.3).
    pub const KEY_IPV6HINT: u16 = 6;
    /// `SvcParamKey` `7`: `dohpath` (RFC 9461 §5).
    pub const KEY_DOHPATH: u16 = 7;

    /// Automatically mandatory keys for the `https` scheme (RFC 9460 §9):
    /// `no-default-alpn` (`2`) and `port` (`3`).
    pub const HTTPS_AUTO_MANDATORY: &'static [u16] = &[Self::KEY_NO_DEFAULT_ALPN, Self::KEY_PORT];

    /// Automatically mandatory keys for the `dns` scheme (RFC 9461 §4.2):
    /// `port` (`3`).
    ///
    /// Per RFC 9461 §4.1, DNS clients consuming `_dns` SVCB records must also
    /// enforce protocol-level compatibility: `alpn` is required (unless another
    /// recognized SvcParam indicates a supported transport), and HTTP ALPNs
    /// (such as `"h2"` or `"h3"`) require `dohpath` to be present.
    pub const DNS_AUTO_MANDATORY: &'static [u16] = &[Self::KEY_PORT];

    /// Construct a minimal ServiceMode endpoint with `priority` and effective
    /// `target` FQDN and no `SvcParams`.
    pub fn new(priority: u16, target: impl Into<String>) -> Self {
        Self {
            priority,
            target: target.into(),
            mandatory: Vec::new(),
            alpn: Vec::new(),
            no_default_alpn: false,
            port: None,
            ipv4_hints: Vec::new(),
            ech: None,
            ipv6_hints: Vec::new(),
            dohpath: None,
            unknown_params: Vec::new(),
        }
    }

    /// Return `true` if this endpoint carries `SvcParamKey` `key`.
    pub fn has_param(&self, key: u16) -> bool {
        match key {
            Self::KEY_MANDATORY => !self.mandatory.is_empty(),
            Self::KEY_ALPN => !self.alpn.is_empty(),
            Self::KEY_NO_DEFAULT_ALPN => self.no_default_alpn,
            Self::KEY_PORT => self.port.is_some(),
            Self::KEY_IPV4HINT => !self.ipv4_hints.is_empty(),
            Self::KEY_ECH => self.ech.is_some(),
            Self::KEY_IPV6HINT => !self.ipv6_hints.is_empty(),
            Self::KEY_DOHPATH => self.dohpath.is_some(),
            other => self.unknown_params.iter().any(|(k, _)| *k == other),
        }
    }

    /// Return `true` if this endpoint is self-consistent (RFC 9460 §§2.4.3,
    /// 7.1.1, 8) and every explicit `mandatory` key and every present
    /// protocol-mapping `automatically_mandatory` key is contained in
    /// `supported_keys` (RFC 9460 §8).
    ///
    /// Protocol-level value checks (such as ALPN transport intersection,
    /// RFC 9461 §4.1 `alpn`/`dohpath` rules, and blocked-port policies) are
    /// evaluated separately by the protocol client.
    pub fn is_compatible(&self, supported_keys: &[u16], automatically_mandatory: &[u16]) -> bool {
        if self.priority == 0 || (self.no_default_alpn && self.alpn.is_empty()) {
            return false;
        }
        //= references/rfc/rfc9460.txt#section-8
        //# A ServiceMode RR is considered "compatible" by a client if the client
        //# recognizes all the mandatory keys and their values indicate that
        //# successful connection establishment is possible.  Incompatible RRs
        //# are ignored (see step 5 of the procedure defined in Section 3).
        if !self.mandatory.iter().all(|&key| {
            key != Self::KEY_MANDATORY
                && key != 65_535
                && self.has_param(key)
                && supported_keys.contains(&key)
        }) {
            return false;
        }
        automatically_mandatory
            .iter()
            .all(|&key| !self.has_param(key) || supported_keys.contains(&key))
    }

    /// Return the effective destination port for this endpoint, falling back
    /// to `authority_port` when the `port` SvcParam is absent (RFC 9460 §7.2).
    pub const fn effective_port(&self, authority_port: u16) -> u16 {
        match self.port {
            Some(port) => port,
            None => authority_port,
        }
    }

    /// Compute the SVCB ALPN set per RFC 9460 §7.1.1: starts with `self.alpn`
    /// and appends any entries from `default_alpn` not already present unless
    /// `self.no_default_alpn` is `true`.
    pub fn effective_alpn<'a>(&'a self, default_alpn: &[&'a [u8]]) -> Vec<&'a [u8]> {
        let mut out: Vec<&'a [u8]> = self.alpn.iter().map(Vec::as_slice).collect();
        if !self.no_default_alpn {
            for &proto in default_alpn {
                if !out.contains(&proto) {
                    out.push(proto);
                }
            }
        }
        out
    }
}

/// Result of an RFC 9460 SVCB or HTTPS service-binding resolution.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServiceBindingAnswer {
    /// Resolved ServiceMode endpoints ordered by ascending `SvcPriority` with
    /// equal-priority ties randomized (RFC 9460 §§2.4.1, 3).
    ///
    /// Empty when no ServiceMode records exist (`NXDOMAIN` / `NODATA`), when
    /// the host is an IP literal, `.localhost.`, or overridden locally in
    /// `/etc/hosts` or [`StaticResolver`](crate::StaticResolver), when an
    /// AliasMode chain reached a terminal target without ServiceMode records
    /// (see [`Self::alias_target`]), when an AliasMode record carried
    /// `TargetName = "."` (see [`Self::service_unavailable`]), or when the
    /// alias chain length limit was reached (RFC 9460 §3.1).
    pub endpoints: Vec<ServiceEndpoint>,
    /// Final canonical alias target FQDN (trailing dot, ASCII lowercase) when
    /// at least one AliasMode record was followed and resolution concluded
    /// normally without hitting a chain limit, loop, or AliasMode `"."`.
    ///
    /// Per RFC 9460 §3, SVCB-optional clients SHALL append an endpoint
    /// consisting of this target name, the authority endpoint's port number,
    /// and no `SvcParams` after `endpoints` before falling back to non-SVCB
    /// connection establishment.
    pub alias_target: Option<String>,
    /// `true` when resolution encountered an AliasMode record with
    /// `TargetName = "."` (RFC 9460 §2.5.1 advisory service-unavailable
    /// signal).
    pub service_unavailable: bool,
    /// Earliest remaining lifetime across all DNS records in the resolved
    /// chain, if known. A zero TTL expires on receipt.
    pub ttl: Option<Duration>,
    /// `true` when at least one DNS response contributed to this answer,
    /// DNSSEC `AD` trust was explicitly enabled (`trust_ad`), and every
    /// contributing Answer/Authority hop carried the DNSSEC Authenticated Data
    /// (`AD`) bit (RFC 4035 §§3.2.3, 4.9.3; RFC 9460 §4.3).
    ///
    /// Always `false` when `trust_ad` is disabled, when any SVCB/Alias hop
    /// relied on unvalidated Additional-section records, or when a response was
    /// served stale or lacked an authoritative enclosing SOA. Note that per
    /// RFC 4035 §3.2.3, `AD` covers Answer and Authority sections only and does
    /// not attest to unvalidated Additional-section address glue in
    /// [`Self::additional_addresses`].
    pub authenticated_data: bool,
    /// Address records (`AAAA` / `A`) observed in DNS Additional sections or
    /// local DNS cache for the resolved endpoint targets and `alias_target`,
    /// keyed by canonical lowercase FQDN with trailing dot (RFC 9460 §§4.2, 5).
    ///
    /// Scoped to the targets referenced by this answer and isolated by
    /// initiating query origin so unauthenticated Additional records from
    /// unrelated domains are never mixed in or promoted into ordinary
    /// `Resolve::resolve` / `Resolve::resolve_endpoints` answers
    /// (RFC 2181 §5.4.1). Additional-section glue is advisory and not covered
    /// by [`Self::authenticated_data`].
    pub additional_addresses: BTreeMap<String, Vec<IpAddr>>,
}

impl ServiceBindingAnswer {
    /// Construct an empty service-binding answer with no endpoints, no alias
    /// target, and no expiry.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Return `true` when this answer carries no ServiceMode endpoints, no
    /// AliasMode fallback target, and no `service_unavailable` advisory signal.
    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty() && self.alias_target.is_none() && !self.service_unavailable
    }

    /// Look up Additional-section or cached addresses for `target`
    /// (case-insensitive, with or without a trailing dot).
    pub fn additional_addresses_for(&self, target: &str) -> &[IpAddr] {
        lookup_additional_addresses(&self.additional_addresses, target)
    }
}

/// Case-insensitive lookup for Additional-section or cached addresses in an
/// `additional_addresses` map, normalizing missing trailing dots while
/// preserving escaped trailing dots (`\.`).
///
/// Shared between public [`ServiceBindingAnswer::additional_addresses_for`] and
/// internal `dns::machine::lookup::LookupServiceBindingAnswer` test/fuzz
/// assertions.
pub(crate) fn lookup_additional_addresses<'a>(
    additional_addresses: &'a BTreeMap<String, Vec<IpAddr>>,
    target: &str,
) -> &'a [IpAddr] {
    if let Some(addrs) = additional_addresses.get(target) {
        return addrs.as_slice();
    }
    let mut normalized = target.to_ascii_lowercase();
    if !has_unescaped_trailing_dot(&normalized) {
        normalized.push('.');
    }
    additional_addresses
        .get(&normalized)
        .map_or(&[], Vec::as_slice)
}

fn has_unescaped_trailing_dot(s: &str) -> bool {
    let Some(prefix) = s.strip_suffix('.') else {
        return false;
    };
    let trailing_backslashes = prefix.bytes().rev().take_while(|&b| b == b'\\').count();
    trailing_backslashes % 2 == 0
}
