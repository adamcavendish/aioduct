//! Pure Sans-IO RFC 9460 HTTPS service-binding planning for `HttpEngine`.
//!
//! Translates resolved [`ServiceBindingAnswer`] values into bounded,
//! deduplicated connection candidates, enforces RFC 9460 compatibility and
//! ALPN transport intersection rules, refines cached `Alt-Svc` endpoints
//! (RFC 9460 §9.3), and orders Additional-section glue and randomized IP hints
//! (RFC 9460 §7.3) without performing any network I/O or depending on a
//! specific async runtime.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[cfg(any(all(feature = "http3", feature = "rustls"), test, feature = "__fuzz"))]
use http::{HeaderMap, Method, Uri, header::UPGRADE};

use crate::address_family::AddressFamily;
use crate::error::AioductError;
use crate::http_field::is_ip_literal;
use crate::pool::{PoolKey, ProtocolHint, canonical_host};
use crate::tls::TlsError;
use crate::{ServiceBindingAnswer, ServiceEndpoint};

/// `SvcParamKey` code points supported by `HttpEngine` for RFC 9460 `HTTPS`
/// service bindings.
///
/// `KEY_ECH` (`5`) is intentionally omitted until Encrypted ClientHello is
/// supported: endpoints carrying an optional `ech` parameter remain usable
/// (ignoring `ech`), while endpoints listing `mandatory=ech` are skipped as
/// incompatible per RFC 9460 §8.
pub(crate) const CLIENT_HTTPS_SUPPORTED_KEYS: &[u16] = &[
    ServiceEndpoint::KEY_ALPN,
    ServiceEndpoint::KEY_NO_DEFAULT_ALPN,
    ServiceEndpoint::KEY_PORT,
    ServiceEndpoint::KEY_IPV4HINT,
    ServiceEndpoint::KEY_IPV6HINT,
];

/// Default ALPN protocol set for the `https` scheme (RFC 9460 §9).
pub(crate) const HTTPS_DEFAULT_ALPN: &[&[u8]] = &[b"http/1.1"];

/// Hard upper bound on planned service-binding candidates per request to
/// prevent unbounded dial cascades from pathological resolver outputs.
pub(crate) const MAX_SERVICE_BINDING_CANDIDATES: usize = 16;

/// Inputs deciding whether a request is eligible to query `HTTPS` service
/// bindings (RFC 9460 §§3.2, 9, 9.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ServiceBindingEligibilityInput<'a> {
    pub(crate) enabled: bool,
    pub(crate) is_https: bool,
    pub(crate) is_proxied: bool,
    pub(crate) has_unix_socket: bool,
    pub(crate) balanced: bool,
    pub(crate) has_force_addr: bool,
    pub(crate) sni_enabled: bool,
    pub(crate) has_resolver: bool,
    pub(crate) host: &'a str,
}

/// Return `true` when this request is eligible to consult `HTTPS` service
/// binding records for its destination authority.
pub(crate) fn should_query_https_service_binding(
    input: ServiceBindingEligibilityInput<'_>,
) -> bool {
    if !input.enabled || !input.is_https || !input.has_resolver {
        return false;
    }
    //= references/rfc/rfc9460.txt#section-3.2
    //# If this is not possible, SVCB-optional clients MUST
    //# disable SVCB resolution entirely, and SVCB-reliant clients MUST treat
    //# the configuration as invalid.
    if input.is_proxied || input.has_unix_socket || input.balanced || input.has_force_addr {
        return false;
    }
    //= references/rfc/rfc9460.txt#section-9.4
    //# Clients MUST NOT use an HTTPS RR response unless the client supports
    //# the TLS Server Name Indication (SNI) extension and indicates the
    //# origin name in the TLS ClientHello (which might be encrypted via a
    //# future specification such as [ECH]).
    if !input.sni_enabled {
        return false;
    }
    !is_ip_literal(input.host)
}

/// Disposition for an error returned by `Resolve::resolve_service_binding`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ServiceBindingLookupDisposition {
    /// Treat the lookup as unavailable and fall back to ordinary non-SVCB
    /// connection establishment (SVCB-optional semantics, RFC 9460 §3.1).
    Fallback,
    /// Abort the request immediately with the returned error.
    Propagate,
}

/// Return `true` when `error` carries a structured DNS failure that must
/// fail closed rather than silently fall back.
fn is_fatal_dns_error(error: &AioductError, cryptographically_protected: bool) -> bool {
    #[cfg(any(
        all(feature = "dns", not(target_arch = "wasm32")),
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    if let Some(dns) = error.dns() {
        //= references/rfc/rfc9460.txt#section-3.1
        //# If DNS responses are cryptographically protected (e.g., using DNSSEC
        //# or TLS [DoT] [DoH]) and SVCB resolution fails due to an
        //# authentication error, SERVFAIL response, transport error, or timeout,
        //# the client SHOULD abandon its attempt to reach the service, even if
        //# the client is SVCB-optional.
        return dns.is_fatal_service_binding_error(cryptographically_protected);
    }
    #[cfg(not(any(
        all(feature = "dns", not(target_arch = "wasm32")),
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    )))]
    let _ = (error, cryptographically_protected);
    false
}

/// Classify an error from an `HTTPS` service-binding lookup.
///
/// Local timeouts, configuration errors, CSPRNG failures, and errors on
/// cryptographically protected DNS routes (DoT, DoH, DoQ, DNSSEC `trust_ad`,
/// RFC 9460 §3.1) fail closed. `Unsupported` and transient plaintext DNS
/// lookup errors fall back to ordinary `A`/`AAAA` resolution under
/// SVCB-optional semantics.
pub(crate) fn classify_service_binding_lookup_error(
    error: &AioductError,
    cryptographically_protected: bool,
) -> ServiceBindingLookupDisposition {
    let error = error.unwrap_context();
    match error {
        AioductError::Unsupported(_) => ServiceBindingLookupDisposition::Fallback,
        // Outer request and connect deadlines are checked before this helper;
        // any remaining `Timeout` or `ConnectTimeout` (rewritten from an inner
        // plan `Timeout` by `ConnectionDeadline::run`) is an inner resolver/plan
        // timeout governed by RFC 9460 §3.1 (fail closed on protected DNS,
        // fallback on plaintext).
        AioductError::Timeout | AioductError::ConnectTimeout => {
            if cryptographically_protected {
                ServiceBindingLookupDisposition::Propagate
            } else {
                ServiceBindingLookupDisposition::Fallback
            }
        }
        AioductError::ReadTimeout
        | AioductError::InvalidConfig { .. }
        | AioductError::InvalidUrl(_)
        | AioductError::Entropy { .. } => ServiceBindingLookupDisposition::Propagate,
        other if is_fatal_dns_error(other, cryptographically_protected) => {
            ServiceBindingLookupDisposition::Propagate
        }
        _ => ServiceBindingLookupDisposition::Fallback,
    }
}

/// Outer deadline status observed immediately after a Tier 2 authoritative
/// `A`/`AAAA` lookup fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tier2DeadlineState {
    /// Neither outer request `timeout` nor outer `connect_timeout` has elapsed.
    None,
    /// Outer `connect_timeout` elapsed, while outer request `timeout` has not.
    ConnectExpired,
    /// Outer request `timeout` (or read deadline) elapsed.
    RequestExpired,
}

/// Disposition for a failed Tier 2 authoritative `A`/`AAAA` lookup inside
/// three-tier service-binding establishment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tier2ResolveDisposition {
    /// Abort the entire request immediately (outer request deadline,
    /// cryptographically protected DNS error/timeout per RFC 9460 §3.1, or
    /// local policy/config/entropy failure).
    Propagate,
    /// Stop trying this candidate without falling back to Tier 3 IP hints,
    /// returning `ConnectTimeout` so the candidate loop can perform
    /// opportunistic QUIC -> TCP connect-budget fallback.
    FailCandidateConnectTimeout,
    /// Record the error and continue to Tier 3 IP hints (if eligible) or the
    /// next candidate.
    FallbackToHintsOrNext,
}

/// Classify a failed Tier 2 authoritative `A`/`AAAA` lookup for an RFC 9460
/// `TargetName`, distinguishing outer request deadlines, outer connect
/// deadlines, inner resolver timeouts, and cryptographically protected DNS
/// errors (RFC 9460 §3.1).
pub(crate) fn classify_tier2_resolve_error(
    error: &AioductError,
    cryptographically_protected: bool,
    deadline_state: Tier2DeadlineState,
) -> Tier2ResolveDisposition {
    if deadline_state == Tier2DeadlineState::RequestExpired {
        return Tier2ResolveDisposition::Propagate;
    }
    let inner = error.unwrap_context();
    if inner.is_timeout() {
        if cryptographically_protected {
            return Tier2ResolveDisposition::Propagate;
        }
        return match deadline_state {
            Tier2DeadlineState::RequestExpired => Tier2ResolveDisposition::Propagate,
            Tier2DeadlineState::ConnectExpired => {
                Tier2ResolveDisposition::FailCandidateConnectTimeout
            }
            // Inner plaintext resolver timeout while outer deadlines remain:
            // fall back under SVCB-optional semantics instead of aborting.
            Tier2DeadlineState::None => Tier2ResolveDisposition::FallbackToHintsOrNext,
        };
    }
    if should_propagate_candidate_error_with_protection(error, cryptographically_protected) {
        return Tier2ResolveDisposition::Propagate;
    }
    if deadline_state == Tier2DeadlineState::ConnectExpired {
        return Tier2ResolveDisposition::FailCandidateConnectTimeout;
    }
    Tier2ResolveDisposition::FallbackToHintsOrNext
}

/// Return `true` when `error` carries a structured DNS `NXDOMAIN` response.
pub(crate) fn is_dns_nxdomain(error: &AioductError) -> bool {
    let inner = error.unwrap_context();
    #[cfg(any(
        all(feature = "dns", not(target_arch = "wasm32")),
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    if let Some(dns_err) = inner.dns() {
        return matches!(
            dns_err.leaf_failure(),
            crate::dns::DnsError::ServerRcode { rcode }
                if *rcode == crate::dns::wire::Rcode::NxDomain.raw_u16()
        );
    }
    #[cfg(not(any(
        all(feature = "dns", not(target_arch = "wasm32")),
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    )))]
    let _ = inner;
    false
}

/// Return `true` when a raw resolver `error` represents structured DNS name or
/// address absence (`NXDOMAIN` or `io::ErrorKind::AddrNotAvailable`) rather
/// than a transport, permission, or protocol failure.
pub(crate) fn is_dns_not_found_error(error: &AioductError) -> bool {
    let inner = error.unwrap_context();
    match inner {
        AioductError::Io(io_err) => io_err.kind() == ErrorKind::AddrNotAvailable,
        _ => is_dns_nxdomain(inner),
    }
}

/// Return `true` when an error encountered while attempting a service-binding
/// candidate must abort the request rather than fail over to a lower-priority
/// candidate, IP hints, or non-SVCB fallback.
pub(crate) fn should_propagate_candidate_error(error: &AioductError) -> bool {
    should_propagate_candidate_error_with_protection(error, false)
}

/// Variant of [`should_propagate_candidate_error`] aware of whether a Tier 2
/// authoritative DNS lookup ran over a cryptographically protected route
/// (RFC 9460 §3.1).
pub(crate) fn should_propagate_candidate_error_with_protection(
    error: &AioductError,
    cryptographically_protected: bool,
) -> bool {
    let error = error.unwrap_context();
    match error {
        AioductError::Timeout
        | AioductError::ReadTimeout
        | AioductError::PoolLimit { .. }
        | AioductError::PoolWaitTimeout
        | AioductError::InvalidConfig { .. }
        | AioductError::Entropy { .. }
        | AioductError::Tls(TlsError::ConnectorNotConfigured | TlsError::InvalidConfig { .. }) => {
            true
        }
        AioductError::ConnectTimeout if cryptographically_protected => true,
        other => is_fatal_dns_error(other, cryptographically_protected),
    }
}

/// Canonical `(host, port)` pair used to deduplicate failed QUIC endpoints
/// across `Alt-Svc` and origin `HTTPS` service-binding stages.
#[cfg(any(all(feature = "http3", feature = "rustls"), test, feature = "__fuzz"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct CanonicalEndpoint {
    pub(crate) host: String,
    pub(crate) port: u16,
}

#[cfg(any(all(feature = "http3", feature = "rustls"), test, feature = "__fuzz"))]
impl CanonicalEndpoint {
    pub(crate) fn new(host: &str, port: u16) -> Self {
        Self {
            host: canonical_host(host),
            port,
        }
    }

    pub(crate) fn matches_candidate(&self, candidate: &ServiceBindingCandidate) -> bool {
        self.port == candidate.port && self.host == candidate.canonical_host
    }
}

/// Return `true` when an automatic `https://` request head can be sent over
/// HTTP/3 without being unconditionally rejected by HTTP/3 request validation.
///
/// Requests carrying `Method::CONNECT`, an `Upgrade` header, or `OPTIONS *`
/// cannot be expressed by aioduct's opportunistic HTTP/3 path and therefore stay
/// on TLS-over-TCP under [`crate::Http3Mode::AltSvc`] and
/// [`crate::Http3Mode::Prefer`].
#[cfg(any(all(feature = "http3", feature = "rustls"), test, feature = "__fuzz"))]
pub(crate) fn request_allows_opportunistic_h3(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
) -> bool {
    if method == Method::CONNECT || headers.contains_key(UPGRADE) {
        return false;
    }
    if method == Method::OPTIONS && uri.path_and_query().is_some_and(|pq| pq.as_str() == "*") {
        return false;
    }
    true
}

/// Client-supported ALPN capabilities for a single `https://` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ClientAlpnSupport {
    pub(crate) h3: bool,
    pub(crate) h2: bool,
    pub(crate) http11: bool,
}

impl ClientAlpnSupport {
    /// Return `true` when at least one TLS-over-TCP ALPN protocol is permitted.
    #[inline]
    pub(crate) const fn allows_tls_tcp(self) -> bool {
        self.h2 || self.http11
    }
}

/// Client-side HTTP/3 availability for a single `https://` request when
/// planning RFC 9460 `HTTPS` service-binding ALPN intersections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ServiceBindingHttp3Mode {
    /// HTTP/3 is unavailable or disallowed for this request (for example
    /// no H3 endpoint, or `Upgrade`/`CONNECT`/`OPTIONS *` under opportunistic modes).
    Disabled,
    /// HTTP/3 is available alongside TLS-over-TCP fallback (`Http3Mode::AltSvc`
    /// or `Http3Mode::Prefer`).
    #[cfg(any(feature = "http3", test, feature = "__fuzz"))]
    Opportunistic,
    /// HTTP/3 is required (`Http3Mode::Strict`): automatic requests stay on
    /// QUIC and never silently downgrade to TLS-over-TCP via `HTTPS` RRs.
    #[cfg(any(feature = "http3", test, feature = "__fuzz"))]
    Strict,
}

/// Derive the client's allowed ALPN protocols for an `https://` request from
/// its effective protocol hint, HTTP/3 mode, and configured TLS ClientHello
/// ALPN list.
pub(crate) fn client_alpn_support(
    effective_protocol: ProtocolHint,
    h3_mode: ServiceBindingHttp3Mode,
    tls_alpn_protocols: &[Vec<u8>],
) -> ClientAlpnSupport {
    let h3_available = h3_mode != ServiceBindingHttp3Mode::Disabled;
    match effective_protocol {
        ProtocolHint::Http3 => ClientAlpnSupport {
            h3: h3_available,
            h2: false,
            http11: false,
        },
        ProtocolHint::Http2 | ProtocolHint::H2c => ClientAlpnSupport {
            h3: false,
            h2: true,
            http11: false,
        },
        ProtocolHint::Http1 | ProtocolHint::AutoHttp1 => ClientAlpnSupport {
            h3: false,
            h2: false,
            http11: true,
        },
        ProtocolHint::Auto | ProtocolHint::AdaptiveH2c => {
            #[cfg(any(feature = "http3", test, feature = "__fuzz"))]
            let strict_h3 = h3_mode == ServiceBindingHttp3Mode::Strict;
            #[cfg(not(any(feature = "http3", test, feature = "__fuzz")))]
            let strict_h3 = false;
            if strict_h3 {
                // `Http3Mode::Strict` pins automatic HTTPS requests to QUIC and
                // must not silently downgrade to TLS-over-TCP via HTTPS RRs.
                ClientAlpnSupport {
                    h3: true,
                    h2: false,
                    http11: false,
                }
            } else {
                let (h2, http11) = if tls_alpn_protocols.is_empty() {
                    // Empty ALPN list omits the TLS extension and negotiates
                    // implicit HTTP/1.1.
                    (false, true)
                } else {
                    (
                        tls_alpn_protocols.iter().any(|p| p == b"h2"),
                        tls_alpn_protocols.iter().any(|p| p == b"http/1.1"),
                    )
                };
                ClientAlpnSupport {
                    h3: h3_available,
                    h2,
                    http11,
                }
            }
        }
    }
}

/// Underlying transport implied by the RFC 9460 §7.1.2 ALPN intersection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum ServiceBindingTransport {
    /// QUIC over UDP (`h3`).
    Quic,
    /// TLS over TCP (`h2` and/or `http/1.1`).
    TlsOverTcp,
}

/// One concrete, validated transport target planned from an `HTTPS` service
/// binding answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ServiceBindingCandidate {
    /// Transport protocol to attempt for this candidate.
    pub(crate) transport: ServiceBindingTransport,
    /// Target hostname passed to DNS `A`/`AAAA` lookups and Additional-section
    /// lookups. Preserves the trailing root dot on DNS FQDNs so search-list
    /// expansion cannot rewrite absolute `TargetName`s.
    pub(crate) dns_target: String,
    /// Canonical lowercase host without a trailing root dot (for pool keys and
    /// candidate deduplication).
    pub(crate) canonical_host: String,
    /// Effective destination TCP/UDP port (always non-zero).
    pub(crate) port: u16,
    /// IPv4 hints from `ipv4hint` (RFC 9460 §7.3).
    pub(crate) ipv4_hints: Vec<Ipv4Addr>,
    /// IPv6 hints from `ipv6hint` (RFC 9460 §7.3).
    pub(crate) ipv6_hints: Vec<Ipv6Addr>,
    /// `true` when this candidate refines an `Alt-Svc` advertisement
    /// (RFC 9460 §9.3); `false` for direct origin `HTTPS` service bindings.
    pub(crate) is_alt_svc: bool,
}

impl ServiceBindingCandidate {
    /// Build the [`PoolKey`] for this candidate from the request's base
    /// origin key (preserving `origin`, `protocol`, `proxy_route`, and
    /// `forced_addr`).
    pub(crate) fn pool_key(&self, base: &PoolKey) -> PoolKey {
        let mut key = base.clone();
        match self.transport {
            ServiceBindingTransport::Quic => {
                key.tcp_target = None;
                key.h3_endpoint = Some((self.canonical_host.clone(), self.port));
            }
            ServiceBindingTransport::TlsOverTcp => {
                key.select_tcp_target(&self.canonical_host, self.port);
            }
        }
        key
    }

    /// Return `true` when this candidate carries at least one `ipv4hint` or
    /// `ipv6hint` permitted by `address_family` (matching `AddressFamily::apply`
    /// and [`select_hint_addrs`] on canonical IPv4-mapped IPv6 classification).
    pub(crate) fn has_applicable_hints(&self, address_family: AddressFamily) -> bool {
        let allow_v4 = address_family != AddressFamily::Ipv6Only;
        let allow_v6 = address_family != AddressFamily::Ipv4Only;
        let has_v4 = allow_v4
            && (!self.ipv4_hints.is_empty()
                || self
                    .ipv6_hints
                    .iter()
                    .any(|ip| IpAddr::V6(*ip).to_canonical().is_ipv4()));
        let has_v6 = allow_v6
            && self
                .ipv6_hints
                .iter()
                .any(|ip| IpAddr::V6(*ip).to_canonical().is_ipv6());
        has_v4 || has_v6
    }

    /// Return `true` when this candidate targets the same canonical host and
    /// port as `(host, port)`.
    #[cfg(any(all(feature = "http3", feature = "rustls"), test, feature = "__fuzz"))]
    pub(crate) fn matches_authority(&self, host: &str, port: u16) -> bool {
        self.port == port && self.canonical_host == canonical_host(host)
    }
}

/// Stable-sort `ServiceEndpoint` references by ascending `SvcPriority`,
/// preserving the resolver's equal-priority randomization while guaranteeing
/// RFC 9460 §3 step 4 ordering even for custom `Resolve` implementations.
fn ordered_endpoints(endpoints: &[ServiceEndpoint]) -> Vec<&ServiceEndpoint> {
    let mut ordered: Vec<&ServiceEndpoint> = endpoints.iter().collect();
    //= references/rfc/rfc9460.txt#section-3
    //# 4.  If one or more "compatible" (Section 8) ServiceMode records are
    //#     returned, these represent the alternative endpoints.  Sort the
    //#     records by ascending SvcPriority.
    ordered.sort_by_key(|ep| ep.priority);
    ordered
}

/// Plan ordered, deduplicated transport candidates from an origin `HTTPS`
/// [`ServiceBindingAnswer`] (RFC 9460 §§2.4.3, 3, 7.1.2, 7.2, 8, 9).
///
/// The returned list is ordered by ascending `SvcPriority` (preserving the
/// resolver's equal-priority randomization), preferring `Quic` ahead of
/// `TlsOverTcp` within an endpoint when both transports are permitted
/// (RFC 9460 §§7.1.2, 10.4.3). Any AliasMode fallback target is appended after
/// compatible ServiceMode candidates with `origin_port` and no `SvcParams`
/// (RFC 9460 §3).
pub(crate) fn plan_https_candidates(
    answer: &ServiceBindingAnswer,
    origin_port: u16,
    alpn_support: ClientAlpnSupport,
    alias_prefers_quic: bool,
) -> Vec<ServiceBindingCandidate> {
    let mut candidates = Vec::new();
    let mut seen: HashSet<(ServiceBindingTransport, String, u16)> = HashSet::new();

    // Reserve slot(s) for the RFC 9460 §3 `SHALL`-appended `alias_target`
    // endpoint when an alias chain was followed so ServiceMode records cannot
    // crowd out the required alias fallback. Under `Prefer`, emit QUIC first
    // followed by TLS-over-TCP fallback for the alias target.
    let valid_alias = answer
        .alias_target
        .as_deref()
        .filter(|_| origin_port != 0)
        .and_then(normalize_target_host)
        .and_then(|(dns_target, canonical)| {
            let mut transports = Vec::with_capacity(2);
            if alias_prefers_quic && alpn_support.h3 {
                transports.push(ServiceBindingTransport::Quic);
            }
            if alpn_support.allows_tls_tcp() {
                transports.push(ServiceBindingTransport::TlsOverTcp);
            }
            (!transports.is_empty()).then_some((transports, dns_target, canonical))
        });
    let alias_slots = valid_alias.as_ref().map_or(0, |(t, _, _)| t.len());
    let service_mode_cap = MAX_SERVICE_BINDING_CANDIDATES.saturating_sub(alias_slots);

    for ep in ordered_endpoints(&answer.endpoints) {
        if candidates.len() >= service_mode_cap {
            break;
        }
        //= references/rfc/rfc9460.txt#section-9
        //# The default set of ALPN IDs is the single value
        //# "http/1.1".  The "automatically mandatory" keys (Section 8) are
        //# "port" and "no-default-alpn".
        if !ep.is_compatible(
            CLIENT_HTTPS_SUPPORTED_KEYS,
            ServiceEndpoint::HTTPS_AUTO_MANDATORY,
        ) {
            continue;
        }

        //= references/rfc/rfc9460.txt#section-7.2
        //# The "port" SvcParamKey defines the TCP or UDP port that should be
        //# used to reach this alternative endpoint.  If this key is not present,
        //# clients SHALL use the authority endpoint's port number.
        let port = ep.effective_port(origin_port);
        if port == 0 {
            continue;
        }
        let Some((dns_target, canonical)) = normalize_target_host(&ep.target) else {
            continue;
        };

        //= references/rfc/rfc9460.txt#section-7.1.2
        //# 1.  Let SVCB-ALPN-Intersection be the set of protocols in the SVCB
        //#     ALPN set that the client supports.
        //#
        //# 2.  Let Intersection-Transports be the set of transports (e.g., TLS,
        //#     DTLS, QUIC) implied by the protocols in SVCB-ALPN-Intersection.
        //#
        //# 3.  For each transport in Intersection-Transports, construct a
        //#     ProtocolNameList containing the Identification Sequences of all
        //#     the client's supported ALPN protocols for that transport, without
        //#     regard to the SVCB ALPN set.
        let svcb_alpn = ep.effective_alpn(HTTPS_DEFAULT_ALPN);
        let mut allows_quic = false;
        let mut allows_tls_tcp = false;
        for proto in svcb_alpn {
            if proto == b"h3" && alpn_support.h3 {
                allows_quic = true;
            } else if (proto == b"h2" && alpn_support.h2)
                || (proto == b"http/1.1" && alpn_support.http11)
            {
                allows_tls_tcp = true;
            }
        }

        if allows_quic
            && candidates.len() < service_mode_cap
            && seen.insert((ServiceBindingTransport::Quic, canonical.clone(), port))
        {
            candidates.push(ServiceBindingCandidate {
                transport: ServiceBindingTransport::Quic,
                dns_target: dns_target.clone(),
                canonical_host: canonical.clone(),
                port,
                ipv4_hints: ep.ipv4_hints.clone(),
                ipv6_hints: ep.ipv6_hints.clone(),
                is_alt_svc: false,
            });
        }

        if allows_tls_tcp
            && candidates.len() < service_mode_cap
            && seen.insert((ServiceBindingTransport::TlsOverTcp, canonical.clone(), port))
        {
            candidates.push(ServiceBindingCandidate {
                transport: ServiceBindingTransport::TlsOverTcp,
                dns_target,
                canonical_host: canonical,
                port,
                ipv4_hints: ep.ipv4_hints.clone(),
                ipv6_hints: ep.ipv6_hints.clone(),
                is_alt_svc: false,
            });
        }
    }

    //= references/rfc/rfc9460.txt#section-3
    //# Once SVCB resolution has concluded, whether successful or not, if at
    //# least one AliasMode record was processed, SVCB-optional clients SHALL
    //# append to the list of endpoints an endpoint consisting of the final
    //# value of $QNAME, the authority endpoint's port number, and no
    //# SvcParams.
    if let Some((transports, dns_target, canonical)) = valid_alias {
        for transport in transports {
            if candidates.len() < MAX_SERVICE_BINDING_CANDIDATES
                && seen.insert((transport, canonical.clone(), origin_port))
            {
                candidates.push(ServiceBindingCandidate {
                    transport,
                    dns_target: dns_target.clone(),
                    canonical_host: canonical.clone(),
                    port: origin_port,
                    ipv4_hints: Vec::new(),
                    ipv6_hints: Vec::new(),
                    is_alt_svc: false,
                });
            }
        }
    }

    candidates
}

/// Outcome of consulting `HTTPS` records for a cached HTTP/3 `Alt-Svc`
/// alt-authority (RFC 9460 §9.3).
#[cfg(any(all(feature = "http3", feature = "rustls"), test, feature = "__fuzz"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AltSvcHttpsDecision {
    /// Refined QUIC candidates consistent with both the `Alt-Svc` `h3`
    /// advertisement and the alt-authority's `HTTPS` records.
    Candidates(Vec<ServiceBindingCandidate>),
    /// The alt-authority published compatible ServiceMode `HTTPS` records,
    /// none of which support `h3`. Do not use this `Alt-Svc`; fall back to
    /// non-Alt-Svc connection behavior.
    Inconsistent,
    /// No applicable `HTTPS` records exist for the alt-authority (empty,
    /// `service_unavailable`, or only incompatible ServiceMode records);
    /// proceed with the unmodified `Alt-Svc` endpoint.
    UseUnmodifiedAltSvc,
}

/// Reconcile a cached HTTP/3 `Alt-Svc` alt-authority `(alt_host, alt_port)`
/// with its resolved `HTTPS` [`ServiceBindingAnswer`] per RFC 9460 §9.3.
#[cfg(any(all(feature = "http3", feature = "rustls"), test, feature = "__fuzz"))]
pub(crate) fn plan_alt_svc_h3_candidates(
    alt_host: &str,
    alt_port: u16,
    answer: &ServiceBindingAnswer,
) -> AltSvcHttpsDecision {
    //= references/rfc/rfc9460.txt#section-9.3
    //# Clients that implement support for both Alt-Svc and HTTPS records and
    //# are making a connection based on a cached Alt-Svc response SHOULD
    //# retrieve any HTTPS records for the Alt-Svc alt-authority and ensure
    //# that their connection attempts are consistent with both the Alt-Svc
    //# parameters and any received HTTPS SvcParams.  If present, the HTTPS
    //# record's TargetName and port are used for connection establishment
    //# (per Section 3).
    let mut candidates = Vec::new();
    let mut seen: HashSet<(String, u16)> = HashSet::new();
    let mut any_compatible_service_mode = false;

    for ep in ordered_endpoints(&answer.endpoints) {
        if !ep.is_compatible(
            CLIENT_HTTPS_SUPPORTED_KEYS,
            ServiceEndpoint::HTTPS_AUTO_MANDATORY,
        ) {
            continue;
        }
        let port = ep.effective_port(alt_port);
        if port == 0 {
            continue;
        }
        let Some((dns_target, canonical)) = normalize_target_host(&ep.target) else {
            continue;
        };
        any_compatible_service_mode = true;

        if candidates.len() >= MAX_SERVICE_BINDING_CANDIDATES {
            continue;
        }
        let supports_h3 = ep
            .effective_alpn(HTTPS_DEFAULT_ALPN)
            .into_iter()
            .any(|proto| proto == b"h3");
        if supports_h3 && seen.insert((canonical.clone(), port)) {
            candidates.push(ServiceBindingCandidate {
                transport: ServiceBindingTransport::Quic,
                dns_target,
                canonical_host: canonical,
                port,
                ipv4_hints: ep.ipv4_hints.clone(),
                ipv6_hints: ep.ipv6_hints.clone(),
                is_alt_svc: true,
            });
        }
    }

    // Only follow a pure AliasMode target (carrying no SvcParams) when the
    // terminal target published no compatible ServiceMode records. When
    // compatible ServiceMode records exist, their SvcParams govern ALPN
    // consistency with `Alt-Svc: h3` per RFC 9460 §9.3.
    if !any_compatible_service_mode
        && let Some(alias) = answer.alias_target.as_deref()
        && alt_port != 0
        && candidates.len() < MAX_SERVICE_BINDING_CANDIDATES
        && let Some((dns_target, canonical)) = normalize_target_host(alias)
        && seen.insert((canonical.clone(), alt_port))
    {
        candidates.push(ServiceBindingCandidate {
            transport: ServiceBindingTransport::Quic,
            dns_target,
            canonical_host: canonical,
            port: alt_port,
            ipv4_hints: Vec::new(),
            ipv6_hints: Vec::new(),
            is_alt_svc: true,
        });
    }

    if !candidates.is_empty() {
        // When only an AliasMode record was followed (no compatible
        // ServiceMode records), append the unmodified Alt-Svc endpoint as
        // SVCB-optional fallback before dropping Alt-Svc completely.
        if !any_compatible_service_mode
            && alt_port != 0
            && candidates.len() < MAX_SERVICE_BINDING_CANDIDATES
            && let Some((dns_target, canonical)) = normalize_target_host(alt_host)
            && seen.insert((canonical.clone(), alt_port))
        {
            candidates.push(ServiceBindingCandidate {
                transport: ServiceBindingTransport::Quic,
                dns_target,
                canonical_host: canonical,
                port: alt_port,
                ipv4_hints: Vec::new(),
                ipv6_hints: Vec::new(),
                is_alt_svc: true,
            });
        }
        AltSvcHttpsDecision::Candidates(candidates)
    } else if any_compatible_service_mode {
        AltSvcHttpsDecision::Inconsistent
    } else {
        AltSvcHttpsDecision::UseUnmodifiedAltSvc
    }
}

/// Extract Additional-section (1-RTT glue) addresses for `candidate` from
/// `answer`, applying address-family filtering and QUIC canonicalization.
pub(crate) fn select_additional_addrs(
    answer: &ServiceBindingAnswer,
    candidate: &ServiceBindingCandidate,
    address_family: AddressFamily,
) -> Vec<SocketAddr> {
    let raw = answer.additional_addresses_for(&candidate.dns_target);
    if raw.is_empty() {
        return Vec::new();
    }
    let for_quic = candidate.transport == ServiceBindingTransport::Quic;
    let addrs = raw
        .iter()
        .map(|&ip| {
            let ip = if for_quic { ip.to_canonical() } else { ip };
            SocketAddr::new(ip, candidate.port)
        })
        .collect();
    dedup_preserve_order(address_family.apply(addrs))
}

/// Build the fallback address list from `candidate`'s `ipv6hint` and
/// `ipv4hint` parameters, randomly shuffled within each active address family
/// per RFC 9460 §7.3 and filtered/ordered by `address_family`.
///
/// Callers MUST invoke this only when neither Additional-section records nor
/// ordinary `A`/`AAAA` lookups yielded usable addresses for `candidate`
/// (RFC 9460 §7.3).
pub(crate) fn select_hint_addrs(
    candidate: &ServiceBindingCandidate,
    address_family: AddressFamily,
    fill_random: fn(&mut [u8]) -> Result<(), AioductError>,
) -> Result<Vec<SocketAddr>, AioductError> {
    let for_quic = candidate.transport == ServiceBindingTransport::Quic;
    let include_v6 = address_family != AddressFamily::Ipv4Only;
    let include_v4 = address_family != AddressFamily::Ipv6Only;

    let mut v6: Vec<SocketAddr> = Vec::new();
    let mut v4: Vec<SocketAddr> = Vec::new();
    for &ip in &candidate.ipv6_hints {
        let raw = IpAddr::V6(ip);
        let canonical = raw.to_canonical();
        if canonical.is_ipv6() {
            if include_v6 {
                let addr = SocketAddr::new(raw, candidate.port);
                if !v6.contains(&addr) {
                    v6.push(addr);
                }
            }
        } else if include_v4 {
            let emitted = if for_quic || address_family == AddressFamily::Ipv4Only {
                canonical
            } else {
                raw
            };
            let addr = SocketAddr::new(emitted, candidate.port);
            if !v4.contains(&addr) {
                v4.push(addr);
            }
        }
    }
    if include_v4 {
        for &ip in &candidate.ipv4_hints {
            let addr = SocketAddr::new(IpAddr::V4(ip), candidate.port);
            if !v4.contains(&addr) {
                v4.push(addr);
            }
        }
    }

    if v6.is_empty() && v4.is_empty() {
        return Ok(Vec::new());
    }

    //= references/rfc/rfc9460.txt#section-7.3
    //# Like an A or AAAA RRset, the list of addresses represents an unordered
    //# collection, and clients SHOULD pick addresses to use in a random order.
    shuffle_with(&mut v6, fill_random)?;
    shuffle_with(&mut v4, fill_random)?;

    let mut combined = Vec::with_capacity(v6.len() + v4.len());
    combined.extend(v6);
    combined.extend(v4);

    Ok(dedup_preserve_order(address_family.apply(combined)))
}

/// Remove addresses that were already attempted in an earlier address tier for
/// the same candidate.
pub(crate) fn filter_untried_addrs(
    addrs: Vec<SocketAddr>,
    tried: &[SocketAddr],
) -> Vec<SocketAddr> {
    if tried.is_empty() {
        return addrs;
    }
    addrs
        .into_iter()
        .filter(|addr| !tried.contains(addr))
        .collect()
}

/// Validate and normalize a DNS `TargetName` / alias target into
/// `(dns_target, canonical_host)`.
///
/// Enforces RFC 1035 §3.1 domain-name bounds (total length <= 253 octets,
/// non-empty labels <= 63 octets), rejects IP literals, URI authority/path
/// delimiters, whitespace/control bytes, leading/consecutive dots, root-only
/// `"."`, and `.onion` special-use targets (RFC 7686).
fn normalize_target_host(raw: &str) -> Option<(String, String)> {
    if raw.is_empty()
        || raw == "."
        || raw.starts_with('.')
        || raw.contains("..")
        || raw.bytes().any(|b| {
            b.is_ascii_whitespace()
                || b.is_ascii_control()
                || matches!(b, b':' | b'/' | b'?' | b'#' | b'@' | b'\\' | b'[' | b']')
        })
    {
        return None;
    }
    let stripped = raw.strip_suffix('.').unwrap_or(raw);
    if stripped.is_empty()
        || stripped.len() > 253
        || stripped
            .split('.')
            .any(|label| label.is_empty() || label.len() > 63)
        || is_ip_literal(stripped)
    {
        return None;
    }
    let canonical = canonical_host(raw);
    if canonical.is_empty()
        || canonical == "."
        || canonical == "onion"
        || canonical.ends_with(".onion")
    {
        return None;
    }
    // Preserve trailing root dot on DNS FQDNs so downstream DNS resolvers
    // treat the target as absolute without search-list expansion.
    let dns_target = raw.to_ascii_lowercase();
    Some((dns_target, canonical))
}

fn dedup_preserve_order(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(addrs.len());
    for addr in addrs {
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    out
}

/// Unbiased Fisher-Yates shuffle driven by `fill_random`.
///
/// Uses bounded rejection sampling (capped at 64 retries per step) so
/// pathological deterministic test RNGs can never stall the loop.
fn shuffle_with<T>(
    items: &mut [T],
    fill_random: fn(&mut [u8]) -> Result<(), AioductError>,
) -> Result<(), AioductError> {
    if items.len() <= 1 {
        return Ok(());
    }
    for i in (1..items.len()).rev() {
        let bound = (i + 1) as u64;
        let threshold = u64::MAX - (u64::MAX % bound);
        let mut selected = 0usize;
        for attempt in 0..64 {
            let mut buf = [0u8; 8];
            fill_random(&mut buf)?;
            let sample = u64::from_le_bytes(buf);
            if sample < threshold || attempt == 63 {
                selected = (sample % bound) as usize;
                break;
            }
        }
        items.swap(i, selected);
    }
    Ok(())
}

#[cfg(feature = "__fuzz")]
pub(crate) mod fuzz_harness {
    //! Fuzz entry point exercising pure RFC 9460 HTTPS service-binding
    //! candidate planning, `Alt-Svc` consistency reconciliation, error
    //! classification, and Additional/hint address selection invariants.

    use std::collections::HashSet;
    use std::io::ErrorKind;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use http::uri::{Authority, Scheme};
    use http::{HeaderMap, Method, Uri};

    use crate::address_family::AddressFamily;
    use crate::error::AioductError;
    use crate::pool::{PoolKey, ProtocolHint};
    use crate::{ServiceBindingAnswer, ServiceEndpoint};

    use super::{
        AltSvcHttpsDecision, CanonicalEndpoint, MAX_SERVICE_BINDING_CANDIDATES,
        ServiceBindingEligibilityInput, ServiceBindingHttp3Mode, ServiceBindingLookupDisposition,
        ServiceBindingTransport, Tier2DeadlineState, Tier2ResolveDisposition,
        classify_service_binding_lookup_error, classify_tier2_resolve_error, client_alpn_support,
        filter_untried_addrs, is_dns_not_found_error, is_dns_nxdomain, plan_alt_svc_h3_candidates,
        plan_https_candidates, request_allows_opportunistic_h3, select_additional_addrs,
        select_hint_addrs, should_propagate_candidate_error,
        should_propagate_candidate_error_with_protection, should_query_https_service_binding,
    };

    fn take_u8(data: &mut &[u8]) -> u8 {
        if let Some((&first, rest)) = data.split_first() {
            *data = rest;
            first
        } else {
            0
        }
    }

    fn take_u16(data: &mut &[u8]) -> u16 {
        let hi = take_u8(data);
        let lo = take_u8(data);
        u16::from_be_bytes([hi, lo])
    }

    fn take_str(data: &mut &[u8], max_len: usize) -> String {
        let len = usize::from(take_u8(data)) % (max_len + 1);
        let take = len.min(data.len());
        let (head, rest) = data.split_at(take);
        *data = rest;
        String::from_utf8_lossy(head).into_owned()
    }

    fn deterministic_random(buf: &mut [u8]) -> Result<(), AioductError> {
        for (idx, slot) in buf.iter_mut().enumerate() {
            *slot = (idx as u8).wrapping_mul(37).wrapping_add(13);
        }
        Ok(())
    }

    /// Drive service-binding eligibility, planning, Alt-Svc §9.3 planning,
    /// error classification, and address-tier selection with arbitrary inputs.
    pub fn fuzz_service_binding_plan(mut data: &[u8]) {
        let flags = take_u8(&mut data);
        let origin_port = take_u16(&mut data);
        let origin_host = take_str(&mut data, 32);
        let alt_host = take_str(&mut data, 32);
        let alt_port = take_u16(&mut data);

        let eligible = should_query_https_service_binding(ServiceBindingEligibilityInput {
            enabled: flags & 1 != 0,
            is_https: flags & 2 != 0,
            is_proxied: flags & 4 != 0,
            has_unix_socket: flags & 8 != 0,
            balanced: flags & 16 != 0,
            has_force_addr: flags & 32 != 0,
            sni_enabled: flags & 64 != 0,
            has_resolver: flags & 128 != 0,
            host: &origin_host,
        });
        if flags & 64 == 0 || flags & 4 != 0 || flags & 1 == 0 || flags & 2 == 0 {
            assert!(!eligible);
        }

        let proto_byte = take_u8(&mut data);
        let hint = match proto_byte % 7 {
            0 => ProtocolHint::Auto,
            1 => ProtocolHint::AutoHttp1,
            2 => ProtocolHint::Http1,
            3 => ProtocolHint::Http2,
            4 => ProtocolHint::Http3,
            5 => ProtocolHint::H2c,
            _ => ProtocolHint::AdaptiveH2c,
        };
        let (h3_mode, alias_prefers_quic) = match (proto_byte >> 3) & 3 {
            0 => (ServiceBindingHttp3Mode::Disabled, false),
            1 => (ServiceBindingHttp3Mode::Opportunistic, false),
            2 => (ServiceBindingHttp3Mode::Opportunistic, true),
            _ => (ServiceBindingHttp3Mode::Strict, true),
        };
        let tls_alpn: Vec<Vec<u8>> = match (proto_byte >> 5) & 3 {
            0 => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            1 => vec![b"http/1.1".to_vec()],
            2 => vec![b"h2".to_vec()],
            _ => Vec::new(),
        };
        let alpn_support = client_alpn_support(hint, h3_mode, &tls_alpn);
        if h3_mode == ServiceBindingHttp3Mode::Disabled {
            assert!(!alpn_support.h3);
        }

        // Exercise request-head H3 compatibility and error classification.
        let req_uri = Uri::from_static("https://origin.example/");
        let star_uri = Uri::from_static("*");
        let mut req_headers = HeaderMap::new();
        if flags & 1 != 0 {
            req_headers.insert(http::header::UPGRADE, http::HeaderValue::from_static("h2c"));
        }
        let allows = request_allows_opportunistic_h3(&Method::GET, &req_uri, &req_headers);
        assert_eq!(allows, flags & 1 == 0);
        assert!(!request_allows_opportunistic_h3(
            &Method::CONNECT,
            &req_uri,
            &HeaderMap::new()
        ));
        assert!(!request_allows_opportunistic_h3(
            &Method::OPTIONS,
            &star_uri,
            &HeaderMap::new()
        ));

        let protected = flags & 2 != 0;
        let expected_timeout = if protected {
            ServiceBindingLookupDisposition::Propagate
        } else {
            ServiceBindingLookupDisposition::Fallback
        };
        assert_eq!(
            classify_service_binding_lookup_error(&AioductError::Timeout, protected),
            expected_timeout
        );
        assert_eq!(
            classify_service_binding_lookup_error(&AioductError::ConnectTimeout, protected),
            expected_timeout
        );
        let wrapped_timeout = AioductError::Context {
            url: Some(Box::new(Uri::from_static("https://origin.example/"))),
            remote_addr: None,
            source: Box::new(AioductError::Timeout),
        };
        assert_eq!(
            classify_service_binding_lookup_error(&wrapped_timeout, protected),
            expected_timeout
        );
        #[cfg(not(target_arch = "wasm32"))]
        {
            let servfail = AioductError::Dns(crate::dns::DnsError::ServerRcode { rcode: 2 });
            assert_eq!(
                classify_service_binding_lookup_error(&servfail, protected),
                expected_timeout
            );
            let nxdomain = AioductError::Dns(crate::dns::DnsError::ServerRcode { rcode: 3 });
            assert!(is_dns_nxdomain(&nxdomain));
            assert!(is_dns_not_found_error(&nxdomain));
            assert_eq!(
                classify_service_binding_lookup_error(&nxdomain, protected),
                ServiceBindingLookupDisposition::Fallback
            );
        }
        assert_eq!(
            classify_service_binding_lookup_error(
                &AioductError::Unsupported("none".into()),
                protected
            ),
            ServiceBindingLookupDisposition::Fallback
        );
        assert!(should_propagate_candidate_error(
            &AioductError::PoolWaitTimeout
        ));
        assert!(!is_dns_not_found_error(&AioductError::InvalidUrl(
            "not found".into()
        )));
        assert!(is_dns_not_found_error(&AioductError::from(
            std::io::Error::from(ErrorKind::AddrNotAvailable)
        )));
        assert!(!is_dns_not_found_error(&AioductError::Timeout));
        assert_eq!(
            classify_tier2_resolve_error(
                &AioductError::Timeout,
                protected,
                Tier2DeadlineState::RequestExpired
            ),
            Tier2ResolveDisposition::Propagate
        );
        assert_eq!(
            classify_tier2_resolve_error(
                &AioductError::ConnectTimeout,
                protected,
                Tier2DeadlineState::ConnectExpired
            ),
            if protected {
                Tier2ResolveDisposition::Propagate
            } else {
                Tier2ResolveDisposition::FailCandidateConnectTimeout
            }
        );
        assert_eq!(
            classify_tier2_resolve_error(
                &AioductError::Timeout,
                protected,
                Tier2DeadlineState::None
            ),
            if protected {
                Tier2ResolveDisposition::Propagate
            } else {
                Tier2ResolveDisposition::FallbackToHintsOrNext
            }
        );

        let family = match take_u8(&mut data) % 5 {
            0 => AddressFamily::Any,
            1 => AddressFamily::Ipv4Only,
            2 => AddressFamily::Ipv6Only,
            3 => AddressFamily::PreferIpv4,
            _ => AddressFamily::PreferIpv6,
        };

        let mut answer = ServiceBindingAnswer::empty();
        let ep_count = usize::from(take_u8(&mut data) % 24);
        for _ in 0..ep_count {
            let priority = take_u16(&mut data);
            let target = take_str(&mut data, 24);
            let mut ep = ServiceEndpoint::new(priority, target);
            let ep_flags = take_u8(&mut data);
            ep.no_default_alpn = ep_flags & 1 != 0;
            if ep_flags & 2 != 0 {
                ep.port = Some(take_u16(&mut data));
            }
            if ep_flags & 4 != 0 {
                ep.alpn.push(b"h3".to_vec());
            }
            if ep_flags & 8 != 0 {
                ep.alpn.push(b"h2".to_vec());
            }
            if ep_flags & 16 != 0 {
                ep.alpn.push(b"http/1.1".to_vec());
            }
            if ep_flags & 32 != 0 {
                ep.alpn.push(b"h3-29".to_vec());
            }
            if ep_flags & 64 != 0 {
                ep.ech = Some(vec![0, 6, 0xfe, 0x0d, 0, 2, 1, 2]);
            }
            if ep_flags & 128 != 0 {
                let mand_key = take_u16(&mut data) % 10;
                ep.mandatory.push(mand_key);
                if mand_key >= 7 {
                    ep.unknown_params.push((mand_key, vec![take_u8(&mut data)]));
                }
            }
            let v4_count = usize::from(take_u8(&mut data) % 4);
            for _ in 0..v4_count {
                let octets = [
                    take_u8(&mut data),
                    take_u8(&mut data),
                    take_u8(&mut data),
                    take_u8(&mut data),
                ];
                ep.ipv4_hints.push(Ipv4Addr::from(octets));
            }
            let v6_count = usize::from(take_u8(&mut data) % 4);
            for _ in 0..v6_count {
                let last = take_u8(&mut data);
                if last & 1 != 0 {
                    // Exercise IPv4-mapped IPv6 hints on both QUIC and TCP candidates.
                    ep.ipv6_hints.push(Ipv6Addr::new(
                        0,
                        0,
                        0,
                        0,
                        0,
                        0xffff,
                        0xc000,
                        0x0200 | u16::from(last),
                    ));
                } else {
                    ep.ipv6_hints.push(Ipv6Addr::new(
                        0x2001,
                        0xdb8,
                        0,
                        0,
                        0,
                        0,
                        0,
                        u16::from(last),
                    ));
                }
            }
            if !ep.target.is_empty() && take_u8(&mut data) & 1 != 0 {
                answer.additional_addresses.insert(
                    ep.target.to_ascii_lowercase(),
                    vec![
                        IpAddr::V4(Ipv4Addr::new(192, 0, 2, take_u8(&mut data))),
                        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                    ],
                );
            }
            answer.endpoints.push(ep);
        }
        if take_u8(&mut data) & 1 != 0 {
            answer.alias_target = Some(take_str(&mut data, 24));
        }
        answer.service_unavailable = take_u8(&mut data) & 1 != 0;

        let base_key = PoolKey::new(Scheme::HTTPS, Authority::from_static("origin.example"));
        let planned = plan_https_candidates(&answer, origin_port, alpn_support, alias_prefers_quic);
        assert!(planned.len() <= MAX_SERVICE_BINDING_CANDIDATES);
        let mut seen = HashSet::new();
        for cand in &planned {
            assert_ne!(cand.port, 0);
            assert!(!cand.canonical_host.is_empty());
            assert_ne!(cand.canonical_host, ".");
            assert!(!cand.canonical_host.ends_with(".onion"));
            assert_ne!(cand.canonical_host, "onion");
            assert!(!cand.is_alt_svc);
            assert!(seen.insert((cand.transport, cand.canonical_host.clone(), cand.port)));
            let ep_id = CanonicalEndpoint::new(&cand.dns_target, cand.port);
            assert!(ep_id.matches_candidate(cand));
            let _ = should_propagate_candidate_error_with_protection(&AioductError::Timeout, true);
            let _ = cand.pool_key(&base_key);
            let _ = cand.matches_authority(&origin_host, origin_port);
            if !alpn_support.h3 {
                assert_ne!(cand.transport, ServiceBindingTransport::Quic);
            }
            if !alpn_support.allows_tls_tcp() {
                assert_ne!(cand.transport, ServiceBindingTransport::TlsOverTcp);
            }
            let addl = select_additional_addrs(&answer, cand, family);
            for addr in &addl {
                assert_eq!(addr.port(), cand.port);
            }
            let hints_res = select_hint_addrs(cand, family, deterministic_random);
            assert!(hints_res.is_ok());
            if let Ok(hints) = hints_res {
                assert_eq!(cand.has_applicable_hints(family), !hints.is_empty());
                for addr in &hints {
                    assert_eq!(addr.port(), cand.port);
                }
                let remaining = filter_untried_addrs(hints, &addl);
                assert!(remaining.iter().all(|a| !addl.contains(a)));
            }
        }

        let alt_decision = plan_alt_svc_h3_candidates(&alt_host, alt_port, &answer);
        if let AltSvcHttpsDecision::Candidates(alt_cands) = alt_decision {
            assert!(!alt_cands.is_empty());
            assert!(alt_cands.len() <= MAX_SERVICE_BINDING_CANDIDATES);
            let mut alt_seen = HashSet::new();
            for cand in &alt_cands {
                assert_eq!(cand.transport, ServiceBindingTransport::Quic);
                assert!(cand.is_alt_svc);
                assert_ne!(cand.port, 0);
                assert!(alt_seen.insert((cand.canonical_host.clone(), cand.port)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::atomic::{AtomicU64, Ordering};

    use http::uri::{Authority, Scheme};
    use http::{HeaderMap, HeaderValue, Method, Uri};

    use super::*;

    fn default_tls_alpn() -> Vec<Vec<u8>> {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    }

    fn base_eligibility(host: &str) -> ServiceBindingEligibilityInput<'_> {
        ServiceBindingEligibilityInput {
            enabled: true,
            is_https: true,
            is_proxied: false,
            has_unix_socket: false,
            balanced: false,
            has_force_addr: false,
            sni_enabled: true,
            has_resolver: true,
            host,
        }
    }

    #[test]
    fn eligibility_enforces_sni_proxy_scheme_and_ip_literal_gates() {
        assert!(should_query_https_service_binding(base_eligibility(
            "example.com"
        )));

        let mut disabled = base_eligibility("example.com");
        disabled.enabled = false;
        assert!(!should_query_https_service_binding(disabled));

        let mut plain_http = base_eligibility("example.com");
        plain_http.is_https = false;
        assert!(!should_query_https_service_binding(plain_http));

        //= references/rfc/rfc9460.txt#section-3.2
        //= type=test
        //# If this is not possible, SVCB-optional clients MUST
        //# disable SVCB resolution entirely, and SVCB-reliant clients MUST treat
        //# the configuration as invalid.
        let mut proxied = base_eligibility("example.com");
        proxied.is_proxied = true;
        assert!(!should_query_https_service_binding(proxied));

        //= references/rfc/rfc9460.txt#section-9.4
        //= type=test
        //# Clients MUST NOT use an HTTPS RR response unless the client supports
        //# the TLS Server Name Indication (SNI) extension and indicates the
        //# origin name in the TLS ClientHello (which might be encrypted via a
        //# future specification such as [ECH]).
        let mut no_sni = base_eligibility("example.com");
        no_sni.sni_enabled = false;
        assert!(!should_query_https_service_binding(no_sni));

        let mut unix = base_eligibility("example.com");
        unix.has_unix_socket = true;
        assert!(!should_query_https_service_binding(unix));

        let mut balanced = base_eligibility("example.com");
        balanced.balanced = true;
        assert!(!should_query_https_service_binding(balanced));

        let mut forced = base_eligibility("example.com");
        forced.has_force_addr = true;
        assert!(!should_query_https_service_binding(forced));

        let mut no_resolver = base_eligibility("example.com");
        no_resolver.has_resolver = false;
        assert!(!should_query_https_service_binding(no_resolver));

        assert!(!should_query_https_service_binding(base_eligibility(
            "127.0.0.1"
        )));
        assert!(!should_query_https_service_binding(base_eligibility(
            "[::1]"
        )));
        assert!(!should_query_https_service_binding(base_eligibility(
            "2001:db8::1"
        )));
    }

    #[test]
    fn lookup_error_classification_respects_rfc9460_section_3_1_protected_dns() {
        assert_eq!(
            classify_service_binding_lookup_error(&AioductError::Unsupported("none".into()), true),
            ServiceBindingLookupDisposition::Fallback
        );
        // Inner plan timeouts (including `ConnectTimeout` rewritten from an
        // inner plan `Timeout` by `ConnectionDeadline::run`) respect RFC 9460
        // §3.1 protection status (outer request/connect deadlines are enforced
        // before this classifier).
        assert_eq!(
            classify_service_binding_lookup_error(&AioductError::Timeout, false),
            ServiceBindingLookupDisposition::Fallback
        );
        assert_eq!(
            classify_service_binding_lookup_error(&AioductError::Timeout, true),
            ServiceBindingLookupDisposition::Propagate
        );
        assert_eq!(
            classify_service_binding_lookup_error(&AioductError::ConnectTimeout, false),
            ServiceBindingLookupDisposition::Fallback
        );
        assert_eq!(
            classify_service_binding_lookup_error(&AioductError::ConnectTimeout, true),
            ServiceBindingLookupDisposition::Propagate
        );
        assert_eq!(
            classify_service_binding_lookup_error(&AioductError::ReadTimeout, false),
            ServiceBindingLookupDisposition::Propagate
        );
        assert_eq!(
            classify_service_binding_lookup_error(
                &AioductError::Entropy {
                    os_code: None,
                    message: "os rng failed".into(),
                },
                false
            ),
            ServiceBindingLookupDisposition::Propagate
        );
        assert_eq!(
            classify_service_binding_lookup_error(
                &AioductError::InvalidConfig {
                    field: "scheme",
                    message: "bad".into(),
                },
                false
            ),
            ServiceBindingLookupDisposition::Propagate
        );

        #[cfg(not(target_arch = "wasm32"))]
        {
            assert_eq!(
                classify_service_binding_lookup_error(
                    &AioductError::Dns(crate::dns::DnsError::Entropy {
                        os_code: None,
                        message: "rng failed".into(),
                    }),
                    false
                ),
                ServiceBindingLookupDisposition::Propagate
            );
            assert_eq!(
                classify_service_binding_lookup_error(
                    &AioductError::Dns(crate::dns::DnsError::AllServersFailed {
                        last_server: SocketAddr::from(([127, 0, 0, 1], 853)),
                        last_failure: Box::new(crate::dns::DnsError::Tls {
                            kind: crate::dns::DnsTlsKind::Handshake,
                            message: "bad cert".into(),
                        }),
                    }),
                    false
                ),
                ServiceBindingLookupDisposition::Propagate
            );
            assert_eq!(
                classify_service_binding_lookup_error(
                    &AioductError::Dns(crate::dns::DnsError::Http {
                        kind: crate::dns::DnsHttpKind::UnexpectedStatus { status: 502 },
                        message: "doh upstream failed".into(),
                    }),
                    false
                ),
                ServiceBindingLookupDisposition::Propagate
            );

            //= references/rfc/rfc9460.txt#section-3.1
            //= type=test
            //# If DNS responses are cryptographically protected (e.g., using DNSSEC
            //# or TLS [DoT] [DoH]) and SVCB resolution fails due to an
            //# authentication error, SERVFAIL response, transport error, or timeout,
            //# the client SHOULD abandon its attempt to reach the service, even if
            //# the client is SVCB-optional.
            assert_eq!(
                classify_service_binding_lookup_error(
                    &AioductError::Dns(crate::dns::DnsError::ServerRcode { rcode: 2 }),
                    true
                ),
                ServiceBindingLookupDisposition::Propagate
            );
            assert_eq!(
                classify_service_binding_lookup_error(
                    &AioductError::Dns(crate::dns::DnsError::TimedOut),
                    true
                ),
                ServiceBindingLookupDisposition::Propagate
            );
            assert_eq!(
                classify_service_binding_lookup_error(
                    &AioductError::Dns(crate::dns::DnsError::UnsupportedTransport),
                    false
                ),
                ServiceBindingLookupDisposition::Propagate
            );
            assert_eq!(
                classify_service_binding_lookup_error(
                    &AioductError::Dns(crate::dns::DnsError::DnssecValidation(
                        crate::dns::DnssecValidationKind::SignatureVerificationFailed,
                    )),
                    false
                ),
                ServiceBindingLookupDisposition::Propagate
            );
            assert_eq!(
                classify_service_binding_lookup_error(
                    &AioductError::Dns(crate::dns::DnsError::DnssecValidation(
                        crate::dns::DnssecValidationKind::MissingRrsig,
                    )),
                    true
                ),
                ServiceBindingLookupDisposition::Propagate
            );
            assert_eq!(
                classify_service_binding_lookup_error(
                    &AioductError::Dns(crate::dns::DnsError::TruncatedTcpResponse),
                    true
                ),
                ServiceBindingLookupDisposition::Propagate
            );
            assert_eq!(
                classify_service_binding_lookup_error(
                    &AioductError::Dns(crate::dns::DnsError::MalformedResponse(
                        crate::dns::DnsWireKind::UnexpectedEof,
                    )),
                    true
                ),
                ServiceBindingLookupDisposition::Propagate
            );
            assert_eq!(
                classify_service_binding_lookup_error(
                    &AioductError::Dns(crate::dns::DnsError::ResponseMismatch(
                        crate::dns::DnsResponseMismatchKind::IdMismatch {
                            expected: 1,
                            actual: 2,
                        },
                    )),
                    true
                ),
                ServiceBindingLookupDisposition::Propagate
            );
            // Plaintext DNS still falls back under SVCB-optional semantics.
            assert_eq!(
                classify_service_binding_lookup_error(
                    &AioductError::Dns(crate::dns::DnsError::ServerRcode { rcode: 2 }),
                    false
                ),
                ServiceBindingLookupDisposition::Fallback
            );
            assert_eq!(
                classify_service_binding_lookup_error(
                    &AioductError::Dns(crate::dns::DnsError::TimedOut),
                    false
                ),
                ServiceBindingLookupDisposition::Fallback
            );
            assert_eq!(
                classify_service_binding_lookup_error(
                    &AioductError::Dns(crate::dns::DnsError::ResponseMismatch(
                        crate::dns::DnsResponseMismatchKind::IdMismatch {
                            expected: 1,
                            actual: 2,
                        },
                    )),
                    false
                ),
                ServiceBindingLookupDisposition::Fallback
            );
        }
    }

    #[test]
    fn alpn_intersection_prefers_quic_before_tcp_and_respects_no_default_alpn() {
        let mut answer = ServiceBindingAnswer::empty();
        let mut ep1 = ServiceEndpoint::new(1, "example.com.");
        ep1.alpn = vec![b"h2".to_vec(), b"h3".to_vec()];
        answer.endpoints.push(ep1);

        //= references/rfc/rfc9460.txt#section-7.1.2
        //= type=test
        //# 1.  Let SVCB-ALPN-Intersection be the set of protocols in the SVCB
        //#     ALPN set that the client supports.
        //#
        //# 2.  Let Intersection-Transports be the set of transports (e.g., TLS,
        //#     DTLS, QUIC) implied by the protocols in SVCB-ALPN-Intersection.
        //#
        //# 3.  For each transport in Intersection-Transports, construct a
        //#     ProtocolNameList containing the Identification Sequences of all
        //#     the client's supported ALPN protocols for that transport, without
        //#     regard to the SVCB ALPN set.
        let support = client_alpn_support(
            ProtocolHint::Auto,
            ServiceBindingHttp3Mode::Opportunistic,
            &default_tls_alpn(),
        );
        let cands = plan_https_candidates(&answer, 443, support, false);
        assert_eq!(cands.len(), 2);
        assert_eq!(cands[0].transport, ServiceBindingTransport::Quic);
        assert_eq!(cands[1].transport, ServiceBindingTransport::TlsOverTcp);
        assert_eq!(cands[0].dns_target, "example.com.");
        assert_eq!(cands[0].canonical_host, "example.com");

        // Without H3 enabled: only TLS/TCP is planned
        let tcp_only = client_alpn_support(
            ProtocolHint::Auto,
            ServiceBindingHttp3Mode::Disabled,
            &default_tls_alpn(),
        );
        let cands_tcp = plan_https_candidates(&answer, 443, tcp_only, false);
        assert_eq!(cands_tcp.len(), 1);
        assert_eq!(cands_tcp[0].transport, ServiceBindingTransport::TlsOverTcp);

        //= references/rfc/rfc9460.txt#section-9
        //= type=test
        //# The default set of ALPN IDs is the single value
        //# "http/1.1".  The "automatically mandatory" keys (Section 8) are
        //# "port" and "no-default-alpn".
        let mut h3_only_answer = ServiceBindingAnswer::empty();
        let mut h3_only = ServiceEndpoint::new(1, "h3.example.");
        h3_only.alpn = vec![b"h3".to_vec()];
        h3_only.no_default_alpn = true;
        h3_only_answer.endpoints.push(h3_only);

        assert!(plan_https_candidates(&h3_only_answer, 443, tcp_only, false).is_empty());
        let cands_h3 = plan_https_candidates(&h3_only_answer, 443, support, false);
        assert_eq!(cands_h3.len(), 1);
        assert_eq!(cands_h3[0].transport, ServiceBindingTransport::Quic);
    }

    #[test]
    fn planner_sorts_unsorted_custom_resolver_endpoints_by_priority() {
        let mut answer = ServiceBindingAnswer::empty();
        answer
            .endpoints
            .push(ServiceEndpoint::new(20, "second.example."));
        answer
            .endpoints
            .push(ServiceEndpoint::new(5, "first.example."));
        answer
            .endpoints
            .push(ServiceEndpoint::new(5, "first-tie.example."));

        //= references/rfc/rfc9460.txt#section-3
        //= type=test
        //# 4.  If one or more "compatible" (Section 8) ServiceMode records are
        //#     returned, these represent the alternative endpoints.  Sort the
        //#     records by ascending SvcPriority.
        let auto = client_alpn_support(
            ProtocolHint::Auto,
            ServiceBindingHttp3Mode::Disabled,
            &default_tls_alpn(),
        );
        let cands = plan_https_candidates(&answer, 443, auto, false);
        let hosts: Vec<&str> = cands.iter().map(|c| c.canonical_host.as_str()).collect();
        assert_eq!(
            hosts,
            vec!["first.example", "first-tie.example", "second.example"]
        );
    }

    #[test]
    fn http2_only_skips_endpoint_advertising_only_default_http11() {
        let mut answer = ServiceBindingAnswer::empty();
        let mut ep_default = ServiceEndpoint::new(1, "h1-only.example.");
        ep_default.port = Some(8443);
        let mut ep_h2 = ServiceEndpoint::new(2, "h2.example.");
        ep_h2.alpn = vec![b"h2".to_vec()];
        ep_h2.port = Some(9443);
        answer.endpoints.push(ep_default);
        answer.endpoints.push(ep_h2);

        let h2_only = client_alpn_support(
            ProtocolHint::Http2,
            ServiceBindingHttp3Mode::Opportunistic,
            &default_tls_alpn(),
        );
        let cands = plan_https_candidates(&answer, 443, h2_only, false);
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].canonical_host, "h2.example");
        assert_eq!(cands[0].port, 9443);

        // Auto accepts ep_default via default `http/1.1` (and sends full TLS ALPN).
        let auto = client_alpn_support(
            ProtocolHint::Auto,
            ServiceBindingHttp3Mode::Disabled,
            &default_tls_alpn(),
        );
        let cands_auto = plan_https_candidates(&answer, 443, auto, false);
        assert_eq!(cands_auto.len(), 2);
        assert_eq!(cands_auto[0].canonical_host, "h1-only.example");
        assert_eq!(cands_auto[1].canonical_host, "h2.example");
    }

    #[test]
    fn mandatory_ech_is_skipped_while_optional_ech_remains_compatible() {
        let mut answer = ServiceBindingAnswer::empty();

        let mut mand_ech = ServiceEndpoint::new(1, "ech-required.example.");
        mand_ech.ech = Some(vec![0, 6, 0xfe, 0x0d, 0, 2, 1, 2]);
        mand_ech.mandatory = vec![ServiceEndpoint::KEY_ECH];
        answer.endpoints.push(mand_ech);

        let mut opt_ech = ServiceEndpoint::new(2, "ech-optional.example.");
        opt_ech.ech = Some(vec![0, 6, 0xfe, 0x0d, 0, 2, 1, 2]);
        answer.endpoints.push(opt_ech);

        let auto = client_alpn_support(
            ProtocolHint::Auto,
            ServiceBindingHttp3Mode::Disabled,
            &default_tls_alpn(),
        );
        let cands = plan_https_candidates(&answer, 443, auto, false);
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].canonical_host, "ech-optional.example");
    }

    #[test]
    fn port_zero_invalid_targets_and_onion_are_rejected_and_alias_mode_appended() {
        let mut answer = ServiceBindingAnswer::empty();
        let mut port_zero = ServiceEndpoint::new(1, "bad-port.example.");
        port_zero.port = Some(0);
        answer.endpoints.push(port_zero);

        answer.endpoints.push(ServiceEndpoint::new(2, "."));
        answer.endpoints.push(ServiceEndpoint::new(3, ".."));
        answer
            .endpoints
            .push(ServiceEndpoint::new(4, ".leading.example."));
        answer
            .endpoints
            .push(ServiceEndpoint::new(5, "bad..example."));
        answer
            .endpoints
            .push(ServiceEndpoint::new(6, "hidden.onion."));

        let mut valid = ServiceEndpoint::new(7, "edge.example.");
        valid.port = Some(8443);
        answer.endpoints.push(valid);

        answer.alias_target = Some("alias.example.".to_owned());

        //= references/rfc/rfc9460.txt#section-3
        //= type=test
        //# Once SVCB resolution has concluded, whether successful or not, if at
        //# least one AliasMode record was processed, SVCB-optional clients SHALL
        //# append to the list of endpoints an endpoint consisting of the final
        //# value of $QNAME, the authority endpoint's port number, and no
        //# SvcParams.
        //= references/rfc/rfc9460.txt#section-7.2
        //= type=test
        //# The "port" SvcParamKey defines the TCP or UDP port that should be
        //# used to reach this alternative endpoint.  If this key is not present,
        //# clients SHALL use the authority endpoint's port number.
        let auto = client_alpn_support(
            ProtocolHint::Auto,
            ServiceBindingHttp3Mode::Disabled,
            &default_tls_alpn(),
        );
        let cands = plan_https_candidates(&answer, 443, auto, false);
        assert_eq!(cands.len(), 2);
        assert_eq!(cands[0].canonical_host, "edge.example");
        assert_eq!(cands[0].port, 8443);
        assert_eq!(cands[1].canonical_host, "alias.example");
        assert_eq!(cands[1].port, 443);
    }

    #[test]
    fn strict_h3_never_plans_tcp_candidates_and_aliases_over_quic() {
        let mut answer = ServiceBindingAnswer::empty();
        let mut ep = ServiceEndpoint::new(1, "edge.example.");
        ep.alpn = vec![b"h2".to_vec(), b"h3".to_vec()];
        ep.port = Some(8443);
        answer.endpoints.push(ep);
        answer.alias_target = Some("alias.example.".to_owned());

        let support = client_alpn_support(
            ProtocolHint::Auto,
            ServiceBindingHttp3Mode::Strict,
            &default_tls_alpn(),
        );
        let cands = plan_https_candidates(&answer, 443, support, true);
        assert_eq!(cands.len(), 2);
        assert_eq!(cands[0].transport, ServiceBindingTransport::Quic);
        assert_eq!(cands[0].canonical_host, "edge.example");
        assert_eq!(cands[0].port, 8443);
        assert_eq!(cands[1].transport, ServiceBindingTransport::Quic);
        assert_eq!(cands[1].canonical_host, "alias.example");
        assert_eq!(cands[1].port, 443);
    }

    #[test]
    fn prefer_h3_plans_quic_before_tcp_and_falls_back_on_alias_targets() {
        let mut answer = ServiceBindingAnswer::empty();
        let mut ep = ServiceEndpoint::new(1, "edge.example.");
        ep.alpn = vec![b"h2".to_vec(), b"h3".to_vec()];
        ep.port = Some(8443);
        answer.endpoints.push(ep);
        answer.alias_target = Some("alias.example.".to_owned());

        let support = client_alpn_support(
            ProtocolHint::Auto,
            ServiceBindingHttp3Mode::Opportunistic,
            &default_tls_alpn(),
        );
        assert!(support.h3 && support.h2 && support.http11);
        let cands = plan_https_candidates(&answer, 443, support, true);
        assert_eq!(cands.len(), 4);
        assert_eq!(cands[0].transport, ServiceBindingTransport::Quic);
        assert_eq!(cands[0].canonical_host, "edge.example");
        assert_eq!(cands[0].port, 8443);
        assert_eq!(cands[1].transport, ServiceBindingTransport::TlsOverTcp);
        assert_eq!(cands[1].canonical_host, "edge.example");
        assert_eq!(cands[1].port, 8443);
        assert_eq!(cands[2].transport, ServiceBindingTransport::Quic);
        assert_eq!(cands[2].canonical_host, "alias.example");
        assert_eq!(cands[2].port, 443);
        assert_eq!(cands[3].transport, ServiceBindingTransport::TlsOverTcp);
        assert_eq!(cands[3].canonical_host, "alias.example");
        assert_eq!(cands[3].port, 443);
    }

    #[test]
    fn request_head_h3_compatibility_excludes_connect_upgrade_and_options_star() {
        let normal = Uri::from_static("https://origin.example/path");
        let star = Uri::from_static("*");
        let empty = HeaderMap::new();
        let mut with_upgrade = HeaderMap::new();
        with_upgrade.insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));

        assert!(request_allows_opportunistic_h3(
            &Method::GET,
            &normal,
            &empty
        ));
        assert!(request_allows_opportunistic_h3(
            &Method::OPTIONS,
            &normal,
            &empty
        ));
        assert!(!request_allows_opportunistic_h3(
            &Method::CONNECT,
            &normal,
            &empty
        ));
        assert!(!request_allows_opportunistic_h3(
            &Method::GET,
            &normal,
            &with_upgrade
        ));
        assert!(!request_allows_opportunistic_h3(
            &Method::OPTIONS,
            &star,
            &empty
        ));
    }

    #[test]
    fn alt_svc_reconciliation_implements_rfc9460_section_9_3() {
        //= references/rfc/rfc9460.txt#section-9.3
        //= type=test
        //# Clients that implement support for both Alt-Svc and HTTPS records and
        //# are making a connection based on a cached Alt-Svc response SHOULD
        //# retrieve any HTTPS records for the Alt-Svc alt-authority and ensure
        //# that their connection attempts are consistent with both the Alt-Svc
        //# parameters and any received HTTPS SvcParams.  If present, the HTTPS
        //# record's TargetName and port are used for connection establishment
        //# (per Section 3).
        // Case 1: alt3.example port=9443 alpn=h2,h3 -> QUIC to alt3.example:9443
        let mut ok_answer = ServiceBindingAnswer::empty();
        let mut ep = ServiceEndpoint::new(1, "alt3.example.");
        ep.port = Some(9443);
        ep.alpn = vec![b"h2".to_vec(), b"h3".to_vec()];
        ok_answer.endpoints.push(ep);

        let AltSvcHttpsDecision::Candidates(cands) =
            plan_alt_svc_h3_candidates("example.com", 8443, &ok_answer)
        else {
            panic!("expected refined Alt-Svc H3 candidate");
        };
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].transport, ServiceBindingTransport::Quic);
        assert_eq!(cands[0].canonical_host, "alt3.example");
        assert_eq!(cands[0].port, 9443);
        assert!(cands[0].is_alt_svc);

        // Case 2: compatible ServiceMode RR with alpn=h2 only (even via AliasMode) -> Inconsistent
        let mut h2_only = ServiceBindingAnswer::empty();
        let mut ep_h2 = ServiceEndpoint::new(1, "alt2b.example.");
        ep_h2.alpn = vec![b"h2".to_vec()];
        h2_only.endpoints.push(ep_h2);
        h2_only.alias_target = Some("pool.example.".to_owned());
        assert_eq!(
            plan_alt_svc_h3_candidates("alt2.example", 443, &h2_only),
            AltSvcHttpsDecision::Inconsistent
        );

        // Case 3: only incompatible mandatory key -> UseUnmodifiedAltSvc (SVCB-optional)
        let mut incompat = ServiceBindingAnswer::empty();
        let mut ep_incompat = ServiceEndpoint::new(1, "alt4.example.");
        ep_incompat.unknown_params = vec![(65333, vec![1])];
        ep_incompat.mandatory = vec![65333];
        incompat.endpoints.push(ep_incompat);
        assert_eq!(
            plan_alt_svc_h3_candidates("example.com", 8443, &incompat),
            AltSvcHttpsDecision::UseUnmodifiedAltSvc
        );

        // Case 4: Pure AliasMode only -> alias target + unmodified Alt-Svc fallback
        let mut aliased = ServiceBindingAnswer::empty();
        aliased.alias_target = Some("alt-pool.example.".to_owned());
        let AltSvcHttpsDecision::Candidates(alias_cands) =
            plan_alt_svc_h3_candidates("alt.example", 8443, &aliased)
        else {
            panic!("expected alias candidate");
        };
        assert_eq!(alias_cands.len(), 2);
        assert_eq!(alias_cands[0].canonical_host, "alt-pool.example");
        assert_eq!(alias_cands[0].port, 8443);
        assert_eq!(alias_cands[1].canonical_host, "alt.example");
        assert_eq!(alias_cands[1].port, 8443);
    }

    #[test]
    fn additional_and_hint_selection_respect_family_and_random_order() {
        static SEED: AtomicU64 = AtomicU64::new(1);
        fn fake_rand(buf: &mut [u8]) -> Result<(), AioductError> {
            let n = SEED.fetch_add(1, Ordering::Relaxed);
            let mixed = n.wrapping_mul(6364136223846793005).wrapping_add(1);
            let bytes = mixed.to_le_bytes();
            for (dst, &src) in buf.iter_mut().zip(bytes.iter().cycle()) {
                *dst = src;
            }
            Ok(())
        }

        let mut answer = ServiceBindingAnswer::empty();
        answer.additional_addresses.insert(
            "edge.example.".to_owned(),
            vec![
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0201)),
            ],
        );

        let cand = ServiceBindingCandidate {
            transport: ServiceBindingTransport::TlsOverTcp,
            dns_target: "edge.example.".to_owned(),
            canonical_host: "edge.example".to_owned(),
            port: 8443,
            ipv4_hints: vec![
                Ipv4Addr::new(192, 0, 2, 10),
                Ipv4Addr::new(192, 0, 2, 11),
                Ipv4Addr::new(192, 0, 2, 12),
            ],
            ipv6_hints: vec![
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10),
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 11),
            ],
            is_alt_svc: false,
        };

        let addl_v4 = select_additional_addrs(&answer, &cand, AddressFamily::Ipv4Only);
        assert_eq!(
            addl_v4,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                8443
            )]
        );
        // For QUIC, IPv4-mapped IPv6 canonicalizes to IPv4 and deduplicates.
        let quic_cand = ServiceBindingCandidate {
            transport: ServiceBindingTransport::Quic,
            ..cand.clone()
        };
        let addl_quic = select_additional_addrs(&answer, &quic_cand, AddressFamily::Any);
        assert_eq!(addl_quic.len(), 2);

        //= references/rfc/rfc9460.txt#section-7.3
        //= type=test
        //# Like an A or AAAA RRset, the list of addresses represents an unordered
        //# collection, and clients SHOULD pick addresses to use in a random order.
        let hints_v6 = select_hint_addrs(&cand, AddressFamily::Ipv6Only, fake_rand).unwrap();
        assert_eq!(hints_v6.len(), 2);
        assert!(hints_v6.iter().all(|a| a.is_ipv6() && a.port() == 8443));
        assert!(cand.has_applicable_hints(AddressFamily::Ipv6Only));
        assert!(cand.has_applicable_hints(AddressFamily::Ipv4Only));
        assert!(cand.has_applicable_hints(AddressFamily::Any));
        let v4_only_hint_cand = ServiceBindingCandidate {
            ipv6_hints: Vec::new(),
            ..cand.clone()
        };
        assert!(v4_only_hint_cand.has_applicable_hints(AddressFamily::Ipv4Only));
        assert!(!v4_only_hint_cand.has_applicable_hints(AddressFamily::Ipv6Only));
        assert!(v4_only_hint_cand.has_applicable_hints(AddressFamily::Any));
        let quic_mapped_v6_hint_cand = ServiceBindingCandidate {
            transport: ServiceBindingTransport::Quic,
            ipv4_hints: Vec::new(),
            ipv6_hints: vec![
                Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0201),
                Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0202),
            ],
            ..cand.clone()
        };
        assert!(!quic_mapped_v6_hint_cand.has_applicable_hints(AddressFamily::Ipv6Only));
        assert!(quic_mapped_v6_hint_cand.has_applicable_hints(AddressFamily::Ipv4Only));
        let mapped_v4 = select_hint_addrs(
            &quic_mapped_v6_hint_cand,
            AddressFamily::Ipv4Only,
            fake_rand,
        )
        .unwrap();
        assert_eq!(mapped_v4.len(), 2);
        assert!(mapped_v4.iter().all(|a| a.is_ipv4() && a.port() == 8443));

        // QUIC mixed real IPv6 + IPv4-mapped IPv6 + IPv4 partitions canonical
        // IPv4 hints together with IPv4 hints (after real IPv6 under `Any`) and
        // deduplicates mapped duplicates.
        let quic_mixed_mapped = ServiceBindingCandidate {
            transport: ServiceBindingTransport::Quic,
            ipv4_hints: vec![Ipv4Addr::new(192, 0, 2, 1)],
            ipv6_hints: vec![
                Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0201),
                Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0202),
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            ],
            ..cand.clone()
        };
        let mixed_any =
            select_hint_addrs(&quic_mixed_mapped, AddressFamily::Any, fake_rand).unwrap();
        assert_eq!(mixed_any.len(), 3);
        assert!(mixed_any[0].is_ipv6());
        assert!(mixed_any[1].is_ipv4());
        assert!(mixed_any[2].is_ipv4());

        let hints_all = select_hint_addrs(&cand, AddressFamily::Any, fake_rand).unwrap();
        assert_eq!(hints_all.len(), 5);
        assert!(hints_all[0].is_ipv6());
        assert!(hints_all[1].is_ipv6());
        assert!(hints_all[2].is_ipv4());

        // Untried address filtering preserves order and removes prior attempts.
        let untried = filter_untried_addrs(hints_all.clone(), &hints_all[..2]);
        assert_eq!(untried, hints_all[2..].to_vec());

        // Single-hint fast path and excluded-family fast path never invoke RNG.
        fn fail_rand(_: &mut [u8]) -> Result<(), AioductError> {
            Err(AioductError::InvalidConfig {
                field: "rng",
                message: "entropy unavailable".into(),
            })
        }
        assert!(
            select_hint_addrs(
                &quic_mapped_v6_hint_cand,
                AddressFamily::Ipv6Only,
                fail_rand
            )
            .unwrap()
            .is_empty(),
            "IPv6-only QUIC with only IPv4-mapped hints must skip RNG and return empty"
        );

        // TlsOverTcp IPv4-mapped IPv6 hints match AddressFamily::apply consistently.
        let tcp_mapped_v6_hint_cand = ServiceBindingCandidate {
            transport: ServiceBindingTransport::TlsOverTcp,
            ..quic_mapped_v6_hint_cand.clone()
        };
        assert!(!tcp_mapped_v6_hint_cand.has_applicable_hints(AddressFamily::Ipv6Only));
        assert!(tcp_mapped_v6_hint_cand.has_applicable_hints(AddressFamily::Ipv4Only));
        assert!(
            select_hint_addrs(&tcp_mapped_v6_hint_cand, AddressFamily::Ipv6Only, fail_rand)
                .unwrap()
                .is_empty(),
            "IPv6-only TCP with only IPv4-mapped hints must skip RNG and return empty"
        );
        let tcp_mapped_v4 =
            select_hint_addrs(&tcp_mapped_v6_hint_cand, AddressFamily::Ipv4Only, fake_rand)
                .unwrap();
        assert_eq!(tcp_mapped_v4.len(), 2);
        assert!(
            tcp_mapped_v4
                .iter()
                .all(|a| a.is_ipv4() && a.port() == 8443)
        );
        let single_v4_multi_v6 = ServiceBindingCandidate {
            ipv4_hints: vec![Ipv4Addr::new(192, 0, 2, 99)],
            ipv6_hints: vec![
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10),
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 11),
            ],
            ..cand.clone()
        };
        assert_eq!(
            select_hint_addrs(&single_v4_multi_v6, AddressFamily::Ipv4Only, fail_rand).unwrap(),
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)),
                8443
            )]
        );
        assert!(select_hint_addrs(&cand, AddressFamily::Any, fail_rand).is_err());

        // Candidate pool key normalization: same origin clears tcp_target;
        // redirected target/port sets tcp_target.
        let base = PoolKey::new(Scheme::HTTPS, "example.com".parse::<Authority>().unwrap());
        let redirected_key = cand.pool_key(&base);
        assert_eq!(
            redirected_key.tcp_target,
            Some(("edge.example".to_owned(), 8443))
        );
        assert!(redirected_key.h3_endpoint.is_none());
        assert_ne!(redirected_key, base);

        let origin_cand = ServiceBindingCandidate {
            transport: ServiceBindingTransport::TlsOverTcp,
            dns_target: "example.com.".to_owned(),
            canonical_host: "example.com".to_owned(),
            port: 443,
            ipv4_hints: Vec::new(),
            ipv6_hints: Vec::new(),
            is_alt_svc: false,
        };
        let origin_key = origin_cand.pool_key(&base);
        assert_eq!(origin_key.tcp_target, None);
        assert_eq!(origin_key, base);
        assert!(origin_cand.matches_authority("EXAMPLE.COM.", 443));

        // Trailing-dot origin matches canonical DNS target without duplicating tcp_target.
        let dotted_base = PoolKey::new(Scheme::HTTPS, "example.com.".parse::<Authority>().unwrap());
        assert_eq!(origin_cand.pool_key(&dotted_base).tcp_target, None);
    }

    #[test]
    fn client_alpn_support_covers_all_protocol_hints_and_custom_tls_alpn() {
        let h1_only_tls = vec![b"http/1.1".to_vec()];
        let h2_only_tls = vec![b"h2".to_vec()];
        let empty_tls: Vec<Vec<u8>> = Vec::new();

        assert_eq!(
            client_alpn_support(
                ProtocolHint::Http3,
                ServiceBindingHttp3Mode::Opportunistic,
                &default_tls_alpn()
            ),
            ClientAlpnSupport {
                h3: true,
                h2: false,
                http11: false,
            }
        );
        assert_eq!(
            client_alpn_support(
                ProtocolHint::Http3,
                ServiceBindingHttp3Mode::Disabled,
                &default_tls_alpn()
            ),
            ClientAlpnSupport {
                h3: false,
                h2: false,
                http11: false,
            }
        );
        assert_eq!(
            client_alpn_support(
                ProtocolHint::Http1,
                ServiceBindingHttp3Mode::Strict,
                &default_tls_alpn()
            ),
            ClientAlpnSupport {
                h3: false,
                h2: false,
                http11: true,
            }
        );
        assert_eq!(
            client_alpn_support(
                ProtocolHint::AutoHttp1,
                ServiceBindingHttp3Mode::Strict,
                &default_tls_alpn()
            ),
            ClientAlpnSupport {
                h3: false,
                h2: false,
                http11: true,
            }
        );
        assert_eq!(
            client_alpn_support(
                ProtocolHint::Auto,
                ServiceBindingHttp3Mode::Disabled,
                &h1_only_tls
            ),
            ClientAlpnSupport {
                h3: false,
                h2: false,
                http11: true,
            }
        );
        assert_eq!(
            client_alpn_support(
                ProtocolHint::Auto,
                ServiceBindingHttp3Mode::Disabled,
                &h2_only_tls
            ),
            ClientAlpnSupport {
                h3: false,
                h2: true,
                http11: false,
            }
        );
        assert_eq!(
            client_alpn_support(
                ProtocolHint::Auto,
                ServiceBindingHttp3Mode::Disabled,
                &empty_tls
            ),
            ClientAlpnSupport {
                h3: false,
                h2: false,
                http11: true,
            }
        );
    }

    #[test]
    fn candidate_planner_deduplicates_and_enforces_hard_cap() {
        let mut answer = ServiceBindingAnswer::empty();
        // Duplicate endpoints collapse to the first priority entry.
        let mut dup_a = ServiceEndpoint::new(1, "EDGE.Example.");
        dup_a.port = Some(8443);
        let mut dup_b = ServiceEndpoint::new(2, "edge.example.");
        dup_b.port = Some(8443);
        answer.endpoints.push(dup_a);
        answer.endpoints.push(dup_b);

        for i in 0..32u16 {
            let mut ep = ServiceEndpoint::new(10 + i, format!("pool-{i}.example."));
            ep.alpn = vec![b"h3".to_vec(), b"h2".to_vec()];
            ep.port = Some(8000 + i);
            answer.endpoints.push(ep);
        }

        let support = client_alpn_support(
            ProtocolHint::Auto,
            ServiceBindingHttp3Mode::Opportunistic,
            &default_tls_alpn(),
        );
        let cands = plan_https_candidates(&answer, 443, support, false);
        assert_eq!(cands.len(), MAX_SERVICE_BINDING_CANDIDATES);
        assert_eq!(cands[0].canonical_host, "edge.example");
        assert_eq!(cands[0].port, 8443);
        assert_eq!(
            cands
                .iter()
                .filter(|c| c.canonical_host == "edge.example" && c.port == 8443)
                .count(),
            1
        );
    }

    #[test]
    fn candidate_error_propagation_stops_on_local_limits_and_allows_remote_failover() {
        assert!(should_propagate_candidate_error(&AioductError::Timeout));
        assert!(should_propagate_candidate_error(
            &AioductError::Timeout.with_remote_addr(SocketAddr::from(([127, 0, 0, 1], 443)))
        ));
        assert!(!should_propagate_candidate_error(
            &AioductError::ConnectTimeout
        ));
        assert!(should_propagate_candidate_error(&AioductError::ReadTimeout));
        assert!(should_propagate_candidate_error(
            &AioductError::PoolWaitTimeout
        ));
        assert!(should_propagate_candidate_error(&AioductError::PoolLimit {
            kind: crate::error::PoolLimitKind::MaxConnectionsPerKey,
            limit: Some(1),
        }));
        assert!(should_propagate_candidate_error(&AioductError::Entropy {
            os_code: None,
            message: "rng failed".into(),
        }));
        assert!(should_propagate_candidate_error(
            &AioductError::InvalidConfig {
                field: "port",
                message: "bad".into(),
            }
        ));
        assert!(should_propagate_candidate_error(&AioductError::Tls(
            crate::tls::TlsError::ConnectorNotConfigured
        )));
        assert!(!should_propagate_candidate_error(&AioductError::from(
            std::io::Error::from(std::io::ErrorKind::ConnectionRefused)
        )));
        #[cfg(not(target_arch = "wasm32"))]
        {
            assert!(!should_propagate_candidate_error(&AioductError::Dns(
                crate::dns::DnsError::ServerRcode { rcode: 2 }
            )));
            assert!(should_propagate_candidate_error_with_protection(
                &AioductError::Dns(crate::dns::DnsError::ServerRcode { rcode: 2 }),
                true
            ));
            assert!(should_propagate_candidate_error_with_protection(
                &AioductError::Dns(crate::dns::DnsError::TimedOut),
                true
            ));
        }
        assert!(should_propagate_candidate_error_with_protection(
            &AioductError::ConnectTimeout,
            true
        ));
        assert!(!should_propagate_candidate_error_with_protection(
            &AioductError::ConnectTimeout,
            false
        ));
        // Tier 2 classification: outer request deadline always propagates;
        // outer connect deadline propagates only when protected; inner
        // plaintext timeout falls back under SVCB-optional semantics.
        assert_eq!(
            classify_tier2_resolve_error(
                &AioductError::Timeout,
                false,
                Tier2DeadlineState::RequestExpired
            ),
            Tier2ResolveDisposition::Propagate
        );
        assert_eq!(
            classify_tier2_resolve_error(
                &AioductError::ConnectTimeout,
                false,
                Tier2DeadlineState::ConnectExpired
            ),
            Tier2ResolveDisposition::FailCandidateConnectTimeout
        );
        assert_eq!(
            classify_tier2_resolve_error(
                &AioductError::ConnectTimeout,
                true,
                Tier2DeadlineState::ConnectExpired
            ),
            Tier2ResolveDisposition::Propagate
        );
        assert_eq!(
            classify_tier2_resolve_error(&AioductError::Timeout, false, Tier2DeadlineState::None),
            Tier2ResolveDisposition::FallbackToHintsOrNext
        );
        assert_eq!(
            classify_tier2_resolve_error(&AioductError::Timeout, true, Tier2DeadlineState::None),
            Tier2ResolveDisposition::Propagate
        );

        assert!(!is_dns_not_found_error(&AioductError::InvalidUrl(
            "cannot resolve".into()
        )));
        assert!(is_dns_not_found_error(&AioductError::from(
            std::io::Error::from(ErrorKind::AddrNotAvailable)
        )));
        assert!(!is_dns_not_found_error(&AioductError::from(
            std::io::Error::from(ErrorKind::ConnectionRefused)
        )));
        assert!(!is_dns_not_found_error(&AioductError::Timeout));
        #[cfg(not(target_arch = "wasm32"))]
        {
            assert!(is_dns_not_found_error(&AioductError::Dns(
                crate::dns::DnsError::ServerRcode { rcode: 3 }
            )));
            assert!(is_dns_nxdomain(&AioductError::Dns(
                crate::dns::DnsError::ServerRcode { rcode: 3 }
            )));
            assert!(!is_dns_not_found_error(&AioductError::Dns(
                crate::dns::DnsError::ServerRcode { rcode: 2 }
            )));
        }
    }

    #[test]
    fn normalize_target_host_rejects_ip_literals_uri_delimiters_and_oversized_names() {
        assert!(normalize_target_host("127.0.0.1").is_none());
        assert!(normalize_target_host("127.0.0.1.").is_none());
        assert!(normalize_target_host("::1").is_none());
        assert!(normalize_target_host("[::1]").is_none());
        assert!(normalize_target_host("evil.example:80").is_none());
        assert!(normalize_target_host("user@evil.example").is_none());
        assert!(normalize_target_host("evil.example/path").is_none());
        assert!(normalize_target_host("evil.example?q=1").is_none());
        assert!(normalize_target_host("evil.example#frag").is_none());
        assert!(normalize_target_host(&format!("{}.example", "a".repeat(64))).is_none());
        assert!(normalize_target_host(&format!("{}.example", "a".repeat(63))).is_some());
        // 5 labels of 50 bytes + 4 dots = 254 bytes (> 253 max DNS name length).
        let too_long = std::iter::repeat_n("a".repeat(50), 5)
            .collect::<Vec<_>>()
            .join(".");
        assert_eq!(too_long.len(), 254);
        assert!(normalize_target_host(&too_long).is_none());
    }

    #[test]
    fn planner_reserves_slot_for_shall_appended_alias_target_at_cap() {
        let mut answer = ServiceBindingAnswer::empty();
        for i in 0..24u16 {
            let mut ep = ServiceEndpoint::new(1 + i, format!("edge-{i}.example."));
            ep.alpn = vec![b"h2".to_vec()];
            ep.port = Some(8000 + i);
            answer.endpoints.push(ep);
        }
        answer.alias_target = Some("alias-final.example.".to_owned());

        let support = client_alpn_support(
            ProtocolHint::Auto,
            ServiceBindingHttp3Mode::Disabled,
            &default_tls_alpn(),
        );
        let cands = plan_https_candidates(&answer, 443, support, false);
        assert_eq!(cands.len(), MAX_SERVICE_BINDING_CANDIDATES);
        let last = cands.last().unwrap();
        assert_eq!(last.canonical_host, "alias-final.example");
        assert_eq!(last.port, 443);

        let ep = CanonicalEndpoint::new("ALIAS-FINAL.EXAMPLE.", 443);
        assert!(ep.matches_candidate(last));
    }

    #[cfg(feature = "__fuzz")]
    #[test]
    fn fuzz_service_binding_plan_smoke() {
        let seeds: &[&[u8]] = &[
            b"",
            &[0xff; 64],
            &[0x00; 64],
            b"\x7f\x01\xbb\x0bexample.com\x0balt.example\x20\xfb\x09\x00\x03\x00\x01\x0cedge.example\x1f\x20\xfb",
        ];
        for seed in seeds {
            fuzz_harness::fuzz_service_binding_plan(seed);
        }
    }
}
