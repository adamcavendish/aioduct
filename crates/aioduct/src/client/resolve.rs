use std::net::SocketAddr;
#[cfg(feature = "rustls")]
use std::pin::pin;
#[cfg(feature = "rustls")]
use std::time::Duration;
use std::time::Instant;

use http::uri::Authority;

#[cfg(feature = "rustls")]
use crate::AddressFamily;
use crate::error::AioductError;
#[cfg(feature = "rustls")]
use crate::observer::{AttemptObserver, ConnectionAcquisitionPhase};
use crate::proxy::ProxyDispatchRoute;
#[cfg(feature = "rustls")]
use crate::runtime::RESOLVE_INTERNAL_TOKEN;
use crate::runtime::{ResolveRequest, RuntimeCompletion};
#[cfg(feature = "rustls")]
use crate::{ServiceBindingAnswer, ServiceBindingQuery};

#[cfg(feature = "rustls")]
use super::ConnectionDeadline;
#[cfg(feature = "rustls")]
use super::service_binding::{
    ServiceBindingLookupDisposition, ServiceBindingTransport,
    classify_service_binding_lookup_error, is_dns_not_found_error, is_dns_nxdomain,
    should_propagate_candidate_error_with_protection,
};
use super::{DispatchDeadline, HttpEngineCore};

/// Upper bound on the opportunistic opposite-family probe issued by
/// single-family clients (`Ipv4Only`/`Ipv6Only`) when checking RFC 9460 §7.3
/// hint suppression so a blackholed opposite-family DNS responder cannot
/// consume the entire `connect_timeout`.
#[cfg(feature = "rustls")]
const OPPOSITE_FAMILY_PROBE_CAP: Duration = Duration::from_millis(250);

#[cfg(feature = "rustls")]
/// Result of authoritative `A`/`AAAA` resolution for an RFC 9460
/// `TargetName`, distinguishing usable addresses, records excluded by the
/// client's [`AddressFamily`], and failures carrying protected-DNS metadata.
pub(super) enum AuthoritativeResolveOutcome {
    Addrs(Vec<SocketAddr>),
    /// Authoritative DNS returned addresses for `TargetName`, but none matched
    /// the configured address family. Callers MUST still ignore `ipv4hint` /
    /// `ipv6hint` per RFC 9460 §7.3.
    FilteredByAddressFamily(AioductError),
    /// Authoritative DNS resolution failed.
    Failed {
        error: AioductError,
        cryptographically_protected: bool,
    },
}

#[cfg(feature = "rustls")]
/// Outcome of an RFC 9460 `HTTPS` (`TYPE65`) lookup.
pub(super) enum ServiceBindingLookupOutcome {
    /// Non-empty service-binding answer ready for candidate planning.
    Answer(ServiceBindingAnswer),
    /// No usable service-binding answer (empty, `Unsupported`, or plaintext
    /// fallback under SVCB-optional semantics).
    None,
    /// A plaintext `TYPE65` lookup hit `connect_timeout` while outer request
    /// `timeout` still has remaining budget. Opportunistic `Alt-Svc` callers
    /// may reset `connect_timeout` and fall back to the origin (RFC 7838 §2.4).
    ConnectTimeoutFallbackEligible,
}

/// Temporary bridge converting a bounded [`DispatchDeadline`] back to a
/// platform [`Instant`] for public resolver APIs (`ResolveRequest`,
/// `ResolvePlan`, `ServiceBindingQuery`) that still take `Option<Instant>`.
#[inline]
fn dispatch_deadline_to_instant(deadline: DispatchDeadline) -> Option<Instant> {
    deadline
        .clock_and_end()
        .map(|(clock, end)| clock.to_instant_clamped(end))
}

impl<B> HttpEngineCore<B> {
    pub(super) fn load_balancing_applies(&self, authority: &Authority) -> bool {
        self.client_side_load_balancing && parse_ip_literal(authority.host()).is_none()
    }

    pub(super) fn balanced_route(
        &self,
        route: &ProxyDispatchRoute,
        force_addr: Option<SocketAddr>,
    ) -> Result<bool, AioductError> {
        if !self.load_balancing_applies(route.destination().authority()) {
            return Ok(false);
        }
        check_direct(route)?;
        Ok(force_addr.is_none())
    }

    #[allow(dead_code, reason = "used by later request dispatch integration")]
    pub(crate) async fn resolve_authority<R: RuntimeCompletion>(
        &self,
        authority: &http::uri::Authority,
        default_port: u16,
    ) -> Result<std::net::SocketAddr, AioductError> {
        let host = authority.host();
        let port = authority.port_u16().unwrap_or(default_port);
        self.resolve_authority_raw::<R>(host, port).await
    }

    #[allow(dead_code, reason = "used by later request dispatch integration")]
    pub(crate) async fn resolve_authority_raw<R: RuntimeCompletion>(
        &self,
        host: &str,
        port: u16,
    ) -> Result<std::net::SocketAddr, AioductError> {
        self.resolve_all_authority_raw::<R>(host, port)
            .await
            .map(|addrs| addrs[0])
    }

    /// Resolve a hostname and port to all available socket addresses on runtime `R`.
    ///
    /// If `host` is an IP literal, returns it as a single-element `Vec` without
    /// consulting the resolver. Otherwise delegates to the configured
    /// [`Resolve`](crate::Resolve) implementation.
    pub(crate) async fn resolve_all_authority_raw<R: RuntimeCompletion>(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<std::net::SocketAddr>, AioductError> {
        self.resolve_all_authority_on::<R>(host, port, DispatchDeadline::none())
            .await
    }

    pub(super) async fn resolve_all_authority_on<R: RuntimeCompletion>(
        &self,
        host: &str,
        port: u16,
        deadline: DispatchDeadline,
    ) -> Result<Vec<std::net::SocketAddr>, AioductError> {
        if let Some(ip) = parse_ip_literal(host) {
            return Ok(vec![std::net::SocketAddr::new(ip, port)]);
        }
        self.resolve_with_family::<R>(
            host,
            port,
            dispatch_deadline_to_instant(deadline),
            |addrs| self.address_family.apply(addrs),
        )
        .await
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) async fn resolve_h3_authority<R: RuntimeCompletion>(
        &self,
        host: &str,
        port: u16,
        deadline: DispatchDeadline,
    ) -> Result<Vec<std::net::SocketAddr>, AioductError> {
        if let Some(ip) = parse_ip_literal(host) {
            // Certificate verification still uses the original IP literal.
            return Ok(vec![std::net::SocketAddr::new(ip.to_canonical(), port)]);
        }
        self.resolve_with_family::<R>(
            host,
            port,
            dispatch_deadline_to_instant(deadline),
            |mut addrs| {
                for addr in &mut addrs {
                    *addr = crate::h3_transport::transport_addr(*addr);
                }
                self.address_family.apply(addrs)
            },
        )
        .await
    }

    /// Authoritative `A`/`AAAA` resolution for an RFC 9460 `TargetName`.
    ///
    /// Preserves two RFC 9460 invariants that ordinary `resolve_all_authority_on`
    /// discards:
    /// 1. When DNS returns records that are all excluded by `address_family`,
    ///    returns [`AuthoritativeResolveOutcome::FilteredByAddressFamily`] so
    ///    callers still ignore `ipv4hint`/`ipv6hint` per RFC 9460 §7.3.
    /// 2. Tracks whether the failing DNS exchange was cryptographically
    ///    protected (DoT/DoH/DoQ/DNSSEC `trust_ad`) so Tier 2 failures fail
    ///    closed per RFC 9460 §3.1 instead of falling back to unauthenticated
    ///    IP hints.
    #[cfg(feature = "rustls")]
    pub(super) async fn resolve_service_binding_target<R: RuntimeCompletion>(
        &self,
        host: &str,
        port: u16,
        connection_deadline: ConnectionDeadline,
        transport: ServiceBindingTransport,
        has_applicable_hints: bool,
    ) -> AuthoritativeResolveOutcome {
        let for_quic = transport == ServiceBindingTransport::Quic;
        if let Some(ip) = parse_ip_literal(host) {
            let ip = if for_quic { ip.to_canonical() } else { ip };
            return AuthoritativeResolveOutcome::Addrs(vec![SocketAddr::new(ip, port)]);
        }

        let Some(resolver) = &self.resolver else {
            return AuthoritativeResolveOutcome::Failed {
                error: AioductError::InvalidUrl(format!(
                    "no DNS resolver configured for {host}:{port} — use .resolver() on the builder"
                )),
                cryptographically_protected: false,
            };
        };

        // Step 1: Query strictly with `self.address_family` so single-family
        // clients (`Ipv4Only`/`Ipv6Only`) never suffer opposite-family
        // head-of-line stalls, never mask wanted-family protected SERVFAIL
        // behind an opposite-family answer, and never fail closed due to an
        // unrelated opposite-family error.
        let request = ResolveRequest::new(host, port)
            .with_address_family(self.address_family)
            .with_deadline(dispatch_deadline_to_instant(
                connection_deadline.acquisition_deadline(),
            ));
        let mut fut = pin!(resolver.resolve(request).drive::<R>());
        let raw = connection_deadline.run::<R, _, _>(fut.as_mut()).await;
        let cryptographically_protected = fut.as_ref().was_cryptographically_protected();

        let (primary_failure, eligible_for_opposite_probe) = match raw {
            Ok(addrs) if !addrs.is_empty() => {
                #[cfg(all(feature = "http3", feature = "rustls"))]
                let normalized = if for_quic {
                    addrs
                        .into_iter()
                        .map(crate::h3_transport::transport_addr)
                        .collect()
                } else {
                    addrs
                };
                #[cfg(not(all(feature = "http3", feature = "rustls")))]
                let normalized = {
                    let _ = for_quic;
                    addrs
                };

                let filtered = self.address_family.apply(normalized);
                if filtered.is_empty() {
                    return AuthoritativeResolveOutcome::FilteredByAddressFamily(
                        AioductError::InvalidUrl(format!(
                            "cannot resolve {host}:{port}: no {:?} addresses",
                            self.address_family
                        )),
                    );
                }
                return AuthoritativeResolveOutcome::Addrs(filtered);
            }
            Ok(_) => (
                std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "failed to resolve: no addresses found",
                )
                .into(),
                true,
            ),
            Err(raw_error) => {
                let not_found = !is_dns_nxdomain(&raw_error) && is_dns_not_found_error(&raw_error);
                (map_resolve_error(host, port, raw_error), not_found)
            }
        };

        // Step 2 (RFC 9460 §7.3): For single-family clients whose candidate
        // carries applicable IP hints, when the wanted-family lookup returned
        // a non-fatal not-found/empty outcome (not NXDOMAIN and not a fatal
        // protected/config error), probe the opposite family with a short cap
        // bounded by `connection_deadline`. If authoritative records exist for
        // the opposite family, suppress IP hints via `FilteredByAddressFamily`;
        // ignore opposite-family errors or probe timeouts so they never stall
        // or abort the wanted-family outcome.
        let opposite_family = match self.address_family {
            AddressFamily::Ipv4Only => Some(AddressFamily::Ipv6Only),
            AddressFamily::Ipv6Only => Some(AddressFamily::Ipv4Only),
            AddressFamily::Any | AddressFamily::PreferIpv4 | AddressFamily::PreferIpv6 => None,
        };
        if has_applicable_hints
            && let Some(probe_family) = opposite_family
            && eligible_for_opposite_probe
            && !should_propagate_candidate_error_with_protection(
                &primary_failure,
                cryptographically_protected,
            )
            && connection_deadline.check().is_ok()
        {
            let clock = connection_deadline.clock();
            let cap_end = clock.now().saturating_add(OPPOSITE_FAMILY_PROBE_CAP);
            let probe_mono_end = match connection_deadline.acquisition_deadline().end() {
                Some(acq_end) => acq_end.min(cap_end),
                None => cap_end,
            };
            let probe_end = Some(clock.to_instant_clamped(probe_mono_end));
            let probe_req = ResolveRequest::new(host, port)
                .with_address_family(probe_family)
                .with_deadline(probe_end);
            let mut probe_fut = pin!(
                resolver
                    .resolve(probe_req)
                    .with_deadline(probe_end)
                    .drive::<R>()
            );
            if let Ok(probe_addrs) = connection_deadline.run::<R, _, _>(probe_fut.as_mut()).await
                && !probe_family.apply(probe_addrs).is_empty()
            {
                return AuthoritativeResolveOutcome::FilteredByAddressFamily(
                    AioductError::InvalidUrl(format!(
                        "cannot resolve {host}:{port}: no {:?} addresses",
                        self.address_family
                    )),
                );
            }
        }

        AuthoritativeResolveOutcome::Failed {
            error: primary_failure,
            cryptographically_protected,
        }
    }

    /// Return `true` when ordinary non-SVCB resolution of `origin_host` tries
    /// `dns_target` as its first lookup candidate (without a search-list
    /// domain being tried ahead of it).
    #[cfg(feature = "rustls")]
    pub(in crate::client) fn origin_resolves_directly(
        &self,
        origin_host: &str,
        dns_target: &str,
    ) -> bool {
        self.resolver.as_ref().is_none_or(|resolver| {
            resolver.__origin_resolves_directly(origin_host, dns_target, RESOLVE_INTERNAL_TOKEN)
        })
    }

    /// Resolve RFC 9460 `HTTPS` service-binding records for `(host, port)`
    /// bounded by `deadline`.
    ///
    /// Short-circuits synchronously with zero observer noise or extra
    /// allocation when no resolver is configured or the resolver returns a
    /// no-op plan (such as `SystemResolver`'s `Unsupported` or `StaticResolver`
    /// local overrides). Deterministically maps outer request/connect deadline
    /// expiry to `Timeout` / `ConnectTimeout`, fails closed on
    /// cryptographically protected DNS errors (RFC 9460 §3.1) and fatal local
    /// errors, and falls back to [`ServiceBindingLookupOutcome::None`] on
    /// transient plaintext DNS errors.
    #[cfg(feature = "rustls")]
    pub(super) async fn resolve_https_service_binding<R: RuntimeCompletion>(
        &self,
        host: &str,
        port: u16,
        deadline: ConnectionDeadline,
        attempt_observer: Option<&AttemptObserver>,
    ) -> Result<ServiceBindingLookupOutcome, AioductError> {
        let Some(resolver) = &self.resolver else {
            return Ok(ServiceBindingLookupOutcome::None);
        };
        if !resolver.__supports_service_binding(RESOLVE_INTERNAL_TOKEN) {
            return Ok(ServiceBindingLookupOutcome::None);
        }
        let query = ServiceBindingQuery::https(host, port).with_deadline(
            dispatch_deadline_to_instant(deadline.acquisition_deadline()),
        );
        let plan = resolver.resolve_service_binding(query);
        if plan.is_noop_for_client() {
            return Ok(ServiceBindingLookupOutcome::None);
        }

        let mut dns_acquisition = attempt_observer
            .and_then(|observer| observer.acquisition_scope(ConnectionAcquisitionPhase::Dns));
        let mut fut = pin!(plan.drive::<R>());
        let result = deadline.run::<R, _, _>(fut.as_mut()).await;
        let protected_dns = fut.as_ref().was_cryptographically_protected();

        match result {
            Ok(answer) => {
                if let Some(acquisition) = &mut dns_acquisition {
                    acquisition.complete();
                }
                if answer.is_empty() {
                    Ok(ServiceBindingLookupOutcome::None)
                } else {
                    Ok(ServiceBindingLookupOutcome::Answer(answer))
                }
            }
            Err(error) => {
                if error.is_timeout() {
                    // Resolve timer-race ambiguity deterministically: check the
                    // outer request deadline first, then outer connect deadline.
                    if let Err(req_timeout) = deadline.request.check() {
                        if let Some(acquisition) = &mut dns_acquisition {
                            acquisition.failed(&req_timeout);
                        }
                        return Err(req_timeout);
                    }
                    if let Err(connect_timeout) = deadline.check() {
                        if let Some(acquisition) = &mut dns_acquisition {
                            acquisition.failed(&connect_timeout);
                        }
                        if protected_dns {
                            return Err(connect_timeout);
                        }
                        return Ok(ServiceBindingLookupOutcome::ConnectTimeoutFallbackEligible);
                    }
                }
                match classify_service_binding_lookup_error(&error, protected_dns) {
                    ServiceBindingLookupDisposition::Fallback => {
                        if let Some(acquisition) = &mut dns_acquisition {
                            if matches!(error.unwrap_context(), AioductError::Unsupported(_)) {
                                acquisition.complete();
                            } else {
                                acquisition.failed(&error);
                            }
                        }
                        #[cfg(feature = "tracing")]
                        tracing::trace!(
                            host = host,
                            port = port,
                            error = %error,
                            "dns.https_service_binding.fallback"
                        );
                        Ok(ServiceBindingLookupOutcome::None)
                    }
                    ServiceBindingLookupDisposition::Propagate => {
                        if let Some(acquisition) = &mut dns_acquisition {
                            acquisition.failed(&error);
                        }
                        Err(error)
                    }
                }
            }
        }
    }

    async fn resolve_with_family<R: RuntimeCompletion>(
        &self,
        host: &str,
        port: u16,
        deadline: Option<Instant>,
        apply_family: impl FnOnce(Vec<std::net::SocketAddr>) -> Vec<std::net::SocketAddr>,
    ) -> Result<Vec<std::net::SocketAddr>, AioductError> {
        #[cfg(feature = "tracing")]
        tracing::trace!(host = host, port = port, "dns.resolve.start");

        let result = if let Some(resolver) = &self.resolver {
            let request = ResolveRequest::new(host, port)
                .with_address_family(self.address_family)
                .with_deadline(deadline);
            resolver
                .resolve(request)
                .drive::<R>()
                .await
                .map_err(|e| map_resolve_error(host, port, e))
        } else {
            Err(AioductError::InvalidUrl(format!(
                "no DNS resolver configured for {host}:{port} — use .resolver() on the builder"
            )))
        };

        // Apply the configured address-family preference to resolver output.
        let result = result.and_then(|addrs| {
            let filtered = apply_family(addrs);
            if filtered.is_empty() {
                Err(AioductError::InvalidUrl(format!(
                    "no {:?} addresses for {host}:{port}",
                    self.address_family
                )))
            } else {
                Ok(filtered)
            }
        });

        #[cfg(feature = "tracing")]
        match &result {
            Ok(addrs) => tracing::trace!(host = host, count = addrs.len(), "dns.resolve.done"),
            Err(e) => tracing::trace!(host = host, error = %e, "dns.resolve.error"),
        }

        result
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) fn cache_alt_svc(
        &self,
        uri: &http::Uri,
        headers: &http::HeaderMap,
        delay: std::time::Duration,
    ) {
        use http::header::ALT_SVC;
        use http::uri::Scheme;

        #[cfg(unix)]
        if self.unix_socket.is_some() {
            return;
        }
        // RFC 7838 §3 & RFC 9110 §5.3: combine all Alt-Svc field lines in the
        // response; any `clear` invalidates all alternatives for this origin.
        if uri.scheme() == Some(&Scheme::HTTPS)
            && let Some(authority) = uri.authority()
            && headers.contains_key(ALT_SVC)
        {
            //= references/rfc/rfc7838.txt#section-3.1
            //# When an alternative service is advertised using Alt-Svc, it is
            //# considered fresh for 24 hours from generation of the message.  This
            //# can be modified with the "ma" (max-age) parameter.
            let age = crate::alt_svc::response_age(headers, delay, self.wall_now_unix());
            //= references/rfc/rfc7838.txt#section-3
            //# A field value containing the special value "clear" indicates that the
            //# origin requests all alternatives for that origin to be invalidated
            //# (including those specified in the same response, in case of an
            //# invalid reply containing both "clear" and alternative services).
            if let Some(entries) = crate::alt_svc::parse_alt_svc_headers_at(
                headers
                    .get_all(ALT_SVC)
                    .iter()
                    .filter_map(|v| v.to_str().ok()),
                age,
                self.alt_svc_cache.now(),
            ) {
                let origin = crate::pool::PoolOrigin::new(Scheme::HTTPS, authority);
                //= references/rfc/rfc7838.txt#section-3.1
                //# When an Alt-Svc response header field is received from an origin, its
                //# value invalidates and replaces all cached alternative services for
                //# that origin.
                self.alt_svc_cache.insert(origin, entries);
            }
        }
    }
}

pub(super) fn check_direct(route: &ProxyDispatchRoute) -> Result<(), AioductError> {
    if route.is_proxied() {
        return Err(AioductError::Unsupported(
            "client-side load balancing is unavailable through a proxy".into(),
        ));
    }
    Ok(())
}

/// Map raw resolver errors onto client-facing `AioductError` values, preserving
/// structured DNS, timeout, and unsupported variants.
fn map_resolve_error(host: &str, port: u16, error: AioductError) -> AioductError {
    match error.unwrap_context() {
        AioductError::Unsupported(_)
        | AioductError::InvalidConfig { .. }
        | AioductError::Entropy { .. } => error,
        #[cfg(any(
            all(feature = "dns", not(target_arch = "wasm32")),
            feature = "__fuzz",
            all(test, not(target_arch = "wasm32"))
        ))]
        e if e.dns().is_some() => error,
        e if e.is_timeout() => error,
        _ => AioductError::InvalidUrl(format!("cannot resolve {host}:{port}: {error}")),
    }
}

pub(super) fn parse_ip_literal(host: &str) -> Option<std::net::IpAddr> {
    host.parse::<std::net::IpAddr>().ok().or_else(|| {
        host.strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .and_then(|host| host.parse::<std::net::Ipv6Addr>().ok())
            .map(std::net::IpAddr::V6)
    })
}
