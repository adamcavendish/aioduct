use std::net::SocketAddr;
use std::time::Instant;

use http::uri::Authority;

use crate::error::AioductError;
use crate::proxy::ProxyDispatchRoute;
use crate::runtime::{ResolveRequest, RuntimeCompletion};

use super::HttpEngineCore;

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
        self.resolve_all_authority_on::<R>(host, port, None).await
    }

    pub(super) async fn resolve_all_authority_on<R: RuntimeCompletion>(
        &self,
        host: &str,
        port: u16,
        deadline: Option<Instant>,
    ) -> Result<Vec<std::net::SocketAddr>, AioductError> {
        if let Some(ip) = parse_ip_literal(host) {
            return Ok(vec![std::net::SocketAddr::new(ip, port)]);
        }
        self.resolve_with_family::<R>(host, port, deadline, |addrs| {
            self.address_family.apply(addrs)
        })
        .await
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) async fn resolve_h3_authority<R: RuntimeCompletion>(
        &self,
        host: &str,
        port: u16,
        deadline: Option<Instant>,
    ) -> Result<Vec<std::net::SocketAddr>, AioductError> {
        if let Some(ip) = parse_ip_literal(host) {
            // Certificate verification still uses the original IP literal.
            return Ok(vec![std::net::SocketAddr::new(ip.to_canonical(), port)]);
        }
        self.resolve_with_family::<R>(host, port, deadline, |mut addrs| {
            for addr in &mut addrs {
                *addr = crate::h3_transport::transport_addr(*addr);
            }
            self.address_family.apply(addrs)
        })
        .await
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
                .map_err(|e| match e {
                    AioductError::Unsupported(_) => e,
                    #[cfg(any(
                        all(feature = "dns", not(target_arch = "wasm32")),
                        feature = "__fuzz",
                        all(test, not(target_arch = "wasm32"))
                    ))]
                    e if e.dns().is_some() => e,
                    e if e.is_timeout() => e,
                    other => {
                        AioductError::InvalidUrl(format!("cannot resolve {host}:{port}: {other}"))
                    }
                })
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

fn parse_ip_literal(host: &str) -> Option<std::net::IpAddr> {
    host.parse::<std::net::IpAddr>().ok().or_else(|| {
        host.strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .and_then(|host| host.parse::<std::net::Ipv6Addr>().ok())
            .map(std::net::IpAddr::V6)
    })
}
