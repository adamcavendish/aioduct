mod discovery;

use std::io;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::Arc;

use hickory_resolver::{
    TokioResolver,
    config::{LookupIpStrategy, ResolverConfig, ResolverOpts},
    net::runtime::TokioRuntimeProvider,
};

use crate::runtime::{EndpointPlan, EndpointQuery, Resolve, ResolvePlan, ResolveRequest};

/// DNS resolver backed by Hickory DNS (formerly Trust-DNS).
///
/// Requires the `hickory-dns` feature (implies `tokio`).
#[derive(Clone)]
pub struct HickoryResolver {
    resolver: Arc<TokioResolver>,
    discovery: Arc<discovery::Discovery>,
}

impl HickoryResolver {
    /// Create a resolver using the system's DNS configuration.
    ///
    /// Queries AAAA first and A immediately afterwards, in parallel (RFC 8305 §3).
    /// If the system configuration cannot be loaded, falls back to
    /// `hickory_resolver`'s default resolver configuration.
    pub fn new() -> Result<Self, crate::AioductError> {
        let system = hickory_resolver::system_conf::read_system_conf();
        #[cfg(feature = "tracing")]
        if let Err(error) = &system {
            tracing::debug!(%error, "hickory.resolver.system_config_fallback");
        }
        let (config, opts) = system.unwrap_or_default();
        Self::dual_stack(config, opts)
    }

    #[cfg(any(feature = "doh", feature = "dot"))]
    pub(crate) fn from_name_server(
        server: hickory_resolver::config::NameServerConfig,
    ) -> Result<Self, crate::AioductError> {
        let config = ResolverConfig::from_name_servers(vec![server]);
        Self::dual_stack(config, ResolverOpts::default())
    }

    fn dual_stack(
        config: ResolverConfig,
        mut opts: ResolverOpts,
    ) -> Result<Self, crate::AioductError> {
        opts.ip_strategy = LookupIpStrategy::Ipv6AndIpv4;
        Self::from_config(config, opts)
    }

    /// Create a resolver from explicit config and options.
    ///
    /// Use `ResolverOpts::default()` for parallel AAAA and A queries. Endpoint
    /// discovery also supports IPv4-first parallel queries and single-stack
    /// strategies. `Ipv4thenIpv6` and `Ipv6thenIpv4` can skip a family, so
    /// [`Resolve::resolve_endpoints`] returns [`crate::AioductError::Unsupported`]
    /// for either. Ordinary lookups honor all strategies.
    ///
    /// ```no_run
    /// use aioduct::HickoryResolver;
    /// use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
    /// # fn main() -> Result<(), aioduct::AioductError> {
    /// let server = NameServerConfig::udp_and_tcp("192.0.2.53".parse().unwrap());
    /// let config = ResolverConfig::from_name_servers(vec![server]);
    /// let resolver = HickoryResolver::from_config(config, ResolverOpts::default())?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn from_config(
        config: ResolverConfig,
        opts: ResolverOpts,
    ) -> Result<Self, crate::AioductError> {
        let discovery = Arc::new(discovery::Discovery::new(&config, &opts));
        let resolver = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
            .with_options(opts)
            .build()
            .map_err(|error| crate::AioductError::Io(std::io::Error::other(error)))?;
        Ok(Self {
            resolver: Arc::new(resolver),
            discovery,
        })
    }
}

fn socket_addrs_from_ips(
    ips: impl IntoIterator<Item = IpAddr>,
    port: u16,
) -> io::Result<Vec<SocketAddr>> {
    let addrs: Vec<_> = ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "DNS resolution failed: no addresses found",
        ));
    }
    Ok(addrs)
}

// No Default impl — use HickoryResolver::new() which returns Result.

impl Resolve for HickoryResolver {
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
        let resolver = self.resolver.clone();
        let host = request.host;
        let port = request.port;
        let family = request.address_family;
        let deadline = request.deadline;
        ResolvePlan::from_future(async move {
            let lookup = resolver
                .lookup_ip(host.as_str())
                .await
                .map_err(|e| io::Error::other(format!("DNS resolution failed: {e}")))?;
            let addrs = socket_addrs_from_ips(lookup.iter(), port)?;
            let filtered = family.apply(addrs);
            if filtered.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "DNS resolution failed: no addresses matched the requested address family",
                )
                .into());
            }
            Ok(filtered)
        })
        .with_deadline(deadline)
    }

    fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
        self.discovery.resolve(self.resolver.clone(), query)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn socket_addrs_from_ips_preserves_all_addresses() {
        let addrs = socket_addrs_from_ips(
            [
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ],
            443,
        )
        .unwrap();

        assert_eq!(addrs.len(), 2);
        assert_eq!(
            addrs[0],
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443)
        );
        assert_eq!(
            addrs[1],
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443)
        );
    }

    #[test]
    fn socket_addrs_from_ips_rejects_empty_lookup() {
        let err = socket_addrs_from_ips([], 443).unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
    }

    #[tokio::test]
    async fn hickory_system_config_uses_parallel_aaaa_then_a() {
        let resolver = HickoryResolver::new().unwrap();
        assert_eq!(
            resolver.resolver.options().ip_strategy,
            LookupIpStrategy::Ipv6AndIpv4
        );
    }

    #[cfg(feature = "doh")]
    #[tokio::test]
    async fn dns_over_https_uses_parallel_aaaa_then_a() {
        let server = hickory_resolver::config::NameServerConfig::https(
            Ipv4Addr::LOCALHOST.into(),
            Arc::from("dns.test"),
            None,
        );
        let resolver = HickoryResolver::from_name_server(server).unwrap();
        assert_eq!(
            resolver.resolver.options().ip_strategy,
            LookupIpStrategy::Ipv6AndIpv4
        );
    }

    #[cfg(feature = "dot")]
    #[tokio::test]
    async fn dns_over_tls_uses_parallel_aaaa_then_a() {
        let server = hickory_resolver::config::NameServerConfig::tls(
            Ipv4Addr::LOCALHOST.into(),
            Arc::from("dns.test"),
        );
        let resolver = HickoryResolver::from_name_server(server).unwrap();
        assert_eq!(
            resolver.resolver.options().ip_strategy,
            LookupIpStrategy::Ipv6AndIpv4
        );
    }

    #[tokio::test]
    async fn recommended_options_use_parallel_aaaa_then_a() {
        let resolver =
            HickoryResolver::from_config(ResolverConfig::default(), ResolverOpts::default())
                .unwrap();
        assert_eq!(
            resolver.resolver.options().ip_strategy,
            LookupIpStrategy::Ipv6AndIpv4
        );
    }

    #[tokio::test]
    async fn hickory_resolve_localhost() {
        let resolver = HickoryResolver::new().unwrap();
        let addrs = resolver
            .resolve(ResolveRequest::new("localhost", 80))
            .drive::<crate::runtime::TokioRuntime>()
            .await;
        assert!(addrs.is_ok(), "resolve localhost failed: {addrs:?}");
        let addrs = addrs.unwrap();
        assert!(!addrs.is_empty());
        assert_eq!(addrs[0].port(), 80);
    }

    #[tokio::test]
    async fn hickory_resolve_all_localhost() {
        let resolver = HickoryResolver::new().unwrap();
        let addrs = resolver
            .resolve(ResolveRequest::new("localhost", 8080))
            .drive::<crate::runtime::TokioRuntime>()
            .await;
        assert!(addrs.is_ok(), "resolve localhost failed: {addrs:?}");
        let addrs = addrs.unwrap();
        assert!(!addrs.is_empty());
        for addr in &addrs {
            assert_eq!(addr.port(), 8080);
        }
    }

    #[test]
    fn hickory_resolver_clone() {
        let resolver = HickoryResolver::new().unwrap();
        let _cloned = resolver.clone();
    }

    #[tokio::test]
    async fn hickory_resolve_nonexistent_host_errors() {
        let resolver = HickoryResolver::new().unwrap();
        let result = resolver
            .resolve(ResolveRequest::new(
                "this.host.definitely.does.not.exist.invalid",
                80,
            ))
            .drive::<crate::runtime::TokioRuntime>()
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn hickory_resolve_preserves_port() {
        let resolver = HickoryResolver::new().unwrap();
        let addrs = resolver
            .resolve(ResolveRequest::new("localhost", 12345))
            .drive::<crate::runtime::TokioRuntime>()
            .await
            .unwrap();
        assert_eq!(addrs[0].port(), 12345);
    }

    #[tokio::test]
    async fn hickory_from_config_resolves() {
        let resolver =
            HickoryResolver::from_config(ResolverConfig::default(), ResolverOpts::default())
                .unwrap();
        let addrs = resolver
            .resolve(ResolveRequest::new("localhost", 80))
            .drive::<crate::runtime::TokioRuntime>()
            .await;
        assert!(addrs.is_ok());
    }
}
