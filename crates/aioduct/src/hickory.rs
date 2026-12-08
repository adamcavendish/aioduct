mod discovery;

use std::io;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use hickory_resolver::{
    TokioResolver,
    config::{LookupIpStrategy, ResolverConfig, ResolverOpts},
    net::runtime::TokioRuntimeProvider,
};

use crate::runtime::{EndpointAnswers, EndpointQuery, Resolve};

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
    /// If the system configuration cannot be loaded, falls back to
    /// `hickory_resolver`'s default resolver configuration.
    pub fn new() -> Result<Self, crate::AioductError> {
        let system = hickory_resolver::system_conf::read_system_conf();
        #[cfg(feature = "tracing")]
        if let Err(error) = &system {
            tracing::debug!(%error, "hickory.resolver.system_config_fallback");
        }
        let (config, mut opts) = system.unwrap_or_default();
        prefer_ipv4_and_ipv6(&mut opts);
        Self::from_config(config, opts)
    }

    /// Create a resolver from explicit config and options.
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

fn prefer_ipv4_and_ipv6(opts: &mut ResolverOpts) {
    opts.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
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
            "no addresses found",
        ));
    }
    Ok(addrs)
}

// No Default impl — use HickoryResolver::new() which returns Result.

impl Resolve for HickoryResolver {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<SocketAddr>> + Send>> {
        let fut = self.resolve_all(host, port);
        Box::pin(async move {
            let addrs = fut.await?;
            addrs.into_iter().next().ok_or_else(|| {
                io::Error::new(io::ErrorKind::AddrNotAvailable, "no addresses resolved")
            })
        })
    }

    fn resolve_all(
        &self,
        host: &str,
        port: u16,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
        let resolver = self.resolver.clone();
        let host = host.to_owned();
        Box::pin(async move {
            let lookup = resolver
                .lookup_ip(host.as_str())
                .await
                .map_err(|e| io::Error::other(format!("DNS resolution failed: {e}")))?;
            socket_addrs_from_ips(lookup.iter(), port)
        })
    }

    fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointAnswers {
        self.discovery.resolve(self.resolver.clone(), query)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn prefer_ipv4_and_ipv6_overrides_default_strategy() {
        let mut opts = ResolverOpts::default();
        opts.ip_strategy = LookupIpStrategy::Ipv6Only;

        prefer_ipv4_and_ipv6(&mut opts);

        assert_eq!(opts.ip_strategy, LookupIpStrategy::Ipv4AndIpv6);
    }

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
    async fn hickory_resolver_new_succeeds() {
        let resolver = HickoryResolver::new();
        assert!(resolver.is_ok());
    }

    #[tokio::test]
    async fn hickory_resolver_from_config_succeeds() {
        let resolver =
            HickoryResolver::from_config(ResolverConfig::default(), ResolverOpts::default());
        assert!(resolver.is_ok());
    }

    #[tokio::test]
    async fn hickory_resolve_localhost() {
        let resolver = HickoryResolver::new().unwrap();
        let addr = resolver.resolve("localhost", 80).await;
        assert!(addr.is_ok(), "resolve localhost failed: {addr:?}");
        assert_eq!(addr.unwrap().port(), 80);
    }

    #[tokio::test]
    async fn hickory_resolve_all_localhost() {
        let resolver = HickoryResolver::new().unwrap();
        let addrs = resolver.resolve_all("localhost", 8080).await;
        assert!(addrs.is_ok(), "resolve_all localhost failed: {addrs:?}");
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
            .resolve("this.host.definitely.does.not.exist.invalid", 80)
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn hickory_resolve_all_nonexistent_host_errors() {
        let resolver = HickoryResolver::new().unwrap();
        let result = resolver
            .resolve_all("this.host.definitely.does.not.exist.invalid", 80)
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn hickory_resolve_preserves_port() {
        let resolver = HickoryResolver::new().unwrap();
        let addr = resolver.resolve("localhost", 12345).await.unwrap();
        assert_eq!(addr.port(), 12345);
    }

    #[tokio::test]
    async fn hickory_from_config_resolves() {
        let resolver =
            HickoryResolver::from_config(ResolverConfig::default(), ResolverOpts::default())
                .unwrap();
        let addr = resolver.resolve("localhost", 80).await;
        assert!(addr.is_ok());
    }
}
