mod discovery;

use std::future::Future;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::pin::Pin;

use blocking::unblock;

pub(super) use discovery::discover;
pub(crate) use discovery::for_client;

use super::{EndpointAnswers, EndpointQuery, Resolve};

/// An OS DNS resolver that can run on any native executor.
///
/// Ordinary lookups use the shared worker pool of the `blocking` crate.
/// Endpoint discovery uses a separate, bounded pool across native runtimes.
/// Dropping the answers stops waiting but cannot interrupt an active OS call.
///
/// ```
/// use aioduct::{StaticResolver, SystemResolver};
/// let mut resolver = StaticResolver::with_fallback(SystemResolver);
/// resolver.add("my-svc.local".into(), vec!["10.0.0.1:8080".parse().unwrap()]);
/// ```
pub struct SystemResolver;

fn no_addresses() -> io::Error {
    io::Error::new(io::ErrorKind::AddrNotAvailable, "no addresses found")
}

fn lookup_all(addr: impl ToSocketAddrs) -> io::Result<Vec<SocketAddr>> {
    let addrs: Vec<_> = addr.to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(no_addresses());
    }
    Ok(addrs)
}

impl Resolve for SystemResolver {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<SocketAddr>> + Send>> {
        let host = host.to_owned();
        Box::pin(async move {
            unblock(move || {
                (host.as_str(), port)
                    .to_socket_addrs()?
                    .next()
                    .ok_or_else(no_addresses)
            })
            .await
        })
    }

    fn resolve_all(
        &self,
        host: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
        let host = host.to_owned();
        Box::pin(async move { unblock(move || lookup_all((host.as_str(), port))).await })
    }

    fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointAnswers {
        discover(query)
    }
}

#[cfg(test)]
mod tests;
