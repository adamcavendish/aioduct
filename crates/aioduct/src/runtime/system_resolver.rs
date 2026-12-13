use std::future::Future;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::pin::Pin;

use blocking::unblock;

use super::{EndpointAnswers, EndpointQuery, Resolve, endpoint_resolution::system_list_answers};

/// An OS DNS resolver that can run on any native executor.
///
/// Explicit system lookups use the shared worker pool of the `blocking` crate.
/// Clients without an explicit resolver use their runtime's own DNS adapter.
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
        system_list_answers(self.resolve_all(&query.host, query.port), query)
    }
}

#[cfg(test)]
mod tests;
