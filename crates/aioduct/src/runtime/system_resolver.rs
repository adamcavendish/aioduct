mod discovery;

use std::io;
use std::net::{SocketAddr, ToSocketAddrs};

use blocking::unblock;

pub(crate) use discovery::for_client;
pub(super) use discovery::{Client, ClientScopedStream, discover};

use super::{EndpointPlan, EndpointQuery, Resolve, ResolvePlan, ResolveRequest};
use crate::AddressFamily;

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
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "failed to resolve: no addresses found",
    )
}

fn no_addresses_for_family() -> io::Error {
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "failed to resolve: no addresses matched the requested address family",
    )
}

pub(super) fn finalize_resolved_addrs(
    addrs: Vec<SocketAddr>,
    family: AddressFamily,
) -> io::Result<Vec<SocketAddr>> {
    if addrs.is_empty() {
        return Err(no_addresses());
    }
    let filtered = family.apply(addrs);
    if filtered.is_empty() {
        return Err(no_addresses_for_family());
    }
    Ok(filtered)
}

fn lookup_all(addr: impl ToSocketAddrs) -> io::Result<Vec<SocketAddr>> {
    let addrs: Vec<_> = addr.to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(no_addresses());
    }
    Ok(addrs)
}

impl Resolve for SystemResolver {
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
        let host = request.host;
        let port = request.port;
        let family = request.address_family;
        let deadline = request.deadline;
        ResolvePlan::from_future(async move {
            let addrs = unblock(move || lookup_all((host.as_str(), port))).await?;
            Ok(finalize_resolved_addrs(addrs, family)?)
        })
        .with_deadline(deadline)
    }

    fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
        discover(query)
    }

    #[cfg(feature = "rustls")]
    fn __supports_service_binding(&self, _token: super::ResolveInternalToken) -> bool {
        false
    }
}

#[cfg(test)]
mod tests;
