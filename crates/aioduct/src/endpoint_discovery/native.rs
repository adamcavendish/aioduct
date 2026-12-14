use std::collections::HashMap;
use std::net::IpAddr;

use http::Uri;
use http::uri::Scheme;
use url::Host;

use super::EndpointDiscovery;
use crate::pool::PoolOrigin;
use crate::{AddressFamily, AioductError, EndpointFamilies};

pub(crate) type Origins = HashMap<PoolOrigin, EndpointDiscovery>;

impl EndpointDiscovery {
    pub(crate) fn registrations(
        configs: Vec<Self>,
        family: AddressFamily,
        local: Option<IpAddr>,
    ) -> Result<Origins, AioductError> {
        if let Some(local) = local {
            let bound = if local.is_ipv4() {
                EndpointFamilies::Ipv4
            } else {
                EndpointFamilies::Ipv6
            };
            if !EndpointFamilies::from_policy(family).contains(bound) {
                return Err(AioductError::InvalidEndpointDiscovery(
                    "local_address and address_family have no address family in common",
                ));
            }
        }
        let mut origins = Origins::with_capacity(configs.len());
        for config in configs {
            let origin = parse_origin(&config.origin)?;
            if config.refresh_interval.is_zero() {
                return Err(AioductError::ZeroLimit {
                    field: "endpoint_discovery.refresh_interval",
                });
            }
            if config.min_refresh_interval.is_zero() {
                return Err(AioductError::ZeroLimit {
                    field: "endpoint_discovery.min_refresh_interval",
                });
            }
            if origins.insert(origin, config).is_some() {
                return Err(AioductError::InvalidEndpointDiscovery(
                    "each origin may be registered only once",
                ));
            }
        }
        Ok(origins)
    }
}

fn parse_origin(input: &str) -> Result<PoolOrigin, AioductError> {
    // Uri strips fragments. Url would also fold dot segments and empty
    // credentials away. Check the original spelling before normalization.
    let invalid = || {
        AioductError::InvalidEndpointDiscovery(
            "expected an HTTP(S) origin with a DNS name and optional port",
        )
    };
    if input.contains(['#', '?', '@', '\\']) {
        return Err(invalid());
    }
    let uri: Uri = input.parse().map_err(|_| invalid())?;
    let scheme = uri.scheme().ok_or_else(invalid)?;
    let authority = uri.authority().ok_or_else(invalid)?;
    if (*scheme != Scheme::HTTP && *scheme != Scheme::HTTPS) || uri.path() != "/" {
        return Err(invalid());
    }
    // RFC 3986 §3.2.3 allows only decimal digits. A u16 parser also accepts '+'.
    let host = authority.host();
    if authority.as_str() != host
        && authority
            .port()
            .is_none_or(|port| !port.as_str().bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(invalid());
    }
    // Host parsing catches abbreviated IPv4 literals. DNS host names also
    // require nonempty labels (RFC 3986 §3.2.2). Keep a final dot in the key.
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.len() > 253
        || !matches!(Host::parse(host), Ok(Host::Domain(_)))
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(invalid());
    }
    Ok(PoolOrigin::new(scheme.clone(), authority))
}
