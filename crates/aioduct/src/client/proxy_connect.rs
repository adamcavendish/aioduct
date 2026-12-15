use std::io;
use std::net::SocketAddr;
use std::time::Instant;

use crate::error::AioductError;
use crate::proxy::{ProxyEndpoint, ProxyEstablishmentPlan, ProxyScheme};
use crate::runtime::{RuntimeCompletion, SocketConfig};
use crate::socks4::{socks4_handshake_async, socks4a_handshake_async};
use crate::socks5::socks5_handshake_async;

use super::HttpEngineCore;
use super::connect_handshake::do_connect_handshake;

mod machine;
mod policy;

pub(super) use machine::{
    ProxyConnectAction, ProxyConnectComplete, ProxyConnectEvent, ProxyConnectMachine,
    ProxyConnectMode, ProxyDialTarget, ProxyNegotiationError,
};
pub(super) use policy::{ProxyNegotiation, ProxyOriginProtocol};

pub(super) struct ProxyConnectCandidates {
    pub(super) first_proxy_addrs: Vec<SocketAddr>,
    pub(super) first_target_addrs: Vec<Option<SocketAddr>>,
    pub(super) second_target_addrs: Vec<Option<SocketAddr>>,
}

impl ProxyConnectCandidates {
    pub(super) async fn resolve<R: RuntimeCompletion, B: 'static>(
        core: &HttpEngineCore<B>,
        plan: &ProxyEstablishmentPlan,
        force_addr: Option<SocketAddr>,
        deadline: Option<Instant>,
    ) -> Result<Self, AioductError> {
        plan.validate_force_addr(force_addr)?;
        let first_proxy = plan.first().endpoint();
        let first_proxy_addrs = core
            .resolve_all_authority_on::<R>(first_proxy.host(), first_proxy.port(), deadline)
            .await?;
        let (first_target, first_target_force_addr) = match plan.second() {
            Some(hop) => (hop.endpoint(), None),
            None => (plan.origin(), force_addr),
        };
        let first_target_addrs = resolve_target::<R, _>(
            core,
            plan.first().scheme(),
            first_target,
            first_target_force_addr,
            deadline,
        )
        .await?;
        let second_target_addrs = if let Some(second) = plan.second() {
            resolve_target::<R, _>(core, second.scheme(), plan.origin(), force_addr, deadline)
                .await?
        } else {
            vec![None]
        };

        Ok(Self {
            first_proxy_addrs,
            first_target_addrs,
            second_target_addrs,
        })
    }
}

/// Run a single HTTP CONNECT, SOCKS4, SOCKS4a, or SOCKS5 handshake over any
/// `hyper::rt` byte stream (`ProxyStreamSend` or `ProxyStreamLocal`).
pub(super) async fn negotiate_proxy_stream<S>(
    mut stream: S,
    negotiation: ProxyNegotiation<'_>,
) -> Result<S, ProxyNegotiationError>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    match negotiation {
        ProxyNegotiation::HttpConnect {
            proxy,
            connect_target,
        } => do_connect_handshake(stream, proxy, connect_target.as_ref())
            .await
            .map_err(ProxyNegotiationError::HttpConnect),
        ProxyNegotiation::Socks4Local { address, auth, .. } => {
            socks4_handshake_async(&mut stream, *address.ip(), address.port(), auth)
                .await
                .map_err(ProxyNegotiationError::Socks4)?;
            Ok(stream)
        }
        ProxyNegotiation::Socks4aRemote { host, port, auth } => {
            socks4a_handshake_async(&mut stream, host, port, auth)
                .await
                .map_err(ProxyNegotiationError::Socks4)?;
            Ok(stream)
        }
        ProxyNegotiation::Socks5 {
            host,
            port,
            auth,
            dns,
            resolved_addr,
            ..
        } => {
            socks5_handshake_async(&mut stream, host, port, auth, dns, resolved_addr)
                .await
                .map_err(ProxyNegotiationError::Socks5)?;
            Ok(stream)
        }
    }
}

async fn resolve_target<R: RuntimeCompletion, B: 'static>(
    core: &HttpEngineCore<B>,
    scheme: &ProxyScheme,
    target: &ProxyEndpoint,
    force_addr: Option<SocketAddr>,
    deadline: Option<Instant>,
) -> Result<Vec<Option<SocketAddr>>, AioductError> {
    if let Some(addr) = force_addr {
        if matches!(scheme, ProxyScheme::Socks4 | ProxyScheme::Socks4a) && !addr.is_ipv4() {
            return Err(AioductError::Unsupported(
                "SOCKS4 cannot connect to an IPv6 force_addr".to_owned(),
            ));
        }
        return Ok(vec![Some(addr)]);
    }

    if !matches!(scheme, ProxyScheme::Socks4 | ProxyScheme::Socks5) {
        return Ok(vec![None]);
    }

    let addrs = core
        .resolve_all_authority_on::<R>(target.host(), target.port(), deadline)
        .await?;
    let candidates = addrs
        .into_iter()
        .filter_map(|addr| match scheme {
            ProxyScheme::Socks4 => addr.is_ipv4().then_some(Some(addr)),
            ProxyScheme::Socks5 => Some(Some(addr)),
            _ => None,
        })
        .collect::<Vec<_>>();

    if candidates.is_empty() {
        let message = match scheme {
            ProxyScheme::Socks4 => format!(
                "SOCKS4 requires a locally resolved IPv4 destination for {}",
                target.connect_target()
            ),
            ProxyScheme::Socks5 => format!(
                "SOCKS5 resolution returned no usable destination addresses for {}",
                target.connect_target()
            ),
            _ => "proxy target resolution returned no usable addresses".to_owned(),
        };
        return Err(AioductError::Io(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            message,
        )));
    }

    Ok(candidates)
}

pub(super) fn configure_proxy_socket<B, S>(
    core: &HttpEngineCore<B>,
    stream: &S,
) -> Result<(), AioductError>
where
    S: SocketConfig,
{
    #[cfg(target_os = "linux")]
    if let Some(ref interface) = core.interface {
        stream.bind_device(interface).map_err(AioductError::Io)?;
    }
    if let Some(time) = core.tcp_keepalive {
        stream
            .set_keepalive(
                time,
                core.tcp_keepalive_interval,
                core.tcp_keepalive_retries,
            )
            .map_err(AioductError::Io)?;
    }
    if core.tcp_fast_open {
        let _ = stream.set_fast_open();
    }
    Ok(())
}
