//! Runtime-agnostic Sans-IO DNS network driver entry points and cryptographic
//! RNG.
//!
//! All runtimes (`tokio`, `smol`, `compio`, and custom [`RuntimeCompletion`]
//! implementations) share ONE unified generic driver loop in [`engine`]
//! parameterized over thin [`transport::DnsTransport`] adapters. Only this
//! outer boxing boundary inspects [`ExecutionMode`] (`SendMode` vs
//! `LocalMode`).

#![forbid(unsafe_code)]

#[cfg(feature = "doh")]
mod doh;
#[cfg(feature = "dot")]
mod dot;
mod engine;
#[cfg(any(feature = "dot", feature = "doh"))]
pub(crate) mod tls;
mod transport;

use std::any::TypeId;
use std::sync::Arc;

use crate::dns::machine::exchange::DnsRng;
use crate::dns::resolver::DnsResolverState;
use crate::endpoint_discovery::types::{EndpointQuery, ResolveRequest};
use crate::mode::sealed::{
    RuntimeDiscoveryDispatch, RuntimeResolveDispatch, RuntimeSleepMode, Sealed,
};
use crate::runtime::{
    EndpointAnswers, LocalEndpointAnswers, LocalResolveFuture, RuntimeCompletion, SendResolveFuture,
};

/// Cryptographic [`DnsRng`] backed by OS entropy via `getrandom::fill` for DNS
/// transaction IDs and DNS 0x20 QNAME case bits (RFC 5452 §9.1 / §9.2).
///
/// Batches OS entropy into a 40-byte stack buffer (one syscall covers a 16-bit
/// TXID plus up to 256 bits of 0x20 entropy). If `getrandom::fill` ever returns
/// an error, the failure is recorded so the driver fails closed before sending
/// any query on the wire — never falling back to predictable non-cryptographic
/// PRNG output and never panicking.
pub(crate) struct GetrandomDnsRng {
    buf: [u8; 40],
    offset: usize,
    error: Option<getrandom::Error>,
    #[cfg(test)]
    fail_after_draws: Option<(usize, getrandom::Error)>,
}

impl GetrandomDnsRng {
    /// Construct a fresh cryptographic DNS RNG.
    pub(crate) const fn new() -> Self {
        Self {
            buf: [0u8; 40],
            offset: 40,
            error: None,
            #[cfg(test)]
            fail_after_draws: None,
        }
    }

    /// Take any OS entropy error observed since the last check.
    ///
    /// Callers MUST check this before transmitting any [`LookupAction::SendQuery`]
    /// packet so a lookup fails closed instead of sending predictable TXIDs or
    /// 0x20 case bits.
    pub(super) fn take_error(&mut self) -> Option<getrandom::Error> {
        self.error.take()
    }

    #[cfg(test)]
    pub(super) const fn with_error(error: getrandom::Error) -> Self {
        Self {
            buf: [0u8; 40],
            offset: 40,
            error: Some(error),
            fail_after_draws: None,
        }
    }

    #[cfg(test)]
    pub(super) const fn failing_after_calls(
        successful_calls: usize,
        error: getrandom::Error,
    ) -> Self {
        Self {
            buf: [0u8; 40],
            offset: 40,
            error: None,
            fail_after_draws: Some((successful_calls, error)),
        }
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        if self.error.is_some() {
            return;
        }
        #[cfg(test)]
        if let Some((remaining, err)) = &mut self.fail_after_draws {
            if *remaining == 0 {
                self.error = Some(*err);
                return;
            }
            *remaining -= 1;
        }
        if self.offset.saturating_add(dst.len()) > self.buf.len() {
            match getrandom::fill(&mut self.buf) {
                Ok(()) => self.offset = 0,
                Err(err) => {
                    self.error = Some(err);
                    return;
                }
            }
        }
        let end = self.offset + dst.len();
        if let Some(src) = self.buf.get(self.offset..end) {
            dst.copy_from_slice(src);
            self.offset = end;
        }
    }
}

impl DnsRng for GetrandomDnsRng {
    fn next_u16(&mut self) -> u16 {
        let mut bytes = [0u8; 2];
        self.fill_bytes(&mut bytes);
        u16::from_ne_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_ne_bytes(bytes)
    }
}

struct DnsResolveDispatch {
    state: Arc<DnsResolverState>,
    request: ResolveRequest,
}

impl<R: RuntimeCompletion> RuntimeResolveDispatch<R> for DnsResolveDispatch {
    fn call_send(self) -> SendResolveFuture
    where
        R::Sleep: Send,
    {
        drive_resolve_send::<R>(self.state, self.request)
    }

    fn call_local(self) -> LocalResolveFuture {
        drive_resolve_local::<R>(self.state, self.request)
    }
}

struct DnsEndpointsDispatch {
    state: Arc<DnsResolverState>,
    query: EndpointQuery,
}

impl<R: RuntimeCompletion> RuntimeDiscoveryDispatch<R> for DnsEndpointsDispatch {
    fn call_send(self) -> EndpointAnswers
    where
        R::Sleep: Send,
    {
        drive_endpoints_send::<R>(self.state, self.query)
    }

    fn call_local(self) -> LocalEndpointAnswers {
        drive_endpoints_local::<R>(self.state, self.query)
    }
}

/// Drive a Sans-IO ordinary hostname lookup on runtime `R`, boxing into
/// `R::Mode::ResolveFuture` (`Send` on `TokioRuntime`/`SmolRuntime`, `!Send`
/// on `CompioRuntime`).
pub(crate) fn drive_resolve<R: RuntimeCompletion>(
    state: Arc<DnsResolverState>,
    request: ResolveRequest,
) -> <R::Mode as Sealed>::ResolveFuture {
    <R::Mode as RuntimeSleepMode<R::Sleep>>::dispatch_resolve::<R, _>(DnsResolveDispatch {
        state,
        request,
    })
}

/// Drive a Sans-IO streaming endpoint discovery lookup on runtime `R`, boxing
/// into `R::Mode::DiscoveryAnswers` (`Send + Unpin` on `SendMode`, `!Send + Unpin`
/// on `LocalMode`).
pub(crate) fn drive_endpoints<R: RuntimeCompletion>(
    state: Arc<DnsResolverState>,
    query: EndpointQuery,
) -> <R::Mode as Sealed>::DiscoveryAnswers {
    <R::Mode as RuntimeSleepMode<R::Sleep>>::dispatch_discovery::<R, _>(DnsEndpointsDispatch {
        state,
        query,
    })
}

fn drive_resolve_send<R>(state: Arc<DnsResolverState>, request: ResolveRequest) -> SendResolveFuture
where
    R: RuntimeCompletion,
    R::Sleep: Send,
{
    let runtime_id = TypeId::of::<R>();
    #[cfg(feature = "tokio")]
    if runtime_id == TypeId::of::<crate::runtime::TokioRuntime>() {
        return Box::pin(engine::run_resolve::<transport::TokioTransport>(
            state, request,
        ));
    }
    #[cfg(feature = "smol")]
    if runtime_id == TypeId::of::<crate::runtime::SmolRuntime>() {
        return Box::pin(engine::run_resolve::<transport::SmolTransport>(
            state, request,
        ));
    }
    let _ = runtime_id;
    Box::pin(engine::run_resolve::<transport::AsyncIoTransport<R>>(
        state, request,
    ))
}

fn drive_resolve_local<R: RuntimeCompletion>(
    state: Arc<DnsResolverState>,
    request: ResolveRequest,
) -> LocalResolveFuture {
    let runtime_id = TypeId::of::<R>();
    #[cfg(feature = "compio")]
    if runtime_id == TypeId::of::<crate::runtime::CompioRuntime>() {
        return Box::pin(engine::run_resolve::<transport::CompioTransport>(
            state, request,
        ));
    }
    let _ = runtime_id;
    Box::pin(engine::run_resolve::<transport::AsyncIoTransport<R>>(
        state, request,
    ))
}

fn drive_endpoints_send<R>(state: Arc<DnsResolverState>, query: EndpointQuery) -> EndpointAnswers
where
    R: RuntimeCompletion,
    R::Sleep: Send,
{
    let runtime_id = TypeId::of::<R>();
    #[cfg(feature = "tokio")]
    if runtime_id == TypeId::of::<crate::runtime::TokioRuntime>() {
        return Box::pin(engine::drive_endpoints::<transport::TokioTransport>(
            state, query,
        ));
    }
    #[cfg(feature = "smol")]
    if runtime_id == TypeId::of::<crate::runtime::SmolRuntime>() {
        return Box::pin(engine::drive_endpoints::<transport::SmolTransport>(
            state, query,
        ));
    }
    let _ = runtime_id;
    Box::pin(engine::drive_endpoints::<transport::AsyncIoTransport<R>>(
        state, query,
    ))
}

fn drive_endpoints_local<R: RuntimeCompletion>(
    state: Arc<DnsResolverState>,
    query: EndpointQuery,
) -> LocalEndpointAnswers {
    let runtime_id = TypeId::of::<R>();
    #[cfg(feature = "compio")]
    if runtime_id == TypeId::of::<crate::runtime::CompioRuntime>() {
        return Box::pin(engine::drive_endpoints::<transport::CompioTransport>(
            state, query,
        ));
    }
    let _ = runtime_id;
    Box::pin(engine::drive_endpoints::<transport::AsyncIoTransport<R>>(
        state, query,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn getrandom_dns_rng_produces_distinct_values_across_refills() {
        let mut rng = GetrandomDnsRng::new();
        let mut txids = std::collections::HashSet::new();
        let mut words = std::collections::HashSet::new();
        for _ in 0..32 {
            txids.insert(rng.next_u16());
            words.insert(rng.next_u64());
        }
        assert!(rng.take_error().is_none());
        assert!(txids.len() > 20);
        assert_eq!(words.len(), 32);
    }

    #[test]
    fn getrandom_dns_rng_records_error_and_stops_emitting_entropy() {
        let mut rng = GetrandomDnsRng::with_error(getrandom::Error::UNSUPPORTED);
        assert_eq!(rng.next_u16(), 0);
        assert_eq!(rng.next_u64(), 0);
        assert_eq!(rng.take_error(), Some(getrandom::Error::UNSUPPORTED));
        assert!(rng.take_error().is_none());
    }
}
