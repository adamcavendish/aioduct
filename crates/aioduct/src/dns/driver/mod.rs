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
pub(crate) mod pool;
#[cfg(any(feature = "dot", feature = "doh"))]
pub(crate) mod tls;
mod transport;

use std::any::TypeId;
use std::sync::Arc;

use crate::dns::machine::exchange::DnsRng;
use crate::dns::resolver::DnsResolverState;
use crate::endpoint_discovery::types::{EndpointQuery, ResolveRequest};
use crate::error::AioductError;
use crate::mode::sealed::{
    RuntimeDiscoveryDispatch, RuntimeResolveDispatch, RuntimeSleepMode, Sealed,
};
use crate::runtime::{
    EndpointAnswers, LocalEndpointAnswers, LocalResolveFuture, RuntimeCompletion, SendResolveFuture,
};

/// Entropy batch buffer size in bytes for [`GetrandomDnsRng`].
const ENTROPY_BUF_LEN: usize = 128;

/// Minimum buffered entropy kept available before entering a locked synchronous
/// state-machine step.
///
/// Two concurrent queries (`AAAA` + `A`) on a maximum-length 253-octet hostname
/// consume at most `2 * (2 + 32) = 68` bytes, so keeping `>= 72` bytes buffered
/// guarantees zero `getrandom::fill` syscalls while holding `cache` + `tracker`
/// mutexes during normal steps.
const MIN_PREFILL_BYTES: usize = 72;

/// Cryptographic [`DnsRng`] backed by OS entropy via `getrandom::fill` for DNS
/// transaction IDs and DNS 0x20 QNAME case bits (RFC 5452 §9.1 / §9.2).
///
/// Batches OS entropy into a 128-byte stack buffer refilled outside resolver
/// mutexes via [`Self::prefill`]. If `getrandom::fill` ever returns an error,
/// [`AioductError::DnsEntropy`] propagates directly with the original
/// `getrandom::Error` preserved as its source so the lookup fails closed with
/// zero wire traffic — never falling back to predictable non-cryptographic
/// output and never panicking.
pub(crate) struct GetrandomDnsRng {
    buf: [u8; ENTROPY_BUF_LEN],
    offset: usize,
    pending_error: Option<getrandom::Error>,
    #[cfg(test)]
    injected_error: Option<getrandom::Error>,
    #[cfg(test)]
    fail_after_draws: Option<(usize, getrandom::Error)>,
    #[cfg(test)]
    fail_after_refills: Option<(usize, getrandom::Error)>,
    #[cfg(test)]
    os_refills: usize,
}

impl GetrandomDnsRng {
    /// Construct a fresh cryptographic DNS RNG.
    pub(crate) const fn new() -> Self {
        Self {
            buf: [0u8; ENTROPY_BUF_LEN],
            offset: ENTROPY_BUF_LEN,
            pending_error: None,
            #[cfg(test)]
            injected_error: None,
            #[cfg(test)]
            fail_after_draws: None,
            #[cfg(test)]
            fail_after_refills: None,
            #[cfg(test)]
            os_refills: 0,
        }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.offset)
    }

    /// Ensure at least [`MIN_PREFILL_BYTES`] bytes of OS entropy are buffered
    /// before entering a locked synchronous state-machine step.
    ///
    /// Any `getrandom::fill` error is recorded in `pending_error` (emptying the
    /// buffer) and returned only if the step actually draws entropy, so
    /// entropy-free paths (IP literals, `/etc/hosts`, cache hits, DoH `id = 0`,
    /// and final responses) succeed while entropy-consuming paths fail closed
    /// immediately with zero in-lock `getrandom` syscalls.
    pub(super) fn prefill(&mut self) {
        if self.remaining() >= MIN_PREFILL_BYTES && self.pending_error.is_none() {
            return;
        }
        if let Err(err) = self.refill() {
            self.pending_error = Some(err);
        }
    }

    #[cfg(test)]
    pub(super) const fn with_error(error: getrandom::Error) -> Self {
        Self {
            buf: [0u8; ENTROPY_BUF_LEN],
            offset: ENTROPY_BUF_LEN,
            pending_error: None,
            injected_error: Some(error),
            fail_after_draws: None,
            fail_after_refills: None,
            os_refills: 0,
        }
    }

    #[cfg(test)]
    pub(super) const fn failing_after_calls(
        successful_calls: usize,
        error: getrandom::Error,
    ) -> Self {
        Self {
            buf: [0u8; ENTROPY_BUF_LEN],
            offset: ENTROPY_BUF_LEN,
            pending_error: None,
            injected_error: None,
            fail_after_draws: Some((successful_calls, error)),
            fail_after_refills: None,
            os_refills: 0,
        }
    }

    #[cfg(test)]
    pub(super) const fn failing_after_refills(
        successful_refills: usize,
        error: getrandom::Error,
    ) -> Self {
        Self {
            buf: [0u8; ENTROPY_BUF_LEN],
            offset: ENTROPY_BUF_LEN,
            pending_error: None,
            injected_error: None,
            fail_after_draws: None,
            fail_after_refills: Some((successful_refills, error)),
            os_refills: 0,
        }
    }

    fn refill(&mut self) -> Result<(), getrandom::Error> {
        #[cfg(test)]
        if let Some(err) = self.injected_error {
            self.offset = self.buf.len();
            return Err(err);
        }
        #[cfg(test)]
        if let Some((remaining_refills, err)) = &mut self.fail_after_refills {
            if *remaining_refills == 0 {
                self.offset = self.buf.len();
                return Err(*err);
            }
            *remaining_refills -= 1;
        }
        if let Err(err) = getrandom::fill(&mut self.buf) {
            self.offset = self.buf.len();
            return Err(err);
        }
        self.offset = 0;
        self.pending_error = None;
        #[cfg(test)]
        {
            self.os_refills += 1;
        }
        Ok(())
    }

    fn fill_array<const N: usize>(&mut self) -> Result<[u8; N], AioductError> {
        const { assert!(N <= ENTROPY_BUF_LEN) };
        if let Some(err) = self.pending_error {
            return Err(AioductError::DnsEntropy(Box::new(err)));
        }
        #[cfg(test)]
        if let Some((remaining, err)) = &mut self.fail_after_draws {
            if *remaining == 0 {
                return Err(AioductError::DnsEntropy(Box::new(*err)));
            }
            *remaining -= 1;
        }
        if self.offset.saturating_add(N) > self.buf.len() {
            self.refill()
                .map_err(|err| AioductError::DnsEntropy(Box::new(err)))?;
        }
        let mut out = [0u8; N];
        for (dst, src) in out.iter_mut().zip(self.buf.iter().skip(self.offset)) {
            *dst = *src;
        }
        self.offset += N;
        Ok(out)
    }
}

impl DnsRng for GetrandomDnsRng {
    fn next_u16(&mut self) -> Result<u16, AioductError> {
        Ok(u16::from_ne_bytes(self.fill_array::<2>()?))
    }

    fn next_u64(&mut self) -> Result<u64, AioductError> {
        Ok(u64::from_ne_bytes(self.fill_array::<8>()?))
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
            txids.insert(rng.next_u16().unwrap());
            words.insert(rng.next_u64().unwrap());
        }
        assert!(txids.len() > 20);
        assert_eq!(words.len(), 32);
        assert!(rng.os_refills >= 2);
    }

    #[test]
    fn getrandom_dns_rng_prefill_covers_dual_stack_max_step_without_in_step_refill() {
        let mut rng = GetrandomDnsRng::new();
        assert_eq!(rng.os_refills, 0);

        rng.prefill();
        assert!(rng.pending_error.is_none());
        assert_eq!(rng.os_refills, 1);

        // Two worst-case queries (AAAA + A, 253-octet names) draw 2 * (2 + 32) = 68 bytes.
        for _ in 0..2 {
            let _ = rng.next_u16().unwrap();
            for _ in 0..4 {
                let _ = rng.next_u64().unwrap();
            }
        }
        assert_eq!(
            rng.os_refills, 1,
            "prefilled entropy must cover a dual-stack step with zero in-step getrandom syscalls"
        );
        assert_eq!(rng.remaining(), ENTROPY_BUF_LEN - 68);

        // Remaining (60) < MIN_PREFILL_BYTES (72), so next prefill tops up outside locks.
        rng.prefill();
        assert!(rng.pending_error.is_none());
        assert_eq!(rng.os_refills, 2);
        assert_eq!(rng.remaining(), ENTROPY_BUF_LEN);

        // Calling prefill again when >= 72 bytes remain is a no-op.
        rng.prefill();
        assert_eq!(rng.os_refills, 2);
    }

    #[test]
    fn getrandom_dns_rng_defers_prefill_error_and_recovers_on_successful_refill() {
        let mut rng = GetrandomDnsRng::with_error(getrandom::Error::UNSUPPORTED);
        rng.prefill();
        assert_eq!(rng.pending_error, Some(getrandom::Error::UNSUPPORTED));
        assert_eq!(rng.remaining(), 0);
        let err_u16 = rng.next_u16().unwrap_err();
        assert!(matches!(err_u16, AioductError::DnsEntropy(_)));
        assert_eq!(
            err_u16.root_cause().downcast_ref::<getrandom::Error>(),
            Some(&getrandom::Error::UNSUPPORTED)
        );
        let err_u64 = rng.next_u64().unwrap_err();
        assert!(matches!(err_u64, AioductError::DnsEntropy(_)));
        assert_eq!(
            err_u64.root_cause().downcast_ref::<getrandom::Error>(),
            Some(&getrandom::Error::UNSUPPORTED)
        );
        assert_eq!(rng.os_refills, 0);

        // Direct draw without prefill also fails closed and preserves `getrandom::Error`.
        let mut direct = GetrandomDnsRng::with_error(getrandom::Error::UNSUPPORTED);
        let direct_err = direct.next_u16().unwrap_err();
        assert!(matches!(direct_err, AioductError::DnsEntropy(_)));
        assert_eq!(
            direct_err.root_cause().downcast_ref::<getrandom::Error>(),
            Some(&getrandom::Error::UNSUPPORTED)
        );

        // Subsequent successful prefill clears `pending_error`.
        rng.injected_error = None;
        rng.prefill();
        assert!(rng.pending_error.is_none());
        assert_eq!(rng.os_refills, 1);
        assert!(rng.next_u16().is_ok());
    }
}
