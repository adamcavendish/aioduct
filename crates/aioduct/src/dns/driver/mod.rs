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
#[cfg(feature = "doh3")]
mod doh3;
#[cfg(any(feature = "doh", all(feature = "dns", feature = "__fuzz")))]
mod doh_http;
#[cfg(feature = "doq")]
mod doq;
#[cfg(feature = "dot")]
mod dot;
mod engine;
pub(crate) use engine::MdnsInterfaceCache;
pub(crate) mod pool;
#[cfg(any(feature = "doq", feature = "doh3"))]
mod quic;
#[cfg(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3"))]
pub(crate) mod tls;
mod transport;
#[cfg(test)]
pub(crate) use transport::LoopbackDnsServer;

#[cfg(all(feature = "dns", feature = "__fuzz"))]
pub(crate) use engine::fuzz_harness as engine_fuzz_harness;
#[cfg(all(feature = "dns", feature = "__fuzz"))]
pub(crate) use pool::doh::fuzz_harness as doh_pool_fuzz_harness;

use std::any::TypeId;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use crate::dns::DnsError;
use crate::dns::machine::exchange::DnsRng;
use crate::dns::resolver::DnsResolverState;
use crate::endpoint_discovery::service_binding::ServiceBindingQuery;
use crate::endpoint_discovery::types::{EndpointQuery, ResolveRequest};
use crate::mode::sealed::{
    RuntimeDiscoveryDispatch, RuntimeResolveDispatch, RuntimeServiceBindingDispatch,
    RuntimeSleepMode, Sealed,
};
use crate::runtime::{
    EndpointAnswers, LocalEndpointAnswers, LocalResolveFuture, LocalServiceBindingFuture,
    RuntimeCompletion, SendResolveFuture, SendServiceBindingFuture,
};

/// Entropy batch buffer size in bytes for [`GetrandomDnsRng`].
const ENTROPY_BUF_LEN: usize = 128;

/// Minimum buffered entropy kept available before entering a locked synchronous
/// state-machine step.
///
/// Two concurrent queries (`AAAA` + `A`) on a maximum-length 253-octet hostname
/// consume at most `2 * (2 + 32) = 68` bytes, and a worst-case SVCB/HTTPS
/// step (1 lazily-seeded 8-byte task `SplitMix64` PRNG for all AliasMode picks
/// and ServiceMode tie shuffles + 34-byte outbound query) consumes at most
/// `42` bytes, so keeping `>= 72` bytes buffered guarantees zero
/// `getrandom::fill` syscalls while holding `cache` + `tracker` mutexes during
/// normal steps.
const MIN_PREFILL_BYTES: usize = 72;

/// Cryptographic [`DnsRng`] backed by OS entropy via `getrandom::fill` for DNS
/// transaction IDs and DNS 0x20 QNAME case bits (RFC 5452 §9.1 / §9.2).
///
/// Batches OS entropy into a 128-byte stack buffer refilled outside resolver
/// mutexes via [`Self::prefill`]. If `getrandom::fill` ever returns an error,
/// [`crate::dns::DnsError::Entropy`] propagates directly with the extracted OS
/// error code and message so the lookup fails closed with zero wire traffic —
/// never falling back to predictable non-cryptographic output and never
/// panicking.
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

    fn fill_array<const N: usize>(&mut self) -> Result<[u8; N], DnsError> {
        const { assert!(N <= ENTROPY_BUF_LEN) };
        if let Some(err) = self.pending_error {
            return Err(DnsError::from_getrandom(err));
        }
        #[cfg(test)]
        if let Some((remaining, err)) = &mut self.fail_after_draws {
            if *remaining == 0 {
                return Err(DnsError::from_getrandom(*err));
            }
            *remaining -= 1;
        }
        if self.offset.saturating_add(N) > self.buf.len() {
            self.refill().map_err(DnsError::from_getrandom)?;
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
    fn next_u16(&mut self) -> Result<u16, DnsError> {
        Ok(u16::from_ne_bytes(self.fill_array::<2>()?))
    }

    fn next_u64(&mut self) -> Result<u64, DnsError> {
        Ok(u64::from_ne_bytes(self.fill_array::<8>()?))
    }
}

struct DnsResolveDispatch {
    state: Arc<DnsResolverState>,
    request: ResolveRequest,
    protected_dns: Option<Arc<AtomicBool>>,
}

impl<R: RuntimeCompletion> RuntimeResolveDispatch<R> for DnsResolveDispatch {
    fn call_send(self) -> SendResolveFuture
    where
        R::Sleep: Send,
    {
        drive_resolve_send::<R>(self.state, self.request, self.protected_dns)
    }

    fn call_local(self) -> LocalResolveFuture {
        drive_resolve_local::<R>(self.state, self.request, self.protected_dns)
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

struct DnsServiceBindingDispatch {
    state: Arc<DnsResolverState>,
    query: ServiceBindingQuery,
    protected_dns: Option<Arc<AtomicBool>>,
}

impl<R: RuntimeCompletion> RuntimeServiceBindingDispatch<R> for DnsServiceBindingDispatch {
    fn call_send(self) -> SendServiceBindingFuture
    where
        R::Sleep: Send,
    {
        drive_service_binding_send::<R>(self.state, self.query, self.protected_dns)
    }

    fn call_local(self) -> LocalServiceBindingFuture {
        drive_service_binding_local::<R>(self.state, self.query, self.protected_dns)
    }
}

/// Drive a Sans-IO ordinary hostname lookup on runtime `R`, boxing into
/// `R::Mode::ResolveFuture` (`Send` on `TokioRuntime`/`SmolRuntime`, `!Send`
/// on `CompioRuntime`).
pub(crate) fn drive_resolve<R: RuntimeCompletion>(
    state: Arc<DnsResolverState>,
    request: ResolveRequest,
    protected_dns: Option<Arc<AtomicBool>>,
) -> <R::Mode as Sealed>::ResolveFuture {
    state.assert_drive_runtime::<R>();
    <R::Mode as RuntimeSleepMode<R::Sleep>>::dispatch_resolve::<R, _>(DnsResolveDispatch {
        state,
        request,
        protected_dns,
    })
}

/// Drive a Sans-IO streaming endpoint discovery lookup on runtime `R`, boxing
/// into `R::Mode::DiscoveryAnswers` (`Send + Unpin` on `SendMode`, `!Send + Unpin`
/// on `LocalMode`).
pub(crate) fn drive_endpoints<R: RuntimeCompletion>(
    state: Arc<DnsResolverState>,
    query: EndpointQuery,
) -> <R::Mode as Sealed>::DiscoveryAnswers {
    state.assert_drive_runtime::<R>();
    <R::Mode as RuntimeSleepMode<R::Sleep>>::dispatch_discovery::<R, _>(DnsEndpointsDispatch {
        state,
        query,
    })
}

/// Drive a Sans-IO RFC 9460 SVCB / HTTPS service-binding lookup on runtime `R`,
/// boxing into `R::Mode::ServiceBindingFuture` (`Send` on `TokioRuntime` /
/// `SmolRuntime`, `!Send` on `CompioRuntime`).
pub(crate) fn drive_service_binding<R: RuntimeCompletion>(
    state: Arc<DnsResolverState>,
    query: ServiceBindingQuery,
    protected_dns: Option<Arc<AtomicBool>>,
) -> <R::Mode as Sealed>::ServiceBindingFuture {
    state.assert_drive_runtime::<R>();
    <R::Mode as RuntimeSleepMode<R::Sleep>>::dispatch_service_binding::<R, _>(
        DnsServiceBindingDispatch {
            state,
            query,
            protected_dns,
        },
    )
}

macro_rules! dispatch_send_transport {
    ($R:ty, $op:ident, $($arg:expr),+ $(,)?) => {{
        let runtime_id = TypeId::of::<$R>();
        #[cfg(feature = "tokio")]
        if runtime_id == TypeId::of::<crate::runtime::TokioRuntime>() {
            return Box::pin(engine::$op::<transport::TokioTransport>($($arg),+));
        }
        #[cfg(feature = "smol")]
        if runtime_id == TypeId::of::<crate::runtime::SmolRuntime>() {
            return Box::pin(engine::$op::<transport::SmolTransport>($($arg),+));
        }
        let _ = runtime_id;
        Box::pin(engine::$op::<transport::AsyncIoTransport<$R>>($($arg),+))
    }};
}

macro_rules! dispatch_local_transport {
    ($R:ty, $op:ident, $($arg:expr),+ $(,)?) => {{
        let runtime_id = TypeId::of::<$R>();
        #[cfg(feature = "compio")]
        if runtime_id == TypeId::of::<crate::runtime::CompioRuntime>() {
            return Box::pin(engine::$op::<transport::CompioTransport>($($arg),+));
        }
        let _ = runtime_id;
        Box::pin(engine::$op::<transport::AsyncIoTransport<$R>>($($arg),+))
    }};
}

fn drive_resolve_send<R>(
    state: Arc<DnsResolverState>,
    request: ResolveRequest,
    protected_dns: Option<Arc<AtomicBool>>,
) -> SendResolveFuture
where
    R: RuntimeCompletion,
    R::Sleep: Send,
{
    dispatch_send_transport!(R, run_resolve, state, request, protected_dns)
}

fn drive_resolve_local<R: RuntimeCompletion>(
    state: Arc<DnsResolverState>,
    request: ResolveRequest,
    protected_dns: Option<Arc<AtomicBool>>,
) -> LocalResolveFuture {
    dispatch_local_transport!(R, run_resolve, state, request, protected_dns)
}

fn drive_endpoints_send<R>(state: Arc<DnsResolverState>, query: EndpointQuery) -> EndpointAnswers
where
    R: RuntimeCompletion,
    R::Sleep: Send,
{
    dispatch_send_transport!(R, drive_endpoints, state, query)
}

fn drive_endpoints_local<R: RuntimeCompletion>(
    state: Arc<DnsResolverState>,
    query: EndpointQuery,
) -> LocalEndpointAnswers {
    dispatch_local_transport!(R, drive_endpoints, state, query)
}

fn drive_service_binding_send<R>(
    state: Arc<DnsResolverState>,
    query: ServiceBindingQuery,
    protected_dns: Option<Arc<AtomicBool>>,
) -> SendServiceBindingFuture
where
    R: RuntimeCompletion,
    R::Sleep: Send,
{
    dispatch_send_transport!(R, run_service_binding, state, query, protected_dns)
}

fn drive_service_binding_local<R: RuntimeCompletion>(
    state: Arc<DnsResolverState>,
    query: ServiceBindingQuery,
    protected_dns: Option<Arc<AtomicBool>>,
) -> LocalServiceBindingFuture {
    dispatch_local_transport!(R, run_service_binding, state, query, protected_dns)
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
        let expected = DnsError::from_getrandom(getrandom::Error::UNSUPPORTED);
        let err_u16 = rng.next_u16().unwrap_err();
        assert_eq!(err_u16, expected);
        assert!(err_u16.is_entropy());
        let err_u64 = rng.next_u64().unwrap_err();
        assert_eq!(err_u64, expected);
        assert_eq!(rng.os_refills, 0);

        // Direct draw without prefill also fails closed with structured `DnsError::Entropy`.
        let mut direct = GetrandomDnsRng::with_error(getrandom::Error::UNSUPPORTED);
        let direct_err = direct.next_u16().unwrap_err();
        assert_eq!(direct_err, expected);

        // Subsequent successful prefill clears `pending_error`.
        rng.injected_error = None;
        rng.prefill();
        assert!(rng.pending_error.is_none());
        assert_eq!(rng.os_refills, 1);
        assert!(rng.next_u16().is_ok());
    }

    #[cfg(debug_assertions)]
    fn fake_runtime_resolver_state() -> Arc<DnsResolverState> {
        use std::net::{Ipv4Addr, SocketAddr};

        use crate::dns::{DnsConfig, DnsResolver, NameServer};
        use crate::runtime::fake::FakeRuntime;

        let ns = NameServer::udp(SocketAddr::from((Ipv4Addr::LOCALHOST, 5353))).unwrap();
        DnsResolver::builder()
            .config(DnsConfig::from_name_servers([ns]))
            .build_for_runtime::<FakeRuntime>()
            .unwrap()
            .state_for_test()
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "MonoClock must match the driving RuntimeCompletion")]
    fn drive_resolve_panics_on_mismatched_runtime_in_debug_builds() {
        use crate::runtime::fake::FakeLocalRuntime;

        drop(drive_resolve::<FakeLocalRuntime>(
            fake_runtime_resolver_state(),
            ResolveRequest::new("127.0.0.1", 443),
            None,
        ));
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "MonoClock must match the driving RuntimeCompletion")]
    fn drive_endpoints_panics_on_mismatched_runtime_in_debug_builds() {
        use crate::endpoint_discovery::types::EndpointSelection;
        use crate::runtime::fake::FakeLocalRuntime;

        let _ = drive_endpoints::<FakeLocalRuntime>(
            fake_runtime_resolver_state(),
            EndpointQuery {
                host: "127.0.0.1".to_owned(),
                port: 443,
                address_family: crate::AddressFamily::Ipv4Only,
                selection: EndpointSelection::Initial,
                timeout: None,
            },
        );
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "MonoClock must match the driving RuntimeCompletion")]
    fn drive_service_binding_panics_on_mismatched_runtime_in_debug_builds() {
        use crate::runtime::fake::FakeLocalRuntime;

        drop(drive_service_binding::<FakeLocalRuntime>(
            fake_runtime_resolver_state(),
            ServiceBindingQuery::https("127.0.0.1", 443),
            None,
        ));
    }

    #[test]
    fn drive_entry_points_accept_system_clock_resolver_on_any_runtime() {
        use std::net::{Ipv4Addr, SocketAddr};

        use futures_util::StreamExt;

        use crate::dns::{DnsConfig, DnsResolver, NameServer};
        use crate::endpoint_discovery::types::EndpointSelection;
        use crate::runtime::fake::FakeLocalRuntime;

        let ns = NameServer::udp(SocketAddr::from((Ipv4Addr::LOCALHOST, 5353))).unwrap();
        let state = DnsResolver::from_config(DnsConfig::from_name_servers([ns])).state_for_test();

        FakeLocalRuntime::enter(|rt| {
            let addrs = rt
                .block_on(drive_resolve::<FakeLocalRuntime>(
                    Arc::clone(&state),
                    ResolveRequest::new("127.0.0.1", 443),
                    None,
                ))
                .unwrap();
            assert_eq!(addrs, vec!["127.0.0.1:443".parse().unwrap()]);

            let mut stream = drive_endpoints::<FakeLocalRuntime>(
                Arc::clone(&state),
                EndpointQuery {
                    host: "127.0.0.1".to_owned(),
                    port: 443,
                    address_family: crate::AddressFamily::Ipv4Only,
                    selection: EndpointSelection::Initial,
                    timeout: None,
                },
            );
            assert!(rt.block_on(stream.next()).is_some());

            let sb = rt
                .block_on(drive_service_binding::<FakeLocalRuntime>(
                    state,
                    ServiceBindingQuery::https("127.0.0.1", 443),
                    None,
                ))
                .unwrap();
            assert!(sb.is_empty());
        });
    }
}
