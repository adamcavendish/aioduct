//! Shared RFC 9460 `HTTPS` service-binding dispatch helpers for `HttpEngine`.
//!
//! Unifies three-tier address establishment (Additional glue, authoritative
//! `A`/`AAAA`, and randomized IP hints), pooled warm/coalesced dispatch loops,
//! and `LocalMode` TCP candidate execution while preserving strict auto-`Send`
//! bounds in `SendMode`.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Uri};

use crate::ServiceBindingAnswer;
use crate::error::AioductError;
use crate::h2c_probe::H2cProbeToken;
use crate::mode::ExecutionMode;
use crate::observer::{AttemptObserver, ConnectionAcquisitionPhase, Observer};
use crate::pool::{
    ActiveReservation, PoolKey, PooledConnection, RejectedAlias, RetryPeers, TcpAdmission, TcpReuse,
};
use crate::runtime::RuntimeCompletion;
use crate::timeout::FirstByte;
use crate::tls::RustlsConnector;

use super::super::connect_protocol::ConnectProtocolMode;
use super::super::connection_lifecycle::{
    DispatchOutcome, observe_pool_lookup_result, observe_pool_lookup_start,
};
use super::super::direct::DirectRoute;
use super::super::proxy_connect::ProxyMode;
use super::super::replay::{RequestReplayPolicy, StaleReplayBudget};
use super::super::resolve::AuthoritativeResolveOutcome;
use super::super::service_binding::{
    ServiceBindingCandidate, ServiceBindingEligibilityInput, Tier2DeadlineState,
    Tier2ResolveDisposition, classify_tier2_resolve_error, filter_untried_addrs,
    select_additional_addrs, select_hint_addrs, should_propagate_candidate_error,
    should_query_https_service_binding,
};
use super::super::{
    AttemptTimeouts, ConnectionDeadline, DispatchDeadline, HttpEngine, HttpEngineCore,
};
use super::{
    DispatchTransportMode, EstablishTcpContext, FreshSendContext, PooledDispatchContext,
    PooledDispatchStep,
};

/// Mutable dispatch progress carried across RFC 9460 service-binding stages
/// and ordinary fallback without duplicating per-field plumbing.
pub(in crate::client) struct ServiceBindingDispatchState {
    pub(in crate::client) connection_deadline: ConnectionDeadline,
    pub(in crate::client) recovery: DispatchDeadline,
    pub(in crate::client) fresh_after_pooled_recovery: bool,
    pub(in crate::client) pool_miss_recorded: bool,
    pub(in crate::client) pool_lookup_observed: bool,
}

impl ServiceBindingDispatchState {
    pub(in crate::client) fn new(
        connection_deadline: ConnectionDeadline,
        recovery: DispatchDeadline,
    ) -> Self {
        Self {
            connection_deadline,
            recovery,
            fresh_after_pooled_recovery: false,
            pool_miss_recorded: false,
            pool_lookup_observed: false,
        }
    }
}

/// Check `connection_deadline` inside a candidate dial tier: hard outer
/// deadlines (`Timeout`, `ReadTimeout`) propagate immediately as `Err`, while
/// `ConnectTimeout` returns `Ok(Some(err))` so the candidate loop can perform
/// opportunistic QUIC -> TCP connect-budget fallback.
pub(in crate::client) fn check_candidate_deadline(
    deadline: ConnectionDeadline,
) -> Result<Option<AioductError>, AioductError> {
    match deadline.check() {
        Ok(()) => Ok(None),
        Err(error) if should_propagate_candidate_error(&error) => Err(error),
        Err(error) => Ok(Some(error)),
    }
}

/// Fallback error when all address tiers for a service-binding candidate yield
/// no usable addresses without producing a more specific transport error.
pub(in crate::client) fn no_usable_service_binding_addrs() -> AioductError {
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "failed to resolve: no addresses found",
    )
    .into()
}

/// Outcome of one address tier inside [`run_three_tier_service_binding`].
pub(in crate::client) enum ServiceBindingTierOutcome<T> {
    Done(T),
    Failed(AioductError),
}

/// Outcome of running all three RFC 9460 address tiers for one candidate.
pub(in crate::client) enum ThreeTierOutcome<T> {
    Done(T),
    Failed {
        error: AioductError,
        /// `true` when authoritative `A`/`AAAA` resolution for `TargetName`
        /// yielded usable addresses that were attempted (so an equivalent
        /// non-SVCB attempt to the same origin target is redundant).
        authoritative_target_attempted: bool,
    },
}

/// Transport-specific hooks for [`run_three_tier_service_binding`], shared
/// between TLS-over-TCP (both `SendMode` and `LocalMode`) and HTTP/3 (`SendMode`).
pub(in crate::client) trait ServiceBindingDialer<R: RuntimeCompletion> {
    type Outcome;

    fn route_lost_outcome(&self) -> Option<Self::Outcome> {
        None
    }

    fn attempt_addrs(
        &mut self,
        addrs: Vec<SocketAddr>,
        connection_deadline: &mut ConnectionDeadline,
    ) -> impl Future<Output = Result<ServiceBindingTierOutcome<Self::Outcome>, AioductError>>;
}

/// Execute RFC 9460 three-tier address establishment for one candidate:
///
/// 1. Additional-section 1-RTT glue (RFC 9460 §§4.2, 5),
/// 2. Authoritative `A`/`AAAA` lookup for `TargetName`, ignoring IP hints when
///    authoritative records exist (even if filtered by `AddressFamily`, RFC 9460 §7.3)
///    and failing closed on protected DNS errors (RFC 9460 §3.1),
/// 3. Randomized `ipv6hint`/`ipv4hint` fallback when `A`/`AAAA` returned no
///    authoritative records (RFC 9460 §7.3).
pub(in crate::client) async fn run_three_tier_service_binding<R, B, D>(
    core: &HttpEngineCore<B>,
    answer: &ServiceBindingAnswer,
    candidate: &ServiceBindingCandidate,
    observer: Option<&AttemptObserver>,
    connection_deadline: &mut ConnectionDeadline,
    mut dialer: D,
) -> Result<ThreeTierOutcome<D::Outcome>, AioductError>
where
    R: RuntimeCompletion,
    D: ServiceBindingDialer<R>,
{
    let address_family = core.address_family;
    let mut tried_addrs: Vec<SocketAddr> = Vec::new();
    let mut last_err: Option<AioductError> = None;

    // Tier 1: Additional-section 1-RTT glue.
    let additional = select_additional_addrs(answer, candidate, address_family);
    if !additional.is_empty() {
        if let Some(expired) = check_candidate_deadline(*connection_deadline)? {
            return Ok(ThreeTierOutcome::Failed {
                error: expired,
                authoritative_target_attempted: false,
            });
        }
        match dialer
            .attempt_addrs(additional.clone(), connection_deadline)
            .await?
        {
            ServiceBindingTierOutcome::Done(outcome) => {
                return Ok(ThreeTierOutcome::Done(outcome));
            }
            ServiceBindingTierOutcome::Failed(error) => {
                tried_addrs.extend(additional);
                last_err = Some(error);
            }
        }
    }

    if let Some(expired) = check_candidate_deadline(*connection_deadline)? {
        return Ok(ThreeTierOutcome::Failed {
            error: last_err.unwrap_or(expired),
            authoritative_target_attempted: false,
        });
    }

    // Tier 2: Authoritative `A`/`AAAA` lookup for `TargetName`.
    let has_additional_for_target = !answer
        .additional_addresses_for(&candidate.dns_target)
        .is_empty();
    let mut dns_acquisition =
        observer.and_then(|obs| obs.acquisition_scope(ConnectionAcquisitionPhase::Dns));
    let resolved = core
        .resolve_service_binding_target::<R>(
            &candidate.dns_target,
            candidate.port,
            *connection_deadline,
            candidate.transport,
            candidate.has_applicable_hints(address_family) && !has_additional_for_target,
        )
        .await;
    if let Some(acquisition) = &mut dns_acquisition {
        match &resolved {
            AuthoritativeResolveOutcome::Addrs(_) => acquisition.complete(),
            AuthoritativeResolveOutcome::FilteredByAddressFamily(err) => {
                acquisition.failed(err);
            }
            AuthoritativeResolveOutcome::Failed { error, .. } => acquisition.failed(error),
        }
    }

    match resolved {
        AuthoritativeResolveOutcome::Addrs(addrs) => {
            //= references/rfc/rfc9460.txt#section-7.3
            //# If A and AAAA records for TargetName
            //# are locally available, the client SHOULD ignore these hints.
            let untried = filter_untried_addrs(addrs, &tried_addrs);
            if !untried.is_empty() {
                if let Some(expired) = check_candidate_deadline(*connection_deadline)? {
                    return Ok(ThreeTierOutcome::Failed {
                        error: last_err.unwrap_or(expired),
                        authoritative_target_attempted: false,
                    });
                }
                match dialer.attempt_addrs(untried, connection_deadline).await? {
                    ServiceBindingTierOutcome::Done(outcome) => {
                        return Ok(ThreeTierOutcome::Done(outcome));
                    }
                    ServiceBindingTierOutcome::Failed(error) => {
                        last_err = Some(error);
                    }
                }
            }
            return Ok(ThreeTierOutcome::Failed {
                error: last_err.unwrap_or_else(no_usable_service_binding_addrs),
                authoritative_target_attempted: true,
            });
        }
        AuthoritativeResolveOutcome::FilteredByAddressFamily(error) => {
            // Authoritative `A`/`AAAA` records exist for `TargetName`, but none
            // matched the client's `AddressFamily`. Still ignore IP hints per
            // RFC 9460 §7.3.
            return Ok(ThreeTierOutcome::Failed {
                error: last_err.unwrap_or(error),
                authoritative_target_attempted: false,
            });
        }
        AuthoritativeResolveOutcome::Failed {
            error,
            cryptographically_protected,
        } => {
            let deadline_state = if connection_deadline.request.check().is_err() {
                Tier2DeadlineState::RequestExpired
            } else if connection_deadline.check().is_err() {
                Tier2DeadlineState::ConnectExpired
            } else {
                Tier2DeadlineState::None
            };
            if deadline_state != Tier2DeadlineState::RequestExpired
                && let Some(outcome) = dialer.route_lost_outcome()
            {
                if deadline_state == Tier2DeadlineState::ConnectExpired {
                    if cryptographically_protected {
                        return Err(AioductError::ConnectTimeout);
                    }
                    return Ok(ThreeTierOutcome::Failed {
                        error: AioductError::ConnectTimeout,
                        authoritative_target_attempted: false,
                    });
                }
                return Ok(ThreeTierOutcome::Done(outcome));
            }
            match classify_tier2_resolve_error(&error, cryptographically_protected, deadline_state)
            {
                Tier2ResolveDisposition::Propagate => {
                    connection_deadline.request.check()?;
                    return Err(error);
                }
                Tier2ResolveDisposition::FailCandidateConnectTimeout => {
                    return Ok(ThreeTierOutcome::Failed {
                        error: AioductError::ConnectTimeout,
                        authoritative_target_attempted: false,
                    });
                }
                Tier2ResolveDisposition::FallbackToHintsOrNext => {
                    last_err = Some(error);
                }
            }
        }
    }

    if let Some(expired) = check_candidate_deadline(*connection_deadline)? {
        return Ok(ThreeTierOutcome::Failed {
            error: last_err.unwrap_or(expired),
            authoritative_target_attempted: false,
        });
    }

    // RFC 9460 §7.3: if A or AAAA records for TargetName are already locally
    // available in the HTTPS response's Additional section (even if filtered
    // out by `address_family`), still ignore IP hints.
    if has_additional_for_target {
        return Ok(ThreeTierOutcome::Failed {
            error: last_err.unwrap_or_else(no_usable_service_binding_addrs),
            authoritative_target_attempted: false,
        });
    }

    // Tier 3: Randomized `ipv6hint`/`ipv4hint` fallback when `A`/`AAAA`
    // returned no authoritative records (RFC 9460 §7.3).
    let hints = select_hint_addrs(candidate, address_family, core.fill_random)?;
    let untried_hints = filter_untried_addrs(hints, &tried_addrs);
    if !untried_hints.is_empty() {
        match dialer
            .attempt_addrs(untried_hints, connection_deadline)
            .await?
        {
            ServiceBindingTierOutcome::Done(outcome) => {
                return Ok(ThreeTierOutcome::Done(outcome));
            }
            ServiceBindingTierOutcome::Failed(error) => {
                last_err = Some(error);
            }
        }
    }

    Ok(ThreeTierOutcome::Failed {
        error: last_err.unwrap_or_else(no_usable_service_binding_addrs),
        authoritative_target_attempted: false,
    })
}

/// Established TCP/TLS service-binding connection paired with its active pool
/// reservation for immediate publishing and request dispatch.
pub(in crate::client) struct EstablishedServiceBindingTcp<B> {
    pub(in crate::client) connection: PooledConnection<B>,
    pub(in crate::client) probe: Option<Box<H2cProbeToken>>,
    pub(in crate::client) active: ActiveReservation<B>,
}

/// Outcome of attempting to establish or reuse a single RFC 9460 TCP/TLS
/// service-binding candidate across Additional glue, `A`/`AAAA`, and IP hints.
pub(in crate::client) enum ServiceBindingTcpAttempt<B> {
    Established(Box<EstablishedServiceBindingTcp<B>>),
    Reused(Box<PooledConnection<B>>),
    Failed {
        error: AioductError,
        authoritative_target_attempted: bool,
    },
}

/// Inputs for attempting one `TlsOverTcp` [`ServiceBindingCandidate`] via
/// [`HttpEngine::try_establish_service_binding_tcp_candidate`].
pub(in crate::client) struct ServiceBindingTcpContext<'a> {
    pub(in crate::client) candidate: &'a ServiceBindingCandidate,
    pub(in crate::client) answer: &'a ServiceBindingAnswer,
    pub(in crate::client) cand_key: &'a PoolKey,
    pub(in crate::client) direct: &'a DirectRoute<'a>,
    pub(in crate::client) reuse: bool,
    pub(in crate::client) version_fallback: bool,
    pub(in crate::client) alias_tls: Option<&'a RustlsConnector>,
    pub(in crate::client) excluded: Option<&'a RejectedAlias>,
    pub(in crate::client) pool_miss_recorded: &'a mut bool,
    pub(in crate::client) connection_deadline: &'a mut ConnectionDeadline,
}

/// Checkout strategy used when [`HttpEngine::dispatch_pooled_service_binding`]
/// receives [`PooledDispatchStep::Reacquire`].
#[derive(Clone, Copy)]
pub(in crate::client) enum ServiceBindingReacquire {
    #[cfg(all(feature = "http3", feature = "rustls"))]
    H3,
    Tcp {
        version_fallback: bool,
    },
    LocalTcp,
}

/// Inputs for [`HttpEngine::dispatch_pooled_service_binding`].
pub(in crate::client) struct PooledServiceBindingContext<'a> {
    pub(in crate::client) original_uri: &'a Uri,
    pub(in crate::client) host: &'a str,
    pub(in crate::client) replay_body: Option<&'a Bytes>,
    pub(in crate::client) timeouts: AttemptTimeouts,
    pub(in crate::client) write_timeout: Option<Duration>,
    pub(in crate::client) first_byte_timeout: Option<&'a FirstByte>,
    pub(in crate::client) sign_stale_retries: bool,
    pub(in crate::client) replay_policy: RequestReplayPolicy,
    pub(in crate::client) can_stale_retry: bool,
    pub(in crate::client) can_use_pooled_connection: bool,
    pub(in crate::client) allow_h3_version_fallback: bool,
    pub(in crate::client) h3_advertised: bool,
    pub(in crate::client) alt_svc_match_key: Option<&'a PoolKey>,
    pub(in crate::client) reacquire: ServiceBindingReacquire,
    pub(in crate::client) attempt_observer: Option<&'a AttemptObserver>,
    pub(in crate::client) budget: &'a mut StaleReplayBudget,
    pub(in crate::client) retry_peers: Option<&'a mut RetryPeers>,
    pub(in crate::client) capture_retry_after_receipt: bool,
    pub(in crate::client) capture_cache_request_time: bool,
}

/// Outcome of driving one checked-out service-binding connection (including any
/// `Reacquire` loop on the same key) via [`HttpEngine::dispatch_pooled_service_binding`].
pub(in crate::client) enum PooledServiceBindingOutcome<M: ExecutionMode> {
    Done(Box<DispatchOutcome<M::BoxBody, M>>),
    NeedFresh {
        request: Request<M::BoxBody>,
        clear_h3_alt_svc: bool,
    },
}

/// Inputs for executing a TCP-only RFC 9460 service-binding candidate list via
/// [`HttpEngine::dispatch_tcp_service_binding_candidates`].
pub(in crate::client) struct TcpServiceBindingDispatchContext<'a> {
    pub(in crate::client) base_pool_key: &'a PoolKey,
    pub(in crate::client) direct: &'a DirectRoute<'a>,
    pub(in crate::client) can_use_pooled_connection: bool,
    pub(in crate::client) can_stale_retry: bool,
    pub(in crate::client) replay_policy: RequestReplayPolicy,
    pub(in crate::client) original_uri: &'a Uri,
    pub(in crate::client) replay_body: Option<&'a Bytes>,
    pub(in crate::client) timeouts: AttemptTimeouts,
    pub(in crate::client) write_timeout: Option<Duration>,
    pub(in crate::client) first_byte_timeout: Option<&'a FirstByte>,
    pub(in crate::client) sign_stale_retries: bool,
    pub(in crate::client) attempt_observer: Option<&'a AttemptObserver>,
    pub(in crate::client) budget: &'a mut StaleReplayBudget,
    pub(in crate::client) retry_peers: Option<&'a mut RetryPeers>,
    pub(in crate::client) capture_retry_after_receipt: bool,
    pub(in crate::client) capture_cache_request_time: bool,
}

/// Failure payload returned when a single TLS-over-TCP candidate cannot be
/// established or recovered.
pub(in crate::client) struct SingleTcpCandidateFailure<M: ExecutionMode> {
    pub(in crate::client) request: Request<M::BoxBody>,
    pub(in crate::client) error: AioductError,
    pub(in crate::client) authoritative_target_attempted: bool,
}

/// Outcome of executing a single TLS-over-TCP RFC 9460 service-binding
/// candidate across establishment, fresh send, and pooled reuse recovery.
pub(in crate::client) enum SingleTcpCandidateOutcome<M: ExecutionMode> {
    Done(Box<DispatchOutcome<M::BoxBody, M>>),
    Failed(Box<SingleTcpCandidateFailure<M>>),
}

/// Inputs for [`HttpEngine::dispatch_tcp_service_binding_candidate`].
pub(in crate::client) struct SingleTcpCandidateContext<'a> {
    pub(in crate::client) candidate: &'a ServiceBindingCandidate,
    pub(in crate::client) answer: &'a ServiceBindingAnswer,
    pub(in crate::client) cand_key: PoolKey,
    pub(in crate::client) direct: &'a DirectRoute<'a>,
    pub(in crate::client) version_fallback: bool,
    pub(in crate::client) alias_tls: Option<&'a RustlsConnector>,
    pub(in crate::client) excluded: Option<&'a RejectedAlias>,
    pub(in crate::client) reacquire: ServiceBindingReacquire,
    pub(in crate::client) can_use_pooled_connection: bool,
    pub(in crate::client) can_stale_retry: bool,
    pub(in crate::client) replay_policy: RequestReplayPolicy,
    pub(in crate::client) original_uri: &'a Uri,
    pub(in crate::client) replay_body: Option<&'a Bytes>,
    pub(in crate::client) timeouts: AttemptTimeouts,
    pub(in crate::client) write_timeout: Option<Duration>,
    pub(in crate::client) first_byte_timeout: Option<&'a FirstByte>,
    pub(in crate::client) sign_stale_retries: bool,
    pub(in crate::client) attempt_observer: Option<&'a AttemptObserver>,
    pub(in crate::client) budget: &'a mut StaleReplayBudget,
    pub(in crate::client) retry_peers: Option<&'a mut RetryPeers>,
    pub(in crate::client) capture_retry_after_receipt: bool,
    pub(in crate::client) capture_cache_request_time: bool,
}

/// Outcome of executing TCP-only RFC 9460 service-binding candidates.
pub(in crate::client) enum TcpServiceBindingOutcome<M: ExecutionMode> {
    Done(Box<DispatchOutcome<M::BoxBody, M>>),
    FallbackToOrdinary(Request<M::BoxBody>),
}

impl<B> HttpEngineCore<B> {
    pub(in crate::client) fn is_https_service_binding_eligible(
        &self,
        is_https: bool,
        is_proxied: bool,
        balanced: bool,
        force_addr: Option<SocketAddr>,
        host: &str,
    ) -> bool {
        #[cfg(unix)]
        let has_unix_socket = self.unix_socket.is_some();
        #[cfg(not(unix))]
        let has_unix_socket = false;
        let sni_enabled = self.tls.as_ref().is_some_and(|tls| tls.config().enable_sni);
        should_query_https_service_binding(ServiceBindingEligibilityInput {
            enabled: self.https_service_binding,
            is_https,
            is_proxied,
            has_unix_socket,
            balanced,
            has_force_addr: force_addr.is_some(),
            sni_enabled,
            has_resolver: self.resolver.is_some(),
            host,
        })
    }

    pub(in crate::client) fn tls_alpn_protocols(&self) -> &[Vec<u8>] {
        self.tls
            .as_ref()
            .map_or(&[], |tls| tls.config().alpn_protocols.as_slice())
    }
}

struct TcpServiceBindingDialer<'a, R, C, O, M: ExecutionMode> {
    engine: &'a HttpEngine<R, C, O, M>,
    cand_key: &'a PoolKey,
    direct: &'a DirectRoute<'a>,
    reuse: bool,
    version_fallback: bool,
    alias_tls: Option<&'a RustlsConnector>,
    excluded: Option<&'a RejectedAlias>,
    pool_miss_recorded: &'a mut bool,
}

impl<R, C, O, M> ServiceBindingDialer<R> for TcpServiceBindingDialer<'_, R, C, O, M>
where
    R: RuntimeCompletion,
    O: Observer,
    M: ExecutionMode
        + DispatchTransportMode<R>
        + ProxyMode<R, C>
        + ConnectProtocolMode<R, M::Stream>
        + ConnectProtocolMode<R, M::ProxyStream>,
{
    type Outcome = ServiceBindingTcpAttempt<M::BoxBody>;

    async fn attempt_addrs(
        &mut self,
        addrs: Vec<SocketAddr>,
        connection_deadline: &mut ConnectionDeadline,
    ) -> Result<ServiceBindingTierOutcome<Self::Outcome>, AioductError> {
        if let Some(expired) = check_candidate_deadline(*connection_deadline)? {
            return Ok(ServiceBindingTierOutcome::Failed(expired));
        }
        if self.reuse
            && let Some(tls) = self.alias_tls
            && let Some(conn) = M::checkout_verified_alias(
                &self.engine.core,
                self.cand_key,
                &addrs,
                self.excluded,
                tls,
            )
        {
            if let Some(expired) = check_candidate_deadline(*connection_deadline)? {
                return Ok(ServiceBindingTierOutcome::Failed(expired));
            }
            return Ok(ServiceBindingTierOutcome::Done(
                ServiceBindingTcpAttempt::Reused(Box::new(conn)),
            ));
        }

        let cand_auto_h1 =
            (self.reuse && self.version_fallback).then(|| self.cand_key.auto_h1_owner());
        let cand_direct = DirectRoute {
            uri: self.direct.uri,
            destination: self.direct.destination,
            probe_key: self.direct.probe_key,
            auto_h1_owner: cand_auto_h1.as_ref(),
            observer: self.direct.observer,
        };
        let tcp_reuse = match &cand_auto_h1 {
            Some(owner) => TcpReuse::Http1Fallback(owner),
            None => TcpReuse::from(self.reuse),
        };
        let bounded = self.engine.core.pool.h1_wait_enabled(self.cand_key)
            || self.cand_key.allows_tcp_h2()
            || self.version_fallback;

        // Acquire a fresh per-attempt slot owned by this tier so failed Tier 1
        // attempts release capacity and negotiation state immediately before
        // Tier 2 DNS, allowing concurrent connections to be reused and
        // preserving `pool_connection_wait_timeout`.
        let acquired = if bounded && self.reuse {
            match self
                .engine
                .core
                .pool
                .acquire_tcp::<R>(
                    self.cand_key,
                    tcp_reuse,
                    connection_deadline,
                    cand_direct.observer,
                )
                .await
            {
                Ok(TcpAdmission::Reuse(conn)) => {
                    return Ok(ServiceBindingTierOutcome::Done(
                        ServiceBindingTcpAttempt::Reused(Box::new(conn)),
                    ));
                }
                Ok(TcpAdmission::Dial(dials, active)) => {
                    connection_deadline.end_pool_wait();
                    Ok((dials, *active))
                }
                Err(error) => Err(error),
            }
        } else if bounded {
            let res = self
                .engine
                .core
                .pool
                .acquire_fresh_dial::<R>(self.cand_key, connection_deadline, cand_direct.observer)
                .await;
            if res.is_ok() {
                connection_deadline.end_pool_wait();
            }
            res
        } else {
            self.engine.core.pool.reserve_tcp(self.cand_key)
        };

        let (mut dials, mut active) = match acquired {
            Ok(pair) => pair,
            Err(error) => {
                if should_propagate_candidate_error(&error) {
                    return Err(error);
                }
                return Ok(ServiceBindingTierOutcome::Failed(error));
            }
        };

        if let Some(expired) = check_candidate_deadline(*connection_deadline)? {
            return Ok(ServiceBindingTierOutcome::Failed(expired));
        }

        if !*self.pool_miss_recorded {
            self.engine.core.pool.record_checkout_miss();
            *self.pool_miss_recorded = true;
        }

        match self
            .engine
            .establish_direct_or_proxy_tcp(
                &mut dials,
                &mut active,
                EstablishTcpContext {
                    direct: &cand_direct,
                    proxy_plan: None,
                    force_addr: None,
                    pre_resolved_addrs: Some(Ok(addrs)),
                    connection_deadline: *connection_deadline,
                },
            )
            .await
        {
            Ok((connection, probe)) => Ok(ServiceBindingTierOutcome::Done(
                ServiceBindingTcpAttempt::Established(Box::new(EstablishedServiceBindingTcp {
                    connection,
                    probe,
                    active,
                })),
            )),
            Err(error) => {
                if should_propagate_candidate_error(&error) {
                    Err(error)
                } else {
                    drop(active);
                    if let Err(disposal_err) =
                        dials.wait_for_disposal::<R>(*connection_deadline).await
                        && should_propagate_candidate_error(&disposal_err)
                    {
                        return Err(disposal_err);
                    }
                    Ok(ServiceBindingTierOutcome::Failed(error))
                }
            }
        }
    }
}

impl<R: RuntimeCompletion, C, O: Observer, M: ExecutionMode> HttpEngine<R, C, O, M> {
    /// Attempt to establish (or reuse) a TLS-over-TCP connection for one
    /// RFC 9460 [`ServiceBindingCandidate`] using the three address tiers.
    pub(in crate::client) async fn try_establish_service_binding_tcp_candidate(
        &self,
        context: ServiceBindingTcpContext<'_>,
    ) -> Result<ServiceBindingTcpAttempt<M::BoxBody>, AioductError>
    where
        M: DispatchTransportMode<R>
            + ProxyMode<R, C>
            + ConnectProtocolMode<R, M::Stream>
            + ConnectProtocolMode<R, M::ProxyStream>,
    {
        let ServiceBindingTcpContext {
            candidate,
            answer,
            cand_key,
            direct,
            reuse,
            version_fallback,
            alias_tls,
            excluded,
            pool_miss_recorded,
            connection_deadline,
        } = context;

        let dialer = TcpServiceBindingDialer {
            engine: self,
            cand_key,
            direct,
            reuse,
            version_fallback,
            alias_tls,
            excluded,
            pool_miss_recorded,
        };
        match run_three_tier_service_binding::<R, _, _>(
            &self.core,
            answer,
            candidate,
            direct.observer,
            connection_deadline,
            dialer,
        )
        .await?
        {
            ThreeTierOutcome::Done(attempt) => Ok(attempt),
            ThreeTierOutcome::Failed {
                error,
                authoritative_target_attempted,
            } => Ok(ServiceBindingTcpAttempt::Failed {
                error,
                authoritative_target_attempted,
            }),
        }
    }

    /// Drive a checked-out service-binding connection through
    /// [`HttpEngine::dispatch_pooled_connection`], handling `Reacquire` loops
    /// on the same pool key and updating `state` on `ContinueFresh`.
    pub(in crate::client) async fn dispatch_pooled_service_binding(
        &self,
        mut cand_key: PoolKey,
        mut conn: PooledConnection<M::BoxBody>,
        mut request: Request<M::BoxBody>,
        state: &mut ServiceBindingDispatchState,
        context: PooledServiceBindingContext<'_>,
    ) -> Result<PooledServiceBindingOutcome<M>, AioductError>
    where
        M: DispatchTransportMode<R>,
    {
        let PooledServiceBindingContext {
            original_uri,
            host,
            replay_body,
            timeouts,
            write_timeout,
            first_byte_timeout,
            sign_stale_retries,
            replay_policy,
            can_stale_retry,
            can_use_pooled_connection,
            allow_h3_version_fallback,
            h3_advertised,
            alt_svc_match_key,
            reacquire,
            attempt_observer,
            budget,
            mut retry_peers,
            capture_retry_after_receipt,
            capture_cache_request_time,
        } = context;

        loop {
            let cand_auto_h1 = match reacquire {
                ServiceBindingReacquire::Tcp {
                    version_fallback: true,
                } if can_use_pooled_connection => Some(cand_key.auto_h1_owner()),
                _ => None,
            };
            match self
                .dispatch_pooled_connection(
                    cand_key,
                    conn,
                    request,
                    PooledDispatchContext {
                        original_uri,
                        host,
                        replay_body,
                        timeouts,
                        connection_deadline: &mut state.connection_deadline,
                        write_timeout,
                        first_byte_timeout,
                        sign_stale_retries,
                        replay_policy,
                        can_stale_retry,
                        allow_h3_version_fallback,
                        h3_advertised,
                        alt_svc_match_key,
                        auto_h1_owner: cand_auto_h1.as_ref(),
                        recovery: state.recovery,
                        attempt_observer,
                        budget,
                        retry_peers: retry_peers.as_deref_mut(),
                        capture_retry_after_receipt,
                        capture_cache_request_time,
                    },
                )
                .await?
            {
                PooledDispatchStep::Outcome(outcome) => {
                    return Ok(PooledServiceBindingOutcome::Done(Box::new(outcome)));
                }
                PooledDispatchStep::Reacquire(next_key, unsent) => {
                    request = unsent;
                    cand_key = next_key;
                    let next_conn = match reacquire {
                        #[cfg(all(feature = "http3", feature = "rustls"))]
                        ServiceBindingReacquire::H3 => M::checkout_h3(&self.core, &cand_key),
                        ServiceBindingReacquire::Tcp { version_fallback } => {
                            let auto_h1 = version_fallback.then(|| cand_key.auto_h1_owner());
                            let mode = match &auto_h1 {
                                Some(owner) => TcpReuse::Http1Fallback(owner),
                                None => TcpReuse::from(true),
                            };
                            self.core.pool.checkout_tcp(&cand_key, mode)
                        }
                        ServiceBindingReacquire::LocalTcp => self.core.pool.checkout(&cand_key),
                    };
                    if let Some(next_conn) = next_conn {
                        conn = next_conn;
                        continue;
                    }
                    return Ok(PooledServiceBindingOutcome::NeedFresh {
                        request,
                        clear_h3_alt_svc: false,
                    });
                }
                PooledDispatchStep::ContinueFresh {
                    request: next_request,
                    recovery: next_recovery,
                    clear_h3_alt_svc,
                    ..
                } => {
                    state.recovery = next_recovery;
                    state.fresh_after_pooled_recovery = true;
                    state.recovery.check()?;
                    return Ok(PooledServiceBindingOutcome::NeedFresh {
                        request: next_request,
                        clear_h3_alt_svc,
                    });
                }
            }
        }
    }

    /// Execute a single `TlsOverTcp` RFC 9460 service-binding candidate across
    /// establishment, fresh dispatch, and pooled reuse recovery. Shared by both
    /// `SendMode` and `LocalMode`.
    pub(in crate::client) async fn dispatch_tcp_service_binding_candidate(
        &self,
        mut request: Request<M::BoxBody>,
        state: &mut ServiceBindingDispatchState,
        context: SingleTcpCandidateContext<'_>,
    ) -> Result<SingleTcpCandidateOutcome<M>, AioductError>
    where
        M: DispatchTransportMode<R>
            + ProxyMode<R, C>
            + ConnectProtocolMode<R, M::Stream>
            + ConnectProtocolMode<R, M::ProxyStream>,
    {
        let SingleTcpCandidateContext {
            candidate,
            answer,
            cand_key,
            direct,
            version_fallback,
            alias_tls,
            excluded,
            reacquire,
            can_use_pooled_connection,
            can_stale_retry,
            replay_policy,
            original_uri,
            replay_body,
            timeouts,
            write_timeout,
            first_byte_timeout,
            sign_stale_retries,
            attempt_observer,
            budget,
            mut retry_peers,
            capture_retry_after_receipt,
            capture_cache_request_time,
        } = context;

        let origin_host = direct.destination.authority().host();
        let mut reuse = can_use_pooled_connection && !state.fresh_after_pooled_recovery;

        loop {
            let attempt = Box::pin(self.try_establish_service_binding_tcp_candidate(
                ServiceBindingTcpContext {
                    candidate,
                    answer,
                    cand_key: &cand_key,
                    direct,
                    reuse,
                    version_fallback,
                    alias_tls: reuse.then_some(alias_tls).flatten(),
                    excluded,
                    pool_miss_recorded: &mut state.pool_miss_recorded,
                    connection_deadline: &mut state.connection_deadline,
                },
            ))
            .await?;

            match attempt {
                ServiceBindingTcpAttempt::Established(established) => {
                    let EstablishedServiceBindingTcp {
                        connection,
                        probe,
                        active,
                    } = *established;
                    let outcome = self
                        .publish_and_send_fresh_connection(
                            cand_key,
                            active,
                            (connection, probe),
                            request,
                            FreshSendContext {
                                original_uri,
                                write_timeout,
                                first_byte_timeout,
                                replay_policy,
                                can_use_pooled_connection,
                                recovery: state.recovery,
                                attempt_observer,
                                budget,
                                retry_peers,
                                capture_retry_after_receipt,
                                capture_cache_request_time,
                            },
                        )
                        .await?;
                    return Ok(SingleTcpCandidateOutcome::Done(Box::new(outcome)));
                }
                ServiceBindingTcpAttempt::Reused(conn) => {
                    match self
                        .dispatch_pooled_service_binding(
                            cand_key.clone(),
                            *conn,
                            request,
                            state,
                            PooledServiceBindingContext {
                                original_uri,
                                host: origin_host,
                                replay_body,
                                timeouts,
                                write_timeout,
                                first_byte_timeout,
                                sign_stale_retries,
                                replay_policy,
                                can_stale_retry,
                                can_use_pooled_connection,
                                allow_h3_version_fallback: false,
                                h3_advertised: false,
                                alt_svc_match_key: None,
                                reacquire,
                                attempt_observer,
                                budget,
                                retry_peers: retry_peers.as_deref_mut(),
                                capture_retry_after_receipt,
                                capture_cache_request_time,
                            },
                        )
                        .await?
                    {
                        PooledServiceBindingOutcome::Done(outcome) => {
                            return Ok(SingleTcpCandidateOutcome::Done(outcome));
                        }
                        PooledServiceBindingOutcome::NeedFresh {
                            request: next_request,
                            ..
                        } => {
                            request = next_request;
                            if !reuse {
                                return Ok(SingleTcpCandidateOutcome::Failed(Box::new(
                                    SingleTcpCandidateFailure {
                                        request,
                                        error: no_usable_service_binding_addrs(),
                                        authoritative_target_attempted: false,
                                    },
                                )));
                            }
                            reuse = false;
                        }
                    }
                }
                ServiceBindingTcpAttempt::Failed {
                    error,
                    authoritative_target_attempted,
                } => {
                    return Ok(SingleTcpCandidateOutcome::Failed(Box::new(
                        SingleTcpCandidateFailure {
                            request,
                            error,
                            authoritative_target_attempted,
                        },
                    )));
                }
            }
        }
    }

    /// Execute a planned TCP-only RFC 9460 candidate list (used by `LocalMode`
    /// where HTTP/3 is unavailable).
    pub(in crate::client) async fn dispatch_tcp_service_binding_candidates(
        &self,
        mut request: Request<M::BoxBody>,
        answer: &ServiceBindingAnswer,
        candidates: &[ServiceBindingCandidate],
        state: &mut ServiceBindingDispatchState,
        context: TcpServiceBindingDispatchContext<'_>,
    ) -> Result<TcpServiceBindingOutcome<M>, AioductError>
    where
        M: DispatchTransportMode<R>
            + ProxyMode<R, C>
            + ConnectProtocolMode<R, M::Stream>
            + ConnectProtocolMode<R, M::ProxyStream>,
    {
        let TcpServiceBindingDispatchContext {
            base_pool_key,
            direct,
            can_use_pooled_connection,
            can_stale_retry,
            replay_policy,
            original_uri,
            replay_body,
            timeouts,
            write_timeout,
            first_byte_timeout,
            sign_stale_retries,
            attempt_observer,
            budget,
            mut retry_peers,
            capture_retry_after_receipt,
            capture_cache_request_time,
        } = context;

        let origin_host = direct.destination.authority().host();
        let initial_reuse = can_use_pooled_connection && !state.fresh_after_pooled_recovery;

        // RFC 9460 §5.1: prefer an existing warm pooled connection consistent
        // with any planned candidate before dialing.
        //= references/rfc/rfc9460.txt#section-5.1
        //# A SVCB record is consistent with a connection if the client would
        //# attempt an equivalent connection when making use of that record.  If
        //# a SVCB record is consistent with an active or in-progress connection
        //# C, the client MAY prefer that record and use C as its connection.
        let observe_lookup = !state.pool_lookup_observed;
        if observe_lookup {
            observe_pool_lookup_start(initial_reuse, attempt_observer);
        }
        let mut warm_hit = None;
        if initial_reuse {
            for cand in candidates {
                let cand_key = cand.pool_key(base_pool_key);
                if let Some(conn) = self.core.pool.checkout(&cand_key) {
                    warm_hit = Some((cand_key, conn));
                    break;
                }
            }
        }
        if observe_lookup {
            observe_pool_lookup_result(initial_reuse, warm_hit.is_some(), attempt_observer);
            state.pool_lookup_observed = true;
        }

        if let Some((cand_key, conn)) = warm_hit {
            match self
                .dispatch_pooled_service_binding(
                    cand_key,
                    conn,
                    request,
                    state,
                    PooledServiceBindingContext {
                        original_uri,
                        host: origin_host,
                        replay_body,
                        timeouts,
                        write_timeout,
                        first_byte_timeout,
                        sign_stale_retries,
                        replay_policy,
                        can_stale_retry,
                        can_use_pooled_connection,
                        allow_h3_version_fallback: false,
                        h3_advertised: false,
                        alt_svc_match_key: None,
                        reacquire: ServiceBindingReacquire::LocalTcp,
                        attempt_observer,
                        budget,
                        retry_peers: retry_peers.as_deref_mut(),
                        capture_retry_after_receipt,
                        capture_cache_request_time,
                    },
                )
                .await?
            {
                PooledServiceBindingOutcome::Done(outcome) => {
                    return Ok(TcpServiceBindingOutcome::Done(outcome));
                }
                PooledServiceBindingOutcome::NeedFresh {
                    request: next_request,
                    ..
                } => {
                    request = next_request;
                }
            }
        }

        let mut origin_tcp_err: Option<AioductError> = None;

        for cand in candidates {
            if state.connection_deadline.check().is_err() {
                break;
            }
            let cand_key = cand.pool_key(base_pool_key);
            let is_origin_target = cand_key.tcp_target.is_none();
            match self
                .dispatch_tcp_service_binding_candidate(
                    request,
                    state,
                    SingleTcpCandidateContext {
                        candidate: cand,
                        answer,
                        cand_key,
                        direct,
                        version_fallback: false,
                        alias_tls: None,
                        excluded: None,
                        reacquire: ServiceBindingReacquire::LocalTcp,
                        can_use_pooled_connection,
                        can_stale_retry,
                        replay_policy,
                        original_uri,
                        replay_body,
                        timeouts,
                        write_timeout,
                        first_byte_timeout,
                        sign_stale_retries,
                        attempt_observer,
                        budget,
                        retry_peers: retry_peers.as_deref_mut(),
                        capture_retry_after_receipt,
                        capture_cache_request_time,
                    },
                )
                .await?
            {
                SingleTcpCandidateOutcome::Done(outcome) => {
                    return Ok(TcpServiceBindingOutcome::Done(outcome));
                }
                SingleTcpCandidateOutcome::Failed(failure) => {
                    let SingleTcpCandidateFailure {
                        request: next_request,
                        error,
                        authoritative_target_attempted,
                    } = *failure;
                    request = next_request;
                    if is_origin_target
                        && authoritative_target_attempted
                        && self
                            .core
                            .origin_resolves_directly(origin_host, &cand.dns_target)
                        && origin_tcp_err.is_none()
                    {
                        origin_tcp_err = Some(error);
                    }
                    if state.connection_deadline.check().is_err() {
                        break;
                    }
                }
            }
        }

        if let Some(err) = origin_tcp_err {
            return Err(err);
        }
        state.connection_deadline.check()?;

        Ok(TcpServiceBindingOutcome::FallbackToOrdinary(request))
    }
}
