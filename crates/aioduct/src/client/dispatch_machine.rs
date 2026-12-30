//! Synchronous Sans-IO control plane shared by `dispatch_send` and `dispatch_local`.
//!
//! Unifies dispatch route/protocol/pool-key planning, direct TCP + adaptive h2c
//! connection establishment state transitions, and pooled/fresh send recovery
//! decisions without forcing `Send`-only H3 or connection-coalescing paths into
//! `Local`.

use std::net::SocketAddr;

use http::uri::Scheme;
use http::{Method, Request, StatusCode, Uri, Version};

use super::connection_lifecycle::{H2Recovery, PooledSendOutcome};
use super::h2_peer_settings::H2PeerSettingsRequirement;
use super::replay::{ReplayReason, RequestReplayPolicy, StaleReplayBudget};
use super::request_replay::ReplayableRequestHead;
use super::{AttemptTimeouts, BodyReplayability, DispatchDeadline, HttpEngineCore};
use crate::error::AioductError;
use crate::h2c_probe::{H2cProbeAction, H2cProbeKey, H2cProbeToken};
use crate::mode::{ExecutionMode, SendMode};
use crate::pool::{
    ActiveReservation, Candidate, DialCandidates, HttpConnection, PoolKey, PooledConnection,
    ProtocolHint, RecoveryPeers,
};
use crate::proxy::{ProxyDestination, ProxyDispatchRoute, ProxyEstablishmentPlan};
use crate::response::{Response, ResponseBody};
use crate::timeout::FirstByte;

/// Dispatch mode distinguishing `Send` vs `Local` transport capabilities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DispatchMode {
    Send,
    Local,
}

/// Borrowed inputs for [`DispatchRoutePlan::resolve`].
pub(super) struct DispatchRouteInput<'a> {
    pub(super) original_uri: &'a Uri,
    pub(super) request_method: &'a Method,
    pub(super) request_version: Version,
    pub(super) fresh_connection_required: bool,
    pub(super) has_rejected_alias: bool,
    pub(super) protocol_hint: ProtocolHint,
    pub(super) force_addr: Option<SocketAddr>,
    pub(super) body_replayability: BodyReplayability,
    pub(super) budget: &'a StaleReplayBudget,
    pub(super) timeouts: AttemptTimeouts,
    pub(super) first_byte_timeout: Option<&'a FirstByte>,
    pub(super) mode: DispatchMode,
}

/// Boxed adaptive h2c proxy establishment plan (cold path).
pub(super) struct AdaptiveProxyPlan {
    pub(super) h2_plan: ProxyEstablishmentPlan,
    pub(super) h1_plan: ProxyEstablishmentPlan,
    pub(super) probe_key: H2cProbeKey,
}

/// Compact proxy establishment plan for one dispatch (cold path boxed).
pub(super) enum ProxyPlan {
    Standard(Box<ProxyEstablishmentPlan>),
    AdaptiveH2c(Box<AdaptiveProxyPlan>),
}

/// Pure synchronous route, protocol, pool-key, and replay-policy plan for one dispatch.
pub(super) struct DispatchRoutePlan {
    pub(super) recovery: DispatchDeadline,
    pub(super) version_fallback: bool,
    pub(super) destination: ProxyDestination,
    pub(super) is_proxied: bool,
    pub(super) balanced: bool,
    pub(super) effective_protocol: ProtocolHint,
    pub(super) h2c_probe_key: Option<Box<H2cProbeKey>>,
    pub(super) proxy_plan: Option<ProxyPlan>,
    pub(super) pool_key: PoolKey,
    pub(super) replay_policy: RequestReplayPolicy,
    pub(super) can_stale_retry: bool,
    pub(super) can_use_pooled_connection: bool,
}

#[cfg(unix)]
impl<B> HttpEngineCore<B> {
    // Check the final hint, not the preference: CONNECT and Upgrade can
    // select a fixed protocol before either request path reaches dispatch.
    pub(crate) fn validate_h2c_transport(
        &self,
        protocol: ProtocolHint,
    ) -> Result<(), AioductError> {
        if protocol == ProtocolHint::AdaptiveH2c && self.unix_socket.is_some() {
            return Err(AioductError::Unsupported(
                "adaptive h2c requires TCP, not a Unix socket".into(),
            ));
        }
        Ok(())
    }
}

impl DispatchRoutePlan {
    #[inline]
    pub(super) fn resolve<B>(
        core: &HttpEngineCore<B>,
        input: DispatchRouteInput<'_>,
    ) -> Result<Self, AioductError> {
        let DispatchRouteInput {
            original_uri,
            request_method,
            request_version,
            fresh_connection_required,
            has_rejected_alias,
            protocol_hint,
            force_addr,
            body_replayability,
            budget,
            timeouts,
            first_byte_timeout,
            mode,
        } = input;
        let recovery = if budget.reason().is_some() || has_rejected_alias {
            timeouts.recovery_deadline(first_byte_timeout)
        } else {
            timeouts.no_recovery_deadline()
        };
        recovery.check()?;

        #[cfg(all(feature = "http3", feature = "rustls"))]
        let version_fallback =
            mode == DispatchMode::Send && budget.reason() == Some(ReplayReason::VersionFallback);
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        let version_fallback = false;

        let protocol = if version_fallback {
            ProtocolHint::Http1
        } else if protocol_hint == ProtocolHint::AdaptiveH2c
            && original_uri.scheme() == Some(&Scheme::HTTPS)
        {
            ProtocolHint::Auto
        } else {
            protocol_hint
        };

        let proxy_dispatch_route = ProxyDispatchRoute::resolve(
            original_uri,
            core.proxy_chain.as_ref(),
            core.proxy.as_ref(),
            protocol.for_request_version(request_version)?,
            None,
        )?;
        let balanced = core.balanced_route(&proxy_dispatch_route, force_addr)?;

        let destination = proxy_dispatch_route.destination();
        let scheme = destination.scheme();
        let authority = destination.authority();
        let is_https = scheme == &Scheme::HTTPS;
        let is_proxied = proxy_dispatch_route.is_proxied();
        let use_adaptive_h2c = protocol == ProtocolHint::AdaptiveH2c && !is_https;
        let effective_protocol = if use_adaptive_h2c {
            ProtocolHint::AdaptiveH2c
        } else {
            proxy_dispatch_route.protocol_hint()
        };
        let (h2c_probe_key, proxy_plan) = if is_proxied {
            if effective_protocol == ProtocolHint::AdaptiveH2c {
                let h2_plan = proxy_dispatch_route
                    .establishment_plan_with_protocol(ProtocolHint::H2c)?
                    .ok_or(crate::proxy::ProxyError::Internal {
                        message: "adaptive proxy probe is missing its H2c plan",
                    })?;
                let h1_plan = proxy_dispatch_route
                    .establishment_plan_with_protocol(ProtocolHint::Auto)?
                    .ok_or(crate::proxy::ProxyError::Internal {
                        message: "adaptive proxy probe is missing its H1 fallback plan",
                    })?;
                let probe_key = H2cProbeKey::new(
                    scheme.clone(),
                    authority.clone(),
                    proxy_dispatch_route.pool_identity(),
                    force_addr,
                );
                (
                    None,
                    Some(ProxyPlan::AdaptiveH2c(Box::new(AdaptiveProxyPlan {
                        h2_plan,
                        h1_plan,
                        probe_key,
                    }))),
                )
            } else {
                let plan =
                    proxy_dispatch_route.establishment_plan_with_protocol(effective_protocol)?;
                (None, plan.map(|plan| ProxyPlan::Standard(Box::new(plan))))
            }
        } else {
            let probe_key = (effective_protocol == ProtocolHint::AdaptiveH2c).then(|| {
                Box::new(H2cProbeKey::new(
                    scheme.clone(),
                    authority.clone(),
                    proxy_dispatch_route.pool_identity(),
                    force_addr,
                ))
            });
            (probe_key, None)
        };

        if effective_protocol == ProtocolHint::Http3 {
            validate_http3_support(core, mode, is_proxied, is_https)?;
        }

        let mut pool_key = PoolKey::with_hint_and_route(
            scheme.clone(),
            authority.clone(),
            match effective_protocol {
                // The selected QUIC endpoint already separates H3 from TCP.
                // A version on an ordinary request can reuse its usual H3 pool.
                ProtocolHint::Http3 => protocol,
                other => other,
            },
            proxy_dispatch_route.pool_identity(),
        );
        pool_key.forced_addr = force_addr;
        let destination = proxy_dispatch_route.into_destination();

        let replay_policy = RequestReplayPolicy::new(request_method, body_replayability);
        let can_stale_retry = budget.reason().is_none()
            && !core.no_connection_reuse
            && replay_policy.permits(ReplayReason::ProvenUnprocessed);
        let can_use_pooled_connection = !core.no_connection_reuse && !fresh_connection_required;

        Ok(Self {
            recovery,
            version_fallback,
            destination,
            is_proxied,
            balanced,
            effective_protocol,
            h2c_probe_key,
            proxy_plan,
            pool_key,
            replay_policy,
            can_stale_retry,
            can_use_pooled_connection,
        })
    }

    #[cfg(any(test, feature = "rustls"))]
    #[inline]
    pub(super) fn is_https(&self) -> bool {
        self.destination.scheme() == &Scheme::HTTPS
    }
}

fn validate_http3_support<B>(
    core: &HttpEngineCore<B>,
    mode: DispatchMode,
    through_proxy: bool,
    is_https: bool,
) -> Result<(), AioductError> {
    if mode == DispatchMode::Local {
        return Err(AioductError::Unsupported(
            "HTTP/3 is unavailable on Local runtimes".to_owned(),
        ));
    }
    #[cfg(unix)]
    if core.unix_socket.is_some() {
        return Err(AioductError::Unsupported(
            "HTTP/3 cannot use a Unix domain stream socket".to_owned(),
        ));
    }
    if through_proxy {
        return Err(AioductError::Unsupported(
            "HTTP/3 through a proxy requires CONNECT-UDP and is not supported".to_owned(),
        ));
    }
    if !is_https {
        return Err(AioductError::Unsupported(
            "HTTP/3 requires an HTTPS origin".to_owned(),
        ));
    }
    #[cfg(not(all(feature = "http3", feature = "rustls")))]
    {
        let _ = core;
        Err(AioductError::Unsupported(
            "HTTP/3 support is not enabled".to_owned(),
        ))
    }
    #[cfg(all(feature = "http3", feature = "rustls"))]
    if core.h3_endpoint.is_none() {
        Err(AioductError::Unsupported(
            "HTTP/3 requires a client configured with http3(true) or alt_svc_h3(true)".to_owned(),
        ))
    } else {
        Ok(())
    }
}

/// Select the effective direct-dial protocol against the pool's dial state and
/// adaptive h2c probe cache.
pub(super) fn select_direct_protocol<B>(
    core: &HttpEngineCore<B>,
    dials: &mut DialCandidates<PooledConnection<B>>,
    addrs: &[SocketAddr],
    active_reservation: &mut ActiveReservation<B>,
    h2c_probe_key: Option<&H2cProbeKey>,
) -> ProtocolHint {
    let generation = dials.member_generation();
    dials.direct_protocol(addrs, active_reservation, |peer| {
        h2c_probe_key.is_none_or(|route| {
            core.h2c_probe_cache
                .can_follow_h1(&route.endpoint(peer).for_generation(generation))
        })
    })
}

/// Attach `remote_addr` (if unset) and the dialed pool `Candidate` onto an
/// established direct connection.
#[inline]
pub(super) fn finalize_direct_connection<B>(
    conn: &mut PooledConnection<B>,
    candidate: Candidate<PooledConnection<B>>,
    remote_addr: SocketAddr,
) -> bool {
    if conn.remote_addr.is_none() {
        conn.remote_addr = Some(remote_addr);
    }
    candidate.attach(conn)
}

/// Capture a replayable request head before sending on a fresh HTTP/2 connection
/// when replay budget and policy allow `ProvenUnprocessed` recovery.
#[inline]
pub(super) fn capture_fresh_replay_head<B: http_body::Body>(
    pooled: &PooledConnection<B>,
    request: &Request<B>,
    budget: &StaleReplayBudget,
    replay_policy: RequestReplayPolicy,
) -> Option<ReplayableRequestHead> {
    (pooled.version() == Version::HTTP_2
        && budget.reason().is_none()
        && replay_policy.permits(ReplayReason::ProvenUnprocessed))
    .then(|| ReplayableRequestHead::capture(request))
}

// ── Direct TCP + Adaptive H2c Sans-IO state machine ──────────────────────────

/// Target addresses for a direct TCP dial requested by [`DirectConnectMachine`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DirectDialTarget<'a> {
    /// Initial direct dial across resolved candidate addresses.
    Initial(&'a [SocketAddr]),
    /// Adaptive h2c probe failed; drop prior candidate and redial H1 to `SocketAddr`.
    H1Redial(SocketAddr),
}

/// Protocol handshake requested by [`DirectConnectMachine`] on the dialed TCP stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DirectOriginProtocol<'a> {
    Tls {
        server_name: &'a str,
        protocol_hint: ProtocolHint,
    },
    Http1 {
        commit_h1: bool,
    },
    Http2 {
        settings: H2PeerSettingsRequirement,
    },
}

/// Completion metadata returned by [`DirectConnectMachine`] on success.
pub(super) struct DirectConnectComplete {
    pub(super) remote_addr: SocketAddr,
    pub(super) pending_h1_probe: Option<Box<H2cProbeToken>>,
}

/// Action emitted by [`DirectConnectMachine::step`].
pub(super) enum DirectConnectAction<'a> {
    /// Dial TCP for the initial candidate set or H1 fallback address.
    DialTcp(DirectDialTarget<'a>),
    /// Establish TLS, HTTP/1.1, or HTTP/2 over the dialed TCP stream.
    EstablishProtocol {
        protocol: DirectOriginProtocol<'a>,
        remote_addr: SocketAddr,
    },
    /// Connection establishment terminated with completion metadata or an error.
    Finish(Result<DirectConnectComplete, AioductError>),
}

/// Outcome fed back into [`DirectConnectMachine::step`].
pub(super) enum DirectConnectEvent {
    Start,
    Dialed(Result<SocketAddr, AioductError>),
    ProtocolEstablished(Result<(), AioductError>),
}

enum DirectPhase {
    Init,
    DialingInitial,
    ProbingH2c {
        addr: SocketAddr,
        token: Box<H2cProbeToken>,
    },
    DialingH1Fallback {
        addr: SocketAddr,
        token: Box<H2cProbeToken>,
    },
    Establishing {
        addr: SocketAddr,
        pending_h1_probe: Option<Box<H2cProbeToken>>,
    },
    Finished,
}

/// Synchronous Sans-IO state machine for post-DNS direct TCP establishment
/// (TLS, plaintext H1/H2c, and adaptive h2c probing + H1 redial fallback).
pub(super) struct DirectConnectMachine<'a, B> {
    core: &'a HttpEngineCore<B>,
    addrs: &'a [SocketAddr],
    host: &'a str,
    is_https: bool,
    effective_protocol: ProtocolHint,
    h2c_probe_key: Option<&'a H2cProbeKey>,
    phase: DirectPhase,
    member_generation: Option<u64>,
}

impl<'a, B> DirectConnectMachine<'a, B> {
    pub(super) fn new(
        core: &'a HttpEngineCore<B>,
        addrs: &'a [SocketAddr],
        host: &'a str,
        is_https: bool,
        effective_protocol: ProtocolHint,
        h2c_probe_key: Option<&'a H2cProbeKey>,
    ) -> Self {
        Self {
            core,
            addrs,
            host,
            is_https,
            effective_protocol,
            h2c_probe_key,
            phase: DirectPhase::Init,
            member_generation: None,
        }
    }

    /// Only the TCP winner identifies the generation whose capability we learned.
    pub(super) fn set_member_generation(&mut self, generation: Option<u64>) {
        self.member_generation = generation;
    }

    pub(super) fn step(&mut self, event: DirectConnectEvent) -> DirectConnectAction<'a> {
        let phase = std::mem::replace(&mut self.phase, DirectPhase::Finished);
        match (phase, event) {
            (DirectPhase::Init, DirectConnectEvent::Start) => {
                self.phase = DirectPhase::DialingInitial;
                DirectConnectAction::DialTcp(DirectDialTarget::Initial(self.addrs))
            }
            (DirectPhase::DialingInitial, DirectConnectEvent::Dialed(result)) => match result {
                Ok(addr) => self.after_initial_dial(addr),
                Err(error) => DirectConnectAction::Finish(Err(error)),
            },
            (
                DirectPhase::ProbingH2c { addr, mut token },
                DirectConnectEvent::ProtocolEstablished(result),
            ) => match result {
                Ok(()) => {
                    self.core.h2c_probe_cache.confirm_h2c_endpoint(*token);
                    DirectConnectAction::Finish(Ok(DirectConnectComplete {
                        remote_addr: addr,
                        pending_h1_probe: None,
                    }))
                }
                Err(_) => {
                    self.core.h2c_probe_cache.reject_h2c_endpoint(&mut token);
                    self.phase = DirectPhase::DialingH1Fallback { addr, token };
                    DirectConnectAction::DialTcp(DirectDialTarget::H1Redial(addr))
                }
            },
            (
                DirectPhase::DialingH1Fallback { addr, token },
                DirectConnectEvent::Dialed(result),
            ) => match result {
                Ok(dialed_addr) => {
                    if dialed_addr != addr {
                        drop(token);
                        return DirectConnectAction::Finish(Err(AioductError::Internal {
                            message: "adaptive h2c fallback dial returned unexpected address",
                        }));
                    }
                    self.phase = DirectPhase::Establishing {
                        addr,
                        pending_h1_probe: Some(token),
                    };
                    DirectConnectAction::EstablishProtocol {
                        protocol: DirectOriginProtocol::Http1 { commit_h1: false },
                        remote_addr: addr,
                    }
                }
                Err(error) => {
                    drop(token);
                    DirectConnectAction::Finish(Err(error))
                }
            },
            (
                DirectPhase::Establishing {
                    addr,
                    pending_h1_probe,
                },
                DirectConnectEvent::ProtocolEstablished(result),
            ) => match result {
                Ok(()) => DirectConnectAction::Finish(Ok(DirectConnectComplete {
                    remote_addr: addr,
                    pending_h1_probe,
                })),
                Err(error) => {
                    drop(pending_h1_probe);
                    DirectConnectAction::Finish(Err(error))
                }
            },
            _ => DirectConnectAction::Finish(Err(AioductError::Internal {
                message: "invalid direct connect state machine transition",
            })),
        }
    }

    fn after_initial_dial(&mut self, addr: SocketAddr) -> DirectConnectAction<'a> {
        if self.is_https {
            self.phase = DirectPhase::Establishing {
                addr,
                pending_h1_probe: None,
            };
            return DirectConnectAction::EstablishProtocol {
                protocol: DirectOriginProtocol::Tls {
                    server_name: self.host,
                    protocol_hint: self.effective_protocol,
                },
                remote_addr: addr,
            };
        }

        if self.effective_protocol == ProtocolHint::AdaptiveH2c {
            let Some(probe_key) = self.h2c_probe_key else {
                return DirectConnectAction::Finish(Err(AioductError::Internal {
                    message: "adaptive h2c probe is missing its route identity",
                }));
            };
            return match self.core.h2c_probe_cache.begin_endpoint_probe(
                probe_key
                    .endpoint(addr)
                    .for_generation(self.member_generation),
            ) {
                H2cProbeAction::UseH1 => {
                    self.phase = DirectPhase::Establishing {
                        addr,
                        pending_h1_probe: None,
                    };
                    DirectConnectAction::EstablishProtocol {
                        protocol: DirectOriginProtocol::Http1 { commit_h1: true },
                        remote_addr: addr,
                    }
                }
                H2cProbeAction::Probe(token) => {
                    self.phase = DirectPhase::ProbingH2c { addr, token };
                    DirectConnectAction::EstablishProtocol {
                        protocol: DirectOriginProtocol::Http2 {
                            settings: H2PeerSettingsRequirement::Required,
                        },
                        remote_addr: addr,
                    }
                }
            };
        }

        self.phase = DirectPhase::Establishing {
            addr,
            pending_h1_probe: None,
        };
        let protocol = if matches!(
            self.effective_protocol,
            ProtocolHint::Http2 | ProtocolHint::H2c
        ) {
            DirectOriginProtocol::Http2 {
                settings: H2PeerSettingsRequirement::NotRequired,
            }
        } else {
            DirectOriginProtocol::Http1 { commit_h1: false }
        };
        DirectConnectAction::EstablishProtocol {
            protocol,
            remote_addr: addr,
        }
    }
}

// ── Pooled & Fresh Send Outcome Classification ───────────────────────────────

/// Decision produced by [`classify_pooled_send_result`].
#[allow(
    clippy::large_enum_variant,
    reason = "Transient return value consumed immediately; avoid boxing Response on the hot path"
)]
pub(super) enum PooledSendDecision<B, M: ExecutionMode = SendMode> {
    /// Transport returned a response ready for `HttpEngine::finish_response_with_receipt`.
    Response(Response<ResponseBody<M>>),
    /// Return `DispatchOutcome::Retry(request)` to the outer dispatch loop.
    Retry(Request<B>),
    /// Return `DispatchOutcome::RecoverH2(recovery)` to the outer dispatch loop.
    RecoverH2(H2Recovery),
    /// Continue onto a fresh connection with the already-recovered request.
    ContinueFresh {
        request: Request<B>,
        recovery: DispatchDeadline,
        clear_h3_alt_svc: bool,
    },
    /// Rebuild `saved_request` and either continue fresh or return `DispatchOutcome::Retry`.
    ///
    /// Report the transport error and the budget's accepted replay reason
    /// before starting the next attempt.
    RebuildAndRetry {
        saved_request: Box<ReplayableRequestHead>,
        recovery: DispatchDeadline,
        return_as_retry: bool,
        stale_error: AioductError,
    },
}

/// Extra context for classifying a pooled connection send outcome.
pub(super) struct PooledSendContext<'a> {
    pub(super) original_uri: &'a Uri,
    pub(super) host: &'a str,
    pub(super) pool_key: &'a PoolKey,
    pub(super) coalesced: bool,
    pub(super) allow_h3_version_fallback: bool,
    pub(super) replay_policy: RequestReplayPolicy,
    pub(super) timeouts: AttemptTimeouts,
    pub(super) first_byte_timeout: Option<&'a FirstByte>,
}

fn claim_dispatch_replay(
    budget: &mut StaleReplayBudget,
    policy: RequestReplayPolicy,
    reason: ReplayReason,
    allow_h3_version_fallback: bool,
) -> bool {
    #[cfg(all(feature = "http3", feature = "rustls"))]
    if reason == ReplayReason::VersionFallback && !allow_h3_version_fallback {
        return false;
    }
    #[cfg(not(all(feature = "http3", feature = "rustls")))]
    let _ = allow_h3_version_fallback;
    budget.claim(policy, reason)
}

/// Classify the outcome of `try_send_on_pooled_connection_with_first_byte_timeout`,
/// handling pool eviction, alias rejection, replay budget claims, and recovery
/// deadlines identically across `Send` and `Local`.
#[inline]
pub(super) fn classify_pooled_send_result<B: 'static, M: ExecutionMode>(
    core: &HttpEngineCore<B>,
    conn: &mut PooledConnection<B>,
    result: Result<Response<ResponseBody<M>>, PooledSendOutcome<B>>,
    saved_request: Option<ReplayableRequestHead>,
    budget: &mut StaleReplayBudget,
    ctx: &PooledSendContext<'_>,
) -> Result<PooledSendDecision<B, M>, AioductError> {
    match result {
        Ok(mut resp) => {
            //= references/rfc/rfc9113.txt#section-9.1.1
            //# A server that does not wish clients to reuse connections can indicate
            //# that it is not authoritative for a request by sending a 421
            //# (Misdirected Request) status code in response to the request (see
            //# Section 15.5.20 of [HTTP]).
            if ctx.coalesced && resp.status() == StatusCode::MISDIRECTED_REQUEST {
                let rejected = core.pool.reject_alias(conn, ctx.pool_key);
                resp.extensions_mut().insert(rejected);
            }
            resp.set_remote_addr(conn.remote_addr);
            resp.set_tls_info(conn.tls_info.clone());
            Ok(PooledSendDecision::Response(resp))
        }
        Err(error) => classify_pooled_send_error(core, conn, error, saved_request, budget, ctx)
            .inspect(|_| budget.peers.record(conn)),
    }
}

#[cold]
#[inline(never)]
fn classify_pooled_send_error<B: 'static, M: ExecutionMode>(
    core: &HttpEngineCore<B>,
    conn: &mut PooledConnection<B>,
    error: PooledSendOutcome<B>,
    saved_request: Option<ReplayableRequestHead>,
    budget: &mut StaleReplayBudget,
    ctx: &PooledSendContext<'_>,
) -> Result<PooledSendDecision<B, M>, AioductError> {
    match (error, saved_request) {
        (
            PooledSendOutcome::PreSubmitRejected {
                error,
                request: recovered,
            }
            | PooledSendOutcome::Recovered {
                error,
                request: recovered,
            },
            _,
        ) if budget.claim_returned(ctx.replay_policy, conn.version()) => {
            let recovery = ctx.timeouts.recovery_deadline(ctx.first_byte_timeout);
            #[cfg(all(feature = "http3", feature = "rustls"))]
            let clear_h3_alt_svc = if conn.is_h3() {
                if crate::h3_transport::replay_evidence(&error)
                    == Some(crate::h3_transport::H3ReplayEvidence::ProvenUnprocessed)
                    && !crate::h3_transport::connection_is_unusable(&error)
                {
                    recovery.check()?;
                    core.pool.record_stale_reuse_retry();
                    return Ok(PooledSendDecision::Retry(*recovered));
                }
                // Recover this unsent request on the origin route when the H3 endpoint failed.
                crate::h3_transport::is_endpoint_failure(&error)
            } else {
                false
            };
            #[cfg(not(all(feature = "http3", feature = "rustls")))]
            let clear_h3_alt_svc = false;
            HttpEngineCore::withdraw_rejected_sender(conn, ctx.original_uri, &error);
            recovery.check()?;
            core.pool.record_stale_reuse_retry();
            if matches!(conn.conn, HttpConnection::H2(_)) {
                return Ok(PooledSendDecision::Retry(*recovered));
            }
            Ok(PooledSendDecision::ContinueFresh {
                request: *recovered,
                recovery,
                clear_h3_alt_svc,
            })
        }
        (PooledSendOutcome::Failed(error), saved_request)
            if HttpEngineCore::is_h2_proven_unprocessed(conn) =>
        {
            if HttpEngineCore::is_h2_goaway(conn, &error) {
                conn.retire_multiplex_transport();
            }
            Ok(PooledSendDecision::RecoverH2(H2Recovery::new(
                error,
                saved_request,
                ReplayReason::ProvenUnprocessed,
            )?))
        }
        (PooledSendOutcome::Failed(error), Some(saved_request))
            if HttpEngineCore::<B>::stale_replay_reason(conn, &error).is_some_and(|reason| {
                claim_dispatch_replay(
                    budget,
                    ctx.replay_policy,
                    reason,
                    ctx.allow_h3_version_fallback,
                )
            }) =>
        {
            if HttpEngineCore::<B>::should_evict_after_send_failure(conn, &error) {
                conn.retire_multiplex_transport();
            }
            let recovery = ctx.timeouts.recovery_deadline(ctx.first_byte_timeout);
            recovery.check()?;
            #[cfg(feature = "tracing")]
            tracing::debug!(
                host = ctx.host,
                error = %error,
                "connection.pool.stale — retrying on fresh connection"
            );
            #[cfg(not(feature = "tracing"))]
            let _ = ctx.host;
            core.pool.record_stale_reuse_retry();
            #[cfg(all(feature = "http3", feature = "rustls"))]
            let return_as_retry = conn.is_h3()
                && matches!(
                    crate::h3_transport::replay_evidence(&error),
                    Some(
                        crate::h3_transport::H3ReplayEvidence::VersionFallback
                            | crate::h3_transport::H3ReplayEvidence::ProvenUnprocessed
                    )
                );
            #[cfg(not(all(feature = "http3", feature = "rustls")))]
            let return_as_retry = false;

            Ok(PooledSendDecision::RebuildAndRetry {
                saved_request: Box::new(saved_request),
                recovery,
                return_as_retry,
                stale_error: error,
            })
        }
        (error, _) => {
            let error = error.into_error();
            if HttpEngineCore::<B>::should_evict_after_send_failure(conn, &error) {
                conn.retire_multiplex_transport();
            }
            Err(error)
        }
    }
}

/// Decision produced by [`classify_fresh_send_result`].
#[allow(
    clippy::large_enum_variant,
    reason = "Transient return value consumed immediately; avoid boxing Response on the hot path"
)]
pub(super) enum FreshSendDecision<M: ExecutionMode = SendMode> {
    Response(Response<ResponseBody<M>>),
    RecoverH2(H2Recovery),
}

/// Classify the outcome of sending a request on a freshly established connection.
#[inline]
pub(super) fn classify_fresh_send_result<B: 'static, M: ExecutionMode>(
    core: &HttpEngineCore<B>,
    pooled: &mut PooledConnection<B>,
    result: Result<Response<ResponseBody<M>>, AioductError>,
    saved_request: Option<ReplayableRequestHead>,
    pending_h1_probe: Option<Box<H2cProbeToken>>,
    peers: &mut RecoveryPeers,
) -> Result<FreshSendDecision<M>, AioductError> {
    let mut resp = match result {
        Ok(resp) => resp,
        Err(error) => {
            return classify_fresh_send_error(pooled, error, saved_request)
                .inspect(|_| peers.record(pooled));
        }
    };
    if let Some(token) = pending_h1_probe {
        core.h2c_probe_cache.confirm_h1_endpoint(*token);
    }
    resp.set_remote_addr(pooled.remote_addr);
    resp.set_tls_info(pooled.tls_info.clone());
    Ok(FreshSendDecision::Response(resp))
}

#[cold]
#[inline(never)]
fn classify_fresh_send_error<B: 'static, M: ExecutionMode>(
    pooled: &mut PooledConnection<B>,
    error: AioductError,
    saved_request: Option<ReplayableRequestHead>,
) -> Result<FreshSendDecision<M>, AioductError> {
    if HttpEngineCore::is_h2_proven_unprocessed(pooled) {
        if HttpEngineCore::is_h2_goaway(pooled, &error) {
            pooled.retire_multiplex_transport();
        }
        return Ok(FreshSendDecision::RecoverH2(H2Recovery::new(
            error,
            saved_request,
            ReplayReason::ProvenUnprocessed,
        )?));
    }
    if HttpEngineCore::is_h2_goaway(pooled, &error) {
        pooled.retire_multiplex_transport();
        return Ok(FreshSendDecision::RecoverH2(H2Recovery::new(
            error,
            saved_request,
            ReplayReason::AmbiguousTransportFailure,
        )?));
    }
    if HttpEngineCore::<B>::should_evict_after_send_failure(pooled, &error) {
        pooled.retire_multiplex_transport();
    }
    Err(error)
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::collections::HashSet;
    use std::future::Future;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use bytes::Bytes;
    use http::uri::{Authority, Scheme};
    use http::{HeaderMap, Method, Request, StatusCode, Uri, Version};
    use http_body_util::{BodyExt, Empty};

    use super::{
        DirectConnectAction, DirectConnectEvent, DirectConnectMachine, DirectDialTarget,
        DirectOriginProtocol, DispatchMode, DispatchRouteInput, DispatchRoutePlan,
        PooledSendContext, PooledSendDecision, capture_fresh_replay_head,
        classify_fresh_send_result, classify_pooled_send_result,
    };
    use crate::address_family::AddressFamily;
    use crate::body::BoxBodySend;
    use crate::client::connection_lifecycle::PooledSendOutcome;
    use crate::client::replay::{ReplayReason, RequestReplayPolicy, StaleReplayBudget};
    use crate::client::request_replay::ReplayableRequestHead;
    use crate::client::{AttemptTimeouts, BodyReplayability, HttpEngineCore};
    use crate::core::time::MonoTime;
    use crate::decompress::AcceptEncoding;
    use crate::error::AioductError;
    use crate::h2c_probe::{
        H2cProbeAction, H2cProbeCache, H2cProbeKey, fuzz_harness::assert_cache_drained,
    };
    use crate::mode::SendMode;
    use crate::mode::sealed::Sealed;
    use crate::pool::{
        ConnectionPool, PoolKey, PooledConnection, ProtocolHint, ProxyRoute, RecoveryPeers,
        RejectedAlias,
    };
    use crate::proxy::{ProxyConfig, ProxySettings};
    use crate::redirect::RedirectPolicy;
    use crate::response::{Response, ResponseBody};
    use crate::runtime::time::MonoClock;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum FuzzDispatchProtocolHint {
        Auto,
        AutoHttp1,
        Http1,
        Http2,
        H2c,
        AdaptiveH2c,
        Http3,
    }

    impl From<FuzzDispatchProtocolHint> for ProtocolHint {
        fn from(value: FuzzDispatchProtocolHint) -> Self {
            match value {
                FuzzDispatchProtocolHint::Auto => Self::Auto,
                FuzzDispatchProtocolHint::AutoHttp1 => Self::AutoHttp1,
                FuzzDispatchProtocolHint::Http1 => Self::Http1,
                FuzzDispatchProtocolHint::Http2 => Self::Http2,
                FuzzDispatchProtocolHint::H2c => Self::H2c,
                FuzzDispatchProtocolHint::AdaptiveH2c => Self::AdaptiveH2c,
                FuzzDispatchProtocolHint::Http3 => Self::Http3,
            }
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum FuzzDispatchBody {
        Empty,
        Replayable,
        OneShot,
    }

    impl From<FuzzDispatchBody> for BodyReplayability {
        fn from(value: FuzzDispatchBody) -> Self {
            match value {
                FuzzDispatchBody::Empty => Self::Empty,
                FuzzDispatchBody::Replayable => Self::Replayable,
                FuzzDispatchBody::OneShot => Self::OneShot,
            }
        }
    }

    #[derive(Clone, Copy, Debug)]
    pub enum FuzzDirectStepFault {
        Ok,
        IoReset,
        ConnectTimeout,
        MismatchedRedialAddr,
    }

    #[derive(Clone, Copy, Debug)]
    pub enum FuzzPooledOutcome {
        OkStatus(u16),
        RecoveredIoReset,
        FailedIoReset,
        FailedTimeout,
        FailedInvalidUrl,
    }

    const FUZZ_ENTROPY_SEED: u64 = 0xD15A_7C40_0000_0001;

    thread_local! {
        static FUZZ_RNG: std::cell::Cell<crate::core::entropy::SplitMix64> =
            const { std::cell::Cell::new(crate::core::entropy::SplitMix64::new(FUZZ_ENTROPY_SEED)) };
    }

    fn fuzz_deterministic_random(dest: &mut [u8]) -> Result<(), AioductError> {
        FUZZ_RNG.with(|cell| {
            let mut rng = cell.get();
            rng.fill_bytes(dest);
            cell.set(rng);
        });
        Ok(())
    }

    fn empty_core<B: 'static>(with_proxy: bool, no_reuse: bool) -> HttpEngineCore<B> {
        FUZZ_RNG.with(|cell| cell.set(crate::core::entropy::SplitMix64::new(FUZZ_ENTROPY_SEED)));
        let proxy = with_proxy.then(|| {
            ProxyConfig::http("http://proxy.example:8080")
                .map(ProxySettings::all)
                .ok()
        });
        let clock = crate::clock::LazyMonoClock::fixed(MonoClock::from_mono_fn(|| MonoTime::ZERO));
        HttpEngineCore {
            clock: clock.clone(),
            pool: ConnectionPool::from_lazy_clock(clock.clone()),
            wall_now: || std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            fill_random: fuzz_deterministic_random,
            base_url: None,
            address_family: AddressFamily::default(),
            redirect_policy: RedirectPolicy::default(),
            timeout: None,
            connect_timeout: None,
            read_timeout: None,
            write_timeout: None,
            tcp_keepalive: None,
            tcp_keepalive_interval: None,
            tcp_keepalive_retries: None,
            local_address: None,
            #[cfg(target_os = "linux")]
            interface: None,
            #[cfg(unix)]
            unix_socket: None,
            https_only: false,
            https_service_binding: true,
            referer: false,
            no_connection_reuse: no_reuse,
            tcp_fast_open: false,
            accept_encoding: AcceptEncoding::default(),
            accept_encoding_header: None,
            default_headers: Arc::new(HeaderMap::new()),
            default_headers_with_accept_encoding: Arc::new(HeaderMap::new()),
            default_headers_has_framing: false,
            retry: None,
            cookie_jar: None,
            proxy: proxy.flatten(),
            proxy_chain: None,
            client_side_load_balancing: false,
            resolver: None,
            auto_tune: None,
            http2: None,
            netrc: None,
            rate_limiter: None,
            bandwidth_limiter: None,
            digest_auth: None,
            message_signature: None,
            automatic_content_digest: false,
            cache: None,
            hsts: None,
            adaptive_h2c: false,
            h2c_probe_cache: H2cProbeCache::new_with_clock(clock),
            connection_coalescing: false,
            sensitive_headers: HashSet::new(),
            #[cfg(feature = "rustls")]
            tls: None,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            h3_endpoint: None,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            prefer_h3: false,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            alt_svc_cache: crate::alt_svc::AltSvcCache::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn check_dispatch_route_plan(
        uri: &Uri,
        method: &Method,
        version: Version,
        hint: FuzzDispatchProtocolHint,
        body: FuzzDispatchBody,
        with_proxy: bool,
        no_reuse: bool,
        fresh_required: bool,
        has_rejected_alias: bool,
        local_mode: bool,
        expired_timeout: bool,
        budget_already_claimed: bool,
    ) {
        let core = empty_core::<()>(with_proxy, no_reuse);
        let mode = if local_mode {
            DispatchMode::Local
        } else {
            DispatchMode::Send
        };
        let proto: ProtocolHint = hint.into();
        let body_rep: BodyReplayability = body.into();
        let mut budget = StaleReplayBudget::default();
        if budget_already_claimed {
            let policy = RequestReplayPolicy::new(&Method::GET, BodyReplayability::Empty);
            let _ = budget.claim(policy, ReplayReason::ProvenUnprocessed);
        }
        let timeouts = if expired_timeout {
            AttemptTimeouts::with_clock(core.clock.resolve(), None, Some(Duration::ZERO))
        } else {
            AttemptTimeouts::with_clock(core.clock.resolve(), None, None)
        };

        let result = DispatchRoutePlan::resolve(
            &core,
            DispatchRouteInput {
                original_uri: uri,
                request_method: method,
                request_version: version,
                fresh_connection_required: fresh_required,
                has_rejected_alias,
                protocol_hint: proto,
                force_addr: None,
                body_replayability: body_rep,
                budget: &budget,
                timeouts,
                first_byte_timeout: None,
                mode,
            },
        );

        if expired_timeout && (has_rejected_alias || budget_already_claimed) {
            assert!(
                result.is_err(),
                "expired recovery deadline must fail DispatchRoutePlan::resolve"
            );
        }

        if let Ok(plan) = result {
            if local_mode || with_proxy || uri.scheme_str() == Some("http") {
                assert_ne!(
                    plan.effective_protocol,
                    ProtocolHint::Http3,
                    "Local/proxied/plain-HTTP route must never resolve to Http3"
                );
            }
            assert_eq!(plan.can_use_pooled_connection, !no_reuse && !fresh_required);
            if body == FuzzDispatchBody::OneShot {
                assert!(
                    !plan.can_stale_retry,
                    "OneShot body must never allow stale retry"
                );
            }
            if budget_already_claimed {
                assert!(
                    !plan.can_stale_retry,
                    "already-claimed budget must not allow another stale retry"
                );
            }
        }
    }

    pub fn run_direct_connect_sequence(
        is_https: bool,
        hint: FuzzDispatchProtocolHint,
        member_gen: Option<u64>,
        dial_fault: FuzzDirectStepFault,
        proto_fault: FuzzDirectStepFault,
        fallback_dial_fault: FuzzDirectStepFault,
        fallback_proto_fault: FuzzDirectStepFault,
    ) {
        let core = empty_core::<()>(false, false);
        let addrs = [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 80),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 80),
        ];
        let alt_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)), 80);
        let proto: ProtocolHint = hint.into();
        let probe_key = H2cProbeKey::new(
            if is_https {
                Scheme::HTTPS
            } else {
                Scheme::HTTP
            },
            Authority::from_static("origin.example"),
            ProxyRoute::DIRECT,
            None,
        );
        let use_probe_key = !is_https && proto == ProtocolHint::AdaptiveH2c;

        let mut machine = DirectConnectMachine::new(
            &core,
            &addrs,
            "origin.example",
            is_https,
            proto,
            use_probe_key.then_some(&probe_key),
        );
        machine.set_member_generation(member_gen);

        let mut event = DirectConnectEvent::Start;
        let mut finished = false;
        let mut returned_probe = None;
        let mut proto_attempts = 0usize;

        for _ in 0..16 {
            match machine.step(event) {
                DirectConnectAction::DialTcp(DirectDialTarget::Initial(candidates)) => {
                    event = match dial_fault {
                        FuzzDirectStepFault::Ok | FuzzDirectStepFault::MismatchedRedialAddr => {
                            DirectConnectEvent::Dialed(Ok(candidates[0]))
                        }
                        FuzzDirectStepFault::IoReset => DirectConnectEvent::Dialed(Err(
                            AioductError::Io(crate::error::IoError::new(
                                io::ErrorKind::ConnectionReset,
                                "fuzz dial reset",
                            )),
                        )),
                        FuzzDirectStepFault::ConnectTimeout => {
                            DirectConnectEvent::Dialed(Err(AioductError::ConnectTimeout))
                        }
                    };
                }
                DirectConnectAction::DialTcp(DirectDialTarget::H1Redial(addr)) => {
                    assert!(
                        !is_https,
                        "HTTPS direct connect must never enter adaptive h2c H1Redial"
                    );
                    event = match fallback_dial_fault {
                        FuzzDirectStepFault::Ok => DirectConnectEvent::Dialed(Ok(addr)),
                        FuzzDirectStepFault::MismatchedRedialAddr => {
                            DirectConnectEvent::Dialed(Ok(alt_addr))
                        }
                        FuzzDirectStepFault::IoReset => DirectConnectEvent::Dialed(Err(
                            AioductError::Io(crate::error::IoError::new(
                                io::ErrorKind::ConnectionReset,
                                "fuzz redial reset",
                            )),
                        )),
                        FuzzDirectStepFault::ConnectTimeout => {
                            DirectConnectEvent::Dialed(Err(AioductError::ConnectTimeout))
                        }
                    };
                }
                DirectConnectAction::EstablishProtocol { protocol, .. } => {
                    if is_https {
                        assert!(
                            matches!(protocol, DirectOriginProtocol::Tls { .. }),
                            "HTTPS direct connect must establish TLS, got {protocol:?}"
                        );
                    }
                    let fault = if proto_attempts == 0 {
                        proto_fault
                    } else {
                        fallback_proto_fault
                    };
                    proto_attempts += 1;
                    event = match fault {
                        FuzzDirectStepFault::Ok | FuzzDirectStepFault::MismatchedRedialAddr => {
                            DirectConnectEvent::ProtocolEstablished(Ok(()))
                        }
                        FuzzDirectStepFault::IoReset => DirectConnectEvent::ProtocolEstablished(
                            Err(AioductError::Io(crate::error::IoError::new(
                                io::ErrorKind::ConnectionReset,
                                "fuzz proto reset",
                            ))),
                        ),
                        FuzzDirectStepFault::ConnectTimeout => {
                            DirectConnectEvent::ProtocolEstablished(Err(
                                AioductError::ConnectTimeout,
                            ))
                        }
                    };
                }
                DirectConnectAction::Finish(res) => {
                    finished = true;
                    if let Ok(complete) = res {
                        returned_probe = complete.pending_h1_probe;
                    }
                    break;
                }
            }
        }

        assert!(
            finished,
            "DirectConnectMachine failed to terminate within 16 steps"
        );
        drop(returned_probe);
        drop(machine);
        assert_cache_drained(&core.h2c_probe_cache);
    }

    struct NullIo;

    impl hyper::rt::Read for NullIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl hyper::rt::Write for NullIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn make_sync_h1_conn() -> Option<PooledConnection<BoxBodySend>> {
        let mut fut = Box::pin(hyper::client::conn::http1::handshake::<_, BoxBodySend>(
            NullIo,
        ));
        let mut cx = Context::from_waker(Waker::noop());
        if let Poll::Ready(Ok((sender, _driver))) = fut.as_mut().poll(&mut cx) {
            Some(PooledConnection::new_h1_with_observation(
                sender,
                None,
                MonoTime::ZERO,
            ))
        } else {
            None
        }
    }

    pub fn check_send_classification_invariants(
        method: &Method,
        body: FuzzDispatchBody,
        coalesced: bool,
        outcome: FuzzPooledOutcome,
        with_saved_head: bool,
        confirm_h1_probe: bool,
    ) {
        let core = empty_core::<BoxBodySend>(false, false);
        let Some(mut conn) = make_sync_h1_conn() else {
            return;
        };
        let uri = Uri::from_static("https://origin.example/resource");
        let pool_key = PoolKey::new(Scheme::HTTPS, Authority::from_static("origin.example"));
        let Ok(req) = Request::builder()
            .method(method.clone())
            .uri("/resource")
            .body(crate::body::box_send_body(
                Empty::<Bytes>::new().map_err(|never| match never {}),
            ))
        else {
            return;
        };
        let saved = with_saved_head.then(|| ReplayableRequestHead::capture(&req));
        let policy = RequestReplayPolicy::new(method, body.into());
        let mut budget = StaleReplayBudget::default();

        // Fresh H1 connection must never capture an H2 replay head.
        assert!(capture_fresh_replay_head(&conn, &req, &budget, policy).is_none());

        let ctx = PooledSendContext {
            original_uri: &uri,
            host: "origin.example",
            pool_key: &pool_key,
            coalesced,
            allow_h3_version_fallback: false,
            replay_policy: policy,
            timeouts: AttemptTimeouts::with_clock(core.clock.resolve(), None, None),
            first_byte_timeout: None,
        };

        let send_res: Result<Response<ResponseBody<SendMode>>, PooledSendOutcome<BoxBodySend>> =
            match outcome {
                FuzzPooledOutcome::OkStatus(code) => {
                    let status = StatusCode::from_u16(code).unwrap_or(StatusCode::OK);
                    match http::Response::builder()
                        .status(status)
                        .body(ResponseBody::<SendMode>::from_boxed(SendMode::empty_body()))
                    {
                        Ok(raw) => Ok(Response::new(raw, uri.clone())),
                        Err(_) => return,
                    }
                }
                FuzzPooledOutcome::RecoveredIoReset => Err(PooledSendOutcome::Recovered {
                    error: AioductError::Io(crate::error::IoError::new(
                        io::ErrorKind::ConnectionReset,
                        "fuzz recovered",
                    )),
                    request: Box::new(req),
                }),
                FuzzPooledOutcome::FailedIoReset => {
                    Err(PooledSendOutcome::Failed(AioductError::Io(
                        crate::error::IoError::new(io::ErrorKind::ConnectionReset, "fuzz failed"),
                    )))
                }
                FuzzPooledOutcome::FailedTimeout => {
                    Err(PooledSendOutcome::Failed(AioductError::Timeout))
                }
                FuzzPooledOutcome::FailedInvalidUrl => Err(PooledSendOutcome::Failed(
                    AioductError::InvalidUrl("fuzz invalid".into()),
                )),
            };

        let decision =
            classify_pooled_send_result(&core, &mut conn, send_res, saved, &mut budget, &ctx);
        if let Ok(PooledSendDecision::Response(resp)) = decision
            && coalesced
            && resp.status() == StatusCode::MISDIRECTED_REQUEST
        {
            assert!(
                resp.extensions().get::<Arc<RejectedAlias>>().is_some(),
                "coalesced 421 response must attach RejectedAlias extension"
            );
        }

        // Exercise classify_fresh_send_result with an adaptive h2c pending_h1_probe token.
        let Some(mut fresh_conn) = make_sync_h1_conn() else {
            return;
        };
        let probe_key = H2cProbeKey::new(
            Scheme::HTTP,
            Authority::from_static("origin.example"),
            ProxyRoute::DIRECT,
            None,
        );
        let ep = probe_key.endpoint(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 80));
        let token = match core.h2c_probe_cache.begin_endpoint_probe(ep.clone()) {
            H2cProbeAction::Probe(tok) => Some(tok),
            H2cProbeAction::UseH1 => None,
        };
        let mut peers = RecoveryPeers::default();
        let fresh_res: Result<Response<ResponseBody<SendMode>>, AioductError> = if confirm_h1_probe
        {
            match http::Response::builder()
                .status(StatusCode::OK)
                .body(ResponseBody::<SendMode>::from_boxed(SendMode::empty_body()))
            {
                Ok(raw) => Ok(Response::new(raw, uri)),
                Err(_) => return,
            }
        } else {
            Err(AioductError::Io(crate::error::IoError::new(
                io::ErrorKind::ConnectionReset,
                "fuzz fresh err",
            )))
        };
        let _ =
            classify_fresh_send_result(&core, &mut fresh_conn, fresh_res, None, token, &mut peers);
        if confirm_h1_probe {
            assert_eq!(
                core.h2c_probe_cache.lookup_endpoint(&ep),
                Some(false),
                "successful fresh H1 send with pending_h1_probe must confirm H1Only"
            );
        }
        assert_cache_drained(&core.h2c_probe_cache);
    }
}
