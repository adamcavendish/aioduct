//! Synchronous Sans-IO state machine for multi-hop proxy connection establishment.
//!
//! Unifies TLS preflight checks, multi-target and first-proxy endpoint fallback,
//! multi-hop proxy TLS and negotiation transitions, adaptive h2c probing and H1
//! fallback, and endpoint error attribution across `SendMode` and `LocalMode`
//! while keeping streams, pool candidates, deadlines, and observation scopes
//! inside the thin async driver shell.

use std::net::SocketAddr;

use crate::client::HttpEngineCore;
use crate::client::h2_peer_settings::H2PeerSettingsRequirement;
use crate::error::AioductError;
use crate::h2c_probe::{H2cProbeAction, H2cProbeKey, H2cProbeToken};
use crate::proxy::ProxyEstablishmentPlan;
use crate::socks4::Socks4HandshakeError;
use crate::socks5::Socks5HandshakeError;

use super::policy::{
    ProxyAttemptError, ProxyConnectionTransitions, ProxyEndpointFailureOwner, ProxyHopTransition,
    ProxyHopTransport, ProxyNegotiation, ProxyOriginProtocol, ProxyTargetAttempt,
    ProxyTargetTraversal, classify_first_proxy_endpoint_error, classify_pre_request_endpoint_error,
    classify_socks4_error, classify_socks5_error,
};

/// Resolved candidate addresses fed into [`ProxyConnectMachine`] after candidate DNS.
pub(in crate::client) struct ProxyConnectCandidates {
    pub(in crate::client) first_proxy_addrs: Vec<SocketAddr>,
    pub(in crate::client) first_target_addrs: Vec<Option<SocketAddr>>,
    pub(in crate::client) second_target_addrs: Vec<Option<SocketAddr>>,
}

/// Proxy establishment mode driven by [`ProxyConnectMachine`].
pub(in crate::client) enum ProxyConnectMode<'a> {
    /// Single plan establishment with explicit HTTP/2 peer-settings policy.
    Standard {
        plan: &'a ProxyEstablishmentPlan,
        h2_peer_settings: H2PeerSettingsRequirement,
    },
    /// Adaptive h2c establishment that probes `h2_plan` and falls back to `h1_plan`.
    AdaptiveH2c {
        h2_plan: &'a ProxyEstablishmentPlan,
        h1_plan: &'a ProxyEstablishmentPlan,
        probe_key: &'a H2cProbeKey,
    },
}

/// Raw negotiation error reported back by the async proxy handshake driver.
pub(in crate::client) enum ProxyNegotiationError {
    HttpConnect(AioductError),
    Socks4(Socks4HandshakeError),
    Socks5(Socks5HandshakeError),
}

/// Successful terminal output of [`ProxyConnectMachine`].
pub(in crate::client) struct ProxyConnectComplete {
    pub(in crate::client) remote_addr: SocketAddr,
    pub(in crate::client) probe_token: Option<H2cProbeToken>,
}

/// First-proxy dial target requested by [`ProxyConnectAction::DialFirstProxy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::client) enum ProxyDialTarget<'a> {
    /// Dial the remaining first-proxy candidate addresses through the primary dialer.
    FirstProxy(&'a [SocketAddr]),
    /// Redial a single first-proxy address through `dials.h1_redial()` for adaptive h2c fallback.
    H1Redial(SocketAddr),
}

/// External operation requested by [`ProxyConnectMachine::step`].
pub(in crate::client) enum ProxyConnectAction<'a> {
    /// Resolve proxy and local-target candidate addresses for `plan`.
    ResolveCandidates { plan: &'a ProxyEstablishmentPlan },
    /// Dial the first proxy hop using `target`.
    DialFirstProxy(ProxyDialTarget<'a>),
    /// Commit the dialed pool candidate to HTTP/1.1 (`candidate.commit_h1()`) before
    /// continuing stream establishment.
    CommitH1,
    /// Wrap the current proxy stream in TLS for an HTTPS proxy hop.
    WrapProxyTls { server_name: &'a str },
    /// Negotiate HTTP CONNECT, SOCKS4, SOCKS4a, or SOCKS5 over the current proxy stream.
    NegotiateProxy(ProxyNegotiation<'a>),
    /// Establish the origin HTTP or TLS session over the tunneled stream.
    EstablishOrigin {
        protocol: ProxyOriginProtocol<'a>,
        h2_peer_settings: H2PeerSettingsRequirement,
    },
    /// Close out the current failed attempt's observation scopes with `error`,
    /// release its stream and pool candidate, and continue with the next attempt.
    AbortAttempt { error: AioductError },
    /// Connection establishment finished with either completion metadata or a fatal error.
    Finish(Result<ProxyConnectComplete, AioductError>),
}

/// Outcome fed back into [`ProxyConnectMachine::step`] after executing an action.
pub(in crate::client) enum ProxyConnectEvent {
    Start,
    CandidatesResolved(Result<ProxyConnectCandidates, AioductError>),
    Dialed(Result<SocketAddr, AioductError>),
    CommittedH1,
    ProxyTls(Result<(), AioductError>),
    Negotiated(Result<(), ProxyNegotiationError>),
    OriginEstablished(Result<(), AioductError>),
    /// The shared [`ConnectionDeadline`](crate::client::connection_deadline::ConnectionDeadline)
    /// expired while running a proxy stream step (`WrapProxyTls`, `NegotiateProxy`,
    /// or `EstablishOrigin`).
    StepDeadlineExpired(AioductError),
    AttemptAborted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActivePlan {
    Primary,
    H1,
}

struct ActiveAttempt {
    remote_addr: SocketAddr,
    plan_variant: ActivePlan,
    h2_peer_settings: H2PeerSettingsRequirement,
    probe_token: Option<Box<H2cProbeToken>>,
    is_h2c_fallback: bool,
}

struct H2cFallbackDial {
    remote_addr: SocketAddr,
    probe_token: Box<H2cProbeToken>,
}

enum NextAfterAbort {
    DialCurrentTarget,
    H2cFallback(H2cFallbackDial),
}

enum Phase {
    Init {
        tls_missing_feature_error: Option<&'static str>,
    },
    ResolvingCandidates,
    DialingFirstProxy {
        fallback: Option<H2cFallbackDial>,
    },
    CommittingH1(ActiveAttempt),
    FirstProxyTls(ActiveAttempt),
    FirstProxyNegotiate {
        attempt: ActiveAttempt,
        target_fallback_hop: Option<usize>,
    },
    SecondProxyTls(ActiveAttempt),
    SecondProxyNegotiate {
        attempt: ActiveAttempt,
        target_fallback_hop: Option<usize>,
        endpoint_failure_hop: Option<usize>,
    },
    EstablishingOrigin {
        attempt: ActiveAttempt,
        has_second: bool,
    },
    AbortingAttempt {
        next: NextAfterAbort,
    },
    Finished,
}

/// Synchronous Sans-IO orchestration state machine driven by the unified
/// `SendMode` / `LocalMode` proxy-connect driver in [`super::driver`].
pub(in crate::client) struct ProxyConnectMachine<'a, B> {
    core: &'a HttpEngineCore<B>,
    mode: ProxyConnectMode<'a>,
    traversal: Option<ProxyTargetTraversal>,
    remaining_first_proxy_addrs: Vec<SocketAddr>,
    current_targets: Option<ProxyTargetAttempt>,
    phase: Phase,
}

impl<'a, B> ProxyConnectMachine<'a, B> {
    pub(in crate::client) fn new(
        core: &'a HttpEngineCore<B>,
        mode: ProxyConnectMode<'a>,
        tls_missing_feature_error: Option<&'static str>,
    ) -> Self {
        Self {
            core,
            mode,
            traversal: None,
            remaining_first_proxy_addrs: Vec::new(),
            current_targets: None,
            phase: Phase::Init {
                tls_missing_feature_error,
            },
        }
    }

    /// Advance the proxy connection state machine with the outcome of the previous action.
    pub(in crate::client) fn step(&mut self, event: ProxyConnectEvent) -> ProxyConnectAction<'_> {
        let phase = std::mem::replace(&mut self.phase, Phase::Finished);
        match (phase, event) {
            (
                Phase::Init {
                    tls_missing_feature_error,
                },
                ProxyConnectEvent::Start,
            ) => {
                if let Err(error) = preflight_tls(self.core, &self.mode, tls_missing_feature_error)
                {
                    return self.finish(Err(error));
                }
                self.phase = Phase::ResolvingCandidates;
                ProxyConnectAction::ResolveCandidates {
                    plan: self.resolve_plan(),
                }
            }
            (Phase::ResolvingCandidates, ProxyConnectEvent::CandidatesResolved(result)) => {
                let candidates = match result {
                    Ok(candidates) => candidates,
                    Err(error) => return self.finish(Err(error)),
                };
                self.remaining_first_proxy_addrs = candidates.first_proxy_addrs;
                self.traversal = Some(ProxyTargetTraversal::new(
                    candidates.first_target_addrs,
                    candidates.second_target_addrs,
                ));
                self.start_next_target()
            }
            (Phase::DialingFirstProxy { fallback }, ProxyConnectEvent::Dialed(result)) => {
                self.handle_dialed(fallback, result)
            }
            (Phase::CommittingH1(attempt), ProxyConnectEvent::CommittedH1) => {
                self.begin_stream_establishment(attempt)
            }
            (Phase::FirstProxyTls(attempt), ProxyConnectEvent::ProxyTls(result)) => match result {
                Ok(()) => self.start_first_proxy_negotiation(attempt),
                Err(error) => {
                    let classified = normalize_proxy_timeout(classify_first_proxy_endpoint_error(
                        attempt.remote_addr,
                        error,
                    ));
                    self.handle_attempt_error_from_active(attempt, classified)
                }
            },
            (
                Phase::FirstProxyTls(attempt)
                | Phase::FirstProxyNegotiate { attempt, .. }
                | Phase::SecondProxyTls(attempt)
                | Phase::SecondProxyNegotiate { attempt, .. }
                | Phase::EstablishingOrigin { attempt, .. },
                ProxyConnectEvent::StepDeadlineExpired(error),
            ) => self.handle_attempt_error_from_active(attempt, ProxyAttemptError::Fatal(error)),
            (
                Phase::FirstProxyNegotiate {
                    attempt,
                    target_fallback_hop,
                },
                ProxyConnectEvent::Negotiated(result),
            ) => match result {
                Ok(()) => self.advance_after_first_negotiation(attempt),
                Err(error) => {
                    let owner = Some(ProxyEndpointFailureOwner::FirstProxy(attempt.remote_addr));
                    let classified = normalize_proxy_timeout(classify_negotiation_error(
                        error,
                        target_fallback_hop,
                        owner,
                    ));
                    self.handle_attempt_error_from_active(attempt, classified)
                }
            },
            (Phase::SecondProxyTls(attempt), ProxyConnectEvent::ProxyTls(result)) => match result {
                Ok(()) => self.start_second_proxy_negotiation(attempt),
                Err(error) => {
                    let Some(transitions) = self.transitions_for(attempt.plan_variant) else {
                        return self.finish(Err(error));
                    };
                    let classified = normalize_proxy_timeout(
                        transitions.first().classify_target_setup_error(error),
                    );
                    self.handle_attempt_error_from_active(attempt, classified)
                }
            },
            (
                Phase::SecondProxyNegotiate {
                    attempt,
                    target_fallback_hop,
                    endpoint_failure_hop,
                },
                ProxyConnectEvent::Negotiated(result),
            ) => match result {
                Ok(()) => self.start_origin_establishment(attempt, true),
                Err(error) => {
                    let classified = normalize_proxy_timeout(classify_negotiation_error(
                        error,
                        target_fallback_hop,
                        endpoint_failure_hop.map(ProxyEndpointFailureOwner::LocalTarget),
                    ));
                    self.handle_attempt_error_from_active(attempt, classified)
                }
            },
            (
                Phase::EstablishingOrigin {
                    attempt,
                    has_second,
                },
                ProxyConnectEvent::OriginEstablished(result),
            ) => self.handle_origin_established(attempt, has_second, result),
            (Phase::AbortingAttempt { next }, ProxyConnectEvent::AttemptAborted) => match next {
                NextAfterAbort::DialCurrentTarget => {
                    self.phase = Phase::DialingFirstProxy { fallback: None };
                    ProxyConnectAction::DialFirstProxy(ProxyDialTarget::FirstProxy(
                        &self.remaining_first_proxy_addrs,
                    ))
                }
                NextAfterAbort::H2cFallback(fallback) => {
                    let remote_addr = fallback.remote_addr;
                    self.phase = Phase::DialingFirstProxy {
                        fallback: Some(fallback),
                    };
                    ProxyConnectAction::DialFirstProxy(ProxyDialTarget::H1Redial(remote_addr))
                }
            },
            _ => self.finish(Err(AioductError::Other(
                "invalid proxy connect state machine transition".into(),
            ))),
        }
    }

    fn finish(
        &mut self,
        result: Result<ProxyConnectComplete, AioductError>,
    ) -> ProxyConnectAction<'_> {
        self.release_terminal_state();
        ProxyConnectAction::Finish(result)
    }

    fn release_terminal_state(&mut self) {
        self.traversal = None;
        self.remaining_first_proxy_addrs.clear();
        self.current_targets = None;
    }

    fn resolve_plan(&self) -> &'a ProxyEstablishmentPlan {
        match self.mode {
            ProxyConnectMode::Standard { plan, .. } => plan,
            ProxyConnectMode::AdaptiveH2c { h2_plan, .. } => h2_plan,
        }
    }

    fn active_plan(&self, variant: ActivePlan) -> &'a ProxyEstablishmentPlan {
        match (self.mode_plans(), variant) {
            ((primary, _), ActivePlan::Primary) => primary,
            ((_, Some(h1)), ActivePlan::H1) => h1,
            ((primary, None), ActivePlan::H1) => primary,
        }
    }

    fn mode_plans(
        &self,
    ) -> (
        &'a ProxyEstablishmentPlan,
        Option<&'a ProxyEstablishmentPlan>,
    ) {
        match self.mode {
            ProxyConnectMode::Standard { plan, .. } => (plan, None),
            ProxyConnectMode::AdaptiveH2c {
                h2_plan, h1_plan, ..
            } => (h2_plan, Some(h1_plan)),
        }
    }

    fn transitions_for(&self, variant: ActivePlan) -> Option<ProxyConnectionTransitions<'a>> {
        let targets = self.current_targets?;
        Some(ProxyConnectionTransitions::new(
            self.active_plan(variant),
            targets.first_target_addr,
            targets.second_target_addr,
        ))
    }

    fn start_next_target(&mut self) -> ProxyConnectAction<'_> {
        let Some(traversal) = self.traversal.as_mut() else {
            return self.finish(Err(AioductError::Other(
                "proxy target traversal unexpectedly missing".into(),
            )));
        };
        if let Some(targets) = traversal.next() {
            self.current_targets = Some(targets);
            self.phase = Phase::DialingFirstProxy { fallback: None };
            ProxyConnectAction::DialFirstProxy(ProxyDialTarget::FirstProxy(
                &self.remaining_first_proxy_addrs,
            ))
        } else {
            let error = self.traversal.take().map_or_else(
                || AioductError::Other("proxy target fallback exhausted".into()),
                ProxyTargetTraversal::into_exhausted_error,
            );
            self.finish(Err(error))
        }
    }

    fn handle_dialed(
        &mut self,
        fallback: Option<H2cFallbackDial>,
        result: Result<SocketAddr, AioductError>,
    ) -> ProxyConnectAction<'_> {
        match result {
            Ok(remote_addr) => {
                if let Some(H2cFallbackDial {
                    remote_addr: expected_addr,
                    probe_token,
                }) = fallback
                {
                    if remote_addr != expected_addr {
                        drop(probe_token);
                        return self.finish(Err(AioductError::Other(
                            "adaptive h2c fallback dial returned unexpected proxy address".into(),
                        )));
                    }
                    let attempt = ActiveAttempt {
                        remote_addr,
                        plan_variant: ActivePlan::H1,
                        h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
                        probe_token: Some(probe_token),
                        is_h2c_fallback: true,
                    };
                    return self.begin_stream_establishment(attempt);
                }

                match self.mode {
                    ProxyConnectMode::Standard {
                        h2_peer_settings, ..
                    } => {
                        let attempt = ActiveAttempt {
                            remote_addr,
                            plan_variant: ActivePlan::Primary,
                            h2_peer_settings,
                            probe_token: None,
                            is_h2c_fallback: false,
                        };
                        self.begin_stream_establishment(attempt)
                    }
                    ProxyConnectMode::AdaptiveH2c { probe_key, .. } => {
                        let Some(targets) = self.current_targets else {
                            return self.finish(Err(AioductError::Other(
                                "proxy target attempt unexpectedly missing".into(),
                            )));
                        };
                        let endpoint_key = probe_key.proxy_endpoint(
                            remote_addr,
                            targets.first_target_addr,
                            targets.second_target_addr,
                        );
                        match self.core.h2c_probe_cache.begin_endpoint_probe(endpoint_key) {
                            H2cProbeAction::UseH1 => {
                                let attempt = ActiveAttempt {
                                    remote_addr,
                                    plan_variant: ActivePlan::H1,
                                    h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
                                    probe_token: None,
                                    is_h2c_fallback: false,
                                };
                                self.phase = Phase::CommittingH1(attempt);
                                ProxyConnectAction::CommitH1
                            }
                            H2cProbeAction::Probe(probe_token) => {
                                let attempt = ActiveAttempt {
                                    remote_addr,
                                    plan_variant: ActivePlan::Primary,
                                    h2_peer_settings: H2PeerSettingsRequirement::Required,
                                    probe_token: Some(probe_token),
                                    is_h2c_fallback: false,
                                };
                                self.begin_stream_establishment(attempt)
                            }
                        }
                    }
                }
            }
            Err(error) => {
                if let Some(H2cFallbackDial {
                    remote_addr,
                    probe_token,
                }) = fallback
                {
                    drop(probe_token);
                    match classify_first_proxy_endpoint_error(remote_addr, error) {
                        ProxyAttemptError::FirstProxyEndpoint {
                            remote_addr,
                            source,
                        } => {
                            if !self.prune_first_proxy_addr(remote_addr) {
                                return self.finish(Err(source));
                            }
                            self.phase = Phase::DialingFirstProxy { fallback: None };
                            ProxyConnectAction::DialFirstProxy(ProxyDialTarget::FirstProxy(
                                &self.remaining_first_proxy_addrs,
                            ))
                        }
                        other => self.finish(Err(other.into_error())),
                    }
                } else {
                    self.finish(Err(error))
                }
            }
        }
    }

    fn begin_stream_establishment(&mut self, attempt: ActiveAttempt) -> ProxyConnectAction<'_> {
        let plan = self.active_plan(attempt.plan_variant);
        match ProxyHopTransport::for_hop(plan.first()) {
            ProxyHopTransport::Tls { server_name } => {
                self.phase = Phase::FirstProxyTls(attempt);
                ProxyConnectAction::WrapProxyTls { server_name }
            }
            ProxyHopTransport::Plain => self.start_first_proxy_negotiation(attempt),
        }
    }

    fn start_first_proxy_negotiation(&mut self, attempt: ActiveAttempt) -> ProxyConnectAction<'_> {
        let Some(transitions) = self.transitions_for(attempt.plan_variant) else {
            return self.finish(Err(AioductError::Other(
                "proxy target attempt unexpectedly missing".into(),
            )));
        };
        let first = transitions.first();
        match first.negotiation() {
            Ok(negotiation) => {
                let target_fallback_hop = negotiation_target_fallback_hop(&negotiation);
                self.phase = Phase::FirstProxyNegotiate {
                    attempt,
                    target_fallback_hop,
                };
                ProxyConnectAction::NegotiateProxy(negotiation)
            }
            Err(error) => {
                self.handle_attempt_error_from_active(attempt, normalize_proxy_timeout(error))
            }
        }
    }

    fn advance_after_first_negotiation(
        &mut self,
        attempt: ActiveAttempt,
    ) -> ProxyConnectAction<'_> {
        let Some(transitions) = self.transitions_for(attempt.plan_variant) else {
            return self.finish(Err(AioductError::Other(
                "proxy target attempt unexpectedly missing".into(),
            )));
        };
        let Some(second) = transitions.second() else {
            return self.start_origin_establishment(attempt, false);
        };
        match second.transport() {
            ProxyHopTransport::Tls { server_name } => {
                self.phase = Phase::SecondProxyTls(attempt);
                ProxyConnectAction::WrapProxyTls { server_name }
            }
            ProxyHopTransport::Plain => self.start_second_proxy_negotiation(attempt),
        }
    }

    fn start_second_proxy_negotiation(&mut self, attempt: ActiveAttempt) -> ProxyConnectAction<'_> {
        let Some(transitions) = self.transitions_for(attempt.plan_variant) else {
            return self.finish(Err(AioductError::Other(
                "proxy target attempt unexpectedly missing".into(),
            )));
        };
        let first = transitions.first();
        let Some(second) = transitions.second() else {
            return self.start_origin_establishment(attempt, false);
        };
        let endpoint_failure_hop = first.local_target_hop();
        match second.negotiation() {
            Ok(negotiation) => {
                let target_fallback_hop = negotiation_target_fallback_hop(&negotiation);
                self.phase = Phase::SecondProxyNegotiate {
                    attempt,
                    target_fallback_hop,
                    endpoint_failure_hop,
                };
                ProxyConnectAction::NegotiateProxy(negotiation)
            }
            Err(error) => {
                self.handle_attempt_error_from_active(attempt, normalize_proxy_timeout(error))
            }
        }
    }

    fn start_origin_establishment(
        &mut self,
        attempt: ActiveAttempt,
        has_second: bool,
    ) -> ProxyConnectAction<'_> {
        let plan = self.active_plan(attempt.plan_variant);
        match ProxyOriginProtocol::for_plan(plan) {
            Ok(protocol) => {
                let h2_peer_settings = attempt.h2_peer_settings;
                self.phase = Phase::EstablishingOrigin {
                    attempt,
                    has_second,
                };
                ProxyConnectAction::EstablishOrigin {
                    protocol,
                    h2_peer_settings,
                }
            }
            Err(error) => self.handle_attempt_error_from_active(
                attempt,
                normalize_proxy_timeout(ProxyAttemptError::Fatal(error)),
            ),
        }
    }

    fn handle_origin_established(
        &mut self,
        attempt: ActiveAttempt,
        has_second: bool,
        result: Result<(), AioductError>,
    ) -> ProxyConnectAction<'_> {
        match result {
            Ok(()) => {
                let probe_token = if attempt.is_h2c_fallback {
                    attempt.probe_token.map(|token| *token)
                } else {
                    if let Some(token) = attempt.probe_token {
                        self.core.h2c_probe_cache.confirm_h2c_endpoint(*token);
                    }
                    None
                };
                self.finish(Ok(ProxyConnectComplete {
                    remote_addr: attempt.remote_addr,
                    probe_token,
                }))
            }
            Err(error) => {
                let classified = self.classify_origin_error(&attempt, has_second, error);
                self.handle_attempt_error_from_active(attempt, classified)
            }
        }
    }

    fn classify_origin_error(
        &self,
        attempt: &ActiveAttempt,
        has_second: bool,
        error: AioductError,
    ) -> ProxyAttemptError {
        let Some(transitions) = self.transitions_for(attempt.plan_variant) else {
            return normalize_proxy_timeout(ProxyAttemptError::Fatal(error));
        };
        let final_transition: ProxyHopTransition<'a> = if has_second {
            transitions.second().unwrap_or_else(|| transitions.first())
        } else {
            transitions.first()
        };
        // During an active adaptive h2c probe, proxy negotiation has already
        // reached the target. Plaintext HTTP/1 origins routinely reject the
        // HTTP/2 preface by closing or resetting the socket, surfacing
        // retryable I/O errors such as BrokenPipe or ConnectionReset. Always
        // fall back to HTTP/1 for this target first (matching direct adaptive
        // h2c); if the HTTP/1 fallback fails with retryable endpoint I/O, the
        // `else` branch advances local-target fallback without caching H1.
        let classified = if !attempt.is_h2c_fallback && attempt.probe_token.is_some() {
            debug_assert!(attempt.h2_peer_settings.is_required());
            ProxyAttemptError::AdaptiveH2cRejected(error)
        } else {
            final_transition.classify_target_setup_error(error)
        };
        normalize_proxy_timeout(classified)
    }

    fn handle_attempt_error_from_active(
        &mut self,
        attempt: ActiveAttempt,
        attempt_error: ProxyAttemptError,
    ) -> ProxyConnectAction<'_> {
        if let ProxyAttemptError::AdaptiveH2cRejected(error) = attempt_error {
            if !attempt.is_h2c_fallback
                && let Some(mut probe_token) = attempt.probe_token
            {
                self.core
                    .h2c_probe_cache
                    .reject_h2c_endpoint(&mut probe_token);
                self.phase = Phase::AbortingAttempt {
                    next: NextAfterAbort::H2cFallback(H2cFallbackDial {
                        remote_addr: attempt.remote_addr,
                        probe_token,
                    }),
                };
                return ProxyConnectAction::AbortAttempt { error };
            }
            return self.finish(Err(error));
        }

        drop(attempt.probe_token);
        self.handle_attempt_error(attempt_error)
    }

    fn prune_first_proxy_addr(&mut self, remote_addr: SocketAddr) -> bool {
        let previous_len = self.remaining_first_proxy_addrs.len();
        self.remaining_first_proxy_addrs
            .retain(|candidate| *candidate != remote_addr);
        !self.remaining_first_proxy_addrs.is_empty()
            && self.remaining_first_proxy_addrs.len() != previous_len
    }

    fn handle_attempt_error(&mut self, attempt_error: ProxyAttemptError) -> ProxyConnectAction<'_> {
        match attempt_error {
            ProxyAttemptError::FirstProxyEndpoint {
                remote_addr,
                source,
            } => {
                if !self.prune_first_proxy_addr(remote_addr) {
                    return self.finish(Err(source));
                }
                self.phase = Phase::AbortingAttempt {
                    next: NextAfterAbort::DialCurrentTarget,
                };
                ProxyConnectAction::AbortAttempt { error: source }
            }
            other => {
                let Some(traversal) = self.traversal.as_mut() else {
                    return self.finish(Err(other.into_error()));
                };
                if let Err(fatal) = traversal.record_failure(other) {
                    return self.finish(Err(fatal));
                }
                if let Some(next_targets) = traversal.next() {
                    let abort_error = traversal.take_last_error().unwrap_or_else(|| {
                        AioductError::Other("proxy target attempt failed".into())
                    });
                    self.current_targets = Some(next_targets);
                    self.phase = Phase::AbortingAttempt {
                        next: NextAfterAbort::DialCurrentTarget,
                    };
                    ProxyConnectAction::AbortAttempt { error: abort_error }
                } else {
                    let error = self.traversal.take().map_or_else(
                        || AioductError::Other("proxy target fallback exhausted".into()),
                        ProxyTargetTraversal::into_exhausted_error,
                    );
                    self.finish(Err(error))
                }
            }
        }
    }
}

fn preflight_tls<B>(
    core: &HttpEngineCore<B>,
    mode: &ProxyConnectMode<'_>,
    tls_missing_feature_error: Option<&'static str>,
) -> Result<(), AioductError> {
    let requires_tls = match mode {
        ProxyConnectMode::Standard { plan, .. } => plan.requires_tls(),
        ProxyConnectMode::AdaptiveH2c {
            h2_plan, h1_plan, ..
        } => h2_plan.requires_tls() || h1_plan.requires_tls(),
    };
    if let Some(message) = tls_missing_feature_error {
        if requires_tls {
            return Err(AioductError::Tls(message.into()));
        }
        return Ok(());
    }

    #[cfg(feature = "rustls")]
    {
        if requires_tls && core.tls.is_none() {
            return Err(AioductError::Tls("no TLS connector configured".into()));
        }
        if let Some(connector) = core.tls.as_deref() {
            match mode {
                ProxyConnectMode::Standard { plan, .. } => {
                    crate::client::proxy_tls::preflight_https_proxy_hops(connector, plan)?;
                }
                ProxyConnectMode::AdaptiveH2c {
                    h2_plan, h1_plan, ..
                } => {
                    crate::client::proxy_tls::preflight_https_proxy_hops(connector, h2_plan)?;
                    crate::client::proxy_tls::preflight_https_proxy_hops(connector, h1_plan)?;
                }
            }
        }
    }
    #[cfg(not(feature = "rustls"))]
    let _ = core;

    Ok(())
}

fn negotiation_target_fallback_hop(negotiation: &ProxyNegotiation<'_>) -> Option<usize> {
    match negotiation {
        ProxyNegotiation::HttpConnect { .. } | ProxyNegotiation::Socks4aRemote { .. } => None,
        ProxyNegotiation::Socks4Local { fallback_hop, .. } => Some(*fallback_hop),
        ProxyNegotiation::Socks5 { fallback_hop, .. } => *fallback_hop,
    }
}

fn classify_negotiation_error(
    error: ProxyNegotiationError,
    target_fallback_hop: Option<usize>,
    endpoint_failure_owner: Option<ProxyEndpointFailureOwner>,
) -> ProxyAttemptError {
    match error {
        ProxyNegotiationError::HttpConnect(error) => {
            classify_pre_request_endpoint_error(endpoint_failure_owner, error)
        }
        ProxyNegotiationError::Socks4(error) => {
            classify_socks4_error(target_fallback_hop, endpoint_failure_owner, error)
        }
        ProxyNegotiationError::Socks5(error) => {
            classify_socks5_error(target_fallback_hop, endpoint_failure_owner, error)
        }
    }
}

fn normalize_proxy_timeout(error: ProxyAttemptError) -> ProxyAttemptError {
    if matches!(error.error(), AioductError::Timeout) {
        AioductError::ConnectTimeout.into()
    } else {
        error
    }
}
