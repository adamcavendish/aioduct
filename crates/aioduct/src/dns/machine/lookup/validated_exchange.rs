//! Shared DNSSEC-validated DNS exchange sub-machine used by both
//! [`super::family::FamilyTask`] (`A` / `AAAA`) and
//! [`super::service_binding::ServiceBindingTask`] (`SVCB` / `HTTPS`).
//!
//! When `DnssecPolicy::Disabled` or `CacheScope::Mdns` is active, this is a
//! thin zero-overhead wrapper around [`ExchangeMachine`]. When
//! `DnssecPolicy::Validate` is active on a non-mDNS route, it sets `DO=1` and
//! `CD=1`, runs [`DnssecValidatorMachine`] (driving `DS`/`DNSKEY` sub-queries
//! over the same [`LookupAction::SendQuery`] seam and sharing learned zone
//! trust via [`DnsCache`]), commits `learned_zones`, and fails over to any
//! remaining upstream servers on `Bogus` responses before failing closed with
//! [`DnsError::DnssecValidation`].

#![forbid(unsafe_code)]

#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
use std::mem;
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
use std::net::SocketAddr;
use std::time::Duration;

use super::ExchangeId;
use super::family::StepContext;
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
use super::family::{crosses_resolution_boundary, route_scope_for};
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
use super::plan::{is_localhost, is_onion};
use crate::core::time::MonoTime;
use crate::dns::DnsError;
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
use crate::dns::DnssecValidationKind;
use crate::dns::cache::CacheScope;
use crate::dns::config::{DnsConfig, NameServer};
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
use crate::dns::dnssec::{
    DnssecAction, DnssecValidatorMachine, SecurityStatus, ValidatedAnswerKind, ValidationInput,
    ValidationLimits, ValidationScope,
};
use crate::dns::machine::exchange::{
    DnsRng, ExchangeAction, ExchangeConfig, ExchangeEvent, ExchangeMachine, ExchangeResponse,
    LookupTime, QueryTransport,
};
use crate::dns::wire::{DnsClass, Name, RecordType};
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
use crate::dns::wire::{
    Message, Rcode, Rdata, Record, collect_distinct_cnames, find_closest_dname,
    validate_dname_synthesis,
};

/// Distinguishes terminal `Secure` responses (positive answers or proved
/// `NXDOMAIN`/`NODATA`) from partial `CNAME`/`DNAME` referrals that must keep
/// chasing the redirected target (RFC 1034 §3.6.2, RFC 6672 §3.2).
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SecureAnswerDisposition {
    /// Positive RRset or cryptographically proved `NXDOMAIN` / `NODATA`.
    Terminal,
    /// Authenticated partial `CNAME` / `DNAME` referral without a target RRset
    /// or negative proof; the caller MUST continue resolving the target.
    CnameReferral,
}

/// Security verdict attached to a completed [`ValidatedExchangeResponse`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ValidatedSecurity {
    /// Local DNSSEC validation was not active (`Disabled` or mDNS).
    Unchecked,
    /// Cryptographically authenticated back to a configured trust anchor;
    /// carries the RFC 4035 §5.3.3 minimum effective clamped TTL in seconds
    /// and whether the response is a terminal verdict or a split referral.
    #[cfg(any(
        feature = "dnssec",
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    Secure {
        effective_ttl: u32,
        disposition: SecureAnswerDisposition,
    },
    /// Provably unsigned, covered by Opt-Out NSEC3, unsupported-only
    /// algorithms, or outside every configured trust anchor; carries any
    /// RFC 4035 §5.3.3 signed TTL ceiling from verified preceding `CNAME`/
    /// `DNAME` hops or signed `NSEC3` Opt-Out proofs.
    #[cfg(any(
        feature = "dnssec",
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    Insecure { signed_ttl_cap: Option<u32> },
}

impl ValidatedSecurity {
    /// Return `true` when this response was cryptographically authenticated as
    /// `Secure` by the local DNSSEC validator.
    pub(super) const fn is_secure(self) -> bool {
        match self {
            #[cfg(any(
                feature = "dnssec",
                feature = "__fuzz",
                all(test, not(target_arch = "wasm32"))
            ))]
            Self::Secure { .. } => true,
            _ => false,
        }
    }

    /// Return `true` when local DNSSEC validation authenticated a partial
    /// `CNAME` / `DNAME` referral whose target still needs resolution.
    pub(super) const fn is_cname_referral(self) -> bool {
        match self {
            #[cfg(any(
                feature = "dnssec",
                feature = "__fuzz",
                all(test, not(target_arch = "wasm32"))
            ))]
            Self::Secure {
                disposition: SecureAnswerDisposition::CnameReferral,
                ..
            } => true,
            _ => false,
        }
    }

    /// Return `true` when this response is a cryptographically authenticated
    /// terminal `Secure` answer or denial proof (not a partial `CNAME` referral).
    pub(super) const fn is_secure_terminal(self) -> bool {
        self.is_secure() && !self.is_cname_referral()
    }

    /// Compute the `authenticated_data` provenance flag for cached answers
    /// produced from this response.
    ///
    /// When local DNSSEC validation ran, `authenticated_data` is derived
    /// exclusively from local cryptographic verification (never trusting an
    /// upstream `AD` bit).
    pub(super) fn authenticated_data(
        self,
        scope: &CacheScope,
        dns_config: &DnsConfig,
        upstream_ad: bool,
    ) -> bool {
        match self {
            Self::Unchecked => {
                *scope != CacheScope::Mdns && dns_config.options.trust_ad && upstream_ad
            }
            #[cfg(any(
                feature = "dnssec",
                feature = "__fuzz",
                all(test, not(target_arch = "wasm32"))
            ))]
            Self::Secure { .. } => true,
            #[cfg(any(
                feature = "dnssec",
                feature = "__fuzz",
                all(test, not(target_arch = "wasm32"))
            ))]
            Self::Insecure { .. } => false,
        }
    }

    /// Return the RFC 4035 §5.3.3 effective clamped TTL cap in seconds from
    /// any cryptographically verified step in this response (`Secure` answers,
    /// signed `CNAME`/`DNAME` hops into an `Insecure` zone, or signed `NSEC3`
    /// Opt-Out proofs).
    pub(super) const fn ttl_cap_secs(self) -> Option<u32> {
        match self {
            Self::Unchecked => None,
            #[cfg(any(
                feature = "dnssec",
                feature = "__fuzz",
                all(test, not(target_arch = "wasm32"))
            ))]
            Self::Secure { effective_ttl, .. } => Some(effective_ttl),
            #[cfg(any(
                feature = "dnssec",
                feature = "__fuzz",
                all(test, not(target_arch = "wasm32"))
            ))]
            Self::Insecure { signed_ttl_cap } => signed_ttl_cap,
        }
    }
}

/// Completed DNS exchange response paired with its local DNSSEC verdict.
#[derive(Debug)]
pub(super) struct ValidatedExchangeResponse {
    pub(super) response: ExchangeResponse,
    pub(super) security: ValidatedSecurity,
}

/// Action yielded when starting or stepping a [`ValidatedExchange`].
#[derive(Debug)]
pub(super) enum ValidatedExchangeAction {
    /// Emit an outbound wire query (initial query or `DS`/`DNSKEY` sub-query).
    SendQuery {
        id: ExchangeId,
        server: NameServer,
        transport: QueryTransport,
        packet: Vec<u8>,
        deadline: MonoTime,
    },
    /// The exchange (and any DNSSEC validation + failover) completed.
    Complete(Result<ValidatedExchangeResponse, DnsError>),
}

#[derive(Debug)]
struct ActiveWireExchange {
    id: ExchangeId,
    machine: ExchangeMachine,
    attempt_deadline: MonoTime,
}

impl ActiveWireExchange {
    fn from_send_query<R: DnsRng + ?Sized>(
        machine: ExchangeMachine,
        server: NameServer,
        transport: QueryTransport,
        packet: Vec<u8>,
        deadline: MonoTime,
        ctx: &mut StepContext<'_, R>,
    ) -> (Self, ValidatedExchangeAction) {
        let id = ctx.alloc_exchange_id();
        let active = Self {
            id,
            machine,
            attempt_deadline: deadline,
        };
        let action = ValidatedExchangeAction::SendQuery {
            id,
            server,
            transport,
            packet,
            deadline,
        };
        (active, action)
    }

    fn update_send_query<R: DnsRng + ?Sized>(
        &mut self,
        server: NameServer,
        transport: QueryTransport,
        packet: Vec<u8>,
        deadline: MonoTime,
        ctx: &mut StepContext<'_, R>,
    ) -> ValidatedExchangeAction {
        let id = ctx.alloc_exchange_id();
        self.id = id;
        self.attempt_deadline = deadline;
        ValidatedExchangeAction::SendQuery {
            id,
            server,
            transport,
            packet,
            deadline,
        }
    }
}

/// Non-message metadata split off from [`ExchangeResponse`] while
/// [`DnssecValidatorMachine`] owns the response [`Message`] directly on the
/// common [`ValidationScope::FullMessage`] path (zero full-message cloning).
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
#[derive(Debug)]
struct ExchangeResponseMeta {
    server: NameServer,
    responder_addr: SocketAddr,
    responder_scope_id: u32,
    rtt: Duration,
    used_tcp: bool,
    edns0_used: bool,
    age_secs: u32,
    suppressed_protected_failure: Option<Box<(SocketAddr, DnsError)>>,
    failed_server_attempts: Option<Box<[(NameServer, u8)]>>,
}

#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
impl ExchangeResponseMeta {
    fn split(response: ExchangeResponse) -> (Message, Self) {
        let ExchangeResponse {
            message,
            server,
            responder_addr,
            responder_scope_id,
            rtt,
            used_tcp,
            edns0_used,
            age_secs,
            suppressed_protected_failure,
            failed_server_attempts,
        } = response;
        (
            message,
            Self {
                server,
                responder_addr,
                responder_scope_id,
                rtt,
                used_tcp,
                edns0_used,
                age_secs,
                suppressed_protected_failure,
                failed_server_attempts,
            },
        )
    }

    fn into_response(self, message: Message) -> ExchangeResponse {
        ExchangeResponse {
            message,
            server: self.server,
            responder_addr: self.responder_addr,
            responder_scope_id: self.responder_scope_id,
            rtt: self.rtt,
            used_tcp: self.used_tcp,
            edns0_used: self.edns0_used,
            age_secs: self.age_secs,
            suppressed_protected_failure: self.suppressed_protected_failure,
            failed_server_attempts: self.failed_server_attempts,
        }
    }
}

/// Ownership of the original DNS response [`Message`] during validation.
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
#[derive(Debug)]
enum HeldInitialMessage {
    /// Moved into [`DnssecValidatorMachine`] (`ValidationScope::FullMessage`)
    /// and reclaimed via [`DnssecValidatorMachine::into_message`] on finish.
    InValidator,
    /// Retained untouched while [`DnssecValidatorMachine`] validates a
    /// boundary-trimmed prefix (`ValidationScope::BoundaryPrefix`).
    Original(Message),
}

#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
#[derive(Debug)]
struct ValidatingState {
    response_meta: ExchangeResponseMeta,
    held_message: HeldInitialMessage,
    validator: DnssecValidatorMachine,
    subquery_transport_failed: bool,
    subquery_name: Name,
    subquery_rtype: RecordType,
    subquery_exchange: ActiveWireExchange,
}

#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
#[derive(Debug)]
struct DnssecExchangeState {
    servers: Vec<NameServer>,
    exchange_cfg: ExchangeConfig,
    /// Remaining retry attempts per entry in `servers`; set to `0` when a
    /// server returns `Bogus` or exhausts its configured `attempts` budget.
    remaining_attempts: Vec<u8>,
    last_bogus: Option<DnssecValidationKind>,
}

#[derive(Debug)]
enum ExchangePhase {
    Initial(Box<ActiveWireExchange>),
    #[cfg(any(
        feature = "dnssec",
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    Validating(Box<ValidatingState>),
    Done,
}

/// Pure Sans-IO exchange driver pairing [`ExchangeMachine`] with optional
/// [`DnssecValidatorMachine`] verification, `DS`/`DNSKEY` sub-queries, and
/// multi-server `Bogus` failover.
#[derive(Debug)]
pub(super) struct ValidatedExchange {
    qname: Name,
    qtype: RecordType,
    qclass: DnsClass,
    scope: CacheScope,
    #[cfg(any(
        feature = "dnssec",
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    dnssec: Option<DnssecExchangeState>,
    phase: ExchangePhase,
}

impl ValidatedExchange {
    /// Start a new `(qname, qtype, IN)` exchange on `servers` under `scope`,
    /// automatically enabling DNSSEC validation when configured and non-mDNS.
    pub(super) fn start<R: DnsRng + ?Sized>(
        qname: Name,
        qtype: RecordType,
        scope: CacheScope,
        servers: Vec<NameServer>,
        route_timeout: Option<Duration>,
        ctx: &mut StepContext<'_, R>,
        now: LookupTime,
    ) -> (Option<Self>, ValidatedExchangeAction) {
        let mut exchange_cfg = ctx.machine_config.exchange.clone();
        exchange_cfg.options = ctx.dns_config.options.clone();
        if let Some(timeout) = route_timeout {
            exchange_cfg.options.timeout = timeout;
        }
        let dnssec_enabled = ctx.dns_config.dnssec_validates_scope(&scope);
        exchange_cfg.dnssec_validating = dnssec_enabled;

        // Avoid deep-cloning `servers` and `exchange_cfg` on the default
        // `DnssecPolicy::Disabled` / mDNS hot path.
        #[cfg(any(
            feature = "dnssec",
            feature = "__fuzz",
            all(test, not(target_arch = "wasm32"))
        ))]
        let dnssec = dnssec_enabled.then(|| {
            let initial_attempts = exchange_cfg.options.attempts.max(1);
            let remaining_attempts = vec![initial_attempts; servers.len()];
            DnssecExchangeState {
                servers: servers.clone(),
                exchange_cfg: exchange_cfg.clone(),
                remaining_attempts,
                last_bogus: None,
            }
        });

        let mut validated = Self {
            qname,
            qtype,
            qclass: DnsClass::In,
            scope,
            #[cfg(any(
                feature = "dnssec",
                feature = "__fuzz",
                all(test, not(target_arch = "wasm32"))
            ))]
            dnssec,
            phase: ExchangePhase::Done,
        };

        let action = validated.start_initial_query(servers, exchange_cfg, ctx, now);
        match action {
            ValidatedExchangeAction::SendQuery { .. } => (Some(validated), action),
            ValidatedExchangeAction::Complete(_) => (None, action),
        }
    }

    pub(super) fn into_scope(self) -> CacheScope {
        self.scope
    }

    pub(super) fn active_id(&self) -> Option<ExchangeId> {
        match &self.phase {
            ExchangePhase::Initial(active) => Some(active.id),
            #[cfg(any(
                feature = "dnssec",
                feature = "__fuzz",
                all(test, not(target_arch = "wasm32"))
            ))]
            ExchangePhase::Validating(state) => Some(state.subquery_exchange.id),
            ExchangePhase::Done => None,
        }
    }

    pub(super) fn active_deadline(&self) -> Option<MonoTime> {
        match &self.phase {
            ExchangePhase::Initial(active) => Some(active.attempt_deadline),
            #[cfg(any(
                feature = "dnssec",
                feature = "__fuzz",
                all(test, not(target_arch = "wasm32"))
            ))]
            ExchangePhase::Validating(state) => Some(state.subquery_exchange.attempt_deadline),
            ExchangePhase::Done => None,
        }
    }

    pub(super) fn cancel_active(&mut self) -> Option<ExchangeId> {
        let id = self.active_id();
        self.phase = ExchangePhase::Done;
        id
    }

    /// Return `true` while a wire response has already been received and local
    /// DNSSEC validation (`DS`/`DNSKEY` sub-queries) is actively in flight.
    pub(super) fn is_validating_dnssec(&self) -> bool {
        #[cfg(any(
            feature = "dnssec",
            feature = "__fuzz",
            all(test, not(target_arch = "wasm32"))
        ))]
        {
            matches!(self.phase, ExchangePhase::Validating(_))
        }
        #[cfg(not(any(
            feature = "dnssec",
            feature = "__fuzz",
            all(test, not(target_arch = "wasm32"))
        )))]
        {
            false
        }
    }

    /// Feed an [`ExchangeEvent`] targeting [`Self::active_id`].
    ///
    /// Returns `None` when the event was ignored (for example a spoofed or
    /// mismatched UDP datagram) so the active exchange remains in flight.
    pub(super) fn handle_event<R: DnsRng + ?Sized>(
        &mut self,
        event: ExchangeEvent<'_>,
        now: LookupTime,
        ctx: &mut StepContext<'_, R>,
    ) -> Option<ValidatedExchangeAction> {
        match &mut self.phase {
            ExchangePhase::Initial(active) => {
                let action = active.machine.handle_event(event, ctx.tracker, ctx.rng)?;
                match action {
                    ExchangeAction::SendQuery {
                        server,
                        transport,
                        packet,
                        deadline,
                    } => Some(active.update_send_query(server, transport, packet, deadline, ctx)),
                    ExchangeAction::Complete(result) => {
                        self.phase = ExchangePhase::Done;
                        Some(self.on_initial_complete(result, ctx, now))
                    }
                }
            }
            #[cfg(any(
                feature = "dnssec",
                feature = "__fuzz",
                all(test, not(target_arch = "wasm32"))
            ))]
            ExchangePhase::Validating(state) => {
                let action =
                    state
                        .subquery_exchange
                        .machine
                        .handle_event(event, ctx.tracker, ctx.rng)?;
                match action {
                    ExchangeAction::SendQuery {
                        server,
                        transport,
                        packet,
                        deadline,
                    } => Some(
                        state
                            .subquery_exchange
                            .update_send_query(server, transport, packet, deadline, ctx),
                    ),
                    ExchangeAction::Complete(result) => {
                        let ExchangePhase::Validating(mut validating) =
                            mem::replace(&mut self.phase, ExchangePhase::Done)
                        else {
                            return None;
                        };
                        if let Err(err) = apply_subquery_result(
                            &mut validating.validator,
                            &validating.subquery_name,
                            validating.subquery_rtype,
                            result,
                            &mut validating.subquery_transport_failed,
                            ctx,
                            now.execution,
                        ) {
                            return Some(ValidatedExchangeAction::Complete(Err(err)));
                        }
                        Some(self.drive_validation(
                            validating.response_meta,
                            validating.held_message,
                            validating.validator,
                            validating.subquery_transport_failed,
                            ctx,
                            now,
                        ))
                    }
                }
            }
            ExchangePhase::Done => None,
        }
    }

    fn start_initial_query<R: DnsRng + ?Sized>(
        &mut self,
        servers: Vec<NameServer>,
        exchange_cfg: ExchangeConfig,
        ctx: &mut StepContext<'_, R>,
        now: LookupTime,
    ) -> ValidatedExchangeAction {
        let mut machine = ExchangeMachine::new(
            self.qname.clone(),
            self.qtype,
            self.qclass,
            servers,
            exchange_cfg,
            ctx.deadline,
        );
        match machine.start(ctx.tracker, ctx.rng, now) {
            ExchangeAction::SendQuery {
                server,
                transport,
                packet,
                deadline,
            } => {
                let (active, action) = ActiveWireExchange::from_send_query(
                    machine, server, transport, packet, deadline, ctx,
                );
                self.phase = ExchangePhase::Initial(Box::new(active));
                action
            }
            ExchangeAction::Complete(result) => self.on_initial_complete(result, ctx, now),
        }
    }

    fn on_initial_complete<R: DnsRng + ?Sized>(
        &mut self,
        result: Result<ExchangeResponse, DnsError>,
        ctx: &mut StepContext<'_, R>,
        now: LookupTime,
    ) -> ValidatedExchangeAction {
        match result {
            Ok(response) => {
                #[cfg(not(any(
                    feature = "dnssec",
                    feature = "__fuzz",
                    all(test, not(target_arch = "wasm32"))
                )))]
                let _ = (ctx, now);

                #[cfg(any(
                    feature = "dnssec",
                    feature = "__fuzz",
                    all(test, not(target_arch = "wasm32"))
                ))]
                if self.dnssec.is_some() {
                    let (response_meta, held_message, validator) =
                        self.start_validator(response, ctx, now.store);
                    return self.drive_validation(
                        response_meta,
                        held_message,
                        validator,
                        false,
                        ctx,
                        now,
                    );
                }

                ValidatedExchangeAction::Complete(Ok(ValidatedExchangeResponse {
                    response,
                    security: ValidatedSecurity::Unchecked,
                }))
            }
            Err(err) => {
                #[cfg(not(any(
                    feature = "dnssec",
                    feature = "__fuzz",
                    all(test, not(target_arch = "wasm32"))
                )))]
                let _ = (ctx, now);

                #[cfg(any(
                    feature = "dnssec",
                    feature = "__fuzz",
                    all(test, not(target_arch = "wasm32"))
                ))]
                if !is_fatal_exchange_error(&err, ctx.deadline, now.execution)
                    && let Some(bogus) = self.dnssec.as_ref().and_then(|state| state.last_bogus)
                {
                    return ValidatedExchangeAction::Complete(Err(DnsError::DnssecValidation(
                        bogus,
                    )));
                }
                ValidatedExchangeAction::Complete(Err(err))
            }
        }
    }

    #[cfg(any(
        feature = "dnssec",
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    fn start_validator<R: DnsRng + ?Sized>(
        &self,
        response: ExchangeResponse,
        ctx: &mut StepContext<'_, R>,
        now: MonoTime,
    ) -> (
        ExchangeResponseMeta,
        HeldInitialMessage,
        DnssecValidatorMachine,
    ) {
        let trust_anchors = ctx.dns_config.trust_anchor_store();
        let cached_zones =
            ctx.cache
                .zone_trust_snapshot(&self.scope, &self.qname, self.qclass, now, ctx.wall_now);
        let (message, response_meta) = ExchangeResponseMeta::split(response);
        let (initial_message, held_message, scope) = match prepare_boundary_prefix_message(
            &self.qname,
            self.qtype,
            self.qclass,
            &self.scope,
            ctx.dns_config,
            &message,
        ) {
            Some(trimmed) => (
                trimmed,
                HeldInitialMessage::Original(message),
                ValidationScope::BoundaryPrefix,
            ),
            None => (
                message,
                HeldInitialMessage::InValidator,
                ValidationScope::FullMessage,
            ),
        };
        let validator = DnssecValidatorMachine::start_session(ValidationInput {
            qname: self.qname.clone(),
            qtype: self.qtype,
            qclass: self.qclass,
            initial_message,
            scope,
            trust_anchors,
            cached_zones,
            limits: ValidationLimits::default(),
        });
        (response_meta, held_message, validator)
    }

    #[cfg(any(
        feature = "dnssec",
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    fn finish_validated_response<R: DnsRng + ?Sized>(
        &mut self,
        response_meta: ExchangeResponseMeta,
        held_message: HeldInitialMessage,
        validator: DnssecValidatorMachine,
        security: ValidatedSecurity,
        ctx: &mut StepContext<'_, R>,
        now: MonoTime,
    ) -> ValidatedExchangeAction {
        ctx.tracker
            .record_success(&response_meta.server, response_meta.rtt, now);
        let mut message = match held_message {
            HeldInitialMessage::InValidator => validator.into_message(),
            HeldInitialMessage::Original(original) => original,
        };
        message.apply_age_secs_soa_minimum(response_meta.age_secs);
        self.phase = ExchangePhase::Done;
        ValidatedExchangeAction::Complete(Ok(ValidatedExchangeResponse {
            response: response_meta.into_response(message),
            security,
        }))
    }

    #[cfg(any(
        feature = "dnssec",
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    fn drive_validation<R: DnsRng + ?Sized>(
        &mut self,
        mut response_meta: ExchangeResponseMeta,
        mut held_message: HeldInitialMessage,
        mut validator: DnssecValidatorMachine,
        mut subquery_transport_failed: bool,
        ctx: &mut StepContext<'_, R>,
        now: LookupTime,
    ) -> ValidatedExchangeAction {
        loop {
            // Unreachable in shipped `dnssec` builds (enforced by compile-time
            // crypto-provider check in `lib.rs`); reachable only in test/fuzz
            // builds without `dnssec` when `.with_dnssec_crypto(...)` is unset.
            let Some(crypto) = ctx.machine_config.effective_dnssec_crypto() else {
                self.phase = ExchangePhase::Done;
                return ValidatedExchangeAction::Complete(Err(DnsError::DnssecValidation(
                    DnssecValidationKind::SignatureVerificationFailed,
                )));
            };
            match validator.step(ctx.wall_now, crypto) {
                DnssecAction::Query { name, rtype } => {
                    if subquery_crosses_boundary(ctx.dns_config, &self.scope, &self.qname, &name) {
                        validator.on_subquery_failed();
                        continue;
                    }
                    let Some(dnssec) = &self.dnssec else {
                        self.phase = ExchangePhase::Done;
                        return ValidatedExchangeAction::Complete(Err(DnsError::DnssecValidation(
                            DnssecValidationKind::SignatureVerificationFailed,
                        )));
                    };
                    let sub_servers = Self::subquery_servers(&response_meta.server);
                    let mut sub_cfg = dnssec.exchange_cfg.clone();
                    sub_cfg.options.rotate = false;
                    let mut sub_machine = ExchangeMachine::new(
                        name.clone(),
                        rtype,
                        self.qclass,
                        sub_servers,
                        sub_cfg,
                        ctx.deadline,
                    );
                    match sub_machine.start(ctx.tracker, ctx.rng, now) {
                        ExchangeAction::SendQuery {
                            server,
                            transport,
                            packet,
                            deadline,
                        } => {
                            let (subquery_exchange, action) = ActiveWireExchange::from_send_query(
                                sub_machine,
                                server,
                                transport,
                                packet,
                                deadline,
                                ctx,
                            );
                            self.phase = ExchangePhase::Validating(Box::new(ValidatingState {
                                response_meta,
                                held_message,
                                validator,
                                subquery_transport_failed,
                                subquery_name: name,
                                subquery_rtype: rtype,
                                subquery_exchange,
                            }));
                            return action;
                        }
                        ExchangeAction::Complete(result) => {
                            if let Err(err) = apply_subquery_result(
                                &mut validator,
                                &name,
                                rtype,
                                result,
                                &mut subquery_transport_failed,
                                ctx,
                                now.execution,
                            ) {
                                self.phase = ExchangePhase::Done;
                                return ValidatedExchangeAction::Complete(Err(err));
                            }
                        }
                    }
                }
                DnssecAction::Finished(report) => {
                    ctx.cache.insert_zone_trust(
                        &self.scope,
                        &report.learned_zones,
                        now.store,
                        ctx.wall_now,
                    );
                    match report.status {
                        SecurityStatus::Secure(validated) => {
                            let disposition = match validated.kind {
                                ValidatedAnswerKind::CnameReferral { .. } => {
                                    SecureAnswerDisposition::CnameReferral
                                }
                                _ => SecureAnswerDisposition::Terminal,
                            };
                            return self.finish_validated_response(
                                response_meta,
                                held_message,
                                validator,
                                ValidatedSecurity::Secure {
                                    effective_ttl: validated.effective_ttl,
                                    disposition,
                                },
                                ctx,
                                now.store,
                            );
                        }
                        SecurityStatus::Insecure(_) => {
                            // RFC 9460 §3.1: an untrusted negative fallback that
                            // proves only `Insecure` (unsigned) MUST NOT mask a
                            // fatal failure on a sibling protected server.
                            if let Some(suppressed) = response_meta.suppressed_protected_failure {
                                let (last_server, last_failure) = *suppressed;
                                self.phase = ExchangePhase::Done;
                                return ValidatedExchangeAction::Complete(Err(
                                    DnsError::AllServersFailed {
                                        last_server,
                                        last_failure: Box::new(last_failure),
                                    },
                                ));
                            }
                            return self.finish_validated_response(
                                response_meta,
                                held_message,
                                validator,
                                ValidatedSecurity::Insecure {
                                    signed_ttl_cap: report.signed_ttl_cap,
                                },
                                ctx,
                                now.store,
                            );
                        }
                        SecurityStatus::Bogus(reason) => {
                            if matches!(reason, DnssecValidationKind::ClockBeforeUnixEpoch) {
                                self.phase = ExchangePhase::Done;
                                return ValidatedExchangeAction::Complete(Err(
                                    DnsError::DnssecValidation(reason),
                                ));
                            }
                            // Avoid double-counting failures when a pinned
                            // `DS`/`DNSKEY` sub-query already recorded the
                            // server failure inside `ExchangeMachine`.
                            if !subquery_transport_failed {
                                ctx.tracker.record_failure(&response_meta.server, now.store);
                            }
                            let Some((remaining, next_cfg)) = self.dnssec.as_mut().map(|dnssec| {
                                dnssec.last_bogus = Some(reason);
                                for (srv, rem) in dnssec
                                    .servers
                                    .iter()
                                    .zip(dnssec.remaining_attempts.iter_mut())
                                {
                                    if *srv == response_meta.server {
                                        *rem = 0;
                                    }
                                }
                                if let Some(failed_attempts) =
                                    response_meta.failed_server_attempts.as_deref()
                                {
                                    for (failed_srv, count) in failed_attempts {
                                        for (srv, rem) in dnssec
                                            .servers
                                            .iter()
                                            .zip(dnssec.remaining_attempts.iter_mut())
                                        {
                                            if *srv == *failed_srv {
                                                *rem = rem.saturating_sub(*count);
                                            }
                                        }
                                    }
                                }
                                let mut remaining = Vec::new();
                                let mut min_rem = u8::MAX;
                                for (srv, &rem) in
                                    dnssec.servers.iter().zip(dnssec.remaining_attempts.iter())
                                {
                                    if rem > 0 {
                                        remaining.push(srv.clone());
                                        min_rem = min_rem.min(rem);
                                    }
                                }
                                let mut next_cfg = dnssec.exchange_cfg.clone();
                                if min_rem != u8::MAX {
                                    next_cfg.options.attempts = min_rem;
                                }
                                (remaining, next_cfg)
                            }) else {
                                self.phase = ExchangePhase::Done;
                                return ValidatedExchangeAction::Complete(Err(
                                    DnsError::DnssecValidation(reason),
                                ));
                            };
                            if remaining.is_empty() {
                                self.phase = ExchangePhase::Done;
                                return ValidatedExchangeAction::Complete(Err(
                                    DnsError::DnssecValidation(reason),
                                ));
                            }

                            // Retry the initial query against the remaining
                            // upstream servers; handle synchronous completion
                            // iteratively without recursion.
                            let mut next_machine = ExchangeMachine::new(
                                self.qname.clone(),
                                self.qtype,
                                self.qclass,
                                remaining,
                                next_cfg,
                                ctx.deadline,
                            );
                            match next_machine.start(ctx.tracker, ctx.rng, now) {
                                ExchangeAction::SendQuery {
                                    server,
                                    transport,
                                    packet,
                                    deadline,
                                } => {
                                    let (active, action) = ActiveWireExchange::from_send_query(
                                        next_machine,
                                        server,
                                        transport,
                                        packet,
                                        deadline,
                                        ctx,
                                    );
                                    self.phase = ExchangePhase::Initial(Box::new(active));
                                    return action;
                                }
                                ExchangeAction::Complete(Ok(next_resp)) => {
                                    (response_meta, held_message, validator) =
                                        self.start_validator(next_resp, ctx, now.store);
                                    subquery_transport_failed = false;
                                }
                                ExchangeAction::Complete(Err(err)) => {
                                    self.phase = ExchangePhase::Done;
                                    if is_fatal_exchange_error(&err, ctx.deadline, now.execution) {
                                        return ValidatedExchangeAction::Complete(Err(err));
                                    }
                                    return ValidatedExchangeAction::Complete(Err(
                                        DnsError::DnssecValidation(reason),
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// Pin `DS` / `DNSKEY` validation sub-queries strictly to `responder` so
    /// server selection (`rotate`, SRTT) never splits one validation chain
    /// across multiple upstreams and every `Bogus` verdict is strictly
    /// attributable to `responder` before failing over to remaining servers.
    ///
    /// Marks `trust_negative_responses = true` because negative `DS` proofs are
    /// authenticated cryptographically rather than trusted blindly.
    #[cfg(any(
        feature = "dnssec",
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    fn subquery_servers(responder: &NameServer) -> Vec<NameServer> {
        vec![responder.clone().with_trust_negative_responses(true)]
    }
}

#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
fn apply_subquery_result<R: DnsRng + ?Sized>(
    validator: &mut DnssecValidatorMachine,
    name: &Name,
    rtype: RecordType,
    result: Result<ExchangeResponse, DnsError>,
    subquery_transport_failed: &mut bool,
    ctx: &StepContext<'_, R>,
    now: MonoTime,
) -> Result<(), DnsError> {
    match result {
        Ok(sub_resp) => {
            // Unreachable in shipped `dnssec` builds; reachable only in
            // test/fuzz builds without `dnssec` and without a custom backend.
            let Some(crypto) = ctx.machine_config.effective_dnssec_crypto() else {
                return Err(DnsError::DnssecValidation(
                    DnssecValidationKind::SignatureVerificationFailed,
                ));
            };
            validator.on_response(name, rtype, &sub_resp.message, ctx.wall_now, crypto);
            Ok(())
        }
        Err(err) if is_fatal_exchange_error(&err, ctx.deadline, now) => Err(err),
        Err(_) => {
            *subquery_transport_failed = true;
            validator.on_subquery_failed();
            Ok(())
        }
    }
}

#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
fn is_fatal_exchange_error(err: &DnsError, deadline: Option<MonoTime>, now: MonoTime) -> bool {
    err.is_entropy() || (*err == DnsError::TimedOut && deadline.is_some_and(|dl| now >= dl))
}

/// Defense-in-depth boundary guard: refuse to emit any `DS` / `DNSKEY`
/// sub-query for `.onion.`, `.localhost.`, non-ancestor mDNS-routed `.local.`,
/// or any domain routed to a different [`CacheScope`] (both Global -> Route
/// and Route -> Global / Route A -> Route B).
///
/// Ancestors of `qname` (`qname.is_subdomain_of(name)`) are permitted so
/// explicit [`DomainRoute`](crate::dns::DomainRoute) overrides (such as
/// `svc.cluster.local.` under `MdnsPolicy::Rfc6762`) can still walk their
/// chain of trust from the configured trust anchor down to `qname` over the
/// route's pinned upstream server.
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
fn subquery_crosses_boundary(
    dns_config: &DnsConfig,
    scope: &CacheScope,
    qname: &Name,
    name: &Name,
) -> bool {
    if is_onion(name) || is_localhost(name) {
        return true;
    }
    if qname.is_subdomain_of(name) {
        return false;
    }
    if dns_config.is_mdns_routed(name) {
        return true;
    }
    route_scope_for(dns_config, name) != *scope
}

/// Detect whether an in-packet `CNAME` or `DNAME` chain crosses out of `scope`
/// (or into `.onion.` / `.localhost.`), returning `Some(trimmed)` when
/// truncation is required so [`DnssecValidatorMachine`] runs in
/// [`ValidationScope::BoundaryPrefix`] mode and validates ONLY the in-scope
/// redirection hops (plus any Authority wildcard expansion proofs required for
/// those hops) without leaking restricted names or failing on out-of-scope
/// Authority `NSEC`/`NSEC3` records or `RCODE=NXDOMAIN`/`YXDOMAIN`.
///
/// Returns `None` in the common in-scope case to avoid cloning `message` twice.
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
fn prepare_boundary_prefix_message(
    qname: &Name,
    qtype: RecordType,
    qclass: DnsClass,
    scope: &CacheScope,
    dns_config: &DnsConfig,
    message: &Message,
) -> Option<Message> {
    if message.header.tc
        || !matches!(
            message.rcode(),
            Rcode::NoError | Rcode::NxDomain | Rcode::YxDomain
        )
    {
        return None;
    }

    let mut current = qname.to_lowercase();
    let mut visited: Vec<Name> = vec![current.clone()];
    let mut kept_answers: Vec<Record> = Vec::new();
    let mut crossed_boundary = false;

    for _ in 0..super::MAX_CNAME_HOPS {
        let has_target = message
            .answers
            .iter()
            .any(|rr| rr.class == qclass && rr.name == current && rr.rtype() == qtype);
        if has_target {
            break;
        }

        let best_dname = find_closest_dname(&message.answers, &current, qclass).ok()?;
        let cname_targets = collect_distinct_cnames(&message.answers, &current, qclass).ok()?;

        let (hop_owner, hop_rtype, next_owner, include_synthesized_cname) = if let Some(dname) =
            best_dname
        {
            // Non-overflowing valid DNAME hop; if synthesis overflows
            // (>255 octets, in-scope `YXDOMAIN`) or contradicts `CNAME`,
            // return `None` so full-message validation handles it directly.
            let synthesized =
                validate_dname_synthesis(&current, &dname.owner, &dname.targets, &cname_targets)?;
            (
                dname.owner,
                RecordType::Dname,
                synthesized,
                !cname_targets.is_empty(),
            )
        } else if !cname_targets.is_empty() {
            if cname_targets.len() != 1 {
                return None;
            }
            (
                current.clone(),
                RecordType::Cname,
                cname_targets[0].to_lowercase(),
                false,
            )
        } else {
            break;
        };

        if visited.contains(&next_owner) {
            return None;
        }

        for rr in &message.answers {
            if rr.class != qclass {
                continue;
            }
            let keep_rr = (rr.name == hop_owner
                && (rr.rtype() == hop_rtype
                    || matches!(&rr.rdata, Rdata::Rrsig(sig) if sig.type_covered == hop_rtype)))
                || (include_synthesized_cname
                    && rr.name == current
                    && rr.rtype() == RecordType::Cname);
            if keep_rr && !kept_answers.contains(rr) {
                kept_answers.push(rr.clone());
            }
        }

        if crosses_resolution_boundary(dns_config, scope, &next_owner) {
            crossed_boundary = true;
            break;
        }

        visited.push(next_owner.clone());
        current = next_owner;
    }

    if !crossed_boundary {
        return None;
    }

    let mut header = message.header;
    header.rcode = Rcode::NoError;
    let edns = message.edns.clone().map(|mut opt| {
        opt.extended_rcode = 0;
        opt
    });
    // Strip `SOA` so `has_enclosing_soa` is false, while retaining only
    // in-scope Authority `NSEC`/`NSEC3` + covering `RRSIG`s so wildcard
    // expansion proofs for kept in-scope hops (including parent-zone delegation
    // `NSEC`s owned by a child split-DNS route name, RFC 4035 §§2.3, 5.3.2)
    // verify cleanly under `BoundaryPrefix` without letting out-of-scope or
    // malformed denial records poison in-scope validation.
    let authorities = message
        .authorities
        .iter()
        .filter(|rr| authority_record_is_in_scope(rr, qname, qclass, scope, dns_config))
        .cloned()
        .collect();
    Some(Message {
        header,
        questions: message.questions.clone(),
        answers: kept_answers,
        authorities,
        additionals: Vec::new(),
        edns,
    })
}

#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
fn authority_record_is_in_scope(
    rr: &Record,
    qname: &Name,
    qclass: DnsClass,
    scope: &CacheScope,
    dns_config: &DnsConfig,
) -> bool {
    if rr.class != qclass {
        return false;
    }
    match &rr.rdata {
        Rdata::Rrsig(sig) if matches!(sig.type_covered, RecordType::Nsec | RecordType::Nsec3) => {
            !subquery_crosses_boundary(dns_config, scope, qname, &sig.signer_name)
        }
        Rdata::Nsec(nsec) => {
            !subquery_crosses_boundary(dns_config, scope, qname, &rr.name)
                || (!nsec.contains_type(RecordType::Soa)
                    && rr.name.parent().is_some_and(|parent| {
                        !subquery_crosses_boundary(dns_config, scope, qname, &parent)
                    }))
        }
        Rdata::Nsec3(_) => {
            !subquery_crosses_boundary(dns_config, scope, qname, &rr.name)
                || rr.name.parent().is_some_and(|parent| {
                    !subquery_crosses_boundary(dns_config, scope, qname, &parent)
                })
        }
        Rdata::Unknown {
            rtype: RecordType::Nsec | RecordType::Nsec3,
            ..
        } => !subquery_crosses_boundary(dns_config, scope, qname, &rr.name),
        _ => false,
    }
}
