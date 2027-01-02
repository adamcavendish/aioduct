//! Pure Sans-IO RFC 9460 SVCB / HTTPS and RFC 9461 DNS service-binding
//! resolution sub-machine.
//!
//! Strictly internal (`pub(crate)`), `#![forbid(unsafe_code)]`, and portable
//! across all targets including `wasm32-wasip2`. All time-dependent operations
//! accept an explicit `now: MonoTime` and all randomness flows through
//! [`DnsRng`].

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::family::{
    AliasRedirection, CacheCommitCtx, DnameMode, StagedAliasHop, StepContext,
    build_cache_entry_meta, cache_mdns_nsec_negative_and_valid_until,
    cache_positive_and_valid_until, cname_loop_error, commit_staged_alias_hop,
    conflicting_cname_error, crosses_resolution_boundary, extract_cached_cname_target,
    inconsistent_response_error, is_dnssec_record_type, lookup_fresh_or_stale,
    resolve_alias_redirection, resolve_route, route_scope_for,
};
use super::plan::{
    is_localhost, is_onion, lookup_hosts_raw_candidates, normalize_lookup_order,
    onion_forbidden_error, parse_ip_literal, plan_candidates,
};
use super::validated_exchange::{
    ValidatedExchange, ValidatedExchangeAction, ValidatedExchangeResponse, ValidatedSecurity,
};
use super::{ExchangeId, LookupServiceBindingAnswer, MAX_CNAME_HOPS};
use crate::AioductError;
use crate::core::entropy::SplitMix64;
use crate::core::time::MonoTime;
use crate::dns::DnsError;
use crate::dns::cache::{
    CacheEntry, CacheEntryMeta, CacheInsertOutcome, CacheKey, CacheRank, CacheScope, DnsCache,
    NegativeEntryInput, NegativeKind, PositiveEntryInput, select_negative_soa,
};
use crate::dns::config::{DnsConfig, LookupSource, NameServer, SystemConfigSnapshot};
use crate::dns::machine::exchange::{DnsRng, ExchangeEvent, LookupTime, QueryTransport};
use crate::dns::mdns::{
    is_ipv6_link_local, mdns_nsec_contradicts_answer, mdns_nsec_negative_proof_ttl,
};
use crate::dns::wire::{
    DnsClass, Name, Rcode, Rdata, Record, RecordType, SvcParam, SvcbRecord, negative_ttl,
};
use crate::endpoint_discovery::service_binding::{ServiceBindingScheme, ServiceEndpoint};
use crate::endpoint_discovery::types::{EndpointFamilies, EndpointView};

/// Maximum cumulative alias hops (CNAME + AliasMode combined) followed during
/// a single SVCB / HTTPS resolution (RFC 9460 §§2.4.2, 3.1, 10.2).
///
/// Must be `>= 1` per RFC 9460 §2.4.2; `8` aligns with [`MAX_CNAME_HOPS`] and
/// RFC 9460 §10.2.
pub const MAX_SVCB_CHAIN_HOPS: usize = 8;

/// Cap on opportunistic Additional-section cache insertions per upstream DNS
/// response so a bloated Additional section cannot stall lock-held cache work
/// or thrash bounded LRU capacity.
const MAX_ADDITIONAL_CACHE_INSERTS_PER_RESPONSE: usize = 16;

/// Cap on distinct Additional-section target address harvests per upstream DNS
/// response so adversarial 1024-record packets remain strictly O(R) under locks.
pub(super) const MAX_ADDITIONAL_TARGETS_PER_RESPONSE: usize = 32;

/// Default HTTPS authority port (RFC 9460 §9.1).
const DEFAULT_HTTPS_PORT: u16 = 443;

/// Planned initial execution path for a
/// [`ServiceBindingQuery`](crate::endpoint_discovery::service_binding::ServiceBindingQuery).
pub(super) enum ServiceBindingPlanInit {
    /// Complete immediately without emitting any DNS wire query.
    Immediate(Result<LookupServiceBindingAnswer, AioductError>),
    /// Execute DNS queries across `candidates` with record type `qtype`.
    Query {
        qtype: RecordType,
        candidates: Vec<Name>,
    },
}

/// Settled outcome for one search-list candidate in a service-binding lookup.
#[derive(Debug)]
pub(super) enum ServiceBindingSettlement {
    /// Final answer (ServiceMode endpoints, AliasMode target, advisory
    /// `service_unavailable`, chain-length-limit fallback, or `NODATA`).
    Resolved(LookupServiceBindingAnswer),
    /// `NXDOMAIN` on the initial candidate before any AliasMode hop; when
    /// additional search candidates remain, the outer machine advances to the
    /// next candidate.
    NxDomain(LookupServiceBindingAnswer),
    /// Hard resolution failure (`SERVFAIL`, timeout, transport error, `.onion.`,
    /// conflicting CNAME, pure CNAME loop, etc.).
    Failed(AioductError),
}

/// Action yielded when stepping a [`ServiceBindingTask`].
#[derive(Debug)]
pub(super) enum ServiceBindingProgress {
    /// Emit an outbound wire query to the driver.
    SendQuery {
        id: ExchangeId,
        server: NameServer,
        transport: QueryTransport,
        packet: Vec<u8>,
        deadline: MonoTime,
    },
    /// This candidate reached its terminal outcome.
    Settled(ServiceBindingSettlement),
    /// Unrecoverable resolver-level failure (such as OS CSPRNG failure) that
    /// must abort the entire lookup immediately with zero further wire traffic.
    Fatal(AioductError),
}

#[derive(Clone, Debug, Default)]
struct EphemeralTargetAddrs {
    v6: Vec<Ipv6Addr>,
    v4: Vec<Ipv4Addr>,
}

enum SvcbOwnerStep {
    Cname { target: Name, records: Vec<Record> },
    Dname { target: Name, ttl_secs: u32 },
    Svcb { records: Vec<Record> },
    MalformedSvcb,
    None,
}

enum SvcbStepOutcome {
    Continue,
    Settled(ServiceBindingSettlement),
    Fatal(AioductError),
}

enum CnameAdvance {
    Advanced,
    ChainLimitFallback,
    Error(AioductError),
}

/// Validate `(host, port, scheme)` and compute either an immediate local
/// outcome (IP literal, `.onion.`, `.localhost.`, local `/etc/hosts` override,
/// or DNS disabled) or the Port Prefix Named candidate QNAMEs and target
/// `RecordType` (RFC 9460 §§2.3, 9, 9.1; RFC 9461 §3).
pub(super) fn plan_service_binding(
    host: &str,
    port: Option<u16>,
    scheme: &ServiceBindingScheme,
    snapshot: &SystemConfigSnapshot,
    current_view: &EndpointView,
) -> ServiceBindingPlanInit {
    // 1. Validate scheme and compute Port Prefix Naming labels (RFC 9460 §§2.3, 9, 9.1).
    let (qtype, prefix_labels) = match validate_scheme_and_prefixes(scheme, port) {
        Ok(pair) => pair,
        Err(err) => return ServiceBindingPlanInit::Immediate(Err(err)),
    };

    // 2. Short-circuit IP literals with zero wire traffic (RFC 9460 §1.3).
    if parse_ip_literal(host).is_some() {
        return ServiceBindingPlanInit::Immediate(Ok(LookupServiceBindingAnswer::empty()));
    }

    // 3. Validate hostname and expand search-list candidates.
    let (raw_name, host_candidates) =
        match plan_candidates(host, &snapshot.config, None, current_view) {
            Ok(pair) => pair,
            Err(err) => return ServiceBindingPlanInit::Immediate(Err(err)),
        };

    // 4. RFC 7686 §2: never leak `.onion.` or `*.onion.` onto the wire.
    if is_onion(&raw_name) {
        return ServiceBindingPlanInit::Immediate(Err(onion_forbidden_error()));
    }

    // 5. RFC 6761 §6.3: negative response for non-address query types on
    //    `.localhost.` with zero wire traffic.
    if is_localhost(&raw_name) {
        //= references/rfc/rfc6761.txt#section-6.3
        //# Name resolution APIs and libraries SHOULD recognize localhost
        //# names as special and SHOULD always return the IP loopback address
        //# for address queries and negative responses for all other query
        //# types.  Name resolution APIs SHOULD NOT send queries for
        //# localhost names to their configured caching DNS server(s).
        return ServiceBindingPlanInit::Immediate(Ok(LookupServiceBindingAnswer::empty()));
    }

    // 6. Honor configured `lookup_order`: if local `/etc/hosts` takes priority
    //    and matches this hostname, or if DNS is disabled, do not query DNS.
    let lookup_order = normalize_lookup_order(&snapshot.config.options.lookup_order);
    if !lookup_order.contains(&LookupSource::Dns) {
        return ServiceBindingPlanInit::Immediate(Ok(LookupServiceBindingAnswer::empty()));
    }
    if lookup_order.first() == Some(&LookupSource::Files) {
        let effective_port = port.unwrap_or(DEFAULT_HTTPS_PORT);
        let families = if snapshot.config.options.no_aaaa {
            EndpointFamilies::Ipv4
        } else {
            EndpointFamilies::Both
        };
        if lookup_hosts_raw_candidates(
            &snapshot.hosts,
            &raw_name,
            &host_candidates,
            effective_port,
            families,
        )
        .is_some()
        {
            return ServiceBindingPlanInit::Immediate(Ok(LookupServiceBindingAnswer::empty()));
        }
    }

    // 7. Apply Port Prefix Naming to each search candidate, skipping any
    //    search-expanded `.onion.` suffix (consistent with `Resolve::resolve`;
    //    direct `.onion.` queries were already rejected in step 4).
    let mut candidates = Vec::with_capacity(host_candidates.len());
    let mut last_wire_err: Option<DnsError> = None;
    for host_candidate in &host_candidates {
        if is_onion(host_candidate) {
            continue;
        }
        match prepend_prefix_labels(&prefix_labels, host_candidate) {
            Ok(qname) => {
                if !candidates.contains(&qname) {
                    candidates.push(qname);
                }
            }
            Err(err) => {
                if host_candidates.len() == 1 {
                    return ServiceBindingPlanInit::Immediate(Err(AioductError::Dns(err)));
                }
                last_wire_err = Some(err);
            }
        }
    }

    if candidates.is_empty() {
        let err = last_wire_err.map_or_else(onion_forbidden_error, AioductError::Dns);
        return ServiceBindingPlanInit::Immediate(Err(err));
    }

    ServiceBindingPlanInit::Query { qtype, candidates }
}

fn validate_scheme_and_prefixes(
    scheme: &ServiceBindingScheme,
    port: Option<u16>,
) -> Result<(RecordType, Vec<String>), AioductError> {
    scheme.validate()?;
    match scheme {
        ServiceBindingScheme::Https => {
            //= references/rfc/rfc9460.txt#section-9.1
            //# The HTTPS RR uses Port Prefix Naming (Section 2.3), with one
            //# modification: if the scheme is "https" and the port is 443, then the
            //# client's original QNAME is equal to the service name (i.e., the
            //# origin's hostname), without any prefix labels.
            let effective_port = port.unwrap_or(DEFAULT_HTTPS_PORT);
            let prefixes = if effective_port == DEFAULT_HTTPS_PORT {
                Vec::new()
            } else {
                vec![format!("_{effective_port}"), "_https".to_owned()]
            };
            Ok((RecordType::Https, prefixes))
        }
        ServiceBindingScheme::Svcb {
            scheme,
            default_port,
        } => {
            let scheme_label = format!("_{}", scheme.to_ascii_lowercase());
            //= references/rfc/rfc9460.txt#section-2.3
            //# When querying the SVCB RR, a service is translated into a QNAME by
            //# prepending the service name with a label indicating the scheme,
            //# prefixed with an underscore, resulting in a domain name like
            //# "_examplescheme.api.example.com.".
            //= references/rfc/rfc9461.txt#section-3
            //# SVCB record names (i.e., QNAMEs) for DNS services are formed using
            //# Port Prefix Naming (Section 2.3 of [SVCB]), with a scheme of "dns".
            let prefixes = match port {
                Some(p) if Some(p) != *default_port => vec![format!("_{p}"), scheme_label],
                _ => vec![scheme_label],
            };
            Ok((RecordType::Svcb, prefixes))
        }
    }
}

fn prepend_prefix_labels(prefix_labels: &[String], host: &Name) -> Result<Name, DnsError> {
    if prefix_labels.is_empty() {
        return Ok(host.to_lowercase());
    }
    Name::from_labels(
        prefix_labels
            .iter()
            .map(String::as_bytes)
            .chain(host.labels()),
    )
    .map(|name| name.to_lowercase())
}

/// Pure Sans-IO state machine resolving one candidate QNAME for `SVCB` or
/// `HTTPS` (RFC 9460 §§2.4–3.1, 4–8).
#[derive(Debug)]
pub(super) struct ServiceBindingTask {
    qtype: RecordType,
    initial_qname: Name,
    current_owner: Name,
    visited_names: Vec<Name>,
    /// Canonical lowercase owners of Answer-section CNAME hops followed since
    /// the last AliasMode transition (including across split CNAME replies and
    /// `TTL == 0` hops). Preserves RFC 1034 §3.6.2 exclusivity against
    /// contradictory Additional-section records on later hops.
    cname_owners_since_alias: Vec<Name>,
    total_hops: usize,
    alias_hops: usize,
    last_alias_target: Option<Name>,
    chain_valid_until: Option<MonoTime>,
    saw_dns_response: bool,
    all_hops_authenticated: bool,
    /// Per-target ephemeral Additional-section addresses (keyed by canonical
    /// wire `Name` to avoid lossy string escaping round-trips, storing IPv6
    /// and IPv4 separately so Answer-rank negatives/entries can filter each
    /// family independently).
    ephemeral_additional_addrs: Vec<(Name, EphemeralTargetAddrs)>,
    /// Lazily seeded local PRNG (1 `next_u64()` draw = 8 bytes) shared across
    /// all AliasMode picks and ServiceMode tie-shuffles in this task so
    /// multi-hop SVCB steps stay strictly within `GetrandomDnsRng`'s prefill
    /// budget.
    local_prng: Option<SplitMix64>,
    active: Option<ValidatedExchange>,
}

impl ServiceBindingTask {
    pub(super) fn new(initial_qname: Name, qtype: RecordType) -> Self {
        Self {
            qtype,
            current_owner: initial_qname.clone(),
            initial_qname,
            visited_names: Vec::new(),
            cname_owners_since_alias: Vec::new(),
            total_hops: 0,
            alias_hops: 0,
            last_alias_target: None,
            chain_valid_until: None,
            saw_dns_response: false,
            all_hops_authenticated: true,
            ephemeral_additional_addrs: Vec::new(),
            local_prng: None,
            active: None,
        }
    }

    pub(super) fn active_id(&self) -> Option<ExchangeId> {
        self.active.as_ref().and_then(ValidatedExchange::active_id)
    }

    pub(super) fn active_deadline(&self) -> Option<MonoTime> {
        self.active
            .as_ref()
            .and_then(ValidatedExchange::active_deadline)
    }

    pub(super) fn cancel_active(&mut self) -> Option<ExchangeId> {
        self.active
            .take()
            .and_then(|mut active| active.cancel_active())
    }

    /// Synchronously advances through special-use domain guards, `DnsCache`
    /// hits, and cached CNAME / AliasMode hops until emitting an upstream
    /// `SendQuery` or settling.
    pub(super) fn start_or_continue<R: DnsRng + ?Sized>(
        &mut self,
        ctx: &mut StepContext<'_, R>,
        now: LookupTime,
    ) -> ServiceBindingProgress {
        loop {
            if is_onion(&self.current_owner) {
                return ServiceBindingProgress::Settled(ServiceBindingSettlement::Failed(
                    onion_forbidden_error(),
                ));
            }

            if is_localhost(&self.current_owner) {
                let answer = self.build_terminal_answer(
                    Vec::new(),
                    &[],
                    ctx.dns_config,
                    ctx.cache,
                    now.store,
                );
                return ServiceBindingProgress::Settled(ServiceBindingSettlement::Resolved(answer));
            }

            let (scope, servers, route_timeout) =
                resolve_route(ctx.dns_config, ctx.machine_config, &self.current_owner);

            // 1. Check fresh Answer-rank cache for `(current_owner, qtype, scope)`.
            let target_key = CacheKey::new(self.current_owner.clone(), self.qtype, scope.clone());
            if let Some(entry) = ctx.cache.lookup(&target_key, now.store).cloned() {
                match entry {
                    CacheEntry::Positive(pos) => {
                        self.record_dns_hop_auth(
                            ctx.dns_config.trusts_authenticated_data() && pos.authenticated_data,
                        );
                        self.clamp_valid_until(pos.valid_until);
                        match self.handle_answer_svcb_rrset(
                            &pos.records,
                            None,
                            &scope,
                            ctx,
                            now.store,
                        ) {
                            SvcbStepOutcome::Continue => continue,
                            SvcbStepOutcome::Settled(settlement) => {
                                return ServiceBindingProgress::Settled(settlement);
                            }
                            SvcbStepOutcome::Fatal(err) => {
                                return ServiceBindingProgress::Fatal(err);
                            }
                        }
                    }
                    CacheEntry::Negative(neg) if neg.trust_negative_responses => {
                        self.record_dns_hop_auth(
                            ctx.dns_config.trusts_authenticated_data() && neg.authenticated_data,
                        );
                        self.clamp_valid_until(neg.valid_until);
                        let answer = if neg.kind == NegativeKind::NxDomain {
                            self.build_nxdomain_answer(ctx.dns_config)
                        } else {
                            self.build_terminal_answer(
                                Vec::new(),
                                &[],
                                ctx.dns_config,
                                ctx.cache,
                                now.store,
                            )
                        };
                        return ServiceBindingProgress::Settled(
                            if neg.kind == NegativeKind::NxDomain && self.alias_hops == 0 {
                                ServiceBindingSettlement::NxDomain(answer)
                            } else {
                                ServiceBindingSettlement::Resolved(answer)
                            },
                        );
                    }
                    CacheEntry::Negative(_) => {
                        // Never rely on a cached untrusted negative response.
                    }
                }
            }

            // 2. Check fresh Answer-rank cache for `(current_owner, CNAME, scope)`.
            let cname_key =
                CacheKey::new(self.current_owner.clone(), RecordType::Cname, scope.clone());
            if let Some(CacheEntry::Positive(pos)) =
                ctx.cache.lookup(&cname_key, now.store).cloned()
            {
                match extract_cached_cname_target(&pos.records, &self.current_owner) {
                    Ok(Some(target)) => {
                        self.record_dns_hop_auth(
                            ctx.dns_config.trusts_authenticated_data() && pos.authenticated_data,
                        );
                        match self.advance_cname(target, pos.valid_until) {
                            CnameAdvance::Advanced => continue,
                            CnameAdvance::ChainLimitFallback => {
                                return ServiceBindingProgress::Settled(
                                    ServiceBindingSettlement::Resolved(
                                        LookupServiceBindingAnswer::empty(),
                                    ),
                                );
                            }
                            CnameAdvance::Error(err) => {
                                return ServiceBindingProgress::Settled(
                                    ServiceBindingSettlement::Failed(err),
                                );
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        return ServiceBindingProgress::Settled(ServiceBindingSettlement::Failed(
                            err,
                        ));
                    }
                }
            }

            // 3. On AliasMode follow-up hops (`alias_hops > 0`), attempt an
            //    atomic staged walk over same-origin `CacheRank::Additional`
            //    entries (RFC 9460 §§4.3, 5; RFC 2181 §5.4.1). Only commits if
            //    the entire remaining chain resolves cleanly to a ServiceMode
            //    RRset; partial/dangling or cross-origin entries leave `self`
            //    untouched and fall through to an authoritative wire query.
            if self.alias_hops > 0 && !ctx.dns_config.dnssec_validates_scope(&scope) {
                match self.try_staged_cached_additional_chain(ctx, now.store) {
                    Ok(Some(answer)) => {
                        return ServiceBindingProgress::Settled(
                            ServiceBindingSettlement::Resolved(answer),
                        );
                    }
                    Ok(None) => {}
                    Err(entropy_err) => {
                        return ServiceBindingProgress::Fatal(AioductError::Dns(entropy_err));
                    }
                }
            }

            // 4. Cache miss: issue a `ValidatedExchange` query for
            //    `(current_owner, self.qtype, IN)` (RFC 9460 §§2.4.2, 6).
            //= references/rfc/rfc9460.txt#section-6
            //# When following an AliasMode record (Section 2.4.2) of RR type $T, the
            //# follow-up query to the TargetName MUST also be for type $T.
            let (active, action) = ValidatedExchange::start(
                self.current_owner.clone(),
                self.qtype,
                scope.clone(),
                servers,
                route_timeout,
                ctx,
                now,
            );
            match action {
                ValidatedExchangeAction::SendQuery {
                    id,
                    server,
                    transport,
                    packet,
                    deadline,
                } => {
                    self.active = active;
                    return ServiceBindingProgress::SendQuery {
                        id,
                        server,
                        transport,
                        packet,
                        deadline,
                    };
                }
                ValidatedExchangeAction::Complete(Ok(response)) => {
                    match self.process_exchange_response(response, scope, ctx, now.store) {
                        SvcbStepOutcome::Continue => continue,
                        SvcbStepOutcome::Settled(settlement) => {
                            return ServiceBindingProgress::Settled(settlement);
                        }
                        SvcbStepOutcome::Fatal(err) => {
                            return ServiceBindingProgress::Fatal(err);
                        }
                    }
                }
                ValidatedExchangeAction::Complete(Err(err)) => {
                    return self.handle_exchange_error(err, ctx, now);
                }
            }
        }
    }

    /// Feeds an [`ExchangeEvent`] targeted at `self.active_id()`.
    pub(super) fn handle_exchange_event<R: DnsRng + ?Sized>(
        &mut self,
        event: ExchangeEvent<'_>,
        now: LookupTime,
        ctx: &mut StepContext<'_, R>,
    ) -> Option<ServiceBindingProgress> {
        let active = self.active.as_mut()?;
        let action = active.handle_event(event, now, ctx)?;

        match action {
            ValidatedExchangeAction::SendQuery {
                id,
                server,
                transport,
                packet,
                deadline,
            } => Some(ServiceBindingProgress::SendQuery {
                id,
                server,
                transport,
                packet,
                deadline,
            }),
            ValidatedExchangeAction::Complete(result) => {
                let scope = self.active.take()?.into_scope();
                match result {
                    Ok(response) => {
                        match self.process_exchange_response(response, scope, ctx, now.store) {
                            SvcbStepOutcome::Continue => Some(self.start_or_continue(ctx, now)),
                            SvcbStepOutcome::Settled(settlement) => {
                                Some(ServiceBindingProgress::Settled(settlement))
                            }
                            SvcbStepOutcome::Fatal(err) => Some(ServiceBindingProgress::Fatal(err)),
                        }
                    }
                    Err(err) => Some(self.handle_exchange_error(err, ctx, now)),
                }
            }
        }
    }

    fn process_exchange_response<R: DnsRng + ?Sized>(
        &mut self,
        validated: ValidatedExchangeResponse,
        response_scope: CacheScope,
        ctx: &mut StepContext<'_, R>,
        now: MonoTime,
    ) -> SvcbStepOutcome {
        let ValidatedExchangeResponse { response, security } = validated;
        let ttl_cap_secs = security.ttl_cap_secs();
        let allow_additional_glue = !ctx.dns_config.dnssec_validates_scope(&response_scope);

        let meta = build_cache_entry_meta(&response, security, &response_scope, ctx.dns_config);
        let rcode = response.message.rcode();
        let mut probe_owner = self.current_owner.clone();
        let mut staged_hops: Vec<StagedAliasHop> = Vec::new();
        let mut terminal_svcb: Option<Vec<Record>> = None;
        let mut malformed_answer_svcb = false;
        let mut crossed_boundary = false;

        // Validate all in-packet Answer CNAME / DNAME hops and terminal
        // SVCB/HTTPS RRset before mutating `ctx.cache` or `self`.
        let dname_mode = DnameMode::for_scope(&response_scope);
        loop {
            let step = match extract_svcb_owner_step(
                &response.message.answers,
                &probe_owner,
                self.qtype,
                dname_mode,
            ) {
                Ok(step) => step,
                Err(err) => return SvcbStepOutcome::Settled(ServiceBindingSettlement::Failed(err)),
            };

            match step {
                SvcbOwnerStep::Cname { target, records } => {
                    if response_scope == CacheScope::Mdns
                        && mdns_nsec_contradicts_answer(
                            &response.message,
                            &probe_owner,
                            RecordType::Cname,
                        )
                    {
                        return SvcbStepOutcome::Settled(ServiceBindingSettlement::Failed(
                            inconsistent_response_error(),
                        ));
                    }
                    match self.validate_staged_alias(&probe_owner, &staged_hops, &target) {
                        Ok(next_owner) => {
                            let owner = mem::replace(&mut probe_owner, next_owner.clone());
                            staged_hops.push(StagedAliasHop::Cname {
                                owner,
                                next_owner,
                                records,
                            });
                            if crosses_resolution_boundary(
                                ctx.dns_config,
                                &response_scope,
                                &probe_owner,
                            ) {
                                crossed_boundary = true;
                                break;
                            }
                        }
                        Err(CnameValidationRejection::ChainLimitFallback) => {
                            return SvcbStepOutcome::Settled(ServiceBindingSettlement::Resolved(
                                LookupServiceBindingAnswer::empty(),
                            ));
                        }
                        Err(CnameValidationRejection::HardError(err)) => {
                            return SvcbStepOutcome::Settled(ServiceBindingSettlement::Failed(err));
                        }
                    }
                }
                SvcbOwnerStep::Dname { target, ttl_secs } => {
                    match self.validate_staged_alias(&probe_owner, &staged_hops, &target) {
                        Ok(next_owner) => {
                            let owner = mem::replace(&mut probe_owner, next_owner.clone());
                            staged_hops.push(StagedAliasHop::Dname {
                                owner,
                                next_owner,
                                ttl_secs,
                            });
                            if crosses_resolution_boundary(
                                ctx.dns_config,
                                &response_scope,
                                &probe_owner,
                            ) {
                                crossed_boundary = true;
                                break;
                            }
                        }
                        Err(CnameValidationRejection::ChainLimitFallback) => {
                            return SvcbStepOutcome::Settled(ServiceBindingSettlement::Resolved(
                                LookupServiceBindingAnswer::empty(),
                            ));
                        }
                        Err(CnameValidationRejection::HardError(err)) => {
                            return SvcbStepOutcome::Settled(ServiceBindingSettlement::Failed(err));
                        }
                    }
                }
                SvcbOwnerStep::Svcb { records } => {
                    if rcode != Rcode::NoError
                        || (response_scope == CacheScope::Mdns
                            && mdns_nsec_contradicts_answer(
                                &response.message,
                                &probe_owner,
                                self.qtype,
                            ))
                    {
                        return SvcbStepOutcome::Settled(ServiceBindingSettlement::Failed(
                            inconsistent_response_error(),
                        ));
                    }
                    terminal_svcb = Some(records);
                    break;
                }
                SvcbOwnerStep::MalformedSvcb => {
                    if rcode != Rcode::NoError {
                        return SvcbStepOutcome::Settled(ServiceBindingSettlement::Failed(
                            inconsistent_response_error(),
                        ));
                    }
                    malformed_answer_svcb = true;
                    break;
                }
                SvcbOwnerStep::None => break,
            }
        }

        if terminal_svcb.is_none()
            && !malformed_answer_svcb
            && !crossed_boundary
            && !matches!(rcode, Rcode::NoError | Rcode::NxDomain)
        {
            return SvcbStepOutcome::Settled(ServiceBindingSettlement::Failed(AioductError::Dns(
                DnsError::ServerRcode {
                    rcode: rcode.raw_u16(),
                },
            )));
        }

        let commit = CacheCommitCtx {
            scope: &response_scope,
            ttl_cap_secs,
            meta,
            now,
        };

        // Commit validated Answer CNAME / DNAME hops to cache (Answer rank) and state.
        let advanced_in_packet = !staged_hops.is_empty();
        for hop in staged_hops {
            let (next_owner, link_valid_until) = commit_staged_alias_hop(hop, ctx.cache, &commit);
            self.commit_alias_advance(next_owner, link_valid_until);
        }

        if malformed_answer_svcb {
            //= references/rfc/rfc9460.txt#section-2.2
            //# If any RRs are malformed, the client MUST reject the entire RRset and
            //# fall back to non-SVCB connection establishment.
            ctx.cache.invalidate(&CacheKey::new(
                self.current_owner.clone(),
                self.qtype,
                response_scope.clone(),
            ));
            ctx.cache.invalidate(&CacheKey::new(
                self.current_owner.clone(),
                RecordType::Cname,
                response_scope.clone(),
            ));
            // RFC 2308 §§2.1-2.2: a `NOERROR` response carrying an Answer
            // SVCB/HTTPS RRset proves `current_owner` exists; evict any stale
            // cross-type `NXDOMAIN` before falling back to `A`/`AAAA`.
            ctx.cache
                .invalidate_nxdomain_for_owner(&self.current_owner, &response_scope);
            return SvcbStepOutcome::Settled(ServiceBindingSettlement::Resolved(
                LookupServiceBindingAnswer::empty(),
            ));
        }

        self.record_dns_hop_auth(meta.authenticated_data);

        let mut additional_ctx = AdditionalPacketContext::new(
            &response.message.additionals,
            &response_scope,
            meta,
            self.initial_qname.clone(),
            self.cname_owners_since_alias.clone(),
        );

        if let Some(records) = terminal_svcb {
            additional_ctx.record_answer_non_cname_owner(self.current_owner.to_lowercase());
            let target_valid_until = cache_positive_and_valid_until(
                ctx.cache,
                &self.current_owner,
                self.qtype,
                records.clone(),
                &commit,
            );
            ctx.cache.invalidate(&CacheKey::new(
                self.current_owner.clone(),
                RecordType::Cname,
                response_scope.clone(),
            ));
            self.clamp_valid_until(target_valid_until);

            return self.handle_answer_svcb_rrset(
                &records,
                allow_additional_glue.then_some(&mut additional_ctx),
                &response_scope,
                ctx,
                now,
            );
        }

        if crossed_boundary {
            return SvcbStepOutcome::Continue;
        }

        let soa = select_negative_soa(&response.message.authorities, &self.current_owner);
        if rcode == Rcode::NxDomain {
            // RFC 2308 §§2.1-2.2: NXDOMAIN asserts that `current_owner` does
            // not exist for ANY RR type — never harvest Additional addresses
            // for a non-existent domain, and clear any ephemeral target before
            // `finalize_negative` applies cache invalidation / negative caching.
            let cur = self.current_owner.clone();
            self.remove_ephemeral_target(&cur);
            return SvcbStepOutcome::Settled(self.finalize_negative(
                NegativeKind::NxDomain,
                soa,
                security,
                &commit,
                ctx,
            ));
        }

        let mdns_nsec_ttl = if response_scope == CacheScope::Mdns {
            mdns_nsec_negative_proof_ttl(&response.message, &self.current_owner, self.qtype)
        } else {
            None
        };

        if advanced_in_packet
            && (security.is_cname_referral()
                || (!security.is_secure()
                    && mdns_nsec_ttl.is_none()
                    && (soa.is_none() || !meta.trust_negative_responses)))
        {
            // Split CNAME/DNAME referral (including cryptographically
            // authenticated referrals without a target RRset or denial proof)
            // or untrusted negative: chase the target explicitly.
            return SvcbStepOutcome::Continue;
        }
        if self.alias_hops > 0 && allow_additional_glue {
            // RFC 1034 §3.6.2 / RFC 2308 §§2.1-2.2: `current_owner` just
            // returned NODATA (`NOERROR`), proving it exists and is not a
            // CNAME — harvest direct A/AAAA glue only (never follow a
            // contradictory Additional CNAME at `current_owner`). When the
            // responder is trusted (or proved via RFC 6762 §6.1 synthesized
            // NSEC), invalidate any prior/stale-grace CNAME and any stale
            // cross-type `NXDOMAIN` at `current_owner` BEFORE harvesting so
            // opportunistic caching and ephemeral glue retention are not
            // blocked by superseded cache slots. If an Answer-section CNAME
            // bridged `last_alias_target` to `current_owner`, associate the
            // direct glue with `last_alias_target` (and any intermediate Answer
            // CNAME owners) directly without walking Additional records at
            // `last_alias_target` (RFC 9460 §10.4.4, RFC 1034 §3.6.2).
            let cur = self.current_owner.clone();
            if meta.trust_negative_responses || mdns_nsec_ttl.is_some() {
                additional_ctx.record_answer_non_cname_owner(cur.to_lowercase());
                ctx.cache.invalidate(&CacheKey::new(
                    cur.clone(),
                    RecordType::Cname,
                    response_scope.clone(),
                ));
                ctx.cache
                    .invalidate_nxdomain_for_owner(&cur, &response_scope);
            }
            let alias_bridge = self
                .last_alias_target
                .as_ref()
                .filter(|alias| **alias != cur)
                .cloned();
            self.harvest_direct_additional_addresses_for_target(
                &cur,
                alias_bridge.as_ref(),
                &mut additional_ctx,
                ctx,
                now,
            );
        }
        if let Some(nsec_ttl) = mdns_nsec_ttl {
            return SvcbStepOutcome::Settled(self.finalize_mdns_nsec_nodata(
                nsec_ttl,
                meta.responder,
                ctx,
                now,
            ));
        }
        SvcbStepOutcome::Settled(self.finalize_negative(
            NegativeKind::NoData,
            soa,
            security,
            &commit,
            ctx,
        ))
    }

    /// Process a validated Answer-section (or cached) `SVCB` / `HTTPS` RRset
    /// at `self.current_owner`, optionally completing AliasMode chaining via
    /// validated in-packet Additional records per RFC 9460 §§4.1–4.2, 5.
    fn handle_answer_svcb_rrset<R: DnsRng + ?Sized>(
        &mut self,
        records: &[Record],
        mut additional_ctx: Option<&mut AdditionalPacketContext<'_>>,
        scope: &CacheScope,
        ctx: &mut StepContext<'_, R>,
        now: MonoTime,
    ) -> SvcbStepOutcome {
        let (alias_records, service_records) = partition_svcb_records(self.qtype, records);

        //= references/rfc/rfc9460.txt#section-2.4.1
        //# Within a SVCB RRset, all RRs SHOULD have the same mode.  If an RRset
        //# contains a record in AliasMode, the recipient MUST ignore any
        //# ServiceMode records in the set.
        if let Some((&first, rest)) = alias_records.split_first() {
            //= references/rfc/rfc9460.txt#section-2.4.2
            //# SVCB RRsets SHOULD only have a single RR in AliasMode.  If multiple
            //# AliasMode RRs are present, clients or recursive resolvers SHOULD pick
            //# one at random.
            let chosen = match self.pick_alias_record(ctx.rng, first, rest) {
                Ok(rec) => rec,
                Err(err) => return SvcbStepOutcome::Fatal(AioductError::Dns(err)),
            };

            //= references/rfc/rfc9460.txt#section-2.5.1
            //# For AliasMode SVCB RRs, a TargetName of "." indicates that the
            //# service is not available or does not exist.  This indication is
            //# advisory: clients encountering this indication MAY ignore it and
            //# attempt to connect without the use of SVCB.
            let Some(target) = chosen.effective_target(&self.current_owner) else {
                let answer = LookupServiceBindingAnswer {
                    endpoints: Vec::new(),
                    alias_target: None,
                    service_unavailable: true,
                    valid_until: self.chain_valid_until,
                    authenticated_data: self.effective_authenticated_data(ctx.dns_config),
                    additional_addresses: BTreeMap::new(),
                };
                return SvcbStepOutcome::Settled(ServiceBindingSettlement::Resolved(answer));
            };

            let next_owner = target.to_lowercase();

            // Enforce `.onion.` rejection before recording alias_target or
            // consulting any cache/Additional records.
            if is_onion(&next_owner) {
                return SvcbStepOutcome::Settled(ServiceBindingSettlement::Failed(
                    onion_forbidden_error(),
                ));
            }

            //= references/rfc/rfc9460.txt#section-2.4.2
            //# To avoid unbounded alias chains, clients and recursive resolvers MUST
            //# impose a limit on the total number of SVCB aliases they will follow
            //# for each resolution request.  This limit MUST NOT be zero, i.e.,
            //# implementations MUST be able to follow at least one AliasMode record.
            //
            //= references/rfc/rfc9460.txt#section-3.1
            //# If the client is unable to complete SVCB resolution due to its chain
            //# length limit, the client MUST fall back to the authority endpoint, as
            //# if the service's SVCB record did not exist.
            if self.total_hops >= MAX_SVCB_CHAIN_HOPS
                || next_owner == self.current_owner
                || self.visited_names.contains(&next_owner)
            {
                return SvcbStepOutcome::Settled(ServiceBindingSettlement::Resolved(
                    LookupServiceBindingAnswer::empty(),
                ));
            }

            let previous = mem::replace(&mut self.current_owner, next_owner.clone());
            self.visited_names.push(previous);
            self.cname_owners_since_alias.clear();
            self.total_hops += 1;
            self.alias_hops += 1;
            self.last_alias_target = Some(next_owner.clone());

            if is_localhost(&self.current_owner) {
                let answer =
                    self.build_terminal_answer(Vec::new(), &[], ctx.dns_config, ctx.cache, now);
                return SvcbStepOutcome::Settled(ServiceBindingSettlement::Resolved(answer));
            }

            // If we have an active Additional section in the same split-DNS
            // scope, attempt a staged in-packet Additional chain walk FIRST so
            // any anomaly or incomplete chain in Additional is discarded with
            // zero mutation to `self` or `cache`, falling back to a real
            // follow-up wire query (RFC 9460 §§4.2, 4.3, 5).
            let next_scope = route_scope_for(ctx.dns_config, &self.current_owner);
            if let Some(add_ctx) = additional_ctx.as_deref_mut()
                && next_scope == *add_ctx.scope
            {
                match self.try_staged_additional_chain(add_ctx, ctx, now) {
                    Ok(Some(resolved)) => {
                        return SvcbStepOutcome::Settled(ServiceBindingSettlement::Resolved(
                            resolved,
                        ));
                    }
                    Ok(None) => {
                        // Only harvest direct A/AAAA glue for `next_owner`
                        // when Additional carries neither an unvalidated CNAME
                        // nor a malformed SVCB/HTTPS record at `next_owner`.
                        if matches!(
                            extract_svcb_owner_step(
                                add_ctx.additionals,
                                &next_owner,
                                self.qtype,
                                DnameMode::Disallow,
                            ),
                            Ok(SvcbOwnerStep::None)
                        ) {
                            self.harvest_direct_additional_addresses_for_target(
                                &next_owner,
                                None,
                                add_ctx,
                                ctx,
                                now,
                            );
                        }
                    }
                    Err(entropy_err) => {
                        return SvcbStepOutcome::Fatal(AioductError::Dns(entropy_err));
                    }
                }
            }

            return SvcbStepOutcome::Continue;
        }

        match self.finalize_service_mode_records(&service_records, additional_ctx, scope, ctx, now)
        {
            Ok(answer) => SvcbStepOutcome::Settled(ServiceBindingSettlement::Resolved(answer)),
            Err(err) => SvcbStepOutcome::Fatal(AioductError::Dns(err)),
        }
    }

    /// Sort, tie-shuffle, opportunistically harvest Additional-section glue,
    /// and construct the terminal `LookupServiceBindingAnswer` for a
    /// `ServiceMode` RRset at `self.current_owner`.
    fn finalize_service_mode_records<R: DnsRng + ?Sized>(
        &mut self,
        service_records: &[&SvcbRecord],
        additional_ctx: Option<&mut AdditionalPacketContext<'_>>,
        scope: &CacheScope,
        ctx: &mut StepContext<'_, R>,
        now: MonoTime,
    ) -> Result<LookupServiceBindingAnswer, DnsError> {
        let mut pairs: Vec<(Name, ServiceEndpoint)> = service_records
            .iter()
            .filter_map(|record| svcb_to_service_endpoint(record, &self.current_owner))
            .collect();

        //= references/rfc/rfc9460.txt#section-2.4.1
        //# A smaller SvcPriority indicates that the domain owner recommends the
        //# use of this record over ServiceMode RRs with a larger SvcPriority
        //# value.
        //#
        //# When receiving an RRset containing multiple SVCB records with the
        //# same SvcPriority value, clients SHOULD apply a random shuffle within
        //# a priority level to the records before using them, to ensure uniform
        //# load balancing.
        pairs.sort_by_key(|(_, ep)| ep.priority);
        self.shuffle_equal_priority_pairs(&mut pairs, ctx.rng)?;

        let (target_names, endpoints): (Vec<Name>, Vec<ServiceEndpoint>) =
            pairs.into_iter().unzip();

        if let Some(add_ctx) = additional_ctx
            && *scope == *add_ctx.scope
        {
            let cur = self.current_owner.clone();
            let alias_bridge = self
                .last_alias_target
                .as_ref()
                .filter(|alias| **alias != cur)
                .cloned();
            for target_name in &target_names {
                if *target_name == cur {
                    // RFC 1034 §3.6.2: `current_owner` owns the ServiceMode
                    // RRset and cannot own a CNAME; harvest direct glue only.
                    self.harvest_direct_additional_addresses_for_target(
                        target_name,
                        alias_bridge.as_ref(),
                        add_ctx,
                        ctx,
                        now,
                    );
                } else if self.cname_owners_since_alias.contains(target_name) {
                    // Target matches an Answer-section CNAME owner since the
                    // last AliasMode hop whose canonical chain ended at `cur`:
                    // bind `cur`'s direct glue without walking contradictory
                    // Additional RRs.
                    self.harvest_direct_additional_addresses_for_target(
                        &cur,
                        Some(target_name),
                        add_ctx,
                        ctx,
                        now,
                    );
                } else {
                    self.harvest_additional_addresses_for_target(target_name, add_ctx, ctx, now);
                }
            }
            if let Some(alias_name) = self.last_alias_target.clone() {
                if alias_name == cur {
                    self.harvest_direct_additional_addresses_for_target(
                        &cur, None, add_ctx, ctx, now,
                    );
                } else {
                    // Answer-section CNAME bridged `alias_name` -> `cur`
                    // (RFC 9460 §10.4.4): bind `cur`'s direct glue to
                    // `alias_name` directly without walking contradictory
                    // Additional records at `alias_name` (RFC 1034 §3.6.2).
                    self.harvest_direct_additional_addresses_for_target(
                        &cur,
                        Some(&alias_name),
                        add_ctx,
                        ctx,
                        now,
                    );
                }
            }
        }

        Ok(self.build_terminal_answer(endpoints, &target_names, ctx.dns_config, ctx.cache, now))
    }

    /// Stage and validate a complete cached chain starting at
    /// `self.current_owner` over Answer-rank and same-origin
    /// `CacheRank::Additional` entries (RFC 2181 §5.4.1, RFC 9460 §§4.3, 5).
    ///
    /// Commits to `self` and promotes used cache entries ONLY when the entire
    /// chain reaches a `ServiceMode` RRset cleanly; any missing, expired,
    /// cross-origin, conflicting, or anomalous hop leaves `self` and LRU
    /// recency untouched so an authoritative wire query runs instead.
    fn try_staged_cached_additional_chain<R: DnsRng + ?Sized>(
        &mut self,
        ctx: &mut StepContext<'_, R>,
        now: MonoTime,
    ) -> Result<Option<LookupServiceBindingAnswer>, DnsError> {
        let mut cursor = StagedChainCursor::from_task(self);
        let mut staged_keys: Vec<(CacheKey, MonoTime, bool)> = Vec::new();
        let origin = self.initial_qname.clone();

        let (final_scope, terminal_records) = loop {
            if is_onion(&cursor.owner) || is_localhost(&cursor.owner) {
                return Ok(None);
            }
            let scope = route_scope_for(ctx.dns_config, &cursor.owner);
            let target_key = CacheKey::new(cursor.owner.clone(), self.qtype, scope.clone());

            if let Some(CacheEntry::Positive(pos)) = ctx
                .cache
                .peek_for_origin(&target_key, &origin, now)
                .cloned()
            {
                let is_answer = matches!(pos.rank, CacheRank::Answer);
                if !is_answer
                    && (ctx.dns_config.dnssec_validates_scope(&scope)
                        || ctx.cache.has_fresh_answer_rank_conflict(&target_key, now))
                {
                    return Ok(None);
                }
                let (alias_recs, service_recs) = partition_svcb_records(self.qtype, &pos.records);
                if let Some((&first, rest)) = alias_recs.split_first() {
                    let chosen = self.pick_alias_record(ctx.rng, first, rest)?;
                    let Some(target) = chosen.effective_target(&cursor.owner) else {
                        return Ok(None);
                    };
                    let Some(next_owner) = cursor.validate_next(target) else {
                        return Ok(None);
                    };
                    if !is_answer && route_scope_for(ctx.dns_config, &next_owner) != scope {
                        return Ok(None);
                    }
                    staged_keys.push((
                        target_key,
                        pos.valid_until,
                        is_answer && pos.authenticated_data,
                    ));
                    cursor.advance_alias(next_owner);
                    continue;
                }
                if service_recs
                    .iter()
                    .any(|rec| svcb_to_service_endpoint(rec, &cursor.owner).is_some())
                {
                    staged_keys.push((
                        target_key,
                        pos.valid_until,
                        is_answer && pos.authenticated_data,
                    ));
                    break (scope, pos.records);
                }
                return Ok(None);
            }

            let cname_key = CacheKey::new(cursor.owner.clone(), RecordType::Cname, scope.clone());
            let Some(CacheEntry::Positive(pos)) =
                ctx.cache.peek_for_origin(&cname_key, &origin, now).cloned()
            else {
                return Ok(None);
            };
            let is_answer = matches!(pos.rank, CacheRank::Answer);
            if !is_answer
                && (ctx.dns_config.dnssec_validates_scope(&scope)
                    || ctx.cache.has_fresh_answer_rank_conflict(&cname_key, now))
            {
                return Ok(None);
            }
            let Ok(Some(target)) = extract_cached_cname_target(&pos.records, &cursor.owner) else {
                return Ok(None);
            };
            let Some(next_owner) = cursor.validate_next(&target) else {
                return Ok(None);
            };
            if !is_answer && route_scope_for(ctx.dns_config, &next_owner) != scope {
                return Ok(None);
            }
            staged_keys.push((
                cname_key,
                pos.valid_until,
                is_answer && pos.authenticated_data,
            ));
            cursor.advance_cname(next_owner);
        };

        for (key, valid_until, hop_ad) in staged_keys {
            let _ = ctx.cache.lookup_for_origin(&key, &origin, now);
            self.record_dns_hop_auth(ctx.dns_config.trusts_authenticated_data() && hop_ad);
            self.clamp_valid_until(valid_until);
        }
        cursor.commit_into(self);

        let (_, service_records) = partition_svcb_records(self.qtype, &terminal_records);
        self.finalize_service_mode_records(&service_records, None, &final_scope, ctx, now)
            .map(Some)
    }

    /// Stage and validate a complete in-packet Additional-section chain from
    /// `self.current_owner` to a valid `ServiceMode` RRset (RFC 9460 §§4.2, 5).
    ///
    /// Returns:
    /// - `Ok(Some(answer))` only when the entire staged Additional chain is
    ///   clean (no CNAME conflicts, loops, chain-limit overflows, `.onion.`,
    ///   `.localhost.`, split-DNS scope crossings, malformed SVCB records,
    ///   AliasMode `"."`, or higher-rank Answer cache conflicts) and reaches a
    ///   valid `ServiceMode` RRset. Commits all staged Additional records to
    ///   `ctx.cache` (`CacheRank::Additional`, `AD = false`) and updates
    ///   `self` (`authenticated_data = false`).
    /// - `Ok(None)` on any anomaly or incomplete Additional chain, leaving
    ///   `self` and `ctx.cache` untouched so a fresh Answer-section follow-up
    ///   query resolves authoritatively.
    fn try_staged_additional_chain<R: DnsRng + ?Sized>(
        &mut self,
        add_ctx: &mut AdditionalPacketContext<'_>,
        ctx: &mut StepContext<'_, R>,
        now: MonoTime,
    ) -> Result<Option<LookupServiceBindingAnswer>, DnsError> {
        let mut cursor = StagedChainCursor::from_task(self);
        let mut staged_cache_ops: Vec<(Name, RecordType, Vec<Record>)> = Vec::new();

        let terminal_records = loop {
            if is_onion(&cursor.owner)
                || is_localhost(&cursor.owner)
                || route_scope_for(ctx.dns_config, &cursor.owner) != *add_ctx.scope
            {
                return Ok(None);
            }

            let Ok(step) = extract_svcb_owner_step(
                add_ctx.additionals,
                &cursor.owner,
                self.qtype,
                DnameMode::Disallow,
            ) else {
                return Ok(None);
            };

            match step {
                SvcbOwnerStep::Cname { target, records } => {
                    // RFC 2181 §5.4.1 + RFC 1034 §3.6.2 + RFC 2308 §2.1:
                    // reject the staged Additional CNAME if DnsCache holds ANY
                    // fresh Answer-rank entry (`A`/`AAAA`/`SVCB`/`HTTPS`/
                    // `CNAME`/`NXDOMAIN`/`NODATA`) that contradicts it.
                    let cname_key = CacheKey::new(
                        cursor.owner.clone(),
                        RecordType::Cname,
                        add_ctx.scope.clone(),
                    );
                    if ctx.cache.has_fresh_answer_rank_conflict(&cname_key, now) {
                        return Ok(None);
                    }
                    let Some(next_owner) = cursor.validate_next(&target) else {
                        return Ok(None);
                    };
                    staged_cache_ops.push((cursor.owner.clone(), RecordType::Cname, records));
                    cursor.advance_cname(next_owner);
                }
                SvcbOwnerStep::Svcb { records } => {
                    // RFC 2181 §5.4.1 + RFC 1034 §3.6.2: defer to any fresh
                    // Answer-rank `qtype`, `CNAME`, or `NXDOMAIN` entry.
                    let target_key =
                        CacheKey::new(cursor.owner.clone(), self.qtype, add_ctx.scope.clone());
                    if ctx.cache.has_fresh_answer_rank_conflict(&target_key, now) {
                        return Ok(None);
                    }
                    let (alias_recs, service_recs) = partition_svcb_records(self.qtype, &records);
                    if let Some((&first, rest)) = alias_recs.split_first() {
                        let chosen = self.pick_alias_record(ctx.rng, first, rest)?;
                        let Some(target) = chosen.effective_target(&cursor.owner) else {
                            // Never let unauthenticated Additional records assert
                            // advisory `service_unavailable` (`TargetName = "."`).
                            return Ok(None);
                        };
                        let Some(next_owner) = cursor.validate_next(target) else {
                            return Ok(None);
                        };
                        staged_cache_ops.push((cursor.owner.clone(), self.qtype, records));
                        cursor.advance_alias(next_owner);
                    } else if service_recs
                        .iter()
                        .any(|rec| svcb_to_service_endpoint(rec, &cursor.owner).is_some())
                    {
                        staged_cache_ops.push((cursor.owner.clone(), self.qtype, records.clone()));
                        break records;
                    } else {
                        return Ok(None);
                    }
                }
                SvcbOwnerStep::Dname { .. }
                | SvcbOwnerStep::MalformedSvcb
                | SvcbOwnerStep::None => return Ok(None),
            }
        };

        // Entire staged Additional chain is valid: commit to `ctx.cache`
        // (`CacheRank::Additional`, `AD = false`) and update `self`.
        //= references/rfc/rfc9460.txt#section-5
        //# Responses in the Additional section of a SVCB response SHOULD be
        //# placed in cache before performing any follow-up queries.
        //
        // RFC 4035 §3.2.3: unvalidated Additional-section records are NOT
        // attested by the outer DNSSEC `AD` bit.
        self.record_dns_hop_auth(false);
        for (owner, rtype, records) in staged_cache_ops {
            let valid_until =
                cache_additional_and_valid_until(ctx.cache, add_ctx, &owner, rtype, records, now);
            self.clamp_valid_until(valid_until);
        }
        cursor.commit_into(self);

        let (_, service_records) = partition_svcb_records(self.qtype, &terminal_records);
        let scope = add_ctx.scope.clone();
        self.finalize_service_mode_records(&service_records, Some(add_ctx), &scope, ctx, now)
            .map(Some)
    }

    /// Harvest direct Additional-section `AAAA` and `A` glue for `target`
    /// without walking or caching Additional-section `CNAME` records.
    ///
    /// When `also_bind_alias` is `Some(alias)` (because an Answer-section or
    /// staged CNAME bridged `alias` to `target`), the same non-conflicting
    /// ephemeral addresses are also associated with `alias` so
    /// `additional_addresses_for(alias)` succeeds even when caching is
    /// disabled or TTL is `0` (RFC 9460 §10.4.4).
    fn harvest_direct_additional_addresses_for_target<R: DnsRng + ?Sized>(
        &mut self,
        target: &Name,
        also_bind_alias: Option<&Name>,
        add_ctx: &mut AdditionalPacketContext<'_>,
        ctx: &mut StepContext<'_, R>,
        now: MonoTime,
    ) {
        let canonical_target = target.to_lowercase();
        if canonical_target.is_root()
            || is_onion(&canonical_target)
            || is_localhost(&canonical_target)
            || route_scope_for(ctx.dns_config, &canonical_target) != *add_ctx.scope
        {
            return;
        }
        let mut alias_bindings: Vec<Name> = Vec::new();
        if let Some(alias) = also_bind_alias {
            let alias_lower = alias.to_lowercase();
            if alias_lower != canonical_target {
                alias_bindings.push(alias_lower);
            }
            for cname_owner in &self.cname_owners_since_alias {
                if *cname_owner != canonical_target && !alias_bindings.contains(cname_owner) {
                    alias_bindings.push(cname_owner.clone());
                }
            }
        }
        let already_harvested = add_ctx.harvested_targets.contains(&canonical_target);
        if already_harvested {
            if !alias_bindings.is_empty()
                && let Some(existing) = self.get_ephemeral_target(&canonical_target).cloned()
            {
                for alias_lower in alias_bindings {
                    if !alias_lower.is_root()
                        && !is_onion(&alias_lower)
                        && !is_localhost(&alias_lower)
                    {
                        self.upsert_ephemeral_target(alias_lower, existing.clone());
                    }
                }
            }
            return;
        }
        if add_ctx.harvested_targets.len() >= MAX_ADDITIONAL_TARGETS_PER_RESPONSE {
            return;
        }
        let Ok(AdditionalAddrStep::Addresses { aaaa, a }) =
            extract_additional_addr_step(add_ctx.additionals, &canonical_target)
        else {
            return;
        };
        add_ctx.harvested_targets.push(canonical_target.clone());
        self.store_harvested_family_addrs(
            canonical_target,
            &alias_bindings,
            (aaaa, a),
            add_ctx,
            ctx,
            now,
        );
    }

    /// Opportunistically harvest Additional-section `CNAME`, `AAAA`, and `A`
    /// records for `target` within the active response scope, validating the
    /// entire Additional CNAME chain before caching under
    /// [`CacheRank::Additional`] (never overwriting retained Answer-rank data)
    /// and storing non-conflicting families in `ephemeral_additional_addrs`.
    fn harvest_additional_addresses_for_target<R: DnsRng + ?Sized>(
        &mut self,
        target: &Name,
        add_ctx: &mut AdditionalPacketContext<'_>,
        ctx: &mut StepContext<'_, R>,
        now: MonoTime,
    ) {
        let canonical_target = target.to_lowercase();
        if add_ctx.harvested_targets.len() >= MAX_ADDITIONAL_TARGETS_PER_RESPONSE
            || add_ctx.harvested_targets.contains(&canonical_target)
        {
            return;
        }
        add_ctx.harvested_targets.push(canonical_target.clone());

        if canonical_target.is_root()
            || is_onion(&canonical_target)
            || is_localhost(&canonical_target)
            || route_scope_for(ctx.dns_config, &canonical_target) != *add_ctx.scope
        {
            return;
        }

        // Stage the entire Additional CNAME walk before mutating cache so an
        // anomalous hop (e.g. targeting `.onion.`, root `.`, loop, or split-DNS
        // boundary) never partially pollutes `cache`.
        let mut owner = canonical_target.clone();
        let mut visited: Vec<Name> = Vec::new();
        let mut staged_cnames: Vec<(Name, Name, Vec<Record>)> = Vec::new();
        let mut found_addrs: Option<(Name, Vec<Record>, Vec<Record>)> = None;

        for _ in 0..=MAX_CNAME_HOPS {
            if owner.is_root()
                || is_onion(&owner)
                || is_localhost(&owner)
                || add_ctx.answer_cname_owners.contains(&owner)
                || route_scope_for(ctx.dns_config, &owner) != *add_ctx.scope
            {
                return;
            }
            let Ok(step) = extract_additional_addr_step(add_ctx.additionals, &owner) else {
                return;
            };
            match step {
                AdditionalAddrStep::Cname { next, records } => {
                    // RFC 1034 §3.6.2 / RFC 2181 §5.4.1: never follow or cache
                    // an Additional-section CNAME at an owner already proven to
                    // own non-CNAME data in this packet's Answer section (even
                    // when the Answer RR had TTL=0 or caching is disabled).
                    if add_ctx.answer_non_cname_owners.contains(&owner) {
                        return;
                    }
                    let next_lower = next.to_lowercase();
                    if next_lower.is_root()
                        || visited.len() >= MAX_CNAME_HOPS
                        || next_lower == owner
                        || visited.contains(&next_lower)
                        || is_onion(&next_lower)
                        || is_localhost(&next_lower)
                        || add_ctx.answer_cname_owners.contains(&next_lower)
                        || route_scope_for(ctx.dns_config, &next_lower) != *add_ctx.scope
                    {
                        return;
                    }
                    staged_cnames.push((owner.clone(), next_lower.clone(), records));
                    visited.push(mem::replace(&mut owner, next_lower));
                }
                AdditionalAddrStep::Addresses { aaaa, a } => {
                    found_addrs = Some((owner, aaaa, a));
                    break;
                }
                AdditionalAddrStep::None => return,
            }
        }

        let Some((terminal_owner, aaaa, a)) = found_addrs else {
            return;
        };

        // Verify at least one enabled terminal address family is conflict-free
        // before committing any staged Additional CNAME hops (preventing
        // dangling Additional CNAMEs when `no_aaaa`, TTL=0, `max_positive_ttl=0`,
        // stale-grace Answer slots, or Answer-rank conflicts prevent caching
        // all terminal address records).
        let aaaa_key = CacheKey::new(
            terminal_owner.clone(),
            RecordType::Aaaa,
            add_ctx.scope.clone(),
        );
        let a_key = CacheKey::new(terminal_owner.clone(), RecordType::A, add_ctx.scope.clone());
        let v6_usable = !ctx.dns_config.options.no_aaaa
            && !aaaa.is_empty()
            && !ctx.cache.has_fresh_answer_rank_conflict(&aaaa_key, now);
        let v4_usable = !a.is_empty() && !ctx.cache.has_fresh_answer_rank_conflict(&a_key, now);
        if !v6_usable && !v4_usable {
            return;
        }
        let v6_cacheable =
            v6_usable && is_additional_rrset_cacheable(ctx.cache, &aaaa_key, &aaaa, now);
        let v4_cacheable = v4_usable && is_additional_rrset_cacheable(ctx.cache, &a_key, &a, now);

        // Pre-validate every staged CNAME hop against `cache` independent of
        // `insert_budget` so exhausting the per-response cache budget can
        // never bypass fresh Answer-rank conflict checks.
        let mut cnames_to_insert: Vec<(Name, Vec<Record>)> = Vec::new();
        let mut ephemeral_aliases: Vec<Name> = Vec::with_capacity(staged_cnames.len());
        let mut all_cnames_cacheable = true;
        for (cname_owner, next_lower, records) in staged_cnames {
            if cname_owner != terminal_owner && !ephemeral_aliases.contains(&cname_owner) {
                ephemeral_aliases.push(cname_owner.clone());
            }
            let cname_key = CacheKey::new(
                cname_owner.clone(),
                RecordType::Cname,
                add_ctx.scope.clone(),
            );
            // If `cache` already holds a fresh Answer-rank CNAME at
            // `cname_owner` pointing to the exact same canonical target, reuse
            // it without attempting a lower-rank overwrite.
            let matches_fresh_answer_cname = matches!(
                ctx.cache.peek(&cname_key, now),
                Some(CacheEntry::Positive(pos))
                    if extract_cached_cname_target(&pos.records, &cname_owner)
                        .ok()
                        .flatten()
                        .is_some_and(|existing| existing.to_lowercase() == next_lower)
            );
            if matches_fresh_answer_cname {
                continue;
            }
            if ctx.cache.has_fresh_answer_rank_conflict(&cname_key, now) {
                return;
            }
            // Skip caching the entire CNAME chain atomically if any hop is
            // uncacheable (effective TTL 0, disabled cache, or stale-grace
            // Answer-rank slot collision).
            if !is_additional_rrset_cacheable(ctx.cache, &cname_key, &records, now) {
                all_cnames_cacheable = false;
            }
            cnames_to_insert.push((cname_owner, records));
        }

        // Require budget for all CNAME hops plus at least one cacheable
        // terminal address RRset so mid-chain budget exhaustion or uncacheable
        // terminal records never leave dangling CNAMEs in cache.
        if all_cnames_cacheable
            && (v6_cacheable || v4_cacheable)
            && add_ctx.insert_budget > cnames_to_insert.len()
        {
            for (cname_owner, records) in cnames_to_insert {
                let _ = cache_additional_and_valid_until(
                    ctx.cache,
                    add_ctx,
                    &cname_owner,
                    RecordType::Cname,
                    records,
                    now,
                );
            }
        } else {
            // RFC 8767 §7 / RFC 1034 §3.6.2: when keeping the fresh CNAME chain
            // ephemeral, evict any older lower-rank Additional CNAME/A/AAAA
            // entries at those owners so stale Additional data cannot shadow
            // the fresher in-packet records.
            for (cname_owner, _) in cnames_to_insert {
                let cname_key =
                    CacheKey::new(cname_owner, RecordType::Cname, add_ctx.scope.clone());
                ctx.cache.evict_additional_for_key_and_conflicts(&cname_key);
            }
        }

        self.store_harvested_family_addrs(
            terminal_owner,
            &ephemeral_aliases,
            (aaaa, a),
            add_ctx,
            ctx,
            now,
        );
    }

    fn store_harvested_family_addrs<R: DnsRng + ?Sized>(
        &mut self,
        terminal_owner: Name,
        also_bind_aliases: &[Name],
        (aaaa, a): (Vec<Record>, Vec<Record>),
        add_ctx: &mut AdditionalPacketContext<'_>,
        ctx: &mut StepContext<'_, R>,
        now: MonoTime,
    ) {
        let mut eph = EphemeralTargetAddrs::default();

        if !ctx.dns_config.options.no_aaaa && !aaaa.is_empty() {
            let aaaa_key = CacheKey::new(
                terminal_owner.clone(),
                RecordType::Aaaa,
                add_ctx.scope.clone(),
            );
            // Check fresh Answer-rank conflicts independent of `insert_budget`
            // (and independent of cache-full or stale-grace slot protection).
            if !ctx.cache.has_fresh_answer_rank_conflict(&aaaa_key, now) {
                let v6_addrs: Vec<Ipv6Addr> = aaaa
                    .iter()
                    .filter_map(|rec| match rec.rdata {
                        Rdata::Aaaa(v6) => Some(v6),
                        _ => None,
                    })
                    .collect();
                if is_additional_rrset_cacheable(ctx.cache, &aaaa_key, &aaaa, now)
                    && add_ctx.insert_budget > 0
                {
                    let _ = cache_additional_and_valid_until(
                        ctx.cache,
                        add_ctx,
                        &terminal_owner,
                        RecordType::Aaaa,
                        aaaa,
                        now,
                    );
                } else {
                    ctx.cache.evict_additional_for_key_and_conflicts(&aaaa_key);
                }
                for v6 in v6_addrs {
                    if !eph.v6.contains(&v6) {
                        eph.v6.push(v6);
                    }
                }
            }
        }

        if !a.is_empty() {
            let a_key = CacheKey::new(terminal_owner.clone(), RecordType::A, add_ctx.scope.clone());
            if !ctx.cache.has_fresh_answer_rank_conflict(&a_key, now) {
                let v4_addrs: Vec<Ipv4Addr> = a
                    .iter()
                    .filter_map(|rec| match rec.rdata {
                        Rdata::A(v4) => Some(v4),
                        _ => None,
                    })
                    .collect();
                if is_additional_rrset_cacheable(ctx.cache, &a_key, &a, now)
                    && add_ctx.insert_budget > 0
                {
                    let _ = cache_additional_and_valid_until(
                        ctx.cache,
                        add_ctx,
                        &terminal_owner,
                        RecordType::A,
                        a,
                        now,
                    );
                } else {
                    ctx.cache.evict_additional_for_key_and_conflicts(&a_key);
                }
                for v4 in v4_addrs {
                    if !eph.v4.contains(&v4) {
                        eph.v4.push(v4);
                    }
                }
            }
        }

        if !eph.v6.is_empty() || !eph.v4.is_empty() {
            for alias in also_bind_aliases {
                if !alias.is_root() && !is_onion(alias) && !is_localhost(alias) {
                    self.upsert_ephemeral_target(alias.clone(), eph.clone());
                }
            }
            self.upsert_ephemeral_target(terminal_owner, eph);
        }
    }

    fn upsert_ephemeral_target(&mut self, target: Name, addrs: EphemeralTargetAddrs) {
        if let Some((_, existing)) = self
            .ephemeral_additional_addrs
            .iter_mut()
            .find(|(name, _)| *name == target)
        {
            *existing = addrs;
        } else {
            self.ephemeral_additional_addrs.push((target, addrs));
        }
    }

    fn get_ephemeral_target(&self, target: &Name) -> Option<&EphemeralTargetAddrs> {
        self.ephemeral_additional_addrs
            .iter()
            .find(|(name, _)| name == target)
            .map(|(_, addrs)| addrs)
    }

    fn remove_ephemeral_target(&mut self, target: &Name) {
        self.ephemeral_additional_addrs
            .retain(|(name, _)| name != target);
    }

    fn build_nxdomain_answer(&self, dns_config: &DnsConfig) -> LookupServiceBindingAnswer {
        // RFC 2308 §2.1: NXDOMAIN asserts that `current_owner` does not exist;
        // never surface cached or ephemeral Additional addresses for it.
        LookupServiceBindingAnswer {
            endpoints: Vec::new(),
            alias_target: self.last_alias_target.as_ref().map(Name::to_fqdn),
            service_unavailable: false,
            valid_until: self.chain_valid_until,
            authenticated_data: self.effective_authenticated_data(dns_config),
            additional_addresses: BTreeMap::new(),
        }
    }

    fn build_terminal_answer(
        &self,
        endpoints: Vec<ServiceEndpoint>,
        endpoint_targets: &[Name],
        dns_config: &DnsConfig,
        cache: &mut DnsCache,
        now: MonoTime,
    ) -> LookupServiceBindingAnswer {
        let alias_target = self.last_alias_target.as_ref().map(Name::to_fqdn);

        let mut additional_addresses = BTreeMap::new();
        let mut target_names: Vec<Name> = Vec::with_capacity(endpoint_targets.len() + 1);
        for target in endpoint_targets {
            let lower = target.to_lowercase();
            if !target_names.contains(&lower) {
                target_names.push(lower);
            }
        }
        if let Some(alias) = &self.last_alias_target {
            let lower = alias.to_lowercase();
            if !target_names.contains(&lower) {
                target_names.push(lower);
            }
        }

        for target_name in target_names {
            if is_onion(&target_name) || is_localhost(&target_name) {
                continue;
            }
            let cached = lookup_cached_target_family_addrs(
                &target_name,
                &self.initial_qname,
                dns_config,
                cache,
                now,
            );
            let allow_unvalidated_glue =
                !dns_config.dnssec_validates_scope(&route_scope_for(dns_config, &target_name));
            let eph_owner = cached
                .followed_answer_cname
                .as_ref()
                .unwrap_or(&target_name);
            let ephemeral = allow_unvalidated_glue
                .then(|| self.get_ephemeral_target(eph_owner))
                .flatten();

            let mut merged = Vec::new();
            if !dns_config.options.no_aaaa {
                // Trust + freshness precedence (RFC 2181 §5.4.1 / RFC 8767 §7):
                // 1. Fresh Answer-rank positive or negative,
                // 2. Fresh in-transaction ephemeral Additional records,
                // 3. Cached same-origin Additional records.
                if cached.v6_is_answer && !cached.v6.is_empty() {
                    for v6 in cached.v6 {
                        // Bare `IpAddr::V6` carries no `scope_id`; omit link-local
                        // `fe80::` so callers fall through to scoped AAAA resolution
                        // instead of dialing an unconnectable scope-0 address.
                        if !is_ipv6_link_local(v6) {
                            push_unique_ip(&mut merged, IpAddr::V6(v6));
                        }
                    }
                } else if allow_unvalidated_glue && !cached.answer_neg_v6 {
                    if let Some(eph) = ephemeral
                        && !eph.v6.is_empty()
                    {
                        for &v6 in &eph.v6 {
                            if !is_ipv6_link_local(v6) {
                                push_unique_ip(&mut merged, IpAddr::V6(v6));
                            }
                        }
                    } else {
                        for v6 in cached.v6 {
                            if !is_ipv6_link_local(v6) {
                                push_unique_ip(&mut merged, IpAddr::V6(v6));
                            }
                        }
                    }
                }
            }

            if cached.v4_is_answer && !cached.v4.is_empty() {
                for v4 in cached.v4 {
                    push_unique_ip(&mut merged, IpAddr::V4(v4));
                }
            } else if allow_unvalidated_glue && !cached.answer_neg_v4 {
                if let Some(eph) = ephemeral
                    && !eph.v4.is_empty()
                {
                    for &v4 in &eph.v4 {
                        push_unique_ip(&mut merged, IpAddr::V4(v4));
                    }
                } else {
                    for v4 in cached.v4 {
                        push_unique_ip(&mut merged, IpAddr::V4(v4));
                    }
                }
            }

            if !merged.is_empty() {
                additional_addresses.insert(target_name.to_fqdn(), merged);
            }
        }

        LookupServiceBindingAnswer {
            endpoints,
            alias_target,
            service_unavailable: false,
            valid_until: self.chain_valid_until,
            authenticated_data: self.effective_authenticated_data(dns_config),
            additional_addresses,
        }
    }

    fn finalize_negative<R: DnsRng + ?Sized>(
        &mut self,
        kind: NegativeKind,
        soa: Option<&Record>,
        security: ValidatedSecurity,
        commit: &CacheCommitCtx<'_>,
        ctx: &mut StepContext<'_, R>,
    ) -> ServiceBindingSettlement {
        let key = CacheKey::new(self.current_owner.clone(), self.qtype, commit.scope.clone());

        if commit.meta.trust_negative_responses {
            if let Some(soa_record) = soa {
                let outcome = ctx.cache.insert_negative(
                    key,
                    NegativeEntryInput {
                        kind,
                        target_name: &self.current_owner,
                        soa_record: Some(soa_record),
                        chain_min_ttl: commit.ttl_cap_secs,
                        meta: commit.meta,
                    },
                    commit.now,
                );
                ctx.cache.invalidate(&CacheKey::new(
                    self.current_owner.clone(),
                    RecordType::Cname,
                    commit.scope.clone(),
                ));

                let neg_valid_until = match outcome {
                    CacheInsertOutcome::Cached { valid_until } => Some(valid_until),
                    CacheInsertOutcome::NotCachedZeroTtl => Some(commit.now),
                    CacheInsertOutcome::Disabled
                    | CacheInsertOutcome::NotCachedClockOverflow
                    | CacheInsertOutcome::RejectedEmptyRrset
                    | CacheInsertOutcome::RejectedLowerRank
                    | CacheInsertOutcome::NotCachedCapacityFull
                    | CacheInsertOutcome::NotCachedInvalidSoa => {
                        negative_ttl(soa_record, &self.current_owner).map(|ttl_secs| {
                            let effective = ctx.cache.config().effective_negative_ttl_capped(
                                commit.scope,
                                ttl_secs,
                                commit.ttl_cap_secs,
                            );
                            commit.now.saturating_add(effective)
                        })
                    }
                };
                if let Some(valid_until) = neg_valid_until {
                    self.clamp_valid_until(valid_until);
                }
            } else {
                // RFC 2308 §3 / RFC 4035 §§3.2.3, 5.4 / RFC 1034 §3.6.2 / RFC 8767 §7:
                // negative response without an enclosing SOA must not be cached,
                // and cannot rely on an upstream AD bit, but a locally `Secure`
                // NSEC/NSEC3 proof still cryptographically authenticates the
                // negative response (preserving `all_hops_authenticated`).
                ctx.cache.invalidate(&key);
                ctx.cache.invalidate(&CacheKey::new(
                    self.current_owner.clone(),
                    RecordType::Cname,
                    commit.scope.clone(),
                ));
                match kind {
                    NegativeKind::NxDomain => {
                        ctx.cache
                            .invalidate_for_nxdomain(&self.current_owner, commit.scope);
                    }
                    NegativeKind::NoData => {
                        ctx.cache
                            .invalidate_nxdomain_for_owner(&self.current_owner, commit.scope);
                    }
                }
                self.chain_valid_until = None;
                if !security.is_secure_terminal() {
                    self.all_hops_authenticated = false;
                }
            }
        } else {
            // Untrusted negative responder: do not cache, fabricate expiry, or
            // claim DNSSEC authentication.
            self.chain_valid_until = None;
            self.all_hops_authenticated = false;
        }

        let answer = if kind == NegativeKind::NxDomain {
            self.build_nxdomain_answer(ctx.dns_config)
        } else {
            self.build_terminal_answer(Vec::new(), &[], ctx.dns_config, ctx.cache, commit.now)
        };
        if kind == NegativeKind::NxDomain && self.alias_hops == 0 {
            ServiceBindingSettlement::NxDomain(answer)
        } else {
            ServiceBindingSettlement::Resolved(answer)
        }
    }

    fn finalize_mdns_nsec_nodata<R: DnsRng + ?Sized>(
        &mut self,
        nsec_ttl_secs: u32,
        responder: SocketAddr,
        ctx: &mut StepContext<'_, R>,
        now: MonoTime,
    ) -> ServiceBindingSettlement {
        let neg_valid_until = cache_mdns_nsec_negative_and_valid_until(
            ctx.cache,
            &self.current_owner,
            self.qtype,
            nsec_ttl_secs,
            responder,
            now,
        );
        self.clamp_valid_until(neg_valid_until);
        self.all_hops_authenticated = false;
        let answer = self.build_terminal_answer(Vec::new(), &[], ctx.dns_config, ctx.cache, now);
        ServiceBindingSettlement::Resolved(answer)
    }

    fn handle_exchange_error<R: DnsRng + ?Sized>(
        &mut self,
        err: DnsError,
        ctx: &mut StepContext<'_, R>,
        now: LookupTime,
    ) -> ServiceBindingProgress {
        if err.is_entropy() || err.dnssec_validation_kind().is_some() {
            return ServiceBindingProgress::Fatal(AioductError::Dns(err));
        }

        let overall_expired = ctx
            .deadline
            .is_some_and(|deadline| now.execution >= deadline);
        if ctx.can_serve_stale(&err, now.execution) {
            match self.lookup_stale_service_binding(ctx, now.store) {
                Ok(Some(answer)) => {
                    return ServiceBindingProgress::Settled(ServiceBindingSettlement::Resolved(
                        answer,
                    ));
                }
                Ok(None) => {}
                Err(entropy_err) => {
                    return ServiceBindingProgress::Fatal(AioductError::Dns(entropy_err));
                }
            }
        }

        let mapped = if overall_expired && matches!(err, DnsError::TimedOut) {
            AioductError::Timeout
        } else {
            AioductError::Dns(err)
        };
        ServiceBindingProgress::Settled(ServiceBindingSettlement::Failed(mapped))
    }

    /// RFC 8767 serve-stale fallback for service-binding resolution.
    ///
    /// Walks only Answer-rank fresh/stale positive entries (`qtype` and `CNAME`)
    /// — plus fresh trusted Answer-rank negatives at an AliasMode target —
    /// without ever promoting stale negative or Additional-rank entries.
    fn lookup_stale_service_binding<R: DnsRng + ?Sized>(
        &mut self,
        ctx: &mut StepContext<'_, R>,
        now: MonoTime,
    ) -> Result<Option<LookupServiceBindingAnswer>, DnsError> {
        let current_cursor = StagedChainCursor::from_task(self);
        if let Some(answer) = self.lookup_stale_svcb_from(current_cursor, ctx, now)? {
            return Ok(Some(answer));
        }
        if self.current_owner != self.initial_qname {
            let initial_cursor = StagedChainCursor::from_root(self.initial_qname.clone());
            return self.lookup_stale_svcb_from(initial_cursor, ctx, now);
        }
        Ok(None)
    }

    fn lookup_stale_svcb_from<R: DnsRng + ?Sized>(
        &mut self,
        mut cursor: StagedChainCursor,
        ctx: &mut StepContext<'_, R>,
        now: MonoTime,
    ) -> Result<Option<LookupServiceBindingAnswer>, DnsError> {
        loop {
            if cursor.owner.is_root() || is_onion(&cursor.owner) {
                return Ok(None);
            }
            if is_localhost(&cursor.owner) {
                return Ok(cursor
                    .last_alias_target
                    .map(|alias| LookupServiceBindingAnswer {
                        endpoints: Vec::new(),
                        alias_target: Some(alias.to_fqdn()),
                        service_unavailable: false,
                        valid_until: None,
                        authenticated_data: false,
                        additional_addresses: BTreeMap::new(),
                    }));
            }

            let scope = route_scope_for(ctx.dns_config, &cursor.owner);
            let svcb_key = CacheKey::new(cursor.owner.clone(), self.qtype, scope.clone());

            // If an AliasMode target has a *fresh* trusted Answer-rank negative
            // (e.g. A/AAAA-only endpoint with no HTTPS RR), preserve `alias_target`
            // per RFC 9460 §3 without ever promoting *stale* negative entries.
            if cursor.last_alias_target.is_some()
                && let Some(CacheEntry::Negative(neg)) = ctx.cache.lookup(&svcb_key, now)
                && neg.trust_negative_responses
            {
                return Ok(Some(LookupServiceBindingAnswer {
                    endpoints: Vec::new(),
                    alias_target: cursor.last_alias_target.map(|alias| alias.to_fqdn()),
                    service_unavailable: false,
                    valid_until: None,
                    authenticated_data: false,
                    additional_addresses: BTreeMap::new(),
                }));
            }

            if let Some(CacheEntry::Positive(pos)) =
                lookup_fresh_or_stale(ctx.cache, &svcb_key, now)
            {
                let (alias_records, service_records) =
                    partition_svcb_records(self.qtype, &pos.records);

                if let Some((&first, rest)) = alias_records.split_first() {
                    let chosen = self.pick_alias_record(ctx.rng, first, rest)?;
                    let Some(target) = chosen.effective_target(&cursor.owner) else {
                        return Ok(Some(LookupServiceBindingAnswer {
                            endpoints: Vec::new(),
                            alias_target: None,
                            service_unavailable: true,
                            valid_until: None,
                            authenticated_data: false,
                            additional_addresses: BTreeMap::new(),
                        }));
                    };
                    let next = target.to_lowercase();
                    if is_onion(&next)
                        || cursor.total_hops >= MAX_SVCB_CHAIN_HOPS
                        || next == cursor.owner
                        || cursor.visited.contains(&next)
                    {
                        return Ok(None);
                    }
                    cursor.advance_alias(next);
                    continue;
                }

                if !service_records.is_empty() {
                    let mut pairs: Vec<(Name, ServiceEndpoint)> = service_records
                        .iter()
                        .filter_map(|rec| svcb_to_service_endpoint(rec, &cursor.owner))
                        .collect();
                    if !pairs.is_empty() {
                        pairs.sort_by_key(|(_, ep)| ep.priority);
                        self.shuffle_equal_priority_pairs(&mut pairs, ctx.rng)?;
                        let endpoints: Vec<ServiceEndpoint> =
                            pairs.into_iter().map(|(_, ep)| ep).collect();
                        return Ok(Some(LookupServiceBindingAnswer {
                            endpoints,
                            alias_target: cursor.last_alias_target.map(|alias| alias.to_fqdn()),
                            service_unavailable: false,
                            valid_until: None,
                            authenticated_data: false,
                            additional_addresses: BTreeMap::new(),
                        }));
                    }
                }
            }

            let cname_key = CacheKey::new(cursor.owner.clone(), RecordType::Cname, scope);
            let Some(CacheEntry::Positive(pos)) = lookup_fresh_or_stale(ctx.cache, &cname_key, now)
            else {
                return Ok(None);
            };
            let Ok(Some(target)) = extract_cached_cname_target(&pos.records, &cursor.owner) else {
                return Ok(None);
            };
            let next = target.to_lowercase();
            if next.is_root()
                || cursor.total_hops >= MAX_SVCB_CHAIN_HOPS
                || next == cursor.owner
                || cursor.visited.contains(&next)
            {
                return Ok(None);
            }
            cursor.advance_cname(next);
        }
    }

    fn pick_alias_record<'a, R: DnsRng + ?Sized>(
        &mut self,
        rng: &mut R,
        first: &'a SvcbRecord,
        rest: &[&'a SvcbRecord],
    ) -> Result<&'a SvcbRecord, DnsError> {
        pick_alias_record_with_prng(&mut self.local_prng, rng, first, rest)
    }

    fn shuffle_equal_priority_pairs<R: DnsRng + ?Sized>(
        &mut self,
        endpoints: &mut [(Name, ServiceEndpoint)],
        rng: &mut R,
    ) -> Result<(), DnsError> {
        shuffle_equal_priority_with_prng(&mut self.local_prng, endpoints, rng)
    }

    fn advance_cname(&mut self, target: Name, link_valid_until: MonoTime) -> CnameAdvance {
        match self.validate_staged_alias(&self.current_owner, &[], &target) {
            Ok(next_owner) => {
                self.commit_alias_advance(next_owner, link_valid_until);
                CnameAdvance::Advanced
            }
            Err(CnameValidationRejection::ChainLimitFallback) => CnameAdvance::ChainLimitFallback,
            Err(CnameValidationRejection::HardError(err)) => CnameAdvance::Error(err),
        }
    }

    fn validate_staged_alias(
        &self,
        probe_owner: &Name,
        staged_hops: &[StagedAliasHop],
        target: &Name,
    ) -> Result<Name, CnameValidationRejection> {
        if self.total_hops + staged_hops.len() >= MAX_SVCB_CHAIN_HOPS {
            //= references/rfc/rfc9460.txt#section-3.1
            //# If the client is unable to complete SVCB resolution due to its chain
            //# length limit, the client MUST fall back to the authority endpoint, as
            //# if the service's SVCB record did not exist.
            return Err(CnameValidationRejection::ChainLimitFallback);
        }

        let next_owner = target.to_lowercase();
        if next_owner.is_root() {
            if self.alias_hops > 0 {
                return Err(CnameValidationRejection::ChainLimitFallback);
            }
            return Err(CnameValidationRejection::HardError(
                inconsistent_response_error(),
            ));
        }
        if next_owner == *probe_owner
            || self.visited_names.contains(&next_owner)
            || staged_hops.iter().any(|hop| *hop.owner() == next_owner)
        {
            if self.alias_hops > 0 {
                return Err(CnameValidationRejection::ChainLimitFallback);
            }
            return Err(CnameValidationRejection::HardError(cname_loop_error()));
        }

        Ok(next_owner)
    }

    fn commit_alias_advance(&mut self, next_owner: Name, link_valid_until: MonoTime) {
        self.clamp_valid_until(link_valid_until);
        let previous = mem::replace(&mut self.current_owner, next_owner);
        self.remove_ephemeral_target(&previous);
        self.cname_owners_since_alias.push(previous.clone());
        self.visited_names.push(previous);
        self.total_hops += 1;
    }

    fn clamp_valid_until(&mut self, expiry: MonoTime) {
        self.chain_valid_until = Some(
            self.chain_valid_until
                .map_or(expiry, |prior| prior.min(expiry)),
        );
    }

    fn record_dns_hop_auth(&mut self, ad: bool) {
        self.saw_dns_response = true;
        self.all_hops_authenticated &= ad;
    }

    const fn effective_authenticated_data(&self, dns_config: &DnsConfig) -> bool {
        dns_config.trusts_authenticated_data()
            && self.saw_dns_response
            && self.all_hops_authenticated
    }
}

enum CnameValidationRejection {
    ChainLimitFallback,
    HardError(AioductError),
}

struct AdditionalPacketContext<'a> {
    additionals: &'a [Record],
    scope: &'a CacheScope,
    meta: CacheEntryMeta,
    referred_by: Name,
    insert_budget: usize,
    harvested_targets: Vec<Name>,
    /// Canonical lowercase owners of Answer-section CNAME hops since the last
    /// AliasMode transition (including across split CNAME replies and
    /// `TTL == 0` hops). Additional-section records for these owners are never
    /// followed or cached (RFC 1034 §3.6.2 / RFC 2181 §5.4.1).
    answer_cname_owners: Vec<Name>,
    /// Canonical lowercase owners proven in this packet's Answer section to
    /// own non-`CNAME` data (`SVCB`/`HTTPS` or trusted `NODATA`). Additional
    /// `CNAME` records at these owners are rejected even when `TTL == 0` or
    /// caching is disabled (RFC 1034 §3.6.2 / RFC 2181 §5.4.1).
    answer_non_cname_owners: Vec<Name>,
}

impl<'a> AdditionalPacketContext<'a> {
    fn new(
        additionals: &'a [Record],
        scope: &'a CacheScope,
        mut meta: CacheEntryMeta,
        referred_by: Name,
        answer_cname_owners: Vec<Name>,
    ) -> Self {
        // RFC 4035 §3.2.3: outer AD bit never authenticates Additional RRs.
        meta.authenticated_data = false;
        Self {
            additionals,
            scope,
            meta,
            referred_by,
            insert_budget: MAX_ADDITIONAL_CACHE_INSERTS_PER_RESPONSE,
            harvested_targets: Vec::new(),
            answer_cname_owners,
            answer_non_cname_owners: Vec::new(),
        }
    }

    fn record_answer_non_cname_owner(&mut self, owner: Name) {
        if !self.answer_non_cname_owners.contains(&owner) {
            self.answer_non_cname_owners.push(owner);
        }
    }
}

enum AdditionalAddrStep {
    Cname { next: Name, records: Vec<Record> },
    Addresses { aaaa: Vec<Record>, a: Vec<Record> },
    None,
}

struct StagedChainCursor {
    owner: Name,
    visited: Vec<Name>,
    total_hops: usize,
    alias_hops: usize,
    last_alias_target: Option<Name>,
}

impl StagedChainCursor {
    fn from_task(task: &ServiceBindingTask) -> Self {
        Self {
            owner: task.current_owner.clone(),
            visited: task.visited_names.clone(),
            total_hops: task.total_hops,
            alias_hops: task.alias_hops,
            last_alias_target: task.last_alias_target.clone(),
        }
    }

    fn from_root(owner: Name) -> Self {
        Self {
            owner: owner.to_lowercase(),
            visited: Vec::new(),
            total_hops: 0,
            alias_hops: 0,
            last_alias_target: None,
        }
    }

    fn validate_next(&self, target: &Name) -> Option<Name> {
        let next = target.to_lowercase();
        if next.is_root()
            || is_onion(&next)
            || is_localhost(&next)
            || self.total_hops >= MAX_SVCB_CHAIN_HOPS
            || next == self.owner
            || self.visited.contains(&next)
        {
            return None;
        }
        Some(next)
    }

    fn advance_cname(&mut self, next: Name) {
        self.visited.push(mem::replace(&mut self.owner, next));
        self.total_hops += 1;
    }

    fn advance_alias(&mut self, next: Name) {
        self.visited
            .push(mem::replace(&mut self.owner, next.clone()));
        self.total_hops += 1;
        self.alias_hops += 1;
        self.last_alias_target = Some(next);
    }

    fn commit_into(self, task: &mut ServiceBindingTask) {
        task.current_owner = self.owner;
        task.visited_names = self.visited;
        task.cname_owners_since_alias.clear();
        task.total_hops = self.total_hops;
        task.alias_hops = self.alias_hops;
        task.last_alias_target = self.last_alias_target;
    }
}

#[derive(Default)]
struct CachedTargetFamilyAddrs {
    v6: Vec<Ipv6Addr>,
    v4: Vec<Ipv4Addr>,
    v6_is_answer: bool,
    v4_is_answer: bool,
    answer_neg_v6: bool,
    answer_neg_v4: bool,
    followed_answer_cname: Option<Name>,
}

fn extract_svcb_rdata(qtype: RecordType, rdata: &Rdata) -> Option<&SvcbRecord> {
    match (qtype, rdata) {
        (RecordType::Https, Rdata::Https(rec)) => Some(rec),
        (RecordType::Svcb, Rdata::Svcb(rec)) => Some(rec),
        _ => None,
    }
}

fn partition_svcb_records(
    qtype: RecordType,
    records: &[Record],
) -> (Vec<&SvcbRecord>, Vec<&SvcbRecord>) {
    let mut alias_records = Vec::new();
    let mut service_records = Vec::new();
    for record in records {
        if record.class != DnsClass::In {
            continue;
        }
        let Some(svcb) = extract_svcb_rdata(qtype, &record.rdata) else {
            continue;
        };
        if svcb.is_alias_mode() {
            alias_records.push(svcb);
        } else {
            service_records.push(svcb);
        }
    }
    (alias_records, service_records)
}

fn extract_svcb_owner_step(
    records: &[Record],
    owner: &Name,
    qtype: RecordType,
    dname_mode: DnameMode,
) -> Result<SvcbOwnerStep, AioductError> {
    let mut cname_target: Option<Name> = None;
    let mut cname_records = Vec::new();
    let mut svcb_records = Vec::new();
    let mut has_malformed_svcb = false;
    let mut has_other_non_dnssec = false;

    for record in records {
        if record.class != DnsClass::In || record.name != *owner {
            continue;
        }
        match &record.rdata {
            Rdata::Cname(target) => {
                if let Some(existing) = &cname_target
                    && existing != target
                {
                    return Err(conflicting_cname_error());
                }
                cname_target = Some(target.clone());
                cname_records.push(record.clone());
            }
            Rdata::MalformedSvcb { rtype, .. } if *rtype == qtype => {
                has_malformed_svcb = true;
            }
            rdata if extract_svcb_rdata(qtype, rdata).is_some() => {
                svcb_records.push(record.clone());
            }
            _ if is_dnssec_record_type(record.rtype()) => {}
            _ => {
                has_other_non_dnssec = true;
            }
        }
    }

    if has_malformed_svcb {
        if cname_target.is_some() {
            return Err(conflicting_cname_error());
        }
        return Ok(SvcbOwnerStep::MalformedSvcb);
    }

    if !svcb_records.is_empty() {
        if cname_target.is_some() {
            return Err(conflicting_cname_error());
        }
        return Ok(SvcbOwnerStep::Svcb {
            records: svcb_records,
        });
    }

    match resolve_alias_redirection(
        records,
        owner,
        cname_target,
        cname_records,
        has_other_non_dnssec,
        dname_mode,
    )? {
        AliasRedirection::Cname { target, records } => Ok(SvcbOwnerStep::Cname { target, records }),
        AliasRedirection::Dname { target, ttl_secs } => {
            Ok(SvcbOwnerStep::Dname { target, ttl_secs })
        }
        AliasRedirection::None => Ok(SvcbOwnerStep::None),
    }
}

fn extract_additional_addr_step(
    additionals: &[Record],
    owner: &Name,
) -> Result<AdditionalAddrStep, AioductError> {
    let mut cname_target: Option<Name> = None;
    let mut cname_records = Vec::new();
    let mut aaaa = Vec::new();
    let mut a = Vec::new();
    let mut has_other_non_dnssec = false;

    for record in additionals {
        if record.class != DnsClass::In || record.name != *owner {
            continue;
        }
        match &record.rdata {
            Rdata::Cname(target) => {
                if let Some(existing) = &cname_target
                    && existing != target
                {
                    return Err(conflicting_cname_error());
                }
                cname_target = Some(target.clone());
                cname_records.push(record.clone());
            }
            Rdata::Aaaa(_) => aaaa.push(record.clone()),
            Rdata::A(_) => a.push(record.clone()),
            _ if is_dnssec_record_type(record.rtype()) => {}
            _ => {
                has_other_non_dnssec = true;
            }
        }
    }

    if let Some(target) = cname_target {
        if !aaaa.is_empty() || !a.is_empty() || has_other_non_dnssec {
            return Err(conflicting_cname_error());
        }
        return Ok(AdditionalAddrStep::Cname {
            next: target,
            records: cname_records,
        });
    }

    if !aaaa.is_empty() || !a.is_empty() {
        return Ok(AdditionalAddrStep::Addresses { aaaa, a });
    }

    Ok(AdditionalAddrStep::None)
}

fn svcb_to_service_endpoint(record: &SvcbRecord, owner: &Name) -> Option<(Name, ServiceEndpoint)> {
    let effective_name = record.effective_target(owner)?.to_lowercase();
    // RFC 7686 §2: never surface `.onion.` targets from SVCB/HTTPS records.
    if is_onion(&effective_name) {
        return None;
    }
    let mut endpoint = ServiceEndpoint::new(record.priority, effective_name.to_fqdn());
    for param in record.service_params() {
        match param {
            SvcParam::Mandatory(keys) => {
                endpoint.mandatory = keys.iter().map(|k| k.to_u16()).collect();
            }
            SvcParam::Alpn(ids) => {
                endpoint.alpn = ids.clone();
            }
            SvcParam::NoDefaultAlpn => {
                endpoint.no_default_alpn = true;
            }
            SvcParam::Port(port) => {
                endpoint.port = Some(*port);
            }
            SvcParam::Ipv4Hint(addrs) => {
                endpoint.ipv4_hints = addrs.clone();
            }
            SvcParam::Ech(bytes) => {
                endpoint.ech = Some(bytes.clone());
            }
            SvcParam::Ipv6Hint(addrs) => {
                endpoint.ipv6_hints = addrs.clone();
            }
            SvcParam::DohPath(template) => {
                endpoint.dohpath = Some(template.clone());
            }
            SvcParam::Unknown { key, value } => {
                endpoint.unknown_params.push((key.to_u16(), value.clone()));
            }
        }
    }
    Some((effective_name, endpoint))
}

/// Lazily seed a single per-task [`SplitMix64`] PRNG from one 64-bit OS RNG
/// draw (`8` bytes) so all AliasMode choices and equal-priority tie-shuffles
/// across the entire task consume at most `8` bytes of [`DnsRng`] entropy.
fn ensure_local_prng<'a>(
    slot: &'a mut Option<SplitMix64>,
    rng: &mut (impl DnsRng + ?Sized),
) -> Result<&'a mut SplitMix64, DnsError> {
    match slot {
        Some(prng) => Ok(prng),
        None => Ok(slot.insert(SplitMix64::new(rng.next_u64()?))),
    }
}

fn pick_alias_record_with_prng<'a>(
    slot: &mut Option<SplitMix64>,
    rng: &mut (impl DnsRng + ?Sized),
    first: &'a SvcbRecord,
    rest: &[&'a SvcbRecord],
) -> Result<&'a SvcbRecord, DnsError> {
    if rest.is_empty() {
        return Ok(first);
    }
    let prng = ensure_local_prng(slot, rng)?;
    let idx = (prng.next_u64() % ((rest.len() as u64) + 1)) as usize;
    Ok(idx
        .checked_sub(1)
        .and_then(|rest_idx| rest.get(rest_idx).copied())
        .unwrap_or(first))
}

fn shuffle_equal_priority_with_prng(
    slot: &mut Option<SplitMix64>,
    endpoints: &mut [(Name, ServiceEndpoint)],
    rng: &mut (impl DnsRng + ?Sized),
) -> Result<(), DnsError> {
    let has_tie = endpoints
        .windows(2)
        .any(|win| matches!(win, [a, b] if a.1.priority == b.1.priority));
    if !has_tie {
        return Ok(());
    }
    let prng = ensure_local_prng(slot, rng)?;
    let mut start = 0usize;
    while let Some(first) = endpoints.get(start) {
        let priority = first.1.priority;
        let mut end = start + 1;
        while endpoints
            .get(end)
            .is_some_and(|item| item.1.priority == priority)
        {
            end += 1;
        }
        if let Some(group) = endpoints.get_mut(start..end) {
            for idx in (1..group.len()).rev() {
                let swap_with = (prng.next_u64() % ((idx as u64) + 1)) as usize;
                group.swap(idx, swap_with);
            }
        }
        start = end;
    }
    Ok(())
}

fn is_additional_rrset_cacheable(
    cache: &DnsCache,
    key: &CacheKey,
    records: &[Record],
    now: MonoTime,
) -> bool {
    let cfg = cache.config();
    if cfg.max_entries == 0 || records.is_empty() {
        return false;
    }
    let min_ttl_secs = records.iter().map(Record::ttl).min().unwrap_or(0);
    let effective = cfg.effective_positive_ttl(key.scope(), min_ttl_secs);
    if effective.is_zero() || now.checked_add(effective).is_none() {
        return false;
    }
    !cache.additional_conflicts_with_answer_rank(key, now)
}

fn cache_additional_and_valid_until(
    cache: &mut DnsCache,
    add_ctx: &mut AdditionalPacketContext<'_>,
    owner: &Name,
    rtype: RecordType,
    records: Vec<Record>,
    now: MonoTime,
) -> MonoTime {
    let min_ttl_secs = records.iter().map(Record::ttl).min().unwrap_or(0);
    let outcome = if add_ctx.insert_budget > 0 {
        add_ctx.insert_budget -= 1;
        let key = CacheKey::new(owner.clone(), rtype, add_ctx.scope.clone());
        let outcome = cache.insert_additional_positive(
            key,
            PositiveEntryInput {
                records,
                chain_min_ttl: None,
                meta: add_ctx.meta,
            },
            &add_ctx.referred_by,
            now,
        );
        if outcome == CacheInsertOutcome::NotCachedCapacityFull {
            // Once the cache is full of retained Answer-rank entries at `now`,
            // no further new Additional inserts can succeed in this packet.
            add_ctx.insert_budget = 0;
        }
        outcome
    } else {
        CacheInsertOutcome::Disabled
    };
    match outcome {
        CacheInsertOutcome::Cached { valid_until } => valid_until,
        CacheInsertOutcome::NotCachedZeroTtl => now,
        CacheInsertOutcome::Disabled
        | CacheInsertOutcome::NotCachedClockOverflow
        | CacheInsertOutcome::RejectedEmptyRrset
        | CacheInsertOutcome::RejectedLowerRank
        | CacheInsertOutcome::NotCachedCapacityFull
        | CacheInsertOutcome::NotCachedInvalidSoa => {
            let effective = cache
                .config()
                .effective_positive_ttl(add_ctx.scope, min_ttl_secs);
            now.saturating_add(effective)
        }
    }
}

fn lookup_cached_target_family_addrs(
    target: &Name,
    origin: &Name,
    dns_config: &DnsConfig,
    cache: &mut DnsCache,
    now: MonoTime,
) -> CachedTargetFamilyAddrs {
    let mut owner = target.to_lowercase();
    let mut visited: Vec<Name> = Vec::new();
    let mut out = CachedTargetFamilyAddrs::default();
    let mut followed_additional_cname = false;

    for _ in 0..=MAX_CNAME_HOPS {
        if owner.is_root() || is_onion(&owner) || is_localhost(&owner) {
            if !followed_additional_cname && out.followed_answer_cname.is_some() {
                out.answer_neg_v6 = true;
                out.answer_neg_v4 = true;
            }
            return out;
        }
        let scope = route_scope_for(dns_config, &owner);

        // RFC 2308 §2.1: any fresh trusted Answer-rank NXDOMAIN at `(owner, scope)`
        // proves `owner` does not exist for any address family.
        if cache.has_fresh_answer_rank_nxdomain_for_owner(&owner, &scope, now) {
            out.v6.clear();
            out.v4.clear();
            out.v6_is_answer = false;
            out.v4_is_answer = false;
            if !followed_additional_cname {
                out.answer_neg_v6 = true;
                out.answer_neg_v4 = true;
            }
            return out;
        }

        // If an Answer-rank CNAME exists at `owner`, follow it first (RFC 1034 §3.6.2).
        let cname_key = CacheKey::new(owner.clone(), RecordType::Cname, scope.clone());
        if let Some(CacheEntry::Positive(pos)) = cache.lookup(&cname_key, now).cloned()
            && let Ok(Some(next)) = extract_cached_cname_target(&pos.records, &owner)
        {
            let next_lower = next.to_lowercase();
            if next_lower.is_root()
                || visited.len() >= MAX_CNAME_HOPS
                || next_lower == owner
                || visited.contains(&next_lower)
            {
                if !followed_additional_cname {
                    out.answer_neg_v6 = true;
                    out.answer_neg_v4 = true;
                }
                return out;
            }
            if !followed_additional_cname {
                out.followed_answer_cname = Some(next_lower.clone());
            }
            visited.push(mem::replace(&mut owner, next_lower));
            continue;
        }

        let allow_additional = !dns_config.dnssec_validates_scope(&scope);
        let mut saw_trusted_neg = false;
        if dns_config.options.no_aaaa {
            out.answer_neg_v6 = true;
        } else {
            let aaaa_key = CacheKey::new(owner.clone(), RecordType::Aaaa, scope.clone());
            let entry = if allow_additional {
                cache.lookup_for_origin(&aaaa_key, origin, now)
            } else {
                cache.lookup(&aaaa_key, now)
            };
            match entry {
                Some(CacheEntry::Positive(pos)) => {
                    out.v6_is_answer =
                        !followed_additional_cname && matches!(pos.rank, CacheRank::Answer);
                    for rec in &pos.records {
                        if rec.class == DnsClass::In
                            && let Rdata::Aaaa(v6) = rec.rdata
                            && !out.v6.contains(&v6)
                        {
                            out.v6.push(v6);
                        }
                    }
                }
                Some(CacheEntry::Negative(neg)) if neg.trust_negative_responses => {
                    saw_trusted_neg = true;
                    if !followed_additional_cname {
                        out.answer_neg_v6 = true;
                    }
                }
                Some(CacheEntry::Negative(_)) | None => {}
            }
        }

        let a_key = CacheKey::new(owner.clone(), RecordType::A, scope.clone());
        let entry = if allow_additional {
            cache.lookup_for_origin(&a_key, origin, now)
        } else {
            cache.lookup(&a_key, now)
        };
        match entry {
            Some(CacheEntry::Positive(pos)) => {
                out.v4_is_answer =
                    !followed_additional_cname && matches!(pos.rank, CacheRank::Answer);
                for rec in &pos.records {
                    if rec.class == DnsClass::In
                        && let Rdata::A(v4) = rec.rdata
                        && !out.v4.contains(&v4)
                    {
                        out.v4.push(v4);
                    }
                }
            }
            Some(CacheEntry::Negative(neg)) if neg.trust_negative_responses => {
                saw_trusted_neg = true;
                if !followed_additional_cname {
                    out.answer_neg_v4 = true;
                }
            }
            Some(CacheEntry::Negative(_)) | None => {}
        }

        if !out.v6.is_empty() || !out.v4.is_empty() || saw_trusted_neg || !allow_additional {
            return out;
        }

        // Otherwise follow a same-origin Additional-rank CNAME if present.
        let Some(CacheEntry::Positive(pos)) =
            cache.lookup_for_origin(&cname_key, origin, now).cloned()
        else {
            return out;
        };
        let Ok(Some(next)) = extract_cached_cname_target(&pos.records, &owner) else {
            return out;
        };
        let next_lower = next.to_lowercase();
        if next_lower.is_root()
            || visited.len() >= MAX_CNAME_HOPS
            || next_lower == owner
            || visited.contains(&next_lower)
            || route_scope_for(dns_config, &next_lower) != scope
        {
            return out;
        }
        followed_additional_cname = true;
        visited.push(mem::replace(&mut owner, next_lower));
    }

    out
}

fn push_unique_ip(out: &mut Vec<IpAddr>, ip: IpAddr) {
    if !out.contains(&ip) {
        out.push(ip);
    }
}
