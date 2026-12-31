//! Per-family (`A` / `AAAA`) Sans-IO resolution sub-machine: cache lookup,
//! split-DNS route selection, CNAME chain chasing (RFC 1034 §3.6.2,
//! `MAX_CNAME_HOPS = 8`), RFC 2308 verified negative evidence, and RFC 8767
//! serve-stale fallback.

#![forbid(unsafe_code)]

use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::Duration;

use super::plan::{is_localhost, is_onion, onion_forbidden_error, push_unique_addr};
use super::validated_exchange::{
    ValidatedExchange, ValidatedExchangeAction, ValidatedExchangeResponse, ValidatedSecurity,
};
use super::{ExchangeId, LookupMachineConfig, MAX_CNAME_HOPS};
use crate::AioductError;
use crate::core::time::{MonoTime, UnixTime};
use crate::dns::cache::{
    CacheEntry, CacheEntryMeta, CacheInsertOutcome, CacheKey, CacheScope, DnsCache,
    NegativeEntryInput, NegativeKind, PositiveEntryInput, select_negative_soa,
};
use crate::dns::config::{DnsConfig, DnsRouteTarget, NameServer};
use crate::dns::machine::exchange::{
    DnsRng, ExchangeEvent, ExchangeResponse, LookupTime, QueryTransport,
};
use crate::dns::mdns::{
    DEFAULT_MDNS_ATTEMPT_TIMEOUT, MAX_MDNS_CACHE_TTL_SECS, is_ipv6_link_local,
    mdns_nsec_contradicts_answer, mdns_nsec_negative_proof_ttl, socket_addr_scope_id,
};
use crate::dns::servers::ServerTracker;
use crate::dns::wire::{
    DnsClass, Name, Rcode, Rdata, Record, RecordType, effective_ttl, find_closest_dname,
    negative_ttl,
};
use crate::dns::{DnsError, DnsWireKind};

/// Settled outcome for a single address family (`A` or `AAAA`).
#[derive(Debug)]
pub(super) enum FamilySettlement {
    /// Non-empty, deduplicated address set for this family.
    Addresses {
        addrs: Vec<SocketAddr>,
        valid_until: Option<MonoTime>,
    },
    /// Verified RFC 2308 §2.2 NODATA (trusted responder + enclosing `IN` SOA).
    NoData { valid_until: Option<MonoTime> },
    /// Verified RFC 2308 §2.1 NXDOMAIN (trusted responder + enclosing `IN` SOA).
    NxDomain { valid_until: Option<MonoTime> },
    /// Negative response that cannot serve as verified endpoint withdrawal
    /// (untrusted responder or missing/non-enclosing SOA).
    UnverifiedNegative(AioductError),
    /// Protocol, CNAME, special-use, or upstream exchange failure.
    Failed(AioductError),
}

/// Action yielded when stepping a [`FamilyTask`].
#[derive(Debug)]
pub(super) enum FamilyProgress {
    /// Emit an outbound wire query to the driver.
    SendQuery {
        id: ExchangeId,
        server: NameServer,
        transport: QueryTransport,
        packet: Vec<u8>,
        deadline: MonoTime,
    },
    /// This family reached its terminal outcome for the current candidate.
    Settled(FamilySettlement),
    /// Unrecoverable resolver-level failure (such as OS CSPRNG failure) that
    /// must abort the entire lookup immediately with zero further wire traffic.
    Fatal(AioductError),
}

/// Shared execution context borrowed while stepping a [`FamilyTask`].
pub(super) struct StepContext<'a, R: DnsRng + ?Sized> {
    pub(super) dns_config: &'a DnsConfig,
    pub(super) machine_config: &'a LookupMachineConfig,
    pub(super) deadline: Option<MonoTime>,
    pub(super) wall_now: UnixTime,
    pub(super) allow_stale_fallback: bool,
    pub(super) cache: &'a mut DnsCache,
    pub(super) tracker: &'a mut ServerTracker,
    pub(super) rng: &'a mut R,
    pub(super) next_exchange_id: &'a mut u64,
}

impl<R: DnsRng + ?Sized> StepContext<'_, R> {
    pub(super) fn alloc_exchange_id(&mut self) -> ExchangeId {
        let id = ExchangeId(*self.next_exchange_id);
        *self.next_exchange_id = self.next_exchange_id.saturating_add(1);
        id
    }

    /// Return `true` when RFC 8767 serve-stale fallback is allowed for `err`
    /// at execution timestamp `execution_now` (never when the overall deadline
    /// expired, on a DNSSEC validation rejection, or while DNSSEC validation is
    /// active).
    pub(super) fn can_serve_stale(&self, err: &DnsError, execution_now: MonoTime) -> bool {
        let overall_expired = self
            .deadline
            .is_some_and(|deadline| execution_now >= deadline);
        self.allow_stale_fallback
            && !overall_expired
            && err.dnssec_validation_kind().is_none()
            && !self.dns_config.dnssec_validating()
            && !self.cache.config().stale_grace.is_zero()
    }
}

/// Pure Sans-IO state machine for one `(initial_name, A|AAAA)` resolution.
#[derive(Debug)]
pub(super) struct FamilyTask {
    qtype: RecordType,
    port: u16,
    initial_name: Name,
    current_owner: Name,
    visited_aliases: Vec<Name>,
    chain_valid_until: Option<MonoTime>,
    active: Option<ValidatedExchange>,
    settled: bool,
}

/// Controls whether RFC 6672 `DNAME`-only synthesis is permitted while
/// inspecting an RR slice (enabled for unicast Answer sections; disabled for
/// mDNS, cached RRsets, and Additional-section glue).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DnameMode {
    Allow,
    Disallow,
}

impl DnameMode {
    pub(super) fn for_scope(scope: &CacheScope) -> Self {
        if *scope == CacheScope::Mdns {
            Self::Disallow
        } else {
            Self::Allow
        }
    }
}

/// Bundled cache-commit parameters shared across positive/negative insertions.
pub(super) struct CacheCommitCtx<'a> {
    pub(super) scope: &'a CacheScope,
    pub(super) ttl_cap_secs: Option<u32>,
    pub(super) meta: CacheEntryMeta,
    pub(super) now: MonoTime,
}

enum OwnerStep {
    Cname { target: Name, records: Vec<Record> },
    Dname { target: Name, ttl_secs: u32 },
    Addresses { records: Vec<Record> },
    None,
}

enum ResponseStep {
    Continue,
    Settled(FamilySettlement),
}

pub(super) enum StagedAliasHop {
    Cname {
        owner: Name,
        next_owner: Name,
        records: Vec<Record>,
    },
    Dname {
        owner: Name,
        next_owner: Name,
        ttl_secs: u32,
    },
}

impl StagedAliasHop {
    pub(super) fn owner(&self) -> &Name {
        match self {
            Self::Cname { owner, .. } | Self::Dname { owner, .. } => owner,
        }
    }
}

impl FamilyTask {
    pub(super) fn new(initial_name: Name, qtype: RecordType, port: u16) -> Self {
        Self {
            qtype,
            port,
            current_owner: initial_name.clone(),
            initial_name,
            visited_aliases: Vec::new(),
            chain_valid_until: None,
            active: None,
            settled: false,
        }
    }

    pub(super) const fn qtype(&self) -> RecordType {
        self.qtype
    }

    pub(super) const fn is_settled(&self) -> bool {
        self.settled
    }

    /// Return `true` when this family has received a wire response and is
    /// actively performing local DNSSEC validation (`DS`/`DNSKEY` sub-queries).
    pub(super) fn is_validating_dnssec(&self) -> bool {
        self.active
            .as_ref()
            .is_some_and(ValidatedExchange::is_validating_dnssec)
    }

    pub(super) fn active_id(&self) -> Option<ExchangeId> {
        self.active.as_ref().and_then(ValidatedExchange::active_id)
    }

    pub(super) fn active_deadline(&self) -> Option<MonoTime> {
        self.active
            .as_ref()
            .and_then(ValidatedExchange::active_deadline)
    }

    /// Cancels and detaches any active in-flight exchange, returning its
    /// [`ExchangeId`] so the outer machine can emit `CancelExchange`.
    pub(super) fn cancel_active(&mut self) -> Option<ExchangeId> {
        self.settled = true;
        self.active
            .take()
            .and_then(|mut active| active.cancel_active())
    }

    /// Advances this family synchronously through cache lookups, cached CNAME
    /// hops, and special-use domain rules until it either emits an upstream
    /// `SendQuery` or settles.
    pub(super) fn start_or_continue<R: DnsRng + ?Sized>(
        &mut self,
        ctx: &mut StepContext<'_, R>,
        now: LookupTime,
    ) -> FamilyProgress {
        loop {
            if is_onion(&self.current_owner) {
                self.settled = true;
                return FamilyProgress::Settled(FamilySettlement::Failed(onion_forbidden_error()));
            }

            if is_localhost(&self.current_owner) {
                let ip = match self.qtype {
                    RecordType::A => IpAddr::V4(Ipv4Addr::LOCALHOST),
                    _ => IpAddr::V6(Ipv6Addr::LOCALHOST),
                };
                self.settled = true;
                return FamilyProgress::Settled(FamilySettlement::Addresses {
                    addrs: vec![SocketAddr::new(ip, self.port)],
                    valid_until: self.chain_valid_until,
                });
            }

            let (scope, servers, route_timeout) =
                resolve_route(ctx.dns_config, ctx.machine_config, &self.current_owner);

            // 1. Check fresh cache for `(current_owner, qtype, scope)`.
            let target_key = CacheKey::new(self.current_owner.clone(), self.qtype, scope.clone());
            if let Some(entry) = ctx.cache.lookup(&target_key, now.store).cloned() {
                match entry {
                    CacheEntry::Positive(pos) => {
                        let addrs = extract_socket_addrs(
                            &pos.records,
                            self.qtype,
                            self.port,
                            pos.responder_scope_id,
                            &scope,
                        );
                        if !addrs.is_empty() {
                            self.clamp_valid_until(pos.valid_until);
                            self.settled = true;
                            return FamilyProgress::Settled(FamilySettlement::Addresses {
                                addrs,
                                valid_until: self.chain_valid_until,
                            });
                        }
                    }
                    CacheEntry::Negative(neg) => {
                        self.settled = true;
                        if neg.trust_negative_responses {
                            self.clamp_valid_until(neg.valid_until);
                            return FamilyProgress::Settled(match neg.kind {
                                NegativeKind::NxDomain => FamilySettlement::NxDomain {
                                    valid_until: self.chain_valid_until,
                                },
                                NegativeKind::NoData => FamilySettlement::NoData {
                                    valid_until: self.chain_valid_until,
                                },
                            });
                        }
                        return FamilyProgress::Settled(FamilySettlement::UnverifiedNegative(
                            untrusted_negative_error(),
                        ));
                    }
                }
            }

            // 2. Check fresh cache for `(current_owner, CNAME, scope)`.
            let cname_key =
                CacheKey::new(self.current_owner.clone(), RecordType::Cname, scope.clone());
            if let Some(CacheEntry::Positive(pos)) =
                ctx.cache.lookup(&cname_key, now.store).cloned()
            {
                match extract_cached_cname_target(&pos.records, &self.current_owner) {
                    Ok(Some(target)) => {
                        if let Err(err) = self.advance_cname(target, pos.valid_until) {
                            self.settled = true;
                            return FamilyProgress::Settled(FamilySettlement::Failed(err));
                        }
                        continue;
                    }
                    Ok(None) => {}
                    Err(err) => {
                        self.settled = true;
                        return FamilyProgress::Settled(FamilySettlement::Failed(err));
                    }
                }
            }

            // 3. Cache miss: start a `ValidatedExchange` for `(current_owner, qtype, IN)`.
            //= references/rfc/rfc1035.txt#section-7.1
            //# Where possible, the QTYPE and QCLASS should correspond to a single type
            //# and a single class, because this makes the use of cached data much
            //# simpler.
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
                    return FamilyProgress::SendQuery {
                        id,
                        server,
                        transport,
                        packet,
                        deadline,
                    };
                }
                ValidatedExchangeAction::Complete(Ok(response)) => {
                    match self.process_exchange_response(response, scope, ctx, now.store) {
                        ResponseStep::Continue => continue,
                        ResponseStep::Settled(settlement) => {
                            self.settled = true;
                            return FamilyProgress::Settled(settlement);
                        }
                    }
                }
                ValidatedExchangeAction::Complete(Err(err)) => {
                    self.settled = true;
                    return self.handle_exchange_error(err, ctx, now);
                }
            }
        }
    }

    /// Feeds an [`ExchangeEvent`] targeted at `self.active_id()`.
    ///
    /// Returns `None` when the event is ignored (for example a spoofed or
    /// malformed UDP datagram) so the active exchange remains in flight with
    /// the same [`ExchangeId`].
    pub(super) fn handle_exchange_event<R: DnsRng + ?Sized>(
        &mut self,
        event: ExchangeEvent<'_>,
        now: LookupTime,
        ctx: &mut StepContext<'_, R>,
    ) -> Option<FamilyProgress> {
        let active = self.active.as_mut()?;
        let action = active.handle_event(event, now, ctx)?;

        match action {
            ValidatedExchangeAction::SendQuery {
                id,
                server,
                transport,
                packet,
                deadline,
            } => Some(FamilyProgress::SendQuery {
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
                            ResponseStep::Continue => Some(self.start_or_continue(ctx, now)),
                            ResponseStep::Settled(settlement) => {
                                self.settled = true;
                                Some(FamilyProgress::Settled(settlement))
                            }
                        }
                    }
                    Err(err) => {
                        self.settled = true;
                        Some(self.handle_exchange_error(err, ctx, now))
                    }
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
    ) -> ResponseStep {
        let ValidatedExchangeResponse { response, security } = validated;
        let ttl_cap_secs = security.ttl_cap_secs();
        let meta = build_cache_entry_meta(&response, security, &response_scope, ctx.dns_config);
        let rcode = response.message.rcode();
        let mut probe_owner = self.current_owner.clone();
        let mut staged_hops: Vec<StagedAliasHop> = Vec::new();
        let mut terminal_addresses: Option<(Vec<SocketAddr>, Vec<Record>)> = None;
        let mut crossed_boundary = false;

        // Validate every in-packet CNAME / DNAME hop and terminal record before
        // mutating `ctx.cache` or `self` so malformed packets never pollute the cache.
        let dname_mode = DnameMode::for_scope(&response_scope);
        loop {
            let step = match extract_owner_step(
                &response.message.answers,
                &probe_owner,
                self.qtype,
                dname_mode,
            ) {
                Ok(step) => step,
                Err(err) => return ResponseStep::Settled(FamilySettlement::Failed(err)),
            };

            match step {
                OwnerStep::Cname { target, records } => {
                    if response_scope == CacheScope::Mdns
                        && mdns_nsec_contradicts_answer(
                            &response.message,
                            &probe_owner,
                            RecordType::Cname,
                        )
                    {
                        return ResponseStep::Settled(FamilySettlement::Failed(
                            inconsistent_response_error(),
                        ));
                    }
                    let next_owner =
                        match self.validate_staged_alias(&probe_owner, &staged_hops, &target) {
                            Ok(next) => next,
                            Err(err) => {
                                return ResponseStep::Settled(FamilySettlement::Failed(err));
                            }
                        };
                    let owner = mem::replace(&mut probe_owner, next_owner.clone());
                    staged_hops.push(StagedAliasHop::Cname {
                        owner,
                        next_owner,
                        records,
                    });

                    // If the CNAME target enters `.onion.`, `.localhost.`, or a
                    // different split-DNS route, stop trusting subsequent RRs or
                    // negative proofs from the previous route's server.
                    if crosses_resolution_boundary(ctx.dns_config, &response_scope, &probe_owner) {
                        crossed_boundary = true;
                        break;
                    }
                }
                OwnerStep::Dname { target, ttl_secs } => {
                    let next_owner =
                        match self.validate_staged_alias(&probe_owner, &staged_hops, &target) {
                            Ok(next) => next,
                            Err(err) => {
                                return ResponseStep::Settled(FamilySettlement::Failed(err));
                            }
                        };
                    let owner = mem::replace(&mut probe_owner, next_owner.clone());
                    staged_hops.push(StagedAliasHop::Dname {
                        owner,
                        next_owner,
                        ttl_secs,
                    });

                    if crosses_resolution_boundary(ctx.dns_config, &response_scope, &probe_owner) {
                        crossed_boundary = true;
                        break;
                    }
                }
                OwnerStep::Addresses { records } => {
                    if rcode != Rcode::NoError
                        || (response_scope == CacheScope::Mdns
                            && mdns_nsec_contradicts_answer(
                                &response.message,
                                &probe_owner,
                                self.qtype,
                            ))
                    {
                        return ResponseStep::Settled(FamilySettlement::Failed(
                            inconsistent_response_error(),
                        ));
                    }
                    let addrs = extract_socket_addrs(
                        &records,
                        self.qtype,
                        self.port,
                        response.responder_scope_id,
                        &response_scope,
                    );
                    if addrs.is_empty() {
                        return ResponseStep::Settled(FamilySettlement::Failed(
                            inconsistent_response_error(),
                        ));
                    }
                    terminal_addresses = Some((addrs, records));
                    break;
                }
                OwnerStep::None => break,
            }
        }

        if terminal_addresses.is_none()
            && !crossed_boundary
            && !matches!(rcode, Rcode::NoError | Rcode::NxDomain)
        {
            return ResponseStep::Settled(FamilySettlement::Failed(AioductError::Dns(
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

        // All in-packet hops passed validation: commit them to `ctx.cache` and `self`.
        let advanced_in_packet = !staged_hops.is_empty();
        for hop in staged_hops {
            let (next_owner, link_valid_until) = commit_staged_alias_hop(hop, ctx.cache, &commit);
            self.commit_alias_advance(next_owner, link_valid_until);
        }

        if let Some((addrs, records)) = terminal_addresses {
            let target_valid_until = cache_positive_and_valid_until_with_scope(
                ctx.cache,
                CacheKey::new(
                    self.current_owner.clone(),
                    self.qtype,
                    response_scope.clone(),
                ),
                records,
                &commit,
                response.responder_scope_id,
            );
            ctx.cache.invalidate(&CacheKey::new(
                self.current_owner.clone(),
                RecordType::Cname,
                response_scope,
            ));
            self.clamp_valid_until(target_valid_until);
            return ResponseStep::Settled(FamilySettlement::Addresses {
                addrs,
                valid_until: self.chain_valid_until,
            });
        }

        if crossed_boundary {
            return ResponseStep::Continue;
        }

        let soa = select_negative_soa(&response.message.authorities, &self.current_owner);
        match rcode {
            Rcode::NoError => {
                if response_scope == CacheScope::Mdns
                    && let Some(nsec_ttl) = mdns_nsec_negative_proof_ttl(
                        &response.message,
                        &self.current_owner,
                        self.qtype,
                    )
                {
                    // RFC 6762 §6.1 / §12: synthesized mDNS NSEC proves NODATA
                    // for `current_owner` without an SOA record and carries its
                    // own negative-cache TTL (clamped to <= 10s per §6.7).
                    return ResponseStep::Settled(self.finalize_mdns_nsec_nodata(
                        nsec_ttl,
                        meta.responder,
                        ctx.cache,
                        now,
                    ));
                }
                if advanced_in_packet
                    && (security.is_cname_referral()
                        || (!security.is_secure()
                            && (soa.is_none() || !meta.trust_negative_responses)))
                {
                    // Split CNAME/DNAME referral (including cryptographically
                    // authenticated referrals without a target RRset or denial
                    // proof) or untrusted negative: chase the target explicitly.
                    return ResponseStep::Continue;
                }
                //= references/rfc/rfc2308.txt#section-2.2
                //# NODATA is indicated by an answer with the RCODE set to NOERROR and no
                //# relevant answers in the answer section.  The authority section will
                //# contain an SOA record, or there will be no NS records there.
                ResponseStep::Settled(self.finalize_negative(
                    NegativeKind::NoData,
                    soa,
                    security,
                    &commit,
                    ctx.cache,
                ))
            }
            Rcode::NxDomain => {
                // RFC 2308 §2.1 + RFC 2181 §5.4.1: an authoritative trusted
                // NXDOMAIN proves `current_owner` does not exist; evict any
                // lower-rank Additional entries for `(current_owner, scope)`.
                if meta.trust_negative_responses {
                    ctx.cache
                        .invalidate_additional_for_owner(&self.current_owner, &response_scope);
                }
                //= references/rfc/rfc2308.txt#section-2.1
                //# Where no CNAME records appear, the NXDOMAIN response refers to the
                //# name in the label of the RR in the question section.
                ResponseStep::Settled(self.finalize_negative(
                    NegativeKind::NxDomain,
                    soa,
                    security,
                    &commit,
                    ctx.cache,
                ))
            }
            other => ResponseStep::Settled(FamilySettlement::Failed(AioductError::Dns(
                DnsError::ServerRcode {
                    rcode: other.raw_u16(),
                },
            ))),
        }
    }

    fn advance_cname(
        &mut self,
        target: Name,
        link_valid_until: MonoTime,
    ) -> Result<(), AioductError> {
        let next_owner = self.validate_staged_alias(&self.current_owner, &[], &target)?;
        self.commit_alias_advance(next_owner, link_valid_until);
        Ok(())
    }

    fn validate_staged_alias(
        &self,
        probe_owner: &Name,
        staged_hops: &[StagedAliasHop],
        target: &Name,
    ) -> Result<Name, AioductError> {
        //= references/rfc/rfc1035.txt#section-7.1
        //# While
        //# local limits on the number of times a resolver will retransmit
        //# a particular query to a particular name server address are
        //# essential, the resolver should have a global per-request
        //# counter to limit work on a single request.
        if self.visited_aliases.len() + staged_hops.len() >= MAX_CNAME_HOPS {
            return Err(cname_depth_error());
        }

        //= references/rfc/rfc1034.txt#section-3.6.2
        //# Of course, by the robustness
        //# principle, domain software should not fail when presented with CNAME
        //# chains or loops; CNAME chains should be followed and CNAME loops
        //# signalled as an error.
        let next_owner = target.to_lowercase();
        if next_owner.is_root() {
            return Err(inconsistent_response_error());
        }
        if next_owner == *probe_owner
            || self.visited_aliases.contains(&next_owner)
            || staged_hops.iter().any(|hop| *hop.owner() == next_owner)
        {
            return Err(cname_loop_error());
        }

        Ok(next_owner)
    }

    fn commit_alias_advance(&mut self, next_owner: Name, link_valid_until: MonoTime) {
        self.clamp_valid_until(link_valid_until);
        let previous = mem::replace(&mut self.current_owner, next_owner);
        self.visited_aliases.push(previous);
    }

    fn finalize_negative(
        &mut self,
        kind: NegativeKind,
        soa: Option<&Record>,
        security: ValidatedSecurity,
        commit: &CacheCommitCtx<'_>,
        cache: &mut DnsCache,
    ) -> FamilySettlement {
        // Never cache untrusted negative responses so a transient fallback from
        // an untrusted upstream cannot blackhole subsequent lookups after a
        // trusted server recovers.
        if !commit.meta.trust_negative_responses {
            return FamilySettlement::UnverifiedNegative(untrusted_negative_error());
        }

        let key = CacheKey::new(self.current_owner.clone(), self.qtype, commit.scope.clone());

        //= references/rfc/rfc2308.txt#section-3
        //# Name servers authoritative for a zone MUST include the SOA record of
        //# the zone in the authority section of the response when reporting an
        //# NXDOMAIN or indicating that no data of the requested type exists.
        //# This is required so that the response may be cached.
        let Some(soa_record) = soa else {
            cache.invalidate(&key);
            cache.invalidate(&CacheKey::new(
                self.current_owner.clone(),
                RecordType::Cname,
                commit.scope.clone(),
            ));
            // RFC 4035 §5.4 / RFC 2308 §3: a locally `Secure` terminal
            // NSEC/NSEC3 denial cryptographically proves non-existence even
            // without an SOA, though it must remain uncached (`valid_until: None`).
            if security.is_secure_terminal() {
                return match kind {
                    NegativeKind::NxDomain => FamilySettlement::NxDomain { valid_until: None },
                    NegativeKind::NoData => FamilySettlement::NoData { valid_until: None },
                };
            }
            return FamilySettlement::UnverifiedNegative(missing_soa_error());
        };

        let outcome = cache.insert_negative(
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
        // RFC 1034 §3.6.2: an authoritative negative for `current_owner`
        // supersedes any stale cached CNAME at that owner under the same scope.
        cache.invalidate(&CacheKey::new(
            self.current_owner.clone(),
            RecordType::Cname,
            commit.scope.clone(),
        ));

        let neg_valid_until = match outcome {
            CacheInsertOutcome::Cached { valid_until } => valid_until,
            CacheInsertOutcome::NotCachedZeroTtl => commit.now,
            CacheInsertOutcome::Disabled | CacheInsertOutcome::NotCachedClockOverflow => {
                let Some(ttl_secs) = negative_ttl(soa_record, &self.current_owner) else {
                    return FamilySettlement::UnverifiedNegative(missing_soa_error());
                };
                let effective = cache.config().effective_negative_ttl_capped(
                    commit.scope,
                    ttl_secs,
                    commit.ttl_cap_secs,
                );
                commit.now.saturating_add(effective)
            }
            CacheInsertOutcome::NotCachedInvalidSoa
            | CacheInsertOutcome::RejectedEmptyRrset
            | CacheInsertOutcome::RejectedLowerRank
            | CacheInsertOutcome::NotCachedCapacityFull => {
                return FamilySettlement::UnverifiedNegative(missing_soa_error());
            }
        };

        self.clamp_valid_until(neg_valid_until);
        match kind {
            NegativeKind::NxDomain => FamilySettlement::NxDomain {
                valid_until: self.chain_valid_until,
            },
            NegativeKind::NoData => FamilySettlement::NoData {
                valid_until: self.chain_valid_until,
            },
        }
    }

    fn finalize_mdns_nsec_nodata(
        &mut self,
        nsec_ttl_secs: u32,
        responder: SocketAddr,
        cache: &mut DnsCache,
        now: MonoTime,
    ) -> FamilySettlement {
        let neg_valid_until = cache_mdns_nsec_negative_and_valid_until(
            cache,
            &self.current_owner,
            self.qtype,
            nsec_ttl_secs,
            responder,
            now,
        );
        self.clamp_valid_until(neg_valid_until);
        FamilySettlement::NoData {
            valid_until: self.chain_valid_until,
        }
    }

    fn handle_exchange_error<R: DnsRng + ?Sized>(
        &self,
        err: DnsError,
        ctx: &mut StepContext<'_, R>,
        now: LookupTime,
    ) -> FamilyProgress {
        if err.is_entropy() || err.dnssec_validation_kind().is_some() {
            return FamilyProgress::Fatal(AioductError::Dns(err));
        }

        let overall_expired = ctx
            .deadline
            .is_some_and(|deadline| now.execution >= deadline);
        if ctx.can_serve_stale(&err, now.execution)
            && let Some(addrs) = self.lookup_stale_addresses(ctx, now.store)
        {
            return FamilyProgress::Settled(FamilySettlement::Addresses {
                addrs,
                valid_until: None,
            });
        }

        let mapped = if overall_expired && matches!(err, DnsError::TimedOut) {
            AioductError::Timeout
        } else {
            AioductError::Dns(err)
        };
        FamilyProgress::Settled(FamilySettlement::Failed(mapped))
    }

    /// RFC 8767 serve-stale fallback for ordinary address resolution.
    ///
    /// Walks fresh or stale positive RRsets (`qtype` and `CNAME`) without ever
    /// promoting stale negative entries as verified negative evidence.
    fn lookup_stale_addresses<R: DnsRng + ?Sized>(
        &self,
        ctx: &mut StepContext<'_, R>,
        now: MonoTime,
    ) -> Option<Vec<SocketAddr>> {
        if let Some(addrs) = lookup_stale_from(
            &self.current_owner,
            &self.visited_aliases,
            self.qtype,
            self.port,
            ctx,
            now,
        ) {
            return Some(addrs);
        }
        if self.current_owner != self.initial_name {
            return lookup_stale_from(&self.initial_name, &[], self.qtype, self.port, ctx, now);
        }
        None
    }

    fn clamp_valid_until(&mut self, expiry: MonoTime) {
        self.chain_valid_until = Some(
            self.chain_valid_until
                .map_or(expiry, |prior| prior.min(expiry)),
        );
    }
}

fn lookup_stale_from<R: DnsRng + ?Sized>(
    start: &Name,
    prior_visited: &[Name],
    qtype: RecordType,
    port: u16,
    ctx: &mut StepContext<'_, R>,
    now: MonoTime,
) -> Option<Vec<SocketAddr>> {
    let mut owner = start.clone();
    let mut visited = prior_visited.to_vec();

    loop {
        if owner.is_root() || is_onion(&owner) {
            return None;
        }
        if is_localhost(&owner) {
            let ip = match qtype {
                RecordType::A => IpAddr::V4(Ipv4Addr::LOCALHOST),
                _ => IpAddr::V6(Ipv6Addr::LOCALHOST),
            };
            return Some(vec![SocketAddr::new(ip, port)]);
        }

        let scope = route_scope_for(ctx.dns_config, &owner);
        let addr_key = CacheKey::new(owner.clone(), qtype, scope.clone());
        if let Some(CacheEntry::Positive(pos)) = lookup_fresh_or_stale(ctx.cache, &addr_key, now) {
            let addrs =
                extract_socket_addrs(&pos.records, qtype, port, pos.responder_scope_id, &scope);
            if !addrs.is_empty() {
                return Some(addrs);
            }
        }

        let cname_key = CacheKey::new(owner.clone(), RecordType::Cname, scope);
        let Some(CacheEntry::Positive(pos)) = lookup_fresh_or_stale(ctx.cache, &cname_key, now)
        else {
            return None;
        };
        let Ok(Some(target)) = extract_cached_cname_target(&pos.records, &owner) else {
            return None;
        };
        if visited.len() >= MAX_CNAME_HOPS {
            return None;
        }
        let next = target.to_lowercase();
        if next.is_root() || next == owner || visited.contains(&next) {
            return None;
        }
        visited.push(mem::replace(&mut owner, next));
    }
}

pub(super) fn lookup_fresh_or_stale(
    cache: &mut DnsCache,
    key: &CacheKey,
    now: MonoTime,
) -> Option<CacheEntry> {
    if let Some(entry) = cache.lookup(key, now) {
        return Some(entry.clone());
    }
    cache.lookup_stale(key, now).cloned()
}

pub(super) fn resolve_route(
    config: &DnsConfig,
    machine_config: &LookupMachineConfig,
    owner: &Name,
) -> (CacheScope, Vec<NameServer>, Option<Duration>) {
    match config.route_target(owner) {
        DnsRouteTarget::Domain(route) => (
            CacheScope::from_route(route),
            route.name_servers.clone(),
            route.timeout,
        ),
        DnsRouteTarget::Mdns => {
            //= references/rfc/rfc6762.txt#section-3
            //# Any DNS query for a name ending with ".local." MUST be sent to the
            //# mDNS IPv4 link-local multicast address 224.0.0.251 (or its IPv6
            //# equivalent FF02::FB).
            //
            //= references/rfc/rfc6762.txt#section-4
            //# Any DNS query for a name ending with "254.169.in-addr.arpa." MUST
            //# be sent to the mDNS IPv4 link-local multicast address 224.0.0.251
            //# or the mDNS IPv6 multicast address FF02::FB.
            #[cfg(all(test, feature = "dns", not(target_arch = "wasm32")))]
            let servers = machine_config
                .mdns_servers
                .clone()
                .unwrap_or_else(|| vec![NameServer::mdns()]);
            #[cfg(not(all(test, feature = "dns", not(target_arch = "wasm32"))))]
            let servers = {
                let _ = machine_config;
                vec![NameServer::mdns()]
            };
            let timeout = Some(config.options.timeout.min(DEFAULT_MDNS_ATTEMPT_TIMEOUT));
            (CacheScope::Mdns, servers, timeout)
        }
        DnsRouteTarget::Global => (CacheScope::Global, config.name_servers.clone(), None),
    }
}

pub(super) fn route_scope_for(config: &DnsConfig, owner: &Name) -> CacheScope {
    match config.route_target(owner) {
        DnsRouteTarget::Domain(route) => CacheScope::from_route(route),
        DnsRouteTarget::Mdns => CacheScope::Mdns,
        DnsRouteTarget::Global => CacheScope::Global,
    }
}

/// Return `true` when `name` crosses out of `scope` into `.onion.`,
/// `.localhost.`, or a different split-DNS / mDNS route.
pub(super) fn crosses_resolution_boundary(
    dns_config: &DnsConfig,
    scope: &CacheScope,
    name: &Name,
) -> bool {
    is_onion(name) || is_localhost(name) || route_scope_for(dns_config, name) != *scope
}

/// Build [`CacheEntryMeta`] from a completed exchange response and its local
/// DNSSEC verdict.
pub(super) fn build_cache_entry_meta(
    response: &ExchangeResponse,
    security: ValidatedSecurity,
    scope: &CacheScope,
    dns_config: &DnsConfig,
) -> CacheEntryMeta {
    CacheEntryMeta {
        responder: response.responder_addr,
        trust_negative_responses: response.server.trust_negative_responses || security.is_secure(),
        authenticated_data: security.authenticated_data(
            scope,
            dns_config,
            response.message.header.ad,
        ),
    }
}

/// Commit one validated in-packet `CNAME` or `DNAME` hop to `cache`, returning
/// `(next_owner, link_valid_until)`.
pub(super) fn commit_staged_alias_hop(
    hop: StagedAliasHop,
    cache: &mut DnsCache,
    commit: &CacheCommitCtx<'_>,
) -> (Name, MonoTime) {
    match hop {
        StagedAliasHop::Cname {
            owner,
            next_owner,
            records,
        } => {
            let link_valid_until =
                cache_positive_and_valid_until(cache, &owner, RecordType::Cname, records, commit);
            // RFC 1034 §3.6.2: an owner with a CNAME cannot coexist with
            // stale cached A/AAAA/SVCB/HTTPS RRsets under the same scope.
            cache.invalidate_non_cname_for_owner(&owner, commit.scope);
            (next_owner, link_valid_until)
        }
        StagedAliasHop::Dname {
            owner,
            next_owner,
            ttl_secs,
        } => {
            // RFC 6672 §§2.4, 3.1, 5.3: follow DNAME redirection (or discard a
            // TTL=0 synthesized CNAME) without caching a synthetic CNAME RRset;
            // evict any superseded cached CNAME and non-CNAME entries at
            // `owner` and clamp chain lifetime to DNAME TTL and any DNSSEC
            // RRSIG ceiling.
            cache.invalidate_non_cname_for_owner(&owner, commit.scope);
            cache.invalidate(&CacheKey::new(
                owner,
                RecordType::Cname,
                commit.scope.clone(),
            ));
            let link_valid_until = dname_hop_valid_until(
                cache,
                commit.scope,
                ttl_secs,
                commit.ttl_cap_secs,
                commit.now,
            );
            (next_owner, link_valid_until)
        }
    }
}

pub(super) fn is_dnssec_record_type(rtype: RecordType) -> bool {
    matches!(
        rtype,
        RecordType::Rrsig
            | RecordType::Nsec
            | RecordType::Nsec3
            | RecordType::Ds
            | RecordType::Dnskey
    )
}

/// Alias redirection (`CNAME` or RFC 6672 `DNAME`) resolved for one owner step.
pub(super) enum AliasRedirection {
    Cname { target: Name, records: Vec<Record> },
    Dname { target: Name, ttl_secs: u32 },
    None,
}

/// Resolve an enclosing RFC 6672 `DNAME` redirection and/or `CNAME` RRset at
/// `owner` from `answers` (when no target RRset exists at `owner`).
///
/// When `dname_mode == DnameMode::Allow` and a strictly enclosing `DNAME`
/// matches `owner`:
/// - Conflicting `DNAME` targets or opaque malformed `DNAME` RDATA fail closed;
/// - Name-length overflow (>255 octets) maps to `RCODE=YXDOMAIN` (RFC 6672 §3.2);
/// - Any accompanying `CNAME` at `owner` is validated against the synthesized
///   canonical target (even under `DnssecPolicy::Disabled`), its TTL is clamped
///   to `<= dname.min_ttl`, and a synthesized `CNAME` with `TTL == 0` is
///   discarded uncached while preserving `dname.min_ttl` for chain lifetime
///   (RFC 6672 §3.1).
pub(super) fn resolve_alias_redirection(
    answers: &[Record],
    owner: &Name,
    cname_target: Option<Name>,
    mut cname_records: Vec<Record>,
    has_other_non_dnssec: bool,
    dname_mode: DnameMode,
) -> Result<AliasRedirection, AioductError> {
    if dname_mode == DnameMode::Allow {
        let closest = find_closest_dname(answers, owner, DnsClass::In)
            .map_err(|_| conflicting_cname_error())?;
        if let Some(dname) = closest {
            if dname.targets.len() != 1 {
                return Err(conflicting_cname_error());
            }
            let synthesized = match owner.synthesize_dname_target(&dname.owner, dname.targets[0]) {
                Ok(Some(target)) => target.to_lowercase(),
                Ok(None) => return Ok(AliasRedirection::None),
                Err(DnsError::Wire(DnsWireKind::NameTooLong { .. })) => {
                    return Err(AioductError::Dns(DnsError::ServerRcode {
                        rcode: Rcode::YxDomain.raw_u16(),
                    }));
                }
                Err(err) => return Err(AioductError::Dns(err)),
            };
            if let Some(cname_tgt) = cname_target {
                if has_other_non_dnssec || cname_tgt != synthesized {
                    return Err(conflicting_cname_error());
                }
                let min_cname_ttl = cname_records.iter().map(Record::ttl).min().unwrap_or(0);
                if min_cname_ttl == 0 {
                    // RFC 6672 §3.1: discard TTL=0 synthesized CNAME without
                    // caching it while deriving chain `valid_until` from DNAME TTL.
                    return Ok(AliasRedirection::Dname {
                        target: synthesized,
                        ttl_secs: dname.min_ttl,
                    });
                }
                for record in &mut cname_records {
                    if record.ttl() > dname.min_ttl {
                        record.raw_ttl = dname.min_ttl;
                    }
                }
                return Ok(AliasRedirection::Cname {
                    target: synthesized,
                    records: cname_records,
                });
            }
            return Ok(AliasRedirection::Dname {
                target: synthesized,
                ttl_secs: dname.min_ttl,
            });
        }
    }

    if let Some(target) = cname_target {
        if has_other_non_dnssec {
            return Err(conflicting_cname_error());
        }
        return Ok(AliasRedirection::Cname {
            target,
            records: cname_records,
        });
    }

    Ok(AliasRedirection::None)
}

/// Compute the monotonic expiry bound contributed by an RFC 6672 `DNAME`-only
/// hop without caching a synthetic `CNAME` RRset.
pub(super) fn dname_hop_valid_until(
    cache: &DnsCache,
    scope: &CacheScope,
    ttl_secs: u32,
    ttl_cap_secs: Option<u32>,
    now: MonoTime,
) -> MonoTime {
    let effective = cache
        .config()
        .effective_positive_ttl_capped(scope, ttl_secs, ttl_cap_secs);
    now.saturating_add(effective)
}

fn extract_owner_step(
    answers: &[Record],
    owner: &Name,
    qtype: RecordType,
    dname_mode: DnameMode,
) -> Result<OwnerStep, AioductError> {
    let mut cname_target: Option<Name> = None;
    let mut cname_records = Vec::new();
    let mut target_records = Vec::new();
    let mut has_other_non_dnssec = false;

    for record in answers {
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
            _ if record.rtype() == qtype => {
                target_records.push(record.clone());
            }
            _ if is_dnssec_record_type(record.rtype()) => {}
            _ => {
                has_other_non_dnssec = true;
            }
        }
    }

    if !target_records.is_empty() {
        //= references/rfc/rfc1034.txt#section-3.6.2
        //# If a CNAME RR is present at a node, no other data should be
        //# present; this ensures that the data for a canonical name and its aliases
        //# cannot be different.
        if cname_target.is_some() {
            return Err(conflicting_cname_error());
        }
        return Ok(OwnerStep::Addresses {
            records: target_records,
        });
    }

    match resolve_alias_redirection(
        answers,
        owner,
        cname_target,
        cname_records,
        has_other_non_dnssec,
        dname_mode,
    )? {
        AliasRedirection::Cname { target, records } => Ok(OwnerStep::Cname { target, records }),
        AliasRedirection::Dname { target, ttl_secs } => Ok(OwnerStep::Dname { target, ttl_secs }),
        AliasRedirection::None => Ok(OwnerStep::None),
    }
}

pub(super) fn extract_cached_cname_target(
    records: &[Record],
    owner: &Name,
) -> Result<Option<Name>, AioductError> {
    match extract_owner_step(records, owner, RecordType::Cname, DnameMode::Disallow)? {
        OwnerStep::Cname { target, .. } => Ok(Some(target)),
        OwnerStep::Dname { .. } | OwnerStep::Addresses { .. } | OwnerStep::None => Ok(None),
    }
}

fn extract_socket_addrs(
    records: &[Record],
    qtype: RecordType,
    port: u16,
    responder_scope_id: u32,
    scope: &CacheScope,
) -> Vec<SocketAddr> {
    let mdns_v6_scope_id = if *scope == CacheScope::Mdns {
        responder_scope_id
    } else {
        0
    };
    let mut addrs = Vec::with_capacity(records.len());
    for record in records {
        if record.class != DnsClass::In {
            continue;
        }
        let socket_addr = match (qtype, &record.rdata) {
            (RecordType::A, Rdata::A(v4)) => Some(SocketAddr::new(IpAddr::V4(*v4), port)),
            (RecordType::Aaaa, Rdata::Aaaa(v6)) => {
                if mdns_v6_scope_id != 0 && is_ipv6_link_local(*v6) {
                    Some(SocketAddr::V6(SocketAddrV6::new(
                        *v6,
                        port,
                        0,
                        mdns_v6_scope_id,
                    )))
                } else {
                    Some(SocketAddr::new(IpAddr::V6(*v6), port))
                }
            }
            _ => None,
        };
        if let Some(addr) = socket_addr {
            push_unique_addr(&mut addrs, addr);
        }
    }
    addrs
}

pub(super) fn cache_positive_and_valid_until(
    cache: &mut DnsCache,
    owner: &Name,
    rtype: RecordType,
    records: Vec<Record>,
    commit: &CacheCommitCtx<'_>,
) -> MonoTime {
    let scope_id = socket_addr_scope_id(commit.meta.responder);
    cache_positive_and_valid_until_with_scope(
        cache,
        CacheKey::new(owner.clone(), rtype, commit.scope.clone()),
        records,
        commit,
        scope_id,
    )
}

fn cache_positive_and_valid_until_with_scope(
    cache: &mut DnsCache,
    key: CacheKey,
    records: Vec<Record>,
    commit: &CacheCommitCtx<'_>,
    responder_scope_id: u32,
) -> MonoTime {
    let min_ttl_secs = records.iter().map(Record::ttl).min().unwrap_or(0);
    let fallback_ttl = cache.config().effective_positive_ttl_capped(
        key.scope(),
        min_ttl_secs,
        commit.ttl_cap_secs,
    );
    let outcome = cache.insert_positive_with_scope(
        key,
        PositiveEntryInput {
            records,
            chain_min_ttl: commit.ttl_cap_secs,
            meta: commit.meta,
        },
        responder_scope_id,
        commit.now,
    );
    match outcome {
        CacheInsertOutcome::Cached { valid_until } => valid_until,
        CacheInsertOutcome::NotCachedZeroTtl => commit.now,
        CacheInsertOutcome::Disabled
        | CacheInsertOutcome::NotCachedClockOverflow
        | CacheInsertOutcome::RejectedEmptyRrset
        | CacheInsertOutcome::RejectedLowerRank
        | CacheInsertOutcome::NotCachedCapacityFull
        | CacheInsertOutcome::NotCachedInvalidSoa => commit.now.saturating_add(fallback_ttl),
    }
}

/// Cache an RFC 6762 §6.1 synthesized `NSEC`-proven `NODATA` entry strictly
/// under [`CacheScope::Mdns`], invalidate any superseded `CNAME` at `owner`,
/// and return its effective monotonic expiration timestamp.
pub(super) fn cache_mdns_nsec_negative_and_valid_until(
    cache: &mut DnsCache,
    owner: &Name,
    rtype: RecordType,
    nsec_ttl_secs: u32,
    responder: SocketAddr,
    now: MonoTime,
) -> MonoTime {
    let outcome =
        cache.insert_mdns_nsec_negative(owner.clone(), rtype, nsec_ttl_secs, responder, now);
    cache.invalidate(&CacheKey::new(
        owner.clone(),
        RecordType::Cname,
        CacheScope::Mdns,
    ));
    match outcome {
        CacheInsertOutcome::Cached { valid_until } => valid_until,
        CacheInsertOutcome::NotCachedZeroTtl => now,
        CacheInsertOutcome::Disabled
        | CacheInsertOutcome::NotCachedClockOverflow
        | CacheInsertOutcome::NotCachedInvalidSoa
        | CacheInsertOutcome::RejectedEmptyRrset
        | CacheInsertOutcome::RejectedLowerRank
        | CacheInsertOutcome::NotCachedCapacityFull => {
            let clamped = effective_ttl(nsec_ttl_secs).min(MAX_MDNS_CACHE_TTL_SECS);
            let effective =
                Duration::from_secs(u64::from(clamped)).min(cache.config().max_negative_ttl);
            now.saturating_add(effective)
        }
    }
}

fn cname_depth_error() -> AioductError {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "DNS CNAME chain exceeds eight links",
    )
    .into()
}

pub(super) fn cname_loop_error() -> AioductError {
    io::Error::new(io::ErrorKind::InvalidData, "DNS CNAME loop").into()
}

pub(super) fn conflicting_cname_error() -> AioductError {
    io::Error::new(io::ErrorKind::InvalidData, "conflicting DNS CNAME records").into()
}

pub(super) fn inconsistent_response_error() -> AioductError {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "inconsistent DNS answer records for response code",
    )
    .into()
}

fn missing_soa_error() -> AioductError {
    io::Error::other("DNS negative response lacks an enclosing IN-class SOA record").into()
}

fn untrusted_negative_error() -> AioductError {
    io::Error::other("DNS negative response came from a server with untrusted negative responses")
        .into()
}
