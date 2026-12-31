//! Pure Sans-IO DNSSEC chain-of-trust and response validator state machine
//! (RFC 4033, RFC 4034, RFC 4035, RFC 5155, RFC 6672, RFC 6840, RFC 9276).
//!
//! Zero I/O, zero ambient clock reads, `Send + 'static`, `#![forbid(unsafe_code)]`,
//! and completely decoupled from crypto FFI through [`DnssecCrypto`].

mod denial;
mod plan;
mod subquery;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use self::denial::{
    ConsumedAuthorityDenials, DenialAuthScope, DenialVerdict, evaluate_denial,
    has_authenticated_delegation_referral, verify_authority_denial_records,
    verify_wildcard_expansion_proof,
};
use super::algorithms::DnssecCrypto;
use super::nsec::{verify_nsec_nodata, verify_nsec_nxdomain};
use super::nsec3::{Nsec3HashBudget, Nsec3VerifyCtx, verify_nsec3_nodata, verify_nsec3_nxdomain};
use super::rrsig::{
    RrsetTarget, RrsigBudget, RrsigVerifyOutcome, VerifyCtx, WildcardPolicy,
    verify_rrset_signatures,
};
use super::trust_anchor::TrustAnchorStore;
use super::{BogusReason, CanonicalName, InsecureReason, SecurityStatus, ValidatedZoneKeys};
use crate::core::time::UnixTime;
use crate::dns::wire::{DnsClass, DsRecord, Message, Name, Rcode, Rdata, Record, RecordType};

/// Default maximum signed delegation depth walked from a trust anchor to a
/// target zone.
pub(crate) const DEFAULT_MAX_CHAIN_DEPTH: usize = 16;

/// Default maximum `DS` / `DNSKEY` sub-queries issued during one validation.
pub(crate) const DEFAULT_MAX_SUBQUERIES: usize = 32;

/// Default maximum `CNAME` / `DNAME` hops chased inside a single DNS response.
pub(crate) const DEFAULT_MAX_CNAME_HOPS: usize = 8;

/// Resource and DoS bounds enforced by [`DnssecValidatorMachine`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ValidationLimits {
    /// Cryptographic RRSIG/DNSKEY work budget (KeyTrap / CVE-2023-50387 guard).
    pub(crate) rrsig: RrsigBudget,
    /// NSEC3 iteration ceiling and SHA-1 work budget (RFC 9276 guard).
    pub(crate) nsec3: Nsec3HashBudget,
    /// Maximum signed zone-cut delegations below the closest trust anchor.
    pub(crate) max_chain_depth: usize,
    /// Maximum `DS` / `DNSKEY` sub-queries issued for one validation session.
    pub(crate) max_subqueries: usize,
    /// Maximum `CNAME` / `DNAME` hops followed within a single answer section.
    pub(crate) max_cname_hops: usize,
}

impl Default for ValidationLimits {
    fn default() -> Self {
        Self {
            rrsig: RrsigBudget::default(),
            nsec3: Nsec3HashBudget::default(),
            max_chain_depth: DEFAULT_MAX_CHAIN_DEPTH,
            max_subqueries: DEFAULT_MAX_SUBQUERIES,
            max_cname_hops: DEFAULT_MAX_CNAME_HOPS,
        }
    }
}

/// Bundled per-step evaluation context pairing wall-clock time, cryptographic
/// provider, and mutable DoS budgets across validator submodules.
pub(super) struct EvalCtx<'a> {
    pub(super) now: UnixTime,
    pub(super) crypto: &'a dyn DnssecCrypto,
    pub(super) limits: &'a mut ValidationLimits,
}

impl EvalCtx<'_> {
    pub(super) fn rrsig_ctx(&mut self) -> VerifyCtx<'_> {
        VerifyCtx::new(self.now, self.crypto, &mut self.limits.rrsig)
    }

    pub(super) fn nsec3_ctx(&mut self) -> Nsec3VerifyCtx<'_> {
        Nsec3VerifyCtx::new(self.crypto, &mut self.limits.nsec3)
    }
}

/// Paired `(effective_ttl, sig_remaining_secs)` lifetime bounds propagated
/// across RRsets, zones, and chain hops (RFC 4035 §5.3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct LifetimeBounds {
    pub(super) ttl: u32,
    pub(super) sig_remaining_secs: u32,
}

impl LifetimeBounds {
    pub(super) const fn new(ttl: u32, sig_remaining_secs: u32) -> Self {
        Self {
            ttl,
            sig_remaining_secs,
        }
    }

    pub(super) const fn min(self, other: Self) -> Self {
        let ttl = if self.ttl < other.ttl {
            self.ttl
        } else {
            other.ttl
        };
        let sig_remaining_secs = if self.sig_remaining_secs < other.sig_remaining_secs {
            self.sig_remaining_secs
        } else {
            other.sig_remaining_secs
        };
        Self {
            ttl,
            sig_remaining_secs,
        }
    }
}

/// [`LifetimeBounds`] paired with the wall-clock timestamp at which they were
/// computed, so later steps can decrement elapsed time and fail closed on
/// expiration or backward clock jumps (RFC 4035 §§5.3.1, 5.3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TimedBounds {
    bounds: LifetimeBounds,
    verified_at: UnixTime,
}

impl TimedBounds {
    pub(super) const fn new(bounds: LifetimeBounds, verified_at: UnixTime) -> Self {
        Self {
            bounds,
            verified_at,
        }
    }

    pub(super) fn remaining_at(self, now: UnixTime) -> Result<LifetimeBounds, BogusReason> {
        if now < self.verified_at {
            return Err(BogusReason::SignatureTimeInvalid);
        }
        let elapsed = now.seconds().saturating_sub(self.verified_at.seconds());
        if elapsed > i64::from(self.bounds.sig_remaining_secs) {
            return Err(BogusReason::SignatureTimeInvalid);
        }
        let elapsed = u32::try_from(elapsed).unwrap_or(u32::MAX);
        Ok(LifetimeBounds::new(
            self.bounds.ttl.saturating_sub(elapsed),
            self.bounds.sig_remaining_secs.saturating_sub(elapsed),
        ))
    }
}

/// Pre-verified or newly learned trust state for a single DNS zone apex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ZoneTrust {
    /// Authenticated signed zone apex with its verified zone-signing `DNSKEY`s.
    Secure(ValidatedZoneKeys),
    /// Proven unsigned (insecure) delegation at this zone apex.
    Insecure {
        /// Structured reason this zone is insecure.
        reason: InsecureReason,
        /// Effective clamped TTL in seconds from the proving parent RRset.
        ttl: u32,
    },
}

/// Snapshot of already-verified zone trust states supplied by a caller's cache
/// (keyed by `(class, canonical_zone)`) to avoid re-querying `"."` and
/// upper-level `DS`/`DNSKEY` records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ZoneTrustSnapshot {
    zones: BTreeMap<(u16, CanonicalName), ZoneTrust>,
}

impl ZoneTrustSnapshot {
    /// Construct an empty snapshot.
    pub(crate) fn empty() -> Self {
        Self::default()
    }

    /// Insert a cached verified zone trust entry scoped to `(zone, class)`.
    pub(crate) fn insert(&mut self, zone: Name, class: DnsClass, trust: ZoneTrust) {
        self.zones
            .insert((class.to_u16(), CanonicalName::new(&zone)), trust);
    }

    /// Insert a cached verified zone trust entry whose `zone` is already
    /// canonical lowercase, avoiding a redundant lowercasing allocation.
    pub(crate) fn insert_lowercase(&mut self, zone: Name, class: DnsClass, trust: ZoneTrust) {
        self.zones
            .insert((class.to_u16(), CanonicalName::from_lowercase(zone)), trust);
    }

    /// Look up a cached verified zone trust entry scoped to `(zone, class)`.
    #[cfg(test)]
    pub(crate) fn get(&self, zone: &Name, class: DnsClass) -> Option<&ZoneTrust> {
        self.zones.get(&(class.to_u16(), CanonicalName::new(zone)))
    }
}

/// Newly verified zone trust entry emitted in [`ValidationReport`] so callers
/// (such as `DnsCache`) can cache authenticated `DNSKEY` sets and proven
/// insecure delegations scoped by DNS class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifiedZoneUpdate {
    /// Canonical lowercase zone apex name.
    pub(crate) zone: Name,
    /// DNS class this verified zone trust entry belongs to.
    pub(crate) class: DnsClass,
    /// Learned verified zone trust state (remaining lifetimes adjusted to the
    /// completion timestamp `now`).
    pub(crate) trust: ZoneTrust,
}

/// Timestamped internal record of a zone learned during this validation
/// session so [`ValidationReport::learned_zones`] decrements elapsed time and
/// omits entries expired (or invalidated by a backward clock jump) at completion.
#[derive(Clone, Debug)]
struct RecordedZoneUpdate {
    zone: CanonicalName,
    trust: ZoneTrust,
    verified_at: UnixTime,
}

impl RecordedZoneUpdate {
    fn to_verified_at(&self, class: DnsClass, now: UnixTime) -> Option<VerifiedZoneUpdate> {
        if now < self.verified_at {
            return None;
        }
        let trust = match &self.trust {
            ZoneTrust::Secure(keys) => {
                let adjusted = TimedBounds::new(
                    LifetimeBounds::new(keys.ttl, keys.sig_remaining_secs),
                    self.verified_at,
                )
                .remaining_at(now)
                .ok()?;
                ZoneTrust::Secure(ValidatedZoneKeys {
                    keys: Arc::clone(&keys.keys),
                    ttl: adjusted.ttl,
                    sig_remaining_secs: adjusted.sig_remaining_secs,
                })
            }
            ZoneTrust::Insecure { reason, ttl } => {
                let elapsed = now.seconds().saturating_sub(self.verified_at.seconds());
                if elapsed > i64::from(*ttl) {
                    return None;
                }
                let elapsed = u32::try_from(elapsed).unwrap_or(u32::MAX);
                ZoneTrust::Insecure {
                    reason: *reason,
                    ttl: ttl.saturating_sub(elapsed),
                }
            }
        };
        Some(VerifiedZoneUpdate {
            zone: self.zone.as_name().clone(),
            class,
            trust,
        })
    }
}

/// Classification of a cryptographically validated DNS response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ValidatedAnswerKind {
    /// Positive answer containing the requested `QTYPE` RRset (possibly after
    /// authenticated `CNAME` / `DNAME` hops) at `canonical_name`.
    Positive {
        /// Final canonical owner name carrying the verified answer RRset.
        canonical_name: Name,
    },
    /// Authenticated partial `CNAME` / `DNAME` chain whose target RRset was
    /// not included in this message and must be queried and validated next.
    CnameReferral {
        /// Next canonical target name to query and validate.
        target: Name,
    },
    /// Authenticated `NOERROR` / `NODATA` proof for `final_name`.
    NoData {
        /// Final canonical owner name denied for `QTYPE`.
        final_name: Name,
    },
    /// Authenticated `NXDOMAIN` proof for `final_name`.
    NxDomain {
        /// Final canonical owner name proved non-existent.
        final_name: Name,
    },
    /// Authenticated `YXDOMAIN` response proved by a signed `DNAME` RRset
    /// whose synthesized target exceeded 255 wire octets (RFC 6672 §2.2).
    YxDomain {
        /// Owner name of the signed `DNAME` RRset that caused the overflow.
        dname_owner: Name,
    },
}

/// Details of a `Secure` DNSSEC validation outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ValidatedResponse {
    /// Logical answer classification validated in the response.
    pub(crate) kind: ValidatedAnswerKind,
    /// Minimum effective clamped TTL across every cryptographically verified
    /// RRset in this response (answer RRsets and any authority denial,
    /// referral, or wildcard proofs; RFC 4035 §5.3.3).
    pub(crate) effective_ttl: u32,
    /// Minimum remaining signature lifetime in seconds across every verifying
    /// RRSIG in this response (answer RRsets and any authority denial,
    /// referral, or wildcard proofs).
    pub(crate) min_sig_remaining_secs: u32,
    /// `true` if any verified answer RRset was synthesized by wildcard expansion.
    pub(crate) wildcard_expanded: bool,
}

/// Complete terminal report returned when [`DnssecValidatorMachine`] finishes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ValidationReport {
    /// Final RFC 4033 §5 DNSSEC security status (`Secure`, `Insecure`, or `Bogus`).
    pub(crate) status: SecurityStatus,
    /// RFC 4035 §5.3.3 upper bound in seconds from all cryptographically
    /// verified steps in this response (`Secure` answers, signed `CNAME`/`DNAME`
    /// hops leading into an `Insecure` zone, or signed `NSEC3` Opt-Out proofs).
    pub(crate) signed_ttl_cap: Option<u32>,
    /// Newly authenticated zones learned during this validation session whose
    /// lifetimes remain valid at completion time (safe to cache even if a
    /// deeper zone later failed).
    pub(crate) learned_zones: Vec<VerifiedZoneUpdate>,
}

/// Next action emitted by [`DnssecValidatorMachine::step`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DnssecAction {
    /// Caller must send a DNS query for `(name, rtype)` with `DO=1` and `CD=1`
    /// and feed the reply into [`DnssecValidatorMachine::on_response`] (or
    /// signal transport/server failure via [`DnssecValidatorMachine::on_subquery_failed`]).
    Query {
        /// Canonical lowercase domain name to query.
        name: Name,
        /// `RecordType::Dnskey` or `RecordType::Ds`.
        rtype: RecordType,
    },
    /// Validation reached a terminal state.
    Finished(ValidationReport),
}

/// Internal per-zone status cached within one validation session.
#[derive(Clone, Debug)]
pub(super) enum SessionZoneStatus {
    Secure {
        keys: ValidatedZoneKeys,
        /// Timestamp when `keys` were verified (or `None` for snapshot-imported
        /// zones, which anchor to `session_start`).
        verified_at: Option<UnixTime>,
    },
    Insecure {
        reason: InsecureReason,
        /// Remaining TTL in seconds at `verified_at` (or `session_start` for
        /// snapshot-imported entries).
        ttl: u32,
        verified_at: Option<UnixTime>,
    },
    /// Confirmed not a delegation cut (lives inside its enclosing signed zone).
    InZone,
}

/// Partition selector for positive Answer RRsets so RFC 4035 §3 / §5.3.2
/// zone-cut `NSEC` RRsets (parent delegation `NS && !SOA` vs child apex `SOA`
/// vs in-zone non-apex `!SOA && !NS`) are each validated independently against
/// their own authoritative zone without ever dropping unverified records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PositiveRrsetFilter {
    /// All Answer records matching `(owner, qclass, rtype)`.
    All,
    /// Zone apex `NSEC` subset (`SOA` bit set; MUST be signed by `owner` itself).
    ApexNsec,
    /// Parent delegation `NSEC` subset (`NS` set, `SOA` clear; MUST be signed
    /// by a strict ancestor zone above `owner`, matching `DS` scope).
    ParentDelegationNsec,
    /// In-zone non-apex `NSEC` subset (`SOA` clear, `NS` clear).
    InZoneNsec,
}

impl PositiveRrsetFilter {
    fn matches_record(self, rr: &Record) -> bool {
        match self {
            Self::All => true,
            Self::ApexNsec => {
                matches!(&rr.rdata, Rdata::Nsec(n) if n.contains_type(RecordType::Soa))
            }
            Self::ParentDelegationNsec => matches!(
                &rr.rdata,
                Rdata::Nsec(n) if !n.contains_type(RecordType::Soa) && n.contains_type(RecordType::Ns)
            ),
            Self::InZoneNsec => matches!(
                &rr.rdata,
                Rdata::Nsec(n) if !n.contains_type(RecordType::Soa) && !n.contains_type(RecordType::Ns)
            ),
        }
    }
}

/// One logical validation task extracted from the initial DNS response.
#[derive(Clone, Debug)]
pub(super) enum ValidationStep {
    /// Verify a positive RRset `(owner, rtype, filter)` in `initial_message.answers`.
    VerifyPositiveRrset {
        owner: Name,
        rtype: RecordType,
        filter: PositiveRrsetFilter,
    },
    /// Verify a `NOERROR` NODATA or `NXDOMAIN` negative proof for `(target, qtype)`
    /// in `initial_message.authorities`.
    ///
    /// When `allow_verified_referral` is `true` (SOA-less `NOERROR` after a
    /// `CNAME`/`DNAME` hop with Authority denial records), a verified NODATA
    /// proof upgrades the answer kind to `NoData`, whereas a non-NODATA
    /// Authority is accepted as `CnameReferral` only if every Authority denial
    /// record was already consumed by verified wildcard proofs or proves an
    /// authenticated unsigned-delegation referral.
    VerifyNegative {
        target: Name,
        qtype: RecordType,
        rcode: Rcode,
        allow_verified_referral: bool,
    },
}

/// Pending `DS` or `DNSKEY` sub-query awaiting response from the driver.
#[derive(Clone, Debug)]
pub(super) struct PendingSubquery {
    pub(super) name: CanonicalName,
    pub(super) rtype: RecordType,
    pub(super) purpose: SubqueryPurpose,
}

#[derive(Clone, Debug)]
pub(super) enum SubqueryPurpose {
    /// Fetch `DNSKEY` at the trust anchor zone apex named by `PendingSubquery.name`.
    AnchorDnskey,
    /// Fetch `DS` at `PendingSubquery.name` signed by `parent_zone`.
    ChildDs { parent_zone: CanonicalName },
    /// Fetch `DNSKEY` at `PendingSubquery.name` authenticated by verified `parent_ds`.
    ChildDnskey {
        parent_ds: Vec<DsRecord>,
        /// Upper bound on child zone cache TTL and signature lifetime from parent `DS`.
        parent_bounds: TimedBounds,
    },
}

/// Active top-down walk establishing the authoritative zone trust for the
/// current [`ValidationStep`].
#[derive(Clone, Debug)]
pub(super) struct ActiveStepWalk {
    step: ValidationStep,
    /// Full top-down canonical domain path from `anchor_zone` (`path[0]`) to
    /// the walk target (`path.last()`).
    path: Vec<CanonicalName>,
    /// Candidate signer zones observed in relevant `RRSIG`s from
    /// `initial_message` lying along `path`.
    candidate_signers: BTreeSet<CanonicalName>,
    /// Index in `path` of the deepest currently verified `Secure` zone.
    current_secure_idx: usize,
    /// Next index in `path` whose delegation cut needs to be checked (`0` means
    /// anchor zone `DNSKEY` has not been verified yet).
    next_idx: usize,
    /// Number of signed zone delegations crossed below `anchor_zone`.
    pub(super) delegation_depth: usize,
    /// Index in `path` of the last `Secure` zone on which optimistic
    /// verification was attempted.
    tried_optimistic_idx: Option<usize>,
    /// Recorded failure `(zone_idx, attempted_at, reason)` from an optimistic
    /// attempt at `current_secure_idx`, reused only if every deeper label
    /// turns out to be `InZone` and `now == attempted_at`.
    last_optimistic_failure: Option<(usize, UnixTime, BogusReason)>,
}

/// Controls whether [`DnssecValidatorMachine`] validates the complete DNS
/// message or only an in-scope `CNAME`/`DNAME` redirection prefix truncated at
/// a special-use (`.onion.`, `.localhost.`) or split-DNS / mDNS route boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ValidationScope {
    /// Validate the complete response including any terminal negative/referral
    /// Authority section proofs.
    FullMessage,
    /// Validate only the in-scope `CNAME`/`DNAME` hops (and any wildcard
    /// expansion proofs for those hops), skipping terminal Authority negative
    /// validation for the out-of-scope target.
    BoundaryPrefix,
}

/// Bundled inputs for starting a [`DnssecValidatorMachine`] session.
#[derive(Debug)]
pub(crate) struct ValidationInput {
    pub(crate) qname: Name,
    pub(crate) qtype: RecordType,
    pub(crate) qclass: DnsClass,
    pub(crate) initial_message: Message,
    pub(crate) scope: ValidationScope,
    pub(crate) trust_anchors: Arc<TrustAnchorStore>,
    pub(crate) cached_zones: ZoneTrustSnapshot,
    pub(crate) limits: ValidationLimits,
}

/// Pure Sans-IO DNSSEC response and chain-of-trust validator state machine.
///
/// Operates as a forwarding-mode validator: when walking down from a trust
/// anchor, if the deepest verified ancestor zone has no deeper delegation cut
/// cached in [`ZoneTrustSnapshot`] and matches a candidate `RRSIG` `Signer's
/// Name` in the response, the machine attempts optimistic verification against
/// that ancestor before probing per-label `DS` records. Once a deeper signed
/// or unsigned zone cut is cached, the walk descends through that cut.
#[derive(Clone, Debug)]
pub(crate) struct DnssecValidatorMachine {
    pub(super) qname: Name,
    pub(super) qtype: RecordType,
    pub(super) qclass: DnsClass,
    pub(super) initial_message: Message,
    pub(super) validation_scope: ValidationScope,
    pub(super) trust_anchors: Arc<TrustAnchorStore>,
    pub(super) limits: ValidationLimits,
    pub(super) session_start: Option<UnixTime>,
    pub(super) subqueries_issued: usize,
    pub(super) known_zones: BTreeMap<CanonicalName, SessionZoneStatus>,
    learned_zones: Vec<RecordedZoneUpdate>,
    pub(super) pending_steps: VecDeque<ValidationStep>,
    pub(super) active_walk: Option<ActiveStepWalk>,
    pub(super) pending_query: Option<PendingSubquery>,
    pub(super) answer_kind: Option<ValidatedAnswerKind>,
    pub(super) saw_secure_step: bool,
    pub(super) min_bounds: Option<TimedBounds>,
    wildcard_expanded: bool,
    consumed_authority_denials: ConsumedAuthorityDenials,
    saw_insecure_reason: Option<InsecureReason>,
    pub(super) terminal: Option<SecurityStatus>,
    finished_report: Option<ValidationReport>,
}

impl DnssecValidatorMachine {
    /// Start validating `initial_message` received in response to
    /// `(qname, qtype, qclass)` with configured `trust_anchors`, cached
    /// `cached_zones`, and DoS `limits`.
    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn start(
        qname: Name,
        qtype: RecordType,
        qclass: DnsClass,
        initial_message: Message,
        trust_anchors: impl Into<Arc<TrustAnchorStore>>,
        cached_zones: &ZoneTrustSnapshot,
        limits: ValidationLimits,
    ) -> Self {
        Self::start_session(ValidationInput {
            qname,
            qtype,
            qclass,
            initial_message,
            scope: ValidationScope::FullMessage,
            trust_anchors: trust_anchors.into(),
            cached_zones: cached_zones.clone(),
            limits,
        })
    }

    /// Start a DNSSEC validation session from owned [`ValidationInput`],
    /// consuming `cached_zones` directly without cloning cached zone keys.
    pub(crate) fn start_session(input: ValidationInput) -> Self {
        let ValidationInput {
            qname,
            qtype,
            qclass,
            initial_message,
            scope: validation_scope,
            trust_anchors,
            cached_zones,
            limits,
        } = input;
        let qclass_code = qclass.to_u16();
        let mut known_zones = BTreeMap::new();
        for ((class_code, name), trust) in cached_zones.zones {
            if class_code != qclass_code {
                continue;
            }
            let status = match trust {
                ZoneTrust::Secure(keys) => SessionZoneStatus::Secure {
                    keys,
                    verified_at: None,
                },
                // RFC 4035 §5.2: a configured trust anchor at `(zone, class)`
                // always takes precedence over a stale cached `Insecure` entry
                // (such as an `UnsignedDelegation` learned before anchoring).
                ZoneTrust::Insecure { reason, ttl } => {
                    if trust_anchors.anchors_at(name.as_name(), qclass).is_some() {
                        continue;
                    }
                    SessionZoneStatus::Insecure {
                        reason,
                        ttl,
                        verified_at: None,
                    }
                }
            };
            known_zones.insert(name, status);
        }

        let mut machine = Self {
            qname: qname.to_lowercase(),
            qtype,
            qclass,
            initial_message,
            validation_scope,
            trust_anchors,
            limits,
            session_start: None,
            subqueries_issued: 0,
            known_zones,
            learned_zones: Vec::new(),
            pending_steps: VecDeque::new(),
            active_walk: None,
            pending_query: None,
            answer_kind: None,
            saw_secure_step: false,
            min_bounds: None,
            wildcard_expanded: false,
            consumed_authority_denials: ConsumedAuthorityDenials::default(),
            saw_insecure_reason: None,
            terminal: None,
            finished_report: None,
        };

        machine.plan_initial_steps();
        machine
    }

    /// Consume this validator and return the original validated [`Message`]
    /// without cloning.
    pub(crate) fn into_message(self) -> Message {
        self.initial_message
    }

    /// Advance the state machine until it either needs a `DS`/`DNSKEY`
    /// sub-query ([`DnssecAction::Query`]) or completes
    /// ([`DnssecAction::Finished`]).
    pub(crate) fn step(&mut self, now: UnixTime, crypto: &dyn DnssecCrypto) -> DnssecAction {
        if let Some(report) = &self.finished_report {
            return DnssecAction::Finished(report.clone());
        }
        if now < UnixTime::UNIX_EPOCH {
            return self.finish(
                SecurityStatus::Bogus(BogusReason::ClockBeforeUnixEpoch),
                now,
            );
        }
        let _ = self.session_start.get_or_insert(now);

        if let Some(status) = self.terminal.clone() {
            return self.finish(status, now);
        }

        if let Some(pending) = &self.pending_query {
            return DnssecAction::Query {
                name: pending.name.as_name().clone(),
                rtype: pending.rtype,
            };
        }

        loop {
            let walk = match self.active_walk.take() {
                Some(walk) => walk,
                None => {
                    let Some(next_step) = self.pending_steps.pop_front() else {
                        return self.finalize_all_steps(now);
                    };
                    self.begin_step(next_step);
                    let Some(walk) = self.active_walk.take() else {
                        continue;
                    };
                    walk
                }
            };

            match self.advance_active_walk(walk, now, crypto) {
                WalkProgress::Continue => continue,
                WalkProgress::NeedQuery(query) => {
                    let action = DnssecAction::Query {
                        name: query.name.as_name().clone(),
                        rtype: query.rtype,
                    };
                    self.pending_query = Some(query);
                    return action;
                }
                WalkProgress::Terminal(status) => return self.finish(status, now),
            }
        }
    }

    /// Deliver the upstream DNS `message` replying to the most recent
    /// [`DnssecAction::Query`] emitted by [`Self::step`].
    pub(crate) fn on_response(
        &mut self,
        query_name: &Name,
        query_type: RecordType,
        message: &Message,
        now: UnixTime,
        crypto: &dyn DnssecCrypto,
    ) {
        if self.terminal.is_some() {
            return;
        }
        if now < UnixTime::UNIX_EPOCH {
            self.terminal = Some(SecurityStatus::Bogus(BogusReason::ClockBeforeUnixEpoch));
            return;
        }
        let _ = self.session_start.get_or_insert(now);

        let Some(pending) = self.pending_query.take() else {
            self.terminal = Some(SecurityStatus::Bogus(
                BogusReason::UnexpectedSubqueryResponse,
            ));
            return;
        };
        if pending.name.as_name() != query_name || pending.rtype != query_type {
            self.terminal = Some(SecurityStatus::Bogus(
                BogusReason::UnexpectedSubqueryResponse,
            ));
            return;
        }
        if message.header.tc {
            self.terminal = Some(SecurityStatus::Bogus(BogusReason::TruncatedMessage));
            return;
        }

        match pending.purpose {
            SubqueryPurpose::AnchorDnskey => {
                self.handle_anchor_dnskey_response(&pending.name, message, now, crypto);
            }
            SubqueryPurpose::ChildDs { parent_zone } => {
                self.handle_child_ds_response(&parent_zone, pending.name, message, now, crypto);
            }
            SubqueryPurpose::ChildDnskey {
                parent_ds,
                parent_bounds,
            } => {
                self.handle_child_dnskey_response(
                    &pending.name,
                    &parent_ds,
                    parent_bounds,
                    message,
                    now,
                    crypto,
                );
            }
        }
    }

    /// Notify the validator that the pending `DS` / `DNSKEY` sub-query failed
    /// at the transport or server layer (for example timeout or `SERVFAIL`).
    pub(crate) fn on_subquery_failed(&mut self) {
        if self.terminal.is_some() {
            return;
        }
        let reason = match self.pending_query.take() {
            Some(PendingSubquery {
                purpose: SubqueryPurpose::ChildDs { .. },
                ..
            }) => BogusReason::InvalidDsProof,
            Some(PendingSubquery {
                purpose: SubqueryPurpose::AnchorDnskey | SubqueryPurpose::ChildDnskey { .. },
                ..
            }) => BogusReason::DnskeyAuthenticationFailed,
            None => BogusReason::UnexpectedSubqueryResponse,
        };
        self.terminal = Some(SecurityStatus::Bogus(reason));
    }

    fn finish(&mut self, status: SecurityStatus, now: UnixTime) -> DnssecAction {
        let signed_ttl_cap = match &status {
            SecurityStatus::Secure(validated) => Some(validated.effective_ttl),
            SecurityStatus::Insecure(_) => self
                .min_bounds
                .and_then(|timed| timed.remaining_at(now).ok())
                .map(|bounds| bounds.ttl),
            SecurityStatus::Bogus(_) => None,
        };
        self.terminal = Some(status.clone());
        self.active_walk = None;
        self.pending_query = None;
        let learned_zones = self
            .learned_zones
            .iter()
            .filter_map(|entry| entry.to_verified_at(self.qclass, now))
            .collect();
        let report = ValidationReport {
            status,
            signed_ttl_cap,
            learned_zones,
        };
        self.finished_report = Some(report.clone());
        DnssecAction::Finished(report)
    }

    fn has_unconsumed_authority_denial(&self) -> bool {
        self.initial_message.authorities.iter().any(|rr| {
            self.consumed_authority_denials
                .is_unconsumed(rr, self.qclass)
        })
    }

    /// Verify every `Secure` zone in `zones` is still valid at `now` with a
    /// single map lookup per zone, returning their minimum remaining bounds.
    fn validate_secure_ancestors(
        &self,
        zones: &[CanonicalName],
        now: UnixTime,
    ) -> Result<Option<LifetimeBounds>, BogusReason> {
        let mut min_bounds: Option<LifetimeBounds> = None;
        for zone in zones {
            if let Some(SessionZoneStatus::Secure { keys, verified_at }) =
                self.known_zones.get(zone)
            {
                let bounds = secure_zone_bounds(keys, *verified_at, self.session_start, now)?;
                min_bounds = Some(min_bounds.map_or(bounds, |cur| cur.min(bounds)));
            }
        }
        Ok(min_bounds)
    }

    /// Verify every already-traversed `Secure` zone in `active_walk.path` is
    /// still valid at `now`, returning the minimum remaining lifetime bounds
    /// across the active ancestor chain.
    pub(super) fn active_ancestor_chain_bounds(
        &self,
        now: UnixTime,
    ) -> Result<Option<LifetimeBounds>, BogusReason> {
        let Some(walk) = &self.active_walk else {
            return Ok(None);
        };
        let end = walk.next_idx.min(walk.path.len());
        self.validate_secure_ancestors(&walk.path[..end], now)
    }

    fn begin_step(&mut self, step: ValidationStep) {
        if let ValidationStep::VerifyNegative {
            allow_verified_referral: true,
            ..
        } = &step
            && !self.has_unconsumed_authority_denial()
        {
            return;
        }

        let (target_name, parent_scoped) = match &step {
            ValidationStep::VerifyPositiveRrset {
                owner,
                rtype,
                filter,
            } => (
                owner,
                *rtype == RecordType::Ds || *filter == PositiveRrsetFilter::ParentDelegationNsec,
            ),
            ValidationStep::VerifyNegative { target, qtype, .. } => {
                (target, *qtype == RecordType::Ds)
            }
        };
        let parent_owned;
        let search_target: &Name = if parent_scoped {
            parent_owned = target_name.parent().unwrap_or_else(Name::root);
            &parent_owned
        } else {
            target_name
        };

        let Some((anchor_zone, _)) = self
            .trust_anchors
            .closest_enclosing(search_target, self.qclass)
        else {
            self.record_insecure(InsecureReason::NoTrustAnchor);
            return;
        };
        let candidate_signers = self.collect_candidate_signers(&step, anchor_zone, search_target);
        let path = build_zone_path(anchor_zone, search_target);

        self.active_walk = Some(ActiveStepWalk {
            step,
            path,
            candidate_signers,
            current_secure_idx: 0,
            next_idx: 0,
            delegation_depth: 0,
            tried_optimistic_idx: None,
            last_optimistic_failure: None,
        });
    }

    fn collect_candidate_signers(
        &self,
        step: &ValidationStep,
        anchor_zone: &Name,
        search_target: &Name,
    ) -> BTreeSet<CanonicalName> {
        let mut signers = BTreeSet::new();
        let mut consider = |signer: &Name| {
            if signer.is_subdomain_of(anchor_zone) && search_target.is_subdomain_of(signer) {
                signers.insert(CanonicalName::new(signer));
            }
        };

        match step {
            ValidationStep::VerifyPositiveRrset {
                owner,
                rtype,
                filter,
            } => {
                for rr in &self.initial_message.answers {
                    if rr.class == self.qclass
                        && rr.name == *owner
                        && let Rdata::Rrsig(sig) = &rr.rdata
                        && sig.type_covered == *rtype
                    {
                        let signer_matches_scope = match filter {
                            PositiveRrsetFilter::ApexNsec => sig.signer_name == *owner,
                            PositiveRrsetFilter::ParentDelegationNsec => {
                                owner.is_strict_subdomain_of(&sig.signer_name)
                            }
                            PositiveRrsetFilter::All | PositiveRrsetFilter::InZoneNsec => {
                                if *rtype == RecordType::Ds {
                                    owner.is_strict_subdomain_of(&sig.signer_name)
                                } else {
                                    true
                                }
                            }
                        };
                        if signer_matches_scope {
                            consider(&sig.signer_name);
                        }
                    }
                }
            }
            ValidationStep::VerifyNegative { .. } => {
                for rr in &self.initial_message.authorities {
                    if rr.class == self.qclass
                        && let Rdata::Rrsig(sig) = &rr.rdata
                        && matches!(sig.type_covered, RecordType::Nsec | RecordType::Nsec3)
                    {
                        consider(&sig.signer_name);
                    }
                }
            }
        }
        signers
    }

    fn advance_active_walk(
        &mut self,
        mut walk: ActiveStepWalk,
        now: UnixTime,
        crypto: &dyn DnssecCrypto,
    ) -> WalkProgress {
        // Re-check every already-traversed `Secure` ancestor at `now` in case
        // the wall clock advanced past an ancestor's expiration (or stepped
        // backward) while awaiting a sub-query.
        if let Err(reason) = self.validate_secure_ancestors(&walk.path[..walk.next_idx], now) {
            return WalkProgress::Terminal(SecurityStatus::Bogus(reason));
        }

        // Step 1: Ensure anchor zone DNSKEYs are verified and unexpired at `now`.
        if walk.next_idx == 0 {
            let mut remove_stale_anchor = false;
            match self.known_zones.get(&walk.path[0]) {
                Some(SessionZoneStatus::Secure { keys, verified_at }) => {
                    if let Err(reason) =
                        secure_zone_bounds(keys, *verified_at, self.session_start, now)
                    {
                        return WalkProgress::Terminal(SecurityStatus::Bogus(reason));
                    }
                    walk.current_secure_idx = 0;
                    walk.next_idx = 1;
                }
                Some(SessionZoneStatus::Insecure {
                    reason,
                    ttl,
                    verified_at,
                }) if is_insecure_fresh(*ttl, *verified_at, self.session_start, now) => {
                    let insecure_reason = *reason;
                    self.record_insecure(insecure_reason);
                    return WalkProgress::Continue;
                }
                Some(SessionZoneStatus::Insecure { .. }) => {
                    remove_stale_anchor = true;
                }
                Some(SessionZoneStatus::InZone) | None => {}
            }
            if walk.next_idx == 0 {
                if remove_stale_anchor {
                    self.known_zones.remove(&walk.path[0]);
                }
                let zone = walk.path[0].clone();
                self.active_walk = Some(walk);
                return self.issue_subquery(PendingSubquery {
                    name: zone,
                    rtype: RecordType::Dnskey,
                    purpose: SubqueryPurpose::AnchorDnskey,
                });
            }
        }

        // Step 2: Advance across cached zones along `walk.path`, checking
        // expiration on every cached `Secure` and `Insecure` zone.
        while walk.next_idx < walk.path.len() {
            match self.known_zones.get(&walk.path[walk.next_idx]) {
                Some(SessionZoneStatus::Secure { keys, verified_at }) => {
                    if let Err(reason) =
                        secure_zone_bounds(keys, *verified_at, self.session_start, now)
                    {
                        return WalkProgress::Terminal(SecurityStatus::Bogus(reason));
                    }
                    walk.delegation_depth += 1;
                    if walk.delegation_depth > self.limits.max_chain_depth {
                        return WalkProgress::Terminal(SecurityStatus::Bogus(
                            BogusReason::ChainBudgetExceeded,
                        ));
                    }
                    walk.current_secure_idx = walk.next_idx;
                    walk.next_idx += 1;
                }
                Some(SessionZoneStatus::Insecure {
                    reason,
                    ttl,
                    verified_at,
                }) => {
                    let insecure_reason = *reason;
                    if !is_insecure_fresh(*ttl, *verified_at, self.session_start, now) {
                        self.known_zones.remove(&walk.path[walk.next_idx]);
                        break;
                    }
                    // Maintain warm/cold cache parity on SOA-less unsigned
                    // delegation referrals: if the parent `Secure` zone
                    // authenticates all unconsumed Authority denials as an
                    // unsigned delegation referral for `target`, preserve
                    // `CnameReferral` and clamp to the referral proof bounds.
                    if let ValidationStep::VerifyNegative {
                        target,
                        allow_verified_referral: true,
                        ..
                    } = &walk.step
                        && walk
                            .candidate_signers
                            .contains(&walk.path[walk.current_secure_idx])
                    {
                        match self.try_verify_unsigned_delegation_referral(
                            &walk.path[walk.current_secure_idx],
                            target,
                            now,
                            crypto,
                        ) {
                            Ok(Some(bounds)) => {
                                if let Err(reason) = self.merge_min_bounds(bounds, now) {
                                    return WalkProgress::Terminal(SecurityStatus::Bogus(reason));
                                }
                                return WalkProgress::Continue;
                            }
                            Ok(None) => {}
                            Err(fatal) => {
                                return WalkProgress::Terminal(SecurityStatus::Bogus(fatal));
                            }
                        }
                    }
                    self.record_insecure(insecure_reason);
                    return WalkProgress::Continue;
                }
                Some(SessionZoneStatus::InZone) => {
                    walk.next_idx += 1;
                }
                None => break,
            }
        }

        // Step 3: Forwarding-validator optimistic verification. If
        // `walk.next_idx < walk.path.len()`, try verifying against
        // `path[current_secure_idx]` when the response carries a candidate
        // `RRSIG` signed by that zone and no deeper zone cut is cached. This
        // avoids per-label `DS` probes on in-zone multi-label names (tradeoff:
        // a cold cache accepts an unexpired ancestor-signed RRset until a
        // deeper cut is learned, matching forwarding-mode Unbound). On failure
        // (e.g., MITM garbage RRSIG on an unsigned domain or a wildcard cut
        // below a delegation), continue walking `walk.path` via `DS` queries.
        if walk.next_idx < walk.path.len() {
            let cur_idx = walk.current_secure_idx;
            let cur_key = &walk.path[cur_idx];
            let has_deeper_cached_cut =
                walk.path[cur_idx + 1..]
                    .iter()
                    .any(|zone| match self.known_zones.get(zone) {
                        Some(SessionZoneStatus::Secure { .. }) => true,
                        Some(SessionZoneStatus::Insecure {
                            ttl, verified_at, ..
                        }) => is_insecure_fresh(*ttl, *verified_at, self.session_start, now),
                        Some(SessionZoneStatus::InZone) | None => false,
                    });

            if !has_deeper_cached_cut
                && walk.tried_optimistic_idx != Some(cur_idx)
                && walk.candidate_signers.contains(cur_key)
            {
                walk.tried_optimistic_idx = Some(cur_idx);
                let outcome = self.evaluate_step_with_zone(&walk.step, cur_key, now, crypto);
                match self.apply_step_outcome(outcome, now) {
                    Ok(progress) => return progress,
                    Err(reason) if reason.is_clock_or_budget_fatal() => {
                        return WalkProgress::Terminal(SecurityStatus::Bogus(reason));
                    }
                    Err(reason) => {
                        walk.last_optimistic_failure = Some((cur_idx, now, reason));
                    }
                }
            }

            let parent_zone = walk.path[walk.current_secure_idx].clone();
            let child_zone = walk.path[walk.next_idx].clone();
            self.active_walk = Some(walk);
            return self.issue_subquery(PendingSubquery {
                name: child_zone,
                rtype: RecordType::Ds,
                purpose: SubqueryPurpose::ChildDs { parent_zone },
            });
        }

        // Step 4: Full path reached; verify against the final authoritative
        // `Secure` zone (reusing a recorded optimistic failure only when every
        // deeper label turned out to be `InZone` and wall-clock time is unchanged).
        if let Some((failed_idx, failed_at, reason)) = walk.last_optimistic_failure
            && failed_idx == walk.current_secure_idx
            && failed_at == now
        {
            return WalkProgress::Terminal(SecurityStatus::Bogus(reason));
        }

        let outcome = self.evaluate_step_with_zone(
            &walk.step,
            &walk.path[walk.current_secure_idx],
            now,
            crypto,
        );
        match self.apply_step_outcome(outcome, now) {
            Ok(progress) => progress,
            Err(reason) => WalkProgress::Terminal(SecurityStatus::Bogus(reason)),
        }
    }

    fn apply_step_outcome(
        &mut self,
        outcome: StepOutcome,
        now: UnixTime,
    ) -> Result<WalkProgress, BogusReason> {
        match outcome {
            StepOutcome::Secure {
                bounds,
                wildcard_expanded,
                consumed_denials,
                upgrade_nodata_target,
            } => {
                if let Err(reason) = self.commit_secure_step(
                    bounds,
                    wildcard_expanded,
                    consumed_denials,
                    upgrade_nodata_target,
                    now,
                ) {
                    return Ok(WalkProgress::Terminal(SecurityStatus::Bogus(reason)));
                }
                Ok(WalkProgress::Continue)
            }
            StepOutcome::VerifiedReferral(bounds) => {
                if let Err(reason) = self.merge_min_bounds(bounds, now) {
                    return Ok(WalkProgress::Terminal(SecurityStatus::Bogus(reason)));
                }
                Ok(WalkProgress::Continue)
            }
            StepOutcome::OptOutInsecure {
                bounds,
                consumed_denials,
            } => {
                if let Err(reason) = self.merge_min_bounds(bounds, now) {
                    return Ok(WalkProgress::Terminal(SecurityStatus::Bogus(reason)));
                }
                self.consumed_authority_denials.extend(consumed_denials);
                self.record_insecure(InsecureReason::Nsec3OptOut);
                Ok(WalkProgress::Continue)
            }
            StepOutcome::Bogus(reason) => Err(reason),
        }
    }

    fn try_verify_unsigned_delegation_referral(
        &mut self,
        parent_zone: &CanonicalName,
        target: &Name,
        now: UnixTime,
        crypto: &dyn DnssecCrypto,
    ) -> Result<Option<LifetimeBounds>, BogusReason> {
        let (zone_keys, _) =
            active_secure_zone(&self.known_zones, parent_zone, self.session_start, now)?;
        let scope = DenialAuthScope {
            qclass: self.qclass,
            zone: parent_zone.as_name(),
            zone_keys: &zone_keys.keys,
            authorities: &self.initial_message.authorities,
        };
        let mut eval = EvalCtx {
            now,
            crypto,
            limits: &mut self.limits,
        };
        let verified_auth = {
            let mut auth_ctx = eval.rrsig_ctx();
            verify_authority_denial_records(&scope, &mut auth_ctx)?
        };
        has_authenticated_delegation_referral(
            &scope,
            target,
            &verified_auth,
            &self.consumed_authority_denials,
            &mut eval,
        )
    }

    pub(super) fn reserve_subquery_slot(&mut self) -> Result<(), BogusReason> {
        if self.subqueries_issued >= self.limits.max_subqueries {
            return Err(BogusReason::ChainBudgetExceeded);
        }
        self.subqueries_issued += 1;
        Ok(())
    }

    fn issue_subquery(&mut self, query: PendingSubquery) -> WalkProgress {
        if let Err(reason) = self.reserve_subquery_slot() {
            return WalkProgress::Terminal(SecurityStatus::Bogus(reason));
        }
        WalkProgress::NeedQuery(query)
    }

    /// Evaluate a single [`ValidationStep`] against authenticated `auth_zone`
    /// without mutating answer-aggregation fields until the caller commits.
    fn evaluate_step_with_zone(
        &mut self,
        step: &ValidationStep,
        auth_zone_key: &CanonicalName,
        now: UnixTime,
        crypto: &dyn DnssecCrypto,
    ) -> StepOutcome {
        let auth_zone = auth_zone_key.as_name();
        let zone_keys =
            match active_secure_zone(&self.known_zones, auth_zone_key, self.session_start, now) {
                Ok((keys, _)) => keys,
                Err(reason) => return StepOutcome::Bogus(reason),
            };
        let mut eval = EvalCtx {
            now,
            crypto,
            limits: &mut self.limits,
        };

        match step {
            ValidationStep::VerifyPositiveRrset {
                owner,
                rtype,
                filter,
            } => {
                // Enforce zone-cut authority scope for partitioned `NSEC` subsets
                // (RFC 4035 §§3, 5.3.2): apex (`SOA`) NSEC MUST be signed by
                // `owner` itself; parent delegation (`NS && !SOA`) NSEC MUST be
                // signed by a strict ancestor zone above `owner`.
                let filter_scope_valid = match filter {
                    PositiveRrsetFilter::ApexNsec => *owner == *auth_zone,
                    PositiveRrsetFilter::ParentDelegationNsec => {
                        owner.is_strict_subdomain_of(auth_zone)
                    }
                    PositiveRrsetFilter::All | PositiveRrsetFilter::InZoneNsec => true,
                };
                if !filter_scope_valid {
                    return StepOutcome::Bogus(BogusReason::SignerZoneMismatch);
                }

                let rrset: Vec<&Record> = self
                    .initial_message
                    .answers
                    .iter()
                    .filter(|rr| {
                        rr.class == self.qclass
                            && rr.name == *owner
                            && rr.rtype() == *rtype
                            && filter.matches_record(rr)
                    })
                    .collect();

                let mut ctx = eval.rrsig_ctx();
                let meta = match verify_rrset_signatures(
                    RrsetTarget {
                        owner,
                        class: self.qclass,
                        rtype: *rtype,
                    },
                    &rrset,
                    &self.initial_message.answers,
                    auth_zone,
                    zone_keys.keys.as_ref(),
                    WildcardPolicy::Allow,
                    &mut ctx,
                ) {
                    RrsigVerifyOutcome::Verified(meta) => meta,
                    RrsigVerifyOutcome::Bogus(reason) => return StepOutcome::Bogus(reason),
                };

                let mut step_bounds =
                    LifetimeBounds::new(meta.clamped_ttl, meta.sig_remaining_secs);
                let mut wildcard_expanded = false;
                let mut consumed_denials = ConsumedAuthorityDenials::default();

                // RFC 4035 §5.3.4 / RFC 5155 §8.8: wildcard-expanded RRsets
                // MUST also prove that no closer name exists.
                if let Some(wildcard_source) = &meta.wildcard_source {
                    wildcard_expanded = true;
                    let (verdict, consumed) = verify_wildcard_expansion_proof(
                        &DenialAuthScope {
                            qclass: self.qclass,
                            zone: auth_zone,
                            zone_keys: &zone_keys.keys,
                            authorities: &self.initial_message.authorities,
                        },
                        owner,
                        wildcard_source,
                        &mut eval,
                    );
                    match verdict {
                        DenialVerdict::Secure(denial_bounds) => {
                            step_bounds = step_bounds.min(denial_bounds);
                            consumed_denials = consumed;
                        }
                        DenialVerdict::OptOutInsecure(denial_bounds) => {
                            return StepOutcome::OptOutInsecure {
                                bounds: step_bounds.min(denial_bounds),
                                consumed_denials: consumed,
                            };
                        }
                        DenialVerdict::Bogus(reason) => return StepOutcome::Bogus(reason),
                    }
                }

                StepOutcome::Secure {
                    bounds: step_bounds,
                    wildcard_expanded,
                    consumed_denials,
                    upgrade_nodata_target: None,
                }
            }
            ValidationStep::VerifyNegative {
                target,
                qtype,
                rcode,
                allow_verified_referral,
            } => {
                let scope = DenialAuthScope {
                    qclass: self.qclass,
                    zone: auth_zone,
                    zone_keys: &zone_keys.keys,
                    authorities: &self.initial_message.authorities,
                };
                let verified_auth = {
                    let mut auth_ctx = eval.rrsig_ctx();
                    match verify_authority_denial_records(&scope, &mut auth_ctx) {
                        Ok(records) => records,
                        Err(reason) => return StepOutcome::Bogus(reason),
                    }
                };

                let verdict = {
                    let mut nsec3_ctx = eval.nsec3_ctx();
                    match rcode {
                        Rcode::NxDomain => evaluate_denial(
                            &verified_auth,
                            |nsecs| verify_nsec_nxdomain(auth_zone, target, nsecs),
                            |nsec3s, nsec3_ctx| {
                                verify_nsec3_nxdomain(auth_zone, target, nsec3s, nsec3_ctx)
                            },
                            BogusReason::InvalidNxdomainProof,
                            &mut nsec3_ctx,
                        ),
                        _ => evaluate_denial(
                            &verified_auth,
                            |nsecs| verify_nsec_nodata(auth_zone, target, *qtype, nsecs),
                            |nsec3s, nsec3_ctx| {
                                verify_nsec3_nodata(auth_zone, target, *qtype, nsec3s, nsec3_ctx)
                            },
                            BogusReason::InvalidNodataProof,
                            &mut nsec3_ctx,
                        ),
                    }
                };

                match verdict {
                    DenialVerdict::Secure(bounds) => StepOutcome::Secure {
                        bounds,
                        wildcard_expanded: false,
                        consumed_denials: ConsumedAuthorityDenials::default(),
                        upgrade_nodata_target: allow_verified_referral.then(|| target.clone()),
                    },
                    DenialVerdict::OptOutInsecure(bounds) => StepOutcome::OptOutInsecure {
                        bounds,
                        consumed_denials: ConsumedAuthorityDenials::default(),
                    },
                    DenialVerdict::Bogus(reason) => {
                        if *allow_verified_referral
                            && !reason.is_clock_or_budget_fatal()
                            && !matches!(reason, BogusReason::Nsec3IterationsExceeded { .. })
                        {
                            match has_authenticated_delegation_referral(
                                &scope,
                                target,
                                &verified_auth,
                                &self.consumed_authority_denials,
                                &mut eval,
                            ) {
                                Ok(Some(bounds)) => return StepOutcome::VerifiedReferral(bounds),
                                Ok(None) => {}
                                Err(fatal) => return StepOutcome::Bogus(fatal),
                            }
                        }
                        StepOutcome::Bogus(reason)
                    }
                }
            }
        }
    }

    fn merge_min_bounds(
        &mut self,
        bounds: LifetimeBounds,
        now: UnixTime,
    ) -> Result<(), BogusReason> {
        let merged = match self.min_bounds {
            Some(prev) => prev.remaining_at(now)?.min(bounds),
            None => bounds,
        };
        self.min_bounds = Some(TimedBounds::new(merged, now));
        Ok(())
    }

    fn commit_secure_step(
        &mut self,
        bounds: LifetimeBounds,
        wildcard_expanded: bool,
        consumed_denials: ConsumedAuthorityDenials,
        upgrade_nodata_target: Option<Name>,
        now: UnixTime,
    ) -> Result<(), BogusReason> {
        self.merge_min_bounds(bounds, now)?;
        self.saw_secure_step = true;
        self.wildcard_expanded |= wildcard_expanded;
        self.consumed_authority_denials.extend(consumed_denials);
        if let Some(final_name) = upgrade_nodata_target {
            self.answer_kind = Some(ValidatedAnswerKind::NoData { final_name });
        }
        Ok(())
    }

    pub(super) fn record_learned_zone(
        &mut self,
        zone: &CanonicalName,
        trust: ZoneTrust,
        now: UnixTime,
    ) {
        let status = match &trust {
            ZoneTrust::Secure(keys) => SessionZoneStatus::Secure {
                keys: keys.clone(),
                verified_at: Some(now),
            },
            ZoneTrust::Insecure { reason, ttl } => SessionZoneStatus::Insecure {
                reason: *reason,
                ttl: *ttl,
                verified_at: Some(now),
            },
        };
        self.known_zones.insert(zone.clone(), status);
        self.learned_zones.retain(|entry| entry.zone != *zone);
        self.learned_zones.push(RecordedZoneUpdate {
            zone: zone.clone(),
            trust,
            verified_at: now,
        });
    }

    fn record_insecure(&mut self, reason: InsecureReason) {
        if self.saw_insecure_reason.is_none() {
            self.saw_insecure_reason = Some(reason);
        }
    }

    fn finalize_all_steps(&mut self, now: UnixTime) -> DnssecAction {
        let adjusted_bounds = match self.min_bounds {
            Some(timed) => match timed.remaining_at(now) {
                Ok(bounds) => Some(bounds),
                Err(reason) => return self.finish(SecurityStatus::Bogus(reason), now),
            },
            None => None,
        };

        if let Some(reason) = self.saw_insecure_reason {
            let final_reason = if self.saw_secure_step && reason != InsecureReason::Nsec3OptOut {
                InsecureReason::InsecureChainTarget
            } else {
                reason
            };
            return self.finish(SecurityStatus::Insecure(final_reason), now);
        }

        // Defense in depth: never return `Secure` unless at least one step was
        // cryptographically verified and an answer classification was established.
        let (true, Some(kind), Some(bounds)) = (
            self.saw_secure_step,
            self.answer_kind.take(),
            adjusted_bounds,
        ) else {
            return self.finish(SecurityStatus::Bogus(BogusReason::MissingRrsig), now);
        };

        self.finish(
            SecurityStatus::Secure(ValidatedResponse {
                kind,
                effective_ttl: bounds.ttl,
                min_sig_remaining_secs: bounds.sig_remaining_secs,
                wildcard_expanded: self.wildcard_expanded,
            }),
            now,
        )
    }
}

enum WalkProgress {
    Continue,
    NeedQuery(PendingSubquery),
    Terminal(SecurityStatus),
}

enum StepOutcome {
    Secure {
        bounds: LifetimeBounds,
        wildcard_expanded: bool,
        consumed_denials: ConsumedAuthorityDenials,
        upgrade_nodata_target: Option<Name>,
    },
    VerifiedReferral(LifetimeBounds),
    OptOutInsecure {
        bounds: LifetimeBounds,
        consumed_denials: ConsumedAuthorityDenials,
    },
    Bogus(BogusReason),
}

/// Build the ordered top-down canonical domain path from `anchor_zone` to
/// `target` (`target` must be a subdomain of `anchor_zone`).
fn build_zone_path(anchor_zone: &Name, target: &Name) -> Vec<CanonicalName> {
    let mut rev = Vec::new();
    let mut current = target.to_lowercase();
    while current != *anchor_zone {
        let Some(parent) = current.parent() else {
            break;
        };
        rev.push(CanonicalName::from_lowercase(current));
        current = parent;
    }
    rev.push(CanonicalName::from_lowercase(current));
    rev.reverse();
    rev
}

fn is_insecure_fresh(
    ttl: u32,
    verified_at: Option<UnixTime>,
    session_start: Option<UnixTime>,
    now: UnixTime,
) -> bool {
    let anchor = verified_at.or(session_start).unwrap_or(now);
    now >= anchor && now.seconds().saturating_sub(anchor.seconds()) <= i64::from(ttl)
}

fn secure_zone_bounds(
    keys: &ValidatedZoneKeys,
    verified_at: Option<UnixTime>,
    session_start: Option<UnixTime>,
    now: UnixTime,
) -> Result<LifetimeBounds, BogusReason> {
    let anchor_time = verified_at.or(session_start).unwrap_or(now);
    TimedBounds::new(
        LifetimeBounds::new(keys.ttl, keys.sig_remaining_secs),
        anchor_time,
    )
    .remaining_at(now)
}

/// Look up an authenticated `Secure` zone's keys and compute their elapsed-time
/// adjusted lifetime bounds at `now` (RFC 4035 §§5.3.1, 5.3.3).
///
/// Fails closed with [`BogusReason::SignatureTimeInvalid`] if the zone's
/// `DNSKEY` signature has expired since `verified_at` (or `session_start` for
/// snapshot-imported zones) or if `now` stepped backward before `anchor_time`.
pub(super) fn active_secure_zone<'a>(
    known_zones: &'a BTreeMap<CanonicalName, SessionZoneStatus>,
    zone: &CanonicalName,
    session_start: Option<UnixTime>,
    now: UnixTime,
) -> Result<(&'a ValidatedZoneKeys, LifetimeBounds), BogusReason> {
    let Some(SessionZoneStatus::Secure { keys, verified_at }) = known_zones.get(zone) else {
        return Err(BogusReason::DnskeyAuthenticationFailed);
    };
    let bounds = secure_zone_bounds(keys, *verified_at, session_start, now)?;
    Ok((keys, bounds))
}
