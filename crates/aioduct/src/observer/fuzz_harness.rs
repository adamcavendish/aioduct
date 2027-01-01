//! Deterministic, zero-network fuzz harness for observer lifecycles.
//!
//! Covers:
//! - Track A (`observer/continuation.rs`): `RequestObservationHandle`,
//!   `RequestAttemptCounter`, `AttemptObserver`, `AcquisitionPhases`,
//!   `AcquisitionPhaseScope`, `RateLimitAdmission`, `AttemptBackoff`,
//!   `AttemptCleanup`, `count_original_data`, and `attach_to_response` across
//!   both `SendMode` and `LocalMode`.
//! - Track B (`observer/connection_owner.rs` + `observer/transport.rs`):
//!   `ConnectionObservationOwner`, `EstablishmentScope`, `ConnectAttemptScope`,
//!   `ConnectAttemptObserver`, `EligibilityChange`, and `TransportObservation`.
//! - Track C (`observer/host.rs` + observer value types):
//!   `HostRequestObservation` lifecycle and `EndpointIdentity` / `ConnectAttempt`
//!   / `Interest` formatting and canonicalization helpers.

use std::collections::VecDeque;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use http::uri::Authority;
use http::{Method, StatusCode, Uri, Version};
use http_body::{Body, Frame};
use parking_lot::Mutex;

use super::connection_owner::{
    ConnectAttemptObserver, ConnectionObservationOwner, EligibilityChange, EstablishmentScope,
};
use super::continuation::{
    AcquisitionPhases, AttemptObserver, RequestAttemptCounter, RequestObservationHandle,
};
use super::host::HostRequestObservation;
use super::transport::TransportObservation;
use super::{
    AttemptEvent, ChannelDetachReason, ChannelHandoffInfo, ChannelHandoffMode, ChannelIoEvent,
    ChannelIoOperation, CleanupState, ConnectAttempt, ConnectionAcquisitionEvent,
    ConnectionAcquisitionPhase, ConnectionAcquisitionResource, ConnectionAssociation,
    ConnectionEstablishmentPhase, ConnectionObservation, ConnectionObservationEvent,
    DialAssociation, EndpointIdentity, Interest, Observer, PhaseSkipReason, PoolLookupResult,
    RateLimitState, RequestBodyEvent, RequestFinish, RequestFinishReason, RequestInfo,
    RequestObservation, RequestStart, ResponseBodyEvent, ResponseChannelHandoffEvent,
    ResponseDisposition, ResponseHeaders, ResponseInfo, ResponseSource, ResponseSseEvent,
    RetryReason, SseStatisticsSnapshot, TransportKind,
};
use crate::error::{AioductError, IoError};
use crate::mode::{ExecutionMode, LocalMode, SendMode};
use crate::response::{Response, ResponseBody};
use crate::sse::{SseEvent, SseMessage};

/// Operation for Track A (`observer/continuation.rs`).
#[derive(Clone, Debug)]
pub enum FuzzContinuationOp {
    StartAttempt,
    RateLimit {
        admit: bool,
    },
    Backoff {
        delay_ms: u16,
        complete: bool,
    },
    Cleanup {
        outcome: u8,
        bytes: u64,
    },
    ResponseDisposition {
        disposition: u8,
        status: u16,
        version: u8,
        source: u8,
    },
    AttemptFailed {
        error_kind: u8,
        attempt_override: Option<u64>,
    },
    TransportRetry {
        error_kind: u8,
        reason_kind: u8,
        status: u16,
    },
    RetryScheduled {
        reason_kind: u8,
        status: u16,
        error_kind: u8,
    },
    AcqPhaseScope {
        phase: u8,
        outcome: u8,
        double_finish: bool,
    },
    AcqPhasesRun {
        phases: Vec<(u8, u8)>,
        drop_active: bool,
    },
    AcqLateScopeComplete {
        phase: u8,
        complete: bool,
    },
    AcqSkip {
        phase: u8,
        reason: u8,
    },
    AcqPoolLookup {
        result: u8,
    },
    AcqAcquired {
        stream: bool,
        reused: bool,
        version: u8,
        endpoint: Option<(bool, [u8; 16], u16, u64)>,
    },
    LinkDial {
        conn_interest_bits: u32,
    },
    RequestBodyEnded {
        bytes: u64,
    },
    RequestBodyFailed {
        error_kind: u8,
    },
    ObserveHeaders {
        status: u16,
        version: u8,
        has_version: bool,
        source: u8,
    },
    AttachResponseBody {
        awaiting_handoff: bool,
        chunk_sizes: Vec<u16>,
        error_at_end: bool,
        poll_count: u8,
        call_handoff: bool,
    },
    FinishEnded,
    FinishFailed {
        error_kind: u8,
    },
    DropHandle,
}

/// Operation for Track B (`observer/connection_owner.rs` + `observer/transport.rs`).
#[derive(Clone, Debug)]
pub enum FuzzConnectionOp {
    NewEstablishmentScope,
    ScopeFailed {
        error_kind: u8,
    },
    ScopeResult {
        is_err: bool,
        error_kind: u8,
    },
    DropEstablishmentScope,
    OwnerEstablishmentFailed {
        error_kind: u8,
    },
    EmitEstablished {
        version_kind: u8,
    },
    EmitPhaseStarted {
        phase: u8,
    },
    EmitPhaseCompleted {
        phase: u8,
    },
    ConnectAttemptScopeRun {
        seq: u32,
        quic: bool,
        ipv6: bool,
        octets: [u8; 16],
        port: u16,
        generation: Option<u64>,
        outcome: u8,
        select: bool,
    },
    ReserveEligibility {
        reusable: bool,
    },
    DispatchEligibility {
        index: u8,
    },
    DropEligibility {
        index: u8,
    },
    Closed {
        with_error: bool,
        error_kind: u8,
    },
    Detached,
    TransportLifecycle {
        established: bool,
        driver_error: Option<u8>,
        drop_io_first: bool,
        extra_driver_ended: bool,
    },
}

/// Operation for Track C (`observer/host.rs`).
#[derive(Clone, Debug)]
pub enum FuzzHostOp {
    AttemptStarted,
    ObserveHeaders {
        status: u16,
    },
    ExecutionFailed {
        error_kind: u8,
    },
    BodyEnded,
    BodyFailed {
        error_kind: u8,
    },
    BodyAbandoned,
    SseStarted,
    SseError {
        error_kind: u8,
    },
    SseFailed {
        error_kind: u8,
    },
    SseEventDelivered {
        is_message: bool,
        event_name: String,
        data: String,
    },
    SseBuffered {
        bytes: usize,
    },
    SseEnded,
    SseAbandoned,
    CloneHandle,
    DropClone {
        index: u8,
    },
}

// ── Shared deterministic constructors ───────────────────────────────────────

const ALL_INTERESTS: &[Interest] = &[
    Interest::REQUEST_START,
    Interest::RESPONSE_HEADERS,
    Interest::REQUEST_FINISH,
    Interest::ATTEMPT,
    Interest::CONNECTION_ACQUISITION,
    Interest::REQUEST_BODY,
    Interest::RESPONSE_BODY,
    Interest::RESPONSE_BODY_BYTES,
    Interest::SSE_LIFECYCLE,
    Interest::RESPONSE_CHANNEL_HANDOFF,
    Interest::CHANNEL_LIFECYCLE,
    Interest::SSE_STATISTICS,
    Interest::CHANNEL_BYTES,
    Interest::CONNECTION_LIFECYCLE,
    Interest::CONNECTION_ESTABLISHMENT,
];

fn interest_from_bits(raw: u32) -> Interest {
    let mut interest = Interest::EMPTY;
    for (idx, bit) in ALL_INTERESTS.iter().enumerate() {
        if (raw & (1u32 << idx)) != 0 {
            interest |= *bit;
        }
    }
    interest
}

fn effective_interest(raw: Interest) -> Interest {
    let mut interest = raw;
    if interest.contains(Interest::RESPONSE_BODY_BYTES) {
        interest |= Interest::REQUEST_FINISH;
    }
    if interest.contains(Interest::SSE_STATISTICS) {
        interest |= Interest::SSE_LIFECYCLE;
    }
    if interest.contains(Interest::CHANNEL_BYTES) {
        interest |= Interest::CHANNEL_LIFECYCLE;
    }
    interest
}

fn make_error(kind: u8) -> AioductError {
    match kind % 5 {
        0 => AioductError::Timeout,
        1 => AioductError::ConnectTimeout,
        2 => AioductError::BodyStream {
            message: String::from("fuzz body stream error"),
        },
        3 => AioductError::Io(IoError::new(
            std::io::ErrorKind::ConnectionReset,
            String::from("fuzz io error"),
        )),
        _ => AioductError::Io(IoError::new(
            std::io::ErrorKind::UnexpectedEof,
            String::from("fuzz eof error"),
        )),
    }
}

fn make_method(kind: u8) -> Method {
    match kind % 7 {
        0 => Method::GET,
        1 => Method::POST,
        2 => Method::PUT,
        3 => Method::DELETE,
        4 => Method::HEAD,
        5 => Method::OPTIONS,
        _ => Method::PATCH,
    }
}

fn make_uri(raw: &str) -> Uri {
    raw.parse::<Uri>()
        .unwrap_or_else(|_| Uri::from_static("https://example.com/"))
}

fn make_status(code: u16) -> StatusCode {
    StatusCode::from_u16(code).unwrap_or(StatusCode::OK)
}

fn make_version(kind: u8) -> Version {
    match kind % 5 {
        0 => Version::HTTP_09,
        1 => Version::HTTP_10,
        2 => Version::HTTP_11,
        3 => Version::HTTP_2,
        _ => Version::HTTP_3,
    }
}

fn make_response_source(kind: u8) -> ResponseSource {
    match kind % 4 {
        0 => ResponseSource::Transport,
        1 => ResponseSource::CacheHit,
        2 => ResponseSource::CacheRevalidated,
        _ => ResponseSource::CacheStaleIfError,
    }
}

fn make_response_info(
    status: u16,
    version_kind: u8,
    has_version: bool,
    source_kind: u8,
) -> ResponseInfo {
    ResponseInfo {
        status: make_status(status),
        version: has_version.then(|| make_version(version_kind)),
        source: make_response_source(source_kind),
    }
}

fn make_socket_addr(ipv6: bool, octets: [u8; 16], port: u16) -> SocketAddr {
    if ipv6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port)
    } else {
        SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3])),
            port,
        )
    }
}

fn make_endpoint(ipv6: bool, octets: [u8; 16], port: u16, generation: u64) -> EndpointIdentity {
    EndpointIdentity {
        address: make_socket_addr(ipv6, octets, port),
        generation,
    }
}

fn make_connect_attempt(
    sequence: u32,
    quic: bool,
    ipv6: bool,
    octets: [u8; 16],
    port: u16,
    generation: Option<u64>,
) -> ConnectAttempt {
    ConnectAttempt {
        sequence,
        kind: if quic {
            TransportKind::Quic
        } else {
            TransportKind::Tcp
        },
        remote_addr: make_socket_addr(ipv6, octets, port),
        generation,
    }
}

fn make_acquisition_phase(kind: u8) -> ConnectionAcquisitionPhase {
    match kind % 8 {
        0 => ConnectionAcquisitionPhase::PoolLookup,
        1 => ConnectionAcquisitionPhase::PoolWait,
        2 => ConnectionAcquisitionPhase::Dns,
        3 => ConnectionAcquisitionPhase::TcpConnect,
        4 => ConnectionAcquisitionPhase::QuicConnect,
        5 => ConnectionAcquisitionPhase::TlsHandshake,
        6 => ConnectionAcquisitionPhase::ProxyConnect,
        _ => ConnectionAcquisitionPhase::StreamAcquire,
    }
}

fn make_establishment_phase(kind: u8) -> ConnectionEstablishmentPhase {
    match kind % 5 {
        0 => ConnectionEstablishmentPhase::Dns,
        1 => ConnectionEstablishmentPhase::TcpConnect,
        2 => ConnectionEstablishmentPhase::QuicConnect,
        3 => ConnectionEstablishmentPhase::TlsHandshake,
        _ => ConnectionEstablishmentPhase::ProxyConnect,
    }
}

fn make_skip_reason(kind: u8) -> PhaseSkipReason {
    match kind % 3 {
        0 => PhaseSkipReason::NotApplicable,
        1 => PhaseSkipReason::BypassedByConfiguration,
        _ => PhaseSkipReason::Unsupported,
    }
}

fn make_pool_lookup_result(kind: u8) -> PoolLookupResult {
    match kind % 3 {
        0 => PoolLookupResult::Hit,
        1 => PoolLookupResult::Coalesced,
        _ => PoolLookupResult::Miss,
    }
}

fn make_disposition(kind: u8) -> ResponseDisposition {
    match kind % 5 {
        0 => ResponseDisposition::Retry,
        1 => ResponseDisposition::Redirect,
        2 => ResponseDisposition::AuthenticationReplay,
        3 => ResponseDisposition::CacheRevalidation,
        _ => ResponseDisposition::StaleIfError,
    }
}

fn make_retry_reason<'a>(kind: u8, status: u16, error: &'a AioductError) -> RetryReason<'a> {
    match kind % 4 {
        0 => RetryReason::ResponseStatus(make_status(status)),
        1 => RetryReason::Error { error },
        2 => RetryReason::StaleConnection,
        _ => RetryReason::Policy,
    }
}

fn make_cleanup_state<'a>(kind: u8, error: &'a AioductError) -> CleanupState<'a> {
    match kind % 3 {
        0 => CleanupState::Drained,
        1 => CleanupState::Stopped,
        _ => CleanupState::Failed { error },
    }
}

// ── Deterministic recording observers ───────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FinishKind {
    Ended,
    Failed,
    ConsumerAbandoned,
    ExecutionAbandoned,
    HandedOff,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResponseBodyKind {
    Ended,
    Failed,
    Abandoned,
    HandedOff,
}

#[derive(Default)]
struct RequestRecord {
    starts: u64,
    headers: u64,
    headers_all_transport_unknown_version: bool,
    finishes: Vec<(FinishKind, Option<ResponseInfo>, u64, Option<u64>)>,
    attempt_events: u64,
    attempt_failed_seen: Vec<u64>,
    attempt_rate_limit_started: u64,
    attempt_rate_limit_ended: u64,
    attempt_backoff_started: u64,
    attempt_backoff_ended: u64,
    attempt_cleanup_started: u64,
    attempt_cleanup_ended: u64,
    acq_events: u64,
    acq_phases_open: Vec<(u64, ConnectionAcquisitionPhase)>,
    acq_phase_events: Vec<(u64, ConnectionAcquisitionPhase, u8)>,
    acq_dial_links: Vec<(u64, DialAssociation)>,
    request_body_events: u64,
    response_body_events: Vec<ResponseBodyKind>,
    sse_started: u64,
    sse_errors: u64,
    sse_ended: u64,
    sse_abandoned: u64,
    sse_saw_some_stats: bool,
    sse_saw_none_stats: bool,
    sse_last_stats: Option<SseStatisticsSnapshot>,
    sse_max_peak_buffered: usize,
    sse_error_out_of_order: bool,
    channel_handoff_events: u64,
    channel_io_events: u64,
}

impl RequestRecord {
    fn new() -> Self {
        Self {
            headers_all_transport_unknown_version: true,
            ..Self::default()
        }
    }

    fn record_sse_stats(&mut self, statistics: Option<&SseStatisticsSnapshot>) {
        if let Some(stats) = statistics {
            self.sse_saw_some_stats = true;
            assert!(stats.peak_buffered_input_bytes >= stats.buffered_input_bytes);
            assert!(stats.peak_buffered_input_bytes >= self.sse_max_peak_buffered);
            self.sse_max_peak_buffered = stats.peak_buffered_input_bytes;
            self.sse_last_stats = Some(*stats);
        } else {
            self.sse_saw_none_stats = true;
        }
    }

    fn assert_interest_respect(&self, effective: Interest) {
        if !effective.contains(Interest::REQUEST_START) {
            assert_eq!(self.starts, 0, "REQUEST_START delivered without interest");
        }
        if !effective.contains(Interest::RESPONSE_HEADERS) {
            assert_eq!(
                self.headers, 0,
                "RESPONSE_HEADERS delivered without interest"
            );
        }
        if !effective.contains(Interest::REQUEST_FINISH) {
            assert!(
                self.finishes.is_empty(),
                "REQUEST_FINISH delivered without interest"
            );
        }
        if !effective.contains(Interest::ATTEMPT) {
            assert_eq!(self.attempt_events, 0, "ATTEMPT delivered without interest");
        }
        if !effective.contains(Interest::CONNECTION_ACQUISITION) {
            assert_eq!(
                self.acq_events, 0,
                "CONNECTION_ACQUISITION delivered without interest"
            );
        }
        if !effective.contains(Interest::REQUEST_BODY) {
            assert_eq!(
                self.request_body_events, 0,
                "REQUEST_BODY delivered without interest"
            );
        }
        if !effective.contains(Interest::RESPONSE_BODY) {
            assert!(
                self.response_body_events.is_empty(),
                "RESPONSE_BODY delivered without interest"
            );
        }
        if !effective.contains(Interest::SSE_LIFECYCLE) {
            assert_eq!(
                self.sse_started + self.sse_errors + self.sse_ended + self.sse_abandoned,
                0,
                "SSE_LIFECYCLE delivered without interest"
            );
        }
        if !effective.contains(Interest::SSE_STATISTICS) {
            assert!(
                !self.sse_saw_some_stats,
                "SSE_STATISTICS delivered without interest"
            );
        }
        if !effective.contains(Interest::RESPONSE_CHANNEL_HANDOFF) {
            assert_eq!(
                self.channel_handoff_events, 0,
                "RESPONSE_CHANNEL_HANDOFF delivered without interest"
            );
        }
        if !effective.contains(Interest::CHANNEL_LIFECYCLE) {
            assert_eq!(
                self.channel_io_events, 0,
                "CHANNEL_LIFECYCLE delivered without interest"
            );
        }
    }
}

#[derive(Default)]
struct ConnectionRecord {
    dial_links: Vec<DialAssociation>,
    connect_started: u32,
    connect_succeeded: u32,
    connect_selected: u32,
    connect_failed: u32,
    connect_cancelled: u32,
    phase_started: u32,
    phase_completed: u32,
    established: u32,
    establishment_failed: u32,
    establishment_cancelled: u32,
    eligibility_changes: Vec<(bool, u64)>,
    closed: u32,
    detached: u32,
    events_after_lifecycle_terminal: u32,
}

impl ConnectionRecord {
    fn establishment_terminals(&self) -> u32 {
        self.established + self.establishment_failed + self.establishment_cancelled
    }

    fn lifecycle_terminals(&self) -> u32 {
        self.closed + self.detached
    }

    fn assert_interest_respect(&self, interest: Interest) {
        if !interest.contains(Interest::CONNECTION_ESTABLISHMENT) {
            assert_eq!(self.connect_started, 0);
            assert_eq!(self.connect_succeeded, 0);
            assert_eq!(self.connect_selected, 0);
            assert_eq!(self.connect_failed, 0);
            assert_eq!(self.connect_cancelled, 0);
            assert_eq!(self.phase_started, 0);
            assert_eq!(self.phase_completed, 0);
            // `Established` is intentionally emitted for `CONNECTION_LIFECYCLE`
            // subscribers as well (see `pool/connection.rs::observe_established`).
            assert_eq!(self.establishment_failed, 0);
            assert_eq!(self.establishment_cancelled, 0);
            assert!(self.dial_links.is_empty());
        }
        if !interest.contains(Interest::CONNECTION_LIFECYCLE) {
            assert!(self.eligibility_changes.is_empty());
            assert_eq!(self.closed, 0);
            assert_eq!(self.detached, 0);
        }
        if !interest.intersects(Interest::CONNECTION_LIFECYCLE | Interest::CONNECTION_ESTABLISHMENT)
        {
            assert_eq!(self.established, 0);
        }
    }
}

fn precision_from_bits(bits: u32) -> super::TimingPrecision {
    if bits & (1 << 31) != 0 {
        super::TimingPrecision::Precise
    } else {
        super::TimingPrecision::Coarse
    }
}

struct RecordingRequestObs {
    record: Arc<Mutex<RequestRecord>>,
    expected_precision: super::TimingPrecision,
}

impl RequestObservation for RecordingRequestObs {
    fn on_request_start(&self, event: &RequestStart<'_>) {
        assert_eq!(event.at.precision(), self.expected_precision);
        let mut rec = self.record.lock();
        rec.starts = rec.starts.saturating_add(1);
    }

    fn on_response_headers(&self, event: &ResponseHeaders) {
        assert_eq!(event.at.precision(), self.expected_precision);
        let mut rec = self.record.lock();
        rec.headers = rec.headers.saturating_add(1);
        if event.response.version.is_some() || event.response.source != ResponseSource::Transport {
            rec.headers_all_transport_unknown_version = false;
        }
    }

    fn on_request_finish(&self, event: &RequestFinish<'_>) {
        assert_eq!(event.at.precision(), self.expected_precision);
        let kind = match event.reason {
            RequestFinishReason::Ended => FinishKind::Ended,
            RequestFinishReason::Failed { .. } => FinishKind::Failed,
            RequestFinishReason::ConsumerAbandoned => FinishKind::ConsumerAbandoned,
            RequestFinishReason::ExecutionAbandoned => FinishKind::ExecutionAbandoned,
            RequestFinishReason::HandedOff => FinishKind::HandedOff,
        };
        self.record.lock().finishes.push((
            kind,
            event.response,
            event.attempt_count,
            event.original_data_bytes,
        ));
    }

    fn on_attempt(&self, event: &AttemptEvent<'_>) {
        let mut rec = self.record.lock();
        rec.attempt_events = rec.attempt_events.saturating_add(1);
        match event {
            AttemptEvent::RateLimit { state, at, .. } => {
                assert_eq!(at.precision(), self.expected_precision);
                match state {
                    RateLimitState::Started => {
                        rec.attempt_rate_limit_started += 1;
                    }
                    RateLimitState::Admitted | RateLimitState::Cancelled => {
                        rec.attempt_rate_limit_ended += 1;
                    }
                }
            }
            AttemptEvent::Backoff { state, at, .. } => {
                assert_eq!(at.precision(), self.expected_precision);
                match state {
                    super::BackoffState::Started => {
                        rec.attempt_backoff_started += 1;
                    }
                    super::BackoffState::Completed | super::BackoffState::Cancelled => {
                        rec.attempt_backoff_ended += 1;
                    }
                }
            }
            AttemptEvent::CleanupStarted { at, .. } => {
                assert_eq!(at.precision(), self.expected_precision);
                rec.attempt_cleanup_started += 1;
            }
            AttemptEvent::Cleanup { at, .. } => {
                assert_eq!(at.precision(), self.expected_precision);
                rec.attempt_cleanup_ended += 1;
            }
            AttemptEvent::Failed { attempt, at, .. } => {
                assert_eq!(at.precision(), self.expected_precision);
                rec.attempt_failed_seen.push(*attempt);
            }
            AttemptEvent::Started { at, .. }
            | AttemptEvent::ResponseDisposition { at, .. }
            | AttemptEvent::RetryScheduled { at, .. } => {
                assert_eq!(at.precision(), self.expected_precision);
            }
        }
    }

    fn on_connection_acquisition(&self, event: &ConnectionAcquisitionEvent<'_>) {
        let mut rec = self.record.lock();
        rec.acq_events = rec.acq_events.saturating_add(1);
        match event {
            ConnectionAcquisitionEvent::PhaseStarted { attempt, phase, at } => {
                assert_eq!(at.precision(), self.expected_precision);
                rec.acq_phases_open.push((*attempt, *phase));
            }
            ConnectionAcquisitionEvent::PhaseCompleted { attempt, phase, at } => {
                assert_eq!(at.precision(), self.expected_precision);
                if let Some(pos) = rec
                    .acq_phases_open
                    .iter()
                    .position(|p| *p == (*attempt, *phase))
                {
                    rec.acq_phases_open.remove(pos);
                }
                rec.acq_phase_events.push((*attempt, *phase, 1));
            }
            ConnectionAcquisitionEvent::Failed {
                attempt, phase, at, ..
            } => {
                assert_eq!(at.precision(), self.expected_precision);
                if let Some(pos) = rec
                    .acq_phases_open
                    .iter()
                    .position(|p| *p == (*attempt, *phase))
                {
                    rec.acq_phases_open.remove(pos);
                }
                rec.acq_phase_events.push((*attempt, *phase, 2));
            }
            ConnectionAcquisitionEvent::Cancelled { attempt, phase, at } => {
                assert_eq!(at.precision(), self.expected_precision);
                if let Some(pos) = rec
                    .acq_phases_open
                    .iter()
                    .position(|p| *p == (*attempt, *phase))
                {
                    rec.acq_phases_open.remove(pos);
                }
                rec.acq_phase_events.push((*attempt, *phase, 3));
            }
            ConnectionAcquisitionEvent::DialLinked { attempt, dial, at } => {
                assert_eq!(at.precision(), self.expected_precision);
                rec.acq_dial_links.push((*attempt, *dial));
            }
            ConnectionAcquisitionEvent::PoolLookup { at, .. }
            | ConnectionAcquisitionEvent::ConnectionAcquired { at, .. } => {
                assert_eq!(at.precision(), self.expected_precision);
            }
            ConnectionAcquisitionEvent::PhaseSkipped { .. } => {}
        }
    }

    fn on_request_body(&self, event: &RequestBodyEvent<'_>) {
        let at = match *event {
            RequestBodyEvent::Ended { at, .. } | RequestBodyEvent::Failed { at, .. } => at,
        };
        assert_eq!(at.precision(), self.expected_precision);
        self.record.lock().request_body_events += 1;
    }

    fn on_response_body(&self, event: &ResponseBodyEvent<'_>) {
        let (kind, at) = match *event {
            ResponseBodyEvent::Ended { at } => (ResponseBodyKind::Ended, at),
            ResponseBodyEvent::Failed { at, .. } => (ResponseBodyKind::Failed, at),
            ResponseBodyEvent::Abandoned { at } => (ResponseBodyKind::Abandoned, at),
            ResponseBodyEvent::HandedOff { at } => (ResponseBodyKind::HandedOff, at),
        };
        assert_eq!(at.precision(), self.expected_precision);
        self.record.lock().response_body_events.push(kind);
    }

    fn on_response_sse(&self, event: ResponseSseEvent<'_>) {
        let mut rec = self.record.lock();
        match event {
            ResponseSseEvent::Started => {
                rec.sse_started += 1;
            }
            ResponseSseEvent::Error { statistics, .. } => {
                if rec.sse_started == 0 || (rec.sse_ended + rec.sse_abandoned) > 0 {
                    rec.sse_error_out_of_order = true;
                }
                rec.sse_errors += 1;
                rec.record_sse_stats(statistics);
            }
            ResponseSseEvent::Ended { statistics } => {
                rec.sse_ended += 1;
                rec.record_sse_stats(statistics);
            }
            ResponseSseEvent::Abandoned { statistics } => {
                rec.sse_abandoned += 1;
                rec.record_sse_stats(statistics);
            }
        }
    }

    fn on_response_channel_handoff(&self, event: &ResponseChannelHandoffEvent<'_>) {
        let at = match *event {
            ResponseChannelHandoffEvent::ChannelHandoffStarted { at, .. }
            | ResponseChannelHandoffEvent::ResponseChannelHandoff { at, .. }
            | ResponseChannelHandoffEvent::ChannelHandoffFailed { at, .. }
            | ResponseChannelHandoffEvent::ChannelHandoffCancelled { at, .. } => at,
        };
        assert_eq!(at.precision(), self.expected_precision);
        self.record.lock().channel_handoff_events += 1;
    }

    fn on_channel_io(&self, _event: &ChannelIoEvent<'_>) {
        self.record.lock().channel_io_events += 1;
    }
}

struct RecordingConnectionObs {
    record: Arc<Mutex<ConnectionRecord>>,
    expected_precision: super::TimingPrecision,
}

impl ConnectionObservation for RecordingConnectionObs {
    fn on_connection(&self, event: &ConnectionObservationEvent<'_>) {
        let mut rec = self.record.lock();
        let after_terminal = rec.lifecycle_terminals() > 0;
        if after_terminal {
            rec.events_after_lifecycle_terminal += 1;
        }
        let at = match *event {
            ConnectionObservationEvent::DialLinked { dial, at } => {
                rec.dial_links.push(dial);
                at
            }
            ConnectionObservationEvent::ConnectAttemptStarted { at, .. } => {
                rec.connect_started += 1;
                at
            }
            ConnectionObservationEvent::ConnectAttemptSucceeded { at, .. } => {
                rec.connect_succeeded += 1;
                at
            }
            ConnectionObservationEvent::ConnectAttemptSelected { at, .. } => {
                rec.connect_selected += 1;
                at
            }
            ConnectionObservationEvent::ConnectAttemptFailed { at, .. } => {
                rec.connect_failed += 1;
                at
            }
            ConnectionObservationEvent::ConnectAttemptCancelled { at, .. } => {
                rec.connect_cancelled += 1;
                at
            }
            ConnectionObservationEvent::PhaseStarted { at, .. } => {
                rec.phase_started += 1;
                at
            }
            ConnectionObservationEvent::PhaseCompleted { at, .. } => {
                rec.phase_completed += 1;
                at
            }
            ConnectionObservationEvent::Established { at, .. } => {
                rec.established += 1;
                at
            }
            ConnectionObservationEvent::EstablishmentFailed { at, .. } => {
                rec.establishment_failed += 1;
                at
            }
            ConnectionObservationEvent::EstablishmentCancelled { at } => {
                rec.establishment_cancelled += 1;
                at
            }
            ConnectionObservationEvent::PoolEligibilityChanged {
                reusable,
                revision,
                at,
            } => {
                rec.eligibility_changes.push((reusable, revision));
                at
            }
            ConnectionObservationEvent::Closed { at, .. } => {
                rec.closed += 1;
                at
            }
            ConnectionObservationEvent::Detached { at } => {
                rec.detached += 1;
                at
            }
        };
        assert_eq!(at.precision(), self.expected_precision);
    }
}

struct RecordingObserver {
    precision: super::TimingPrecision,
    req_interest: Interest,
    conn_interest: Interest,
    req_record: Arc<Mutex<RequestRecord>>,
    conn_record: Arc<Mutex<ConnectionRecord>>,
}

impl Observer for RecordingObserver {
    type Context = u64;
    type Observation = RecordingRequestObs;
    type ConnectionObservation = RecordingConnectionObs;

    fn timing_precision(&self) -> super::TimingPrecision {
        self.precision
    }

    fn begin(
        &self,
        _request: RequestInfo<'_>,
        _context: Option<Self::Context>,
    ) -> (Interest, Self::Observation) {
        (
            self.req_interest,
            RecordingRequestObs {
                record: self.req_record.clone(),
                expected_precision: self.precision,
            },
        )
    }

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (
            self.conn_interest,
            RecordingConnectionObs {
                record: self.conn_record.clone(),
                expected_precision: self.precision,
            },
        )
    }
}

// ── Minimal synchronous body for Track A ────────────────────────────────────

struct ScriptResponseBody {
    chunks: VecDeque<Bytes>,
    error_at_end: bool,
    errored: bool,
}

impl Body for ScriptResponseBody {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, AioductError>>> {
        if self.errored {
            return Poll::Ready(None);
        }
        if let Some(chunk) = self.chunks.pop_front() {
            return Poll::Ready(Some(Ok(Frame::data(chunk))));
        }
        if self.error_at_end {
            self.errored = true;
            return Poll::Ready(Some(Err(AioductError::BodyStream {
                message: String::from("fuzz script body error"),
            })));
        }
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        self.chunks.is_empty() && !self.error_at_end
    }
}

fn attach_and_poll<M: ExecutionMode>(
    handle: &mut RequestObservationHandle,
    awaiting_handoff: bool,
    chunk_sizes: &[u16],
    error_at_end: bool,
    poll_count: u8,
    call_handoff: bool,
) -> (Response<ResponseBody<M>>, u64) {
    let chunks: VecDeque<Bytes> = chunk_sizes
        .iter()
        .take(8)
        .map(|len| Bytes::from(vec![b'x'; (*len as usize).min(256)]))
        .collect();
    let body = M::box_send_body(ScriptResponseBody {
        chunks,
        error_at_end,
        errored: false,
    });
    let response = Response::from_boxed(
        http::Response::new(body),
        Uri::from_static("https://example.com/"),
    );
    let mut response = handle.count_original_data(response);
    handle.attach_to_response(&mut response, awaiting_handoff);

    let mut polled_bytes = 0u64;
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..(poll_count.min(16)) {
        match Pin::new(response.body_mut()).poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    polled_bytes = polled_bytes.saturating_add(data.len() as u64);
                }
            }
            Poll::Ready(Some(Err(_))) | Poll::Ready(None) | Poll::Pending => break,
        }
    }
    if call_handoff {
        response.body_mut().finish_handoff();
    }
    (response, polled_bytes)
}

fn start_attempt(
    counter: &Option<RequestAttemptCounter>,
    prev_attempt: &mut u64,
    expected_attempts: &mut u64,
) -> u64 {
    if let Some(c) = counter {
        let next = c.started();
        assert!(next >= *prev_attempt);
        assert!(next > *prev_attempt || *prev_attempt == u64::MAX);
        assert_eq!(c.current(), next);
        *prev_attempt = next;
        *expected_attempts = expected_attempts.saturating_add(1);
        next
    } else {
        0
    }
}

/// Exercises `RequestObservationHandle`, `RequestAttemptCounter`,
/// `AttemptObserver`, `AcquisitionPhases`, `AttemptCleanup`, `AttemptBackoff`,
/// `RateLimitAdmission`, `count_original_data`, and `attach_to_response`.
pub fn run_continuation_sequence(
    raw_interest: u32,
    method_kind: u8,
    uri_raw: &str,
    context: Option<u64>,
    local_mode: bool,
    ops: &[FuzzContinuationOp],
) {
    let raw = interest_from_bits(raw_interest);
    let effective = effective_interest(raw);
    let req_record = Arc::new(Mutex::new(RequestRecord::new()));
    let conn_record = Arc::new(Mutex::new(ConnectionRecord::default()));
    let provider = RecordingObserver {
        precision: precision_from_bits(raw_interest),
        req_interest: raw,
        conn_interest: Interest::EMPTY,
        req_record: req_record.clone(),
        conn_record,
    };

    let method = make_method(method_kind);
    let uri = make_uri(uri_raw);
    let mut handle = RequestObservationHandle::new(
        &provider,
        RequestInfo {
            method: &method,
            initial_uri: &uri,
        },
        context,
    );

    if effective.is_empty() {
        assert!(handle.is_none());
        req_record.lock().assert_interest_respect(effective);
        return;
    }

    let Some(h) = handle.as_ref() else {
        assert!(effective.is_empty(), "non-empty interest must yield handle");
        return;
    };
    let counter: Option<RequestAttemptCounter> = h.attempt_counter();
    let attempt_obs: Option<AttemptObserver> = h.attempt_observer();
    let response_obs: AttemptObserver = h.response_observer();

    let mut expected_attempts = 0u64;
    let mut prev_attempt = 0u64;
    let mut has_response = false;
    let mut expected_headers = 0u64;
    let mut expected_data_bytes: Option<u64> = None;
    let mut attached_send: Option<Response<ResponseBody<SendMode>>> = None;
    let mut attached_local: Option<Response<ResponseBody<LocalMode>>> = None;
    let mut expected_dial_links: Vec<(u64, DialAssociation)> = Vec::new();
    let mut expected_conn_dial_links: Vec<DialAssociation> = Vec::new();

    for op in ops.iter().take(48) {
        match op {
            FuzzContinuationOp::StartAttempt => {
                let n = start_attempt(&counter, &mut prev_attempt, &mut expected_attempts);
                if let Some(obs) = &attempt_obs {
                    obs.started(n, &method, &uri);
                }
            }
            FuzzContinuationOp::RateLimit { admit } => {
                if let Some(obs) = &attempt_obs
                    && let Some(rl) = obs.rate_limit()
                {
                    if *admit {
                        rl.admitted();
                    } else {
                        drop(rl);
                    }
                }
            }
            FuzzContinuationOp::Backoff { delay_ms, complete } => {
                if let Some(obs) = &attempt_obs
                    && let Some(b) = obs.backoff(Duration::from_millis(u64::from(*delay_ms)))
                {
                    if *complete {
                        b.complete();
                    } else {
                        drop(b);
                    }
                }
            }
            FuzzContinuationOp::Cleanup { outcome, bytes } => {
                if let Some(obs) = &attempt_obs
                    && let Some(cleanup) = obs.cleanup(prev_attempt)
                {
                    let err = make_error(*outcome);
                    match outcome % 5 {
                        0 => cleanup.drained(&Ok(*bytes)),
                        1 => cleanup.drained(&Err(err)),
                        2 => cleanup.finish(make_cleanup_state(*outcome, &err), Some(*bytes)),
                        3 => cleanup.finish(make_cleanup_state(*outcome, &err), None),
                        _ => drop(cleanup),
                    }
                }
            }
            FuzzContinuationOp::ResponseDisposition {
                disposition,
                status,
                version,
                source,
            } => {
                if let Some(obs) = &attempt_obs {
                    obs.response_disposition(
                        prev_attempt,
                        make_response_info(*status, *version, true, *source),
                        make_disposition(*disposition),
                    );
                }
            }
            FuzzContinuationOp::AttemptFailed {
                error_kind,
                attempt_override,
            } => {
                if let Some(obs) = &attempt_obs {
                    let err = make_error(*error_kind);
                    let attempt_num = attempt_override.unwrap_or(prev_attempt);
                    obs.failed(attempt_num, &err);
                }
            }
            FuzzContinuationOp::TransportRetry {
                error_kind,
                reason_kind,
                status,
            } => {
                if let Some(obs) = &attempt_obs {
                    let err = make_error(*error_kind);
                    obs.transport_retry(&err, make_retry_reason(*reason_kind, *status, &err));
                }
            }
            FuzzContinuationOp::RetryScheduled {
                reason_kind,
                status,
                error_kind,
            } => {
                if let Some(obs) = &attempt_obs {
                    let err = make_error(*error_kind);
                    obs.retry_scheduled(
                        prev_attempt,
                        prev_attempt.saturating_add(1),
                        make_retry_reason(*reason_kind, *status, &err),
                    );
                }
            }
            FuzzContinuationOp::AcqPhaseScope {
                phase,
                outcome,
                double_finish,
            } => {
                if let Some(obs) = &attempt_obs
                    && let Some(mut scope) = obs.acquisition_scope(make_acquisition_phase(*phase))
                {
                    let err = make_error(*outcome);
                    match outcome % 5 {
                        0 => scope.complete(),
                        1 => scope.failed(&err),
                        2 => scope.result::<()>(&Ok(())),
                        3 => scope.result::<()>(&Err(err.clone())),
                        _ => {}
                    }
                    if *double_finish {
                        scope.complete();
                        scope.failed(&err);
                    }
                    drop(scope);
                }
            }
            FuzzContinuationOp::AcqPhasesRun {
                phases,
                drop_active,
            } => {
                let mut acq = AcquisitionPhases::new(attempt_obs.as_ref());
                let count = phases.len().min(6);
                for (idx, (phase_kind, outcome)) in phases.iter().take(count).enumerate() {
                    acq.start(make_acquisition_phase(*phase_kind));
                    if *drop_active && idx + 1 == count {
                        break;
                    }
                    let err = make_error(*outcome);
                    match outcome % 3 {
                        0 => acq.complete(),
                        1 => acq.finish(None),
                        _ => acq.finish(Some(&err)),
                    }
                }
                drop(acq);
            }
            FuzzContinuationOp::AcqLateScopeComplete { phase, complete } => {
                if let Some(obs) = &attempt_obs {
                    let phase = make_acquisition_phase(*phase);
                    let start_attempt_num = obs.current_attempt();
                    if let Some(mut scope) = obs.acquisition_scope(phase) {
                        let _ = start_attempt(&counter, &mut prev_attempt, &mut expected_attempts);
                        let before = req_record.lock().acq_phase_events.len();
                        if *complete {
                            scope.complete();
                        }
                        drop(scope);
                        let rec = req_record.lock();
                        if rec.acq_phase_events.len() > before {
                            let (recorded_attempt, recorded_phase, _) =
                                rec.acq_phase_events[rec.acq_phase_events.len() - 1];
                            assert_eq!(recorded_attempt, start_attempt_num);
                            assert_eq!(recorded_phase, phase);
                        }
                    }
                }
            }
            FuzzContinuationOp::AcqSkip { phase, reason } => {
                if let Some(obs) = &attempt_obs {
                    obs.acquisition_skipped(
                        make_acquisition_phase(*phase),
                        make_skip_reason(*reason),
                    );
                }
            }
            FuzzContinuationOp::AcqPoolLookup { result } => {
                if let Some(obs) = &attempt_obs {
                    obs.pool_lookup(make_pool_lookup_result(*result));
                }
            }
            FuzzContinuationOp::AcqAcquired {
                stream,
                reused,
                version,
                endpoint,
            } => {
                if let Some(obs) = &attempt_obs {
                    let resource = if *stream {
                        ConnectionAcquisitionResource::Stream
                    } else {
                        ConnectionAcquisitionResource::Connection
                    };
                    let ep = endpoint.map(|(ipv6, octets, port, generation)| {
                        make_endpoint(ipv6, octets, port, generation)
                    });
                    obs.acquisition_acquired(
                        resource,
                        ConnectionAssociation::allocate(),
                        make_version(*version),
                        ep,
                        *reused,
                    );
                }
            }
            FuzzContinuationOp::LinkDial { conn_interest_bits } => {
                if let Some(obs) = &attempt_obs {
                    let link_conn_interest = interest_from_bits(*conn_interest_bits);
                    let link_conn_rec = Arc::new(Mutex::new(ConnectionRecord::default()));
                    let link_provider = RecordingObserver {
                        precision: precision_from_bits(*conn_interest_bits),
                        req_interest: Interest::EMPTY,
                        conn_interest: link_conn_interest,
                        req_record: Arc::new(Mutex::new(RequestRecord::new())),
                        conn_record: link_conn_rec.clone(),
                    };
                    if let Some(conn_owner) = ConnectionObservationOwner::new(&link_provider) {
                        let req_before = req_record.lock().acq_dial_links.len();
                        let attempt_num = obs.current_attempt();
                        obs.link_dial(&conn_owner);
                        let req_links = req_record.lock().acq_dial_links.clone();
                        let conn_links = link_conn_rec.lock().dial_links.clone();
                        let should_link = effective.contains(Interest::CONNECTION_ACQUISITION)
                            && link_conn_interest.contains(Interest::CONNECTION_ESTABLISHMENT);
                        if should_link {
                            assert_eq!(req_links.len(), req_before + 1);
                            assert_eq!(conn_links.len(), 1);
                            let (r_attempt, r_dial) = req_links[req_before];
                            assert_eq!(r_attempt, attempt_num);
                            assert_eq!(r_dial, conn_links[0]);
                            expected_dial_links.push((r_attempt, r_dial));
                            expected_conn_dial_links.push(conn_links[0]);
                        } else {
                            assert_eq!(req_links.len(), req_before);
                            assert!(conn_links.is_empty());
                        }
                    }
                }
            }
            FuzzContinuationOp::RequestBodyEnded { bytes } => {
                if let Some(obs) = &attempt_obs
                    && obs.request_body_enabled()
                {
                    obs.request_body_ended(prev_attempt, *bytes);
                }
            }
            FuzzContinuationOp::RequestBodyFailed { error_kind } => {
                if let Some(obs) = &attempt_obs
                    && obs.request_body_enabled()
                {
                    let err = make_error(*error_kind);
                    obs.request_body_failed(prev_attempt, &err);
                }
            }
            FuzzContinuationOp::ObserveHeaders {
                status,
                version,
                has_version,
                source,
            } => {
                let info = make_response_info(*status, *version, *has_version, *source);
                if let Some(h) = &handle {
                    h.observe_headers(info);
                } else {
                    response_obs.observe_headers(info);
                }
                has_response = true;
                expected_headers += 1;
            }
            FuzzContinuationOp::AttachResponseBody {
                awaiting_handoff,
                chunk_sizes,
                error_at_end,
                poll_count,
                call_handoff,
            } => {
                // Production always calls `observe_headers` before
                // `count_original_data` / `attach_to_response`.
                if has_response
                    && let Some(h) = handle.as_mut()
                    && attached_send.is_none()
                    && attached_local.is_none()
                {
                    let not_finished_yet = req_record.lock().finishes.is_empty();
                    if local_mode {
                        let (resp, bytes) = attach_and_poll::<LocalMode>(
                            h,
                            *awaiting_handoff,
                            chunk_sizes,
                            *error_at_end,
                            *poll_count,
                            *call_handoff,
                        );
                        if not_finished_yet && effective.contains(Interest::RESPONSE_BODY_BYTES) {
                            expected_data_bytes = Some(bytes);
                        }
                        attached_local = Some(resp);
                    } else {
                        let (resp, bytes) = attach_and_poll::<SendMode>(
                            h,
                            *awaiting_handoff,
                            chunk_sizes,
                            *error_at_end,
                            *poll_count,
                            *call_handoff,
                        );
                        if not_finished_yet && effective.contains(Interest::RESPONSE_BODY_BYTES) {
                            expected_data_bytes = Some(bytes);
                        }
                        attached_send = Some(resp);
                    }
                }
            }
            FuzzContinuationOp::FinishEnded => {
                // Production only calls `finish_ended` after `observe_headers`.
                if has_response && let Some(h) = handle.as_mut() {
                    h.finish_ended();
                }
            }
            FuzzContinuationOp::FinishFailed { error_kind } => {
                if let Some(h) = handle.as_mut() {
                    let err = make_error(*error_kind);
                    h.finish_failed(&err);
                }
            }
            FuzzContinuationOp::DropHandle => {
                drop(handle.take());
            }
        }
    }

    drop(attached_send);
    drop(attached_local);
    drop(attempt_obs);
    drop(response_obs);
    drop(handle);

    let rec = req_record.lock();
    rec.assert_interest_respect(effective);

    if effective.contains(Interest::REQUEST_START) {
        assert_eq!(rec.starts, 1);
    }
    if effective.contains(Interest::RESPONSE_HEADERS) {
        assert_eq!(rec.headers, expected_headers);
    }
    assert!(
        rec.finishes.len() <= 1,
        "RequestFinish emitted {} times",
        rec.finishes.len()
    );
    if effective.contains(Interest::REQUEST_FINISH) {
        assert_eq!(
            rec.finishes.len(),
            1,
            "RequestFinish must be emitted exactly once when requested"
        );
        let (_, _, attempt_count, original_data_bytes) = rec.finishes[0];
        // `StartAttempt` ops executed after an earlier `RequestFinish` (e.g.
        // after `finish_failed`, `finish_ended`, or body completion) cannot
        // retroactively update the already-emitted summary.
        assert!(attempt_count <= expected_attempts);
        if effective.contains(Interest::RESPONSE_BODY_BYTES) && expected_data_bytes.is_some() {
            assert_eq!(original_data_bytes, expected_data_bytes);
        }
    }

    assert!(
        rec.acq_phases_open.is_empty(),
        "open acquisition phases left behind: {:?}",
        rec.acq_phases_open
    );
    assert_eq!(
        rec.attempt_rate_limit_started, rec.attempt_rate_limit_ended,
        "unbalanced rate limit events"
    );
    assert_eq!(
        rec.attempt_backoff_started, rec.attempt_backoff_ended,
        "unbalanced backoff events"
    );
    assert_eq!(
        rec.attempt_cleanup_started, rec.attempt_cleanup_ended,
        "unbalanced cleanup events"
    );
    for pair in rec.attempt_failed_seen.windows(2) {
        assert!(pair[0] > 0);
        assert!(
            pair[1] > pair[0],
            "AttemptEvent::Failed must deduplicate per attempt: {:?}",
            rec.attempt_failed_seen
        );
    }
    if let Some(&first) = rec.attempt_failed_seen.first() {
        assert!(first > 0, "AttemptEvent::Failed must ignore attempt 0");
    }
    assert!(
        rec.response_body_events.len() <= 1,
        "ResponseBodyEvent emitted {} times",
        rec.response_body_events.len()
    );
    assert_eq!(rec.acq_dial_links, expected_dial_links);
    assert_eq!(rec.acq_dial_links.len(), expected_conn_dial_links.len());
}

// ── Track B: observer/connection_owner.rs + observer/transport.rs ───────────

/// Exercises `ConnectionObservationOwner`, `EstablishmentScope`,
/// `ConnectAttemptScope`, `EligibilityChange`, and `TransportObservation`.
pub fn run_connection_owner_sequence(raw_interest: u32, ops: &[FuzzConnectionOp]) {
    let interest = interest_from_bits(raw_interest);
    let req_record = Arc::new(Mutex::new(RequestRecord::new()));
    let conn_record = Arc::new(Mutex::new(ConnectionRecord::default()));
    let provider = RecordingObserver {
        precision: precision_from_bits(raw_interest),
        req_interest: Interest::EMPTY,
        conn_interest: interest,
        req_record,
        conn_record: conn_record.clone(),
    };

    let owner = ConnectionObservationOwner::new(&provider);
    if !interest.intersects(Interest::CONNECTION_LIFECYCLE | Interest::CONNECTION_ESTABLISHMENT) {
        assert!(owner.is_none());
        conn_record.lock().assert_interest_respect(interest);
        return;
    }

    let Some(owner) = owner else {
        return;
    };

    let mut scopes: Vec<EstablishmentScope> = Vec::new();
    let mut pending_eligibility: Vec<EligibilityChange> = Vec::new();
    let mut lifecycle_ended = false;
    let mut had_scope = false;
    let mut scope_dropped_without_lifecycle_end = false;

    for op in ops.iter().take(48) {
        match op {
            FuzzConnectionOp::NewEstablishmentScope => {
                if let Some(scope) = owner.establishment_scope() {
                    had_scope = true;
                    scopes.push(scope);
                }
            }
            FuzzConnectionOp::ScopeFailed { error_kind } => {
                if let Some(scope) = scopes.last() {
                    let err = make_error(*error_kind);
                    scope.failed(&err);
                }
            }
            FuzzConnectionOp::ScopeResult { is_err, error_kind } => {
                if let Some(scope) = scopes.last() {
                    if *is_err {
                        scope.result::<()>(&Err(make_error(*error_kind)));
                    } else {
                        scope.result::<()>(&Ok(()));
                    }
                }
            }
            FuzzConnectionOp::DropEstablishmentScope => {
                if let Some(scope) = scopes.pop() {
                    if !lifecycle_ended {
                        scope_dropped_without_lifecycle_end = true;
                    }
                    drop(scope);
                }
            }
            FuzzConnectionOp::OwnerEstablishmentFailed { error_kind } => {
                let err = make_error(*error_kind);
                owner.establishment_failed(&err);
            }
            FuzzConnectionOp::EmitEstablished { version_kind } => {
                owner.emit_established(
                    ConnectionAssociation::allocate(),
                    make_version(*version_kind),
                );
            }
            FuzzConnectionOp::EmitPhaseStarted { phase } => {
                owner.emit_establishment_phase_started(make_establishment_phase(*phase));
            }
            FuzzConnectionOp::EmitPhaseCompleted { phase } => {
                owner.emit_establishment_phase_completed(make_establishment_phase(*phase));
            }
            FuzzConnectionOp::ConnectAttemptScopeRun {
                seq,
                quic,
                ipv6,
                octets,
                port,
                generation,
                outcome,
                select,
            } => {
                let attempt = make_connect_attempt(*seq, *quic, *ipv6, *octets, *port, *generation);
                if let Some(mut scope) = owner.connect_attempt_scope(attempt) {
                    let err = make_error(*outcome);
                    match outcome % 6 {
                        0 => scope.succeeded(),
                        1 => {
                            scope.succeeded();
                            scope.succeeded();
                        }
                        2 => scope.failed(&err),
                        3 => {
                            scope.failed(&err);
                            scope.failed(&err);
                        }
                        4 => {
                            scope.succeeded();
                            scope.failed(&err);
                        }
                        _ => {}
                    }
                    drop(scope);
                }
                if *select {
                    owner.connect_attempt_selected(attempt);
                }
            }
            FuzzConnectionOp::ReserveEligibility { reusable } => {
                if let Some(change) = owner.reserve_eligibility(*reusable) {
                    pending_eligibility.push(change);
                }
            }
            FuzzConnectionOp::DispatchEligibility { index } => {
                if !pending_eligibility.is_empty() {
                    let idx = (*index as usize) % pending_eligibility.len();
                    let change = pending_eligibility.swap_remove(idx);
                    change.dispatch();
                }
            }
            FuzzConnectionOp::DropEligibility { index } => {
                if !pending_eligibility.is_empty() {
                    let idx = (*index as usize) % pending_eligibility.len();
                    let change = pending_eligibility.swap_remove(idx);
                    drop(change);
                }
            }
            FuzzConnectionOp::Closed {
                with_error,
                error_kind,
            } => {
                let err = with_error.then(|| make_error(*error_kind));
                owner.closed(err);
                if interest.contains(Interest::CONNECTION_LIFECYCLE) {
                    lifecycle_ended = true;
                }
            }
            FuzzConnectionOp::Detached => {
                owner.detached();
                if interest.contains(Interest::CONNECTION_LIFECYCLE) {
                    lifecycle_ended = true;
                }
            }
            FuzzConnectionOp::TransportLifecycle {
                established,
                driver_error,
                drop_io_first,
                extra_driver_ended,
            } => {
                let t_rec = Arc::new(Mutex::new(ConnectionRecord::default()));
                let t_provider = RecordingObserver {
                    precision: precision_from_bits(raw_interest),
                    req_interest: Interest::EMPTY,
                    conn_interest: interest,
                    req_record: Arc::new(Mutex::new(RequestRecord::new())),
                    conn_record: t_rec.clone(),
                };
                if let Some(t_owner) = ConnectionObservationOwner::new(&t_provider)
                    && let Some(driver) = TransportObservation::new(&t_owner)
                {
                    let io = driver.clone();
                    if *established {
                        driver.established();
                    }
                    if let Some(kind) = driver_error {
                        driver.driver_ended(Some(make_error(*kind)));
                        if *extra_driver_ended {
                            driver.driver_ended(None);
                        }
                    } else if *extra_driver_ended {
                        driver.driver_ended(None);
                    }
                    if *drop_io_first {
                        drop(io);
                        drop(driver);
                    } else {
                        drop(driver);
                        drop(io);
                    }
                    let tr = t_rec.lock();
                    tr.assert_interest_respect(interest);
                    assert!(tr.lifecycle_terminals() <= 1);
                    if interest.contains(Interest::CONNECTION_LIFECYCLE) {
                        if driver_error.is_some() || *extra_driver_ended {
                            assert_eq!(tr.closed, 1);
                            assert_eq!(tr.detached, 0);
                        } else if *established {
                            assert_eq!(tr.detached, 1);
                            assert_eq!(tr.closed, 0);
                        } else {
                            assert_eq!(tr.lifecycle_terminals(), 0);
                        }
                    }
                }
            }
        }

        let rec = conn_record.lock();
        assert!(
            rec.establishment_terminals() <= 1,
            "duplicate establishment terminal: established={}, failed={}, cancelled={}",
            rec.established,
            rec.establishment_failed,
            rec.establishment_cancelled
        );
        assert!(
            rec.lifecycle_terminals() <= 1,
            "duplicate lifecycle terminal: closed={}, detached={}",
            rec.closed,
            rec.detached
        );
        if interest.contains(Interest::CONNECTION_LIFECYCLE)
            && lifecycle_ended
            && !pending_eligibility.is_empty()
        {
            assert_eq!(
                rec.lifecycle_terminals(),
                0,
                "terminal emitted while eligibility leases still active"
            );
        }
    }

    if !lifecycle_ended && !scopes.is_empty() {
        scope_dropped_without_lifecycle_end = true;
    }
    drop(scopes);
    drop(pending_eligibility);

    let rec = conn_record.lock();
    rec.assert_interest_respect(interest);
    assert!(rec.establishment_terminals() <= 1);
    assert!(rec.lifecycle_terminals() <= 1);
    assert_eq!(rec.events_after_lifecycle_terminal, 0);

    if interest.contains(Interest::CONNECTION_ESTABLISHMENT)
        && had_scope
        && scope_dropped_without_lifecycle_end
    {
        assert_eq!(
            rec.establishment_terminals(),
            1,
            "dropped EstablishmentScope without lifecycle end must emit exactly one terminal"
        );
    }

    assert_eq!(
        rec.connect_started,
        rec.connect_succeeded + rec.connect_failed + rec.connect_cancelled,
        "every started ConnectAttemptScope must finish once"
    );

    if interest.contains(Interest::CONNECTION_LIFECYCLE) && lifecycle_ended {
        assert_eq!(
            rec.lifecycle_terminals(),
            1,
            "ended lifecycle must emit exactly one terminal after leases release"
        );
    }

    let mut sorted = rec.eligibility_changes.clone();
    sorted.sort_by_key(|(_, rev)| *rev);
    let mut prev_rev = 0u64;
    for (reusable, rev) in &sorted {
        // Dropped `EligibilityChange` leases leave gaps in delivered revisions,
        // while delivered revisions remain strictly increasing and alternate
        // `true` (odd) / `false` (even).
        assert!(*rev > prev_rev, "non-monotonic eligibility revision");
        assert_eq!(*reusable, *rev % 2 == 1);
        prev_rev = *rev;
    }
}

// ── Track C: observer/host.rs + value helpers ───────────────────────────────

/// Exercises `HostRequestObservation` across arbitrary operation sequences
/// including cloning and dropping handles in arbitrary orders.
pub fn run_host_observation_sequence(
    raw_interest: u32,
    method_kind: u8,
    uri_raw: &str,
    context: Option<u64>,
    ops: &[FuzzHostOp],
) {
    let raw = interest_from_bits(raw_interest);
    let effective = effective_interest(raw);
    let req_record = Arc::new(Mutex::new(RequestRecord::new()));
    let conn_record = Arc::new(Mutex::new(ConnectionRecord::default()));
    let provider = RecordingObserver {
        precision: precision_from_bits(raw_interest),
        req_interest: raw,
        conn_interest: Interest::EMPTY,
        req_record: req_record.clone(),
        conn_record,
    };

    let method = make_method(method_kind);
    let uri = make_uri(uri_raw);
    let initial = HostRequestObservation::begin(&provider, &method, &uri, context);
    if effective.is_empty() {
        assert!(initial.is_none());
        req_record.lock().assert_interest_respect(effective);
        return;
    }

    let Some(first) = initial else {
        assert!(effective.is_empty());
        return;
    };

    let mut handles = vec![first];
    let mut expected_attempts = 0u64;
    let mut attempts_before_finish = 0u64;
    let mut expected_messages = 0u64;
    let mut headers_seen = false;

    for op in ops.iter().take(48) {
        if handles.is_empty() {
            break;
        }
        let target_idx = handles.len() - 1;
        match op {
            FuzzHostOp::AttemptStarted => {
                let finished_already = !req_record.lock().finishes.is_empty();
                handles[target_idx].attempt_started();
                expected_attempts = expected_attempts.saturating_add(1);
                if !finished_already {
                    attempts_before_finish = attempts_before_finish.saturating_add(1);
                }
            }
            FuzzHostOp::ObserveHeaders { status } => {
                handles[target_idx].observe_headers(make_status(*status));
                headers_seen = true;
            }
            FuzzHostOp::ExecutionFailed { error_kind } => {
                let err = make_error(*error_kind);
                handles[target_idx].execution_failed(&err);
            }
            FuzzHostOp::BodyEnded => {
                if headers_seen {
                    handles[target_idx].body_ended();
                }
            }
            FuzzHostOp::BodyFailed { error_kind } => {
                if headers_seen {
                    let err = make_error(*error_kind);
                    handles[target_idx].body_failed(&err);
                }
            }
            FuzzHostOp::BodyAbandoned => {
                if headers_seen {
                    handles[target_idx].body_abandoned();
                }
            }
            FuzzHostOp::SseStarted => {
                handles[target_idx].sse_started();
            }
            FuzzHostOp::SseError { error_kind } => {
                let err = make_error(*error_kind);
                handles[target_idx].sse_error(&err);
            }
            FuzzHostOp::SseFailed { error_kind } => {
                let err = make_error(*error_kind);
                handles[target_idx].sse_failed(&err);
            }
            FuzzHostOp::SseEventDelivered {
                is_message,
                event_name,
                data,
            } => {
                let event = if *is_message {
                    expected_messages = expected_messages.saturating_add(1);
                    SseEvent::Message(SseMessage {
                        event: event_name.clone(),
                        data: data.clone(),
                        last_event_id: Arc::from(""),
                    })
                } else {
                    SseEvent::Retry(1000)
                };
                handles[target_idx].sse_event_delivered(&event);
            }
            FuzzHostOp::SseBuffered { bytes } => {
                handles[target_idx].sse_buffered(*bytes);
            }
            FuzzHostOp::SseEnded => {
                handles[target_idx].sse_ended();
            }
            FuzzHostOp::SseAbandoned => {
                handles[target_idx].sse_abandoned();
            }
            FuzzHostOp::CloneHandle => {
                if handles.len() < 8 {
                    let cloned = handles[target_idx].clone();
                    handles.push(cloned);
                }
            }
            FuzzHostOp::DropClone { index } => {
                let idx = (*index as usize) % handles.len();
                let dropped = handles.swap_remove(idx);
                drop(dropped);
            }
        }
    }

    drop(handles);

    let rec = req_record.lock();
    rec.assert_interest_respect(effective);
    assert!(rec.headers <= 1);
    assert!(rec.headers_all_transport_unknown_version);
    assert!(rec.finishes.len() <= 1);
    if effective.contains(Interest::REQUEST_FINISH) {
        assert_eq!(rec.finishes.len(), 1);
        assert_eq!(rec.finishes[0].2, attempts_before_finish);
    }
    assert!(rec.response_body_events.len() <= 1);
    assert!(rec.sse_started <= 1);
    assert!(rec.sse_ended + rec.sse_abandoned <= 1);
    assert!(!rec.sse_error_out_of_order);
    if effective.contains(Interest::SSE_STATISTICS) {
        assert!(!rec.sse_saw_none_stats);
        if let Some(stats) = rec.sse_last_stats {
            assert!(stats.messages_delivered <= expected_messages);
        }
    } else {
        assert!(!rec.sse_saw_some_stats);
    }
}

/// Inputs for Track C value/formatting/canonicalization checks.
#[derive(Clone, Debug)]
pub struct FuzzValueHelperInput {
    pub raw_uri: String,
    pub raw_authority: String,
    pub ipv6: bool,
    pub octets: [u8; 16],
    pub port: u16,
    pub raw_interest_a: u32,
    pub raw_interest_b: u32,
    pub method_kind: u8,
    pub status_code: u16,
    pub generation: u64,
}

/// Exercises host/endpoint observation value types, `Interest` bitwise algebra,
/// and formatting/hashing/canonicalization paths under arbitrary inputs.
pub fn check_observer_value_helpers(input: &FuzzValueHelperInput) {
    let FuzzValueHelperInput {
        raw_uri,
        raw_authority,
        ipv6,
        octets,
        port,
        raw_interest_a,
        raw_interest_b,
        method_kind,
        status_code,
        generation,
    } = input;
    let ipv6 = *ipv6;
    let octets = *octets;
    let port = *port;
    let raw_interest_a = *raw_interest_a;
    let raw_interest_b = *raw_interest_b;
    let method_kind = *method_kind;
    let status_code = *status_code;
    let generation = *generation;
    let a = interest_from_bits(raw_interest_a);
    let b = interest_from_bits(raw_interest_b);
    let union = a.union(b);
    assert_eq!(union, a | b);
    assert!(union.contains(a));
    assert!(union.contains(b));
    assert_eq!(a.is_empty(), a.bits() == 0);
    assert_eq!(a.intersects(b), (a.bits() & b.bits()) != 0);
    let mut assigned = a;
    assigned |= b;
    assert_eq!(assigned, union);
    let _ = format!("{a:?} {union:?}");

    let method = make_method(method_kind);
    let uri = make_uri(raw_uri);
    let req_info = RequestInfo {
        method: &method,
        initial_uri: &uri,
    };
    let _ = format!("{req_info:?}");

    if let Ok(authority) = raw_authority.parse::<Authority>() {
        let _ = format!("{authority:?} {authority}");
        if let Some(host) = Some(authority.host()) {
            let _ = (host, authority.port_u16());
        }
    }

    let endpoint = make_endpoint(ipv6, octets, port, generation);
    let mut hasher_a = DefaultHasher::new();
    endpoint.hash(&mut hasher_a);
    let endpoint_copy = EndpointIdentity {
        address: endpoint.address,
        generation: endpoint.generation,
    };
    let mut hasher_b = DefaultHasher::new();
    endpoint_copy.hash(&mut hasher_b);
    assert_eq!(endpoint, endpoint_copy);
    assert_eq!(hasher_a.finish(), hasher_b.finish());
    let _ = format!("{endpoint:?}");

    let attempt = make_connect_attempt(
        raw_interest_a,
        raw_interest_b & 1 != 0,
        ipv6,
        octets,
        port,
        (raw_interest_b & 2 != 0).then_some(generation),
    );
    let _ = format!("{attempt:?}");

    let assoc_a = ConnectionAssociation::allocate();
    let assoc_b = ConnectionAssociation::allocate();
    assert_ne!(assoc_a, assoc_b);
    let mut h_assoc = DefaultHasher::new();
    assoc_a.hash(&mut h_assoc);
    let _ = format!("{assoc_a:?}");

    let status = make_status(status_code);
    let handoff = ChannelHandoffInfo {
        mode: match method_kind % 6 {
            0 => ChannelHandoffMode::Http1Upgrade,
            1 => ChannelHandoffMode::Http1Connect,
            2 => ChannelHandoffMode::Http2Connect,
            3 => ChannelHandoffMode::Http2ExtendedConnect,
            4 => ChannelHandoffMode::Http3Connect,
            _ => ChannelHandoffMode::Http3ExtendedConnect,
        },
        protocol: if raw_authority.is_empty() {
            None
        } else {
            Some(raw_authority)
        },
        status,
    };
    let _ = format!("{handoff:?}");

    let io_ev = ChannelIoEvent::Detached {
        reason: if ipv6 {
            ChannelDetachReason::IntoInner
        } else {
            ChannelDetachReason::Dropped
        },
        read_eof: raw_interest_a & 1 != 0,
        write_shutdown: raw_interest_a & 2 != 0,
        read_bytes_so_far: Some(generation),
        write_bytes_so_far: None,
    };
    let _ = format!("{io_ev:?}");
    let _ = (ChannelIoOperation::Read, ChannelIoOperation::Write);
    let _ = (
        ChannelIoOperation::Flush,
        ChannelIoOperation::Shutdown,
        ConnectionAcquisitionPhase::PoolLookup,
    );
}
