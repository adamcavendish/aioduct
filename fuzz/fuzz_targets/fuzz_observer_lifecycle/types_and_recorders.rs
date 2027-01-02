use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};
use std::task::{Context, Poll, Waker};

use aioduct::__fuzz::observer::{
    RequestAttemptCounter, RequestObservationHandle, response_finish_handoff, response_from_body,
    response_poll_frame,
};
use aioduct::error::{AioductError, IoError};
use aioduct::mode::ExecutionMode;
use aioduct::observer::{
    AttemptEvent, BackoffState, ChannelIoEvent, CleanupState, ConnectAttempt,
    ConnectionAcquisitionEvent, ConnectionAcquisitionPhase, ConnectionEstablishmentPhase,
    ConnectionObservation, ConnectionObservationEvent, DialAssociation, EndpointIdentity, Interest,
    Observer, PhaseSkipReason, PoolLookupResult, RateLimitState, RequestBodyEvent, RequestFinish,
    RequestFinishReason, RequestInfo, RequestObservation, RequestStart, ResponseBodyEvent,
    ResponseChannelHandoffEvent, ResponseDisposition, ResponseHeaders, ResponseInfo,
    ResponseSource, ResponseSseEvent, RetryReason, SseStatisticsSnapshot, TimingPrecision,
    TransportKind,
};
use aioduct::response::{Response, ResponseBody};
use bytes::Bytes;
use http::{Method, StatusCode, Uri, Version};
use http_body::{Body, Frame};

/// Non-poisoning mutex wrapper matching `parking_lot::Mutex`'s `.lock()` API
/// without adding `parking_lot` to `fuzz/Cargo.toml`.
#[derive(Debug, Default)]
pub(crate) struct FastMutex<T>(StdMutex<T>);

impl<T> FastMutex<T> {
    pub(crate) const fn new(val: T) -> Self {
        Self(StdMutex::new(val))
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, T> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub(crate) type Mutex<T> = FastMutex<T>;

/// Operation for Track A (`observer/continuation.rs`).
#[derive(Clone, Debug)]
pub(crate) enum FuzzContinuationOp {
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
pub(crate) enum FuzzConnectionOp {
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
pub(crate) enum FuzzHostOp {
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

pub(crate) fn interest_from_bits(raw: u32) -> Interest {
    let mut interest = Interest::EMPTY;
    for (idx, bit) in ALL_INTERESTS.iter().enumerate() {
        if (raw & (1u32 << idx)) != 0 {
            interest |= *bit;
        }
    }
    interest
}

pub(crate) fn effective_interest(raw: Interest) -> Interest {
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

pub(crate) fn make_error(kind: u8) -> AioductError {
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

pub(crate) fn make_method(kind: u8) -> Method {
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

pub(crate) fn make_uri(raw: &str) -> Uri {
    raw.parse::<Uri>()
        .unwrap_or_else(|_| Uri::from_static("https://example.com/"))
}

pub(crate) fn make_status(code: u16) -> StatusCode {
    StatusCode::from_u16(code).unwrap_or(StatusCode::OK)
}

pub(crate) fn make_version(kind: u8) -> Version {
    match kind % 5 {
        0 => Version::HTTP_09,
        1 => Version::HTTP_10,
        2 => Version::HTTP_11,
        3 => Version::HTTP_2,
        _ => Version::HTTP_3,
    }
}

pub(crate) fn make_response_source(kind: u8) -> ResponseSource {
    match kind % 4 {
        0 => ResponseSource::Transport,
        1 => ResponseSource::CacheHit,
        2 => ResponseSource::CacheRevalidated,
        _ => ResponseSource::CacheStaleIfError,
    }
}

pub(crate) fn make_response_info(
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

pub(crate) fn make_socket_addr(ipv6: bool, octets: [u8; 16], port: u16) -> SocketAddr {
    if ipv6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port)
    } else {
        SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3])),
            port,
        )
    }
}

pub(crate) fn make_endpoint(
    ipv6: bool,
    octets: [u8; 16],
    port: u16,
    generation: u64,
) -> EndpointIdentity {
    EndpointIdentity {
        address: make_socket_addr(ipv6, octets, port),
        generation,
    }
}

pub(crate) fn make_connect_attempt(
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

pub(crate) fn make_acquisition_phase(kind: u8) -> ConnectionAcquisitionPhase {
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

pub(crate) fn make_establishment_phase(kind: u8) -> ConnectionEstablishmentPhase {
    match kind % 5 {
        0 => ConnectionEstablishmentPhase::Dns,
        1 => ConnectionEstablishmentPhase::TcpConnect,
        2 => ConnectionEstablishmentPhase::QuicConnect,
        3 => ConnectionEstablishmentPhase::TlsHandshake,
        _ => ConnectionEstablishmentPhase::ProxyConnect,
    }
}

pub(crate) fn make_skip_reason(kind: u8) -> PhaseSkipReason {
    match kind % 3 {
        0 => PhaseSkipReason::NotApplicable,
        1 => PhaseSkipReason::BypassedByConfiguration,
        _ => PhaseSkipReason::Unsupported,
    }
}

pub(crate) fn make_pool_lookup_result(kind: u8) -> PoolLookupResult {
    match kind % 3 {
        0 => PoolLookupResult::Hit,
        1 => PoolLookupResult::Coalesced,
        _ => PoolLookupResult::Miss,
    }
}

pub(crate) fn make_disposition(kind: u8) -> ResponseDisposition {
    match kind % 5 {
        0 => ResponseDisposition::Retry,
        1 => ResponseDisposition::Redirect,
        2 => ResponseDisposition::AuthenticationReplay,
        3 => ResponseDisposition::CacheRevalidation,
        _ => ResponseDisposition::StaleIfError,
    }
}

pub(crate) fn make_retry_reason<'a>(
    kind: u8,
    status: u16,
    error: &'a AioductError,
) -> RetryReason<'a> {
    match kind % 4 {
        0 => RetryReason::ResponseStatus(make_status(status)),
        1 => RetryReason::Error { error },
        2 => RetryReason::StaleConnection,
        _ => RetryReason::Policy,
    }
}

pub(crate) fn make_cleanup_state<'a>(kind: u8, error: &'a AioductError) -> CleanupState<'a> {
    match kind % 3 {
        0 => CleanupState::Drained,
        1 => CleanupState::Stopped,
        _ => CleanupState::Failed { error },
    }
}

// ── Deterministic recording observers ───────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FinishKind {
    Ended,
    Failed,
    ConsumerAbandoned,
    ExecutionAbandoned,
    HandedOff,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResponseBodyKind {
    Ended,
    Failed,
    Abandoned,
    HandedOff,
}

#[derive(Default)]
pub(crate) struct RequestRecord {
    pub(crate) starts: u64,
    pub(crate) headers: u64,
    pub(crate) headers_all_transport_unknown_version: bool,
    pub(crate) finishes: Vec<(FinishKind, Option<ResponseInfo>, u64, Option<u64>)>,
    pub(crate) attempt_events: u64,
    pub(crate) attempt_failed_seen: Vec<u64>,
    pub(crate) attempt_rate_limit_started: u64,
    pub(crate) attempt_rate_limit_ended: u64,
    pub(crate) attempt_backoff_started: u64,
    pub(crate) attempt_backoff_ended: u64,
    pub(crate) attempt_cleanup_started: u64,
    pub(crate) attempt_cleanup_ended: u64,
    pub(crate) acq_events: u64,
    pub(crate) acq_phases_open: Vec<(u64, ConnectionAcquisitionPhase)>,
    pub(crate) acq_phase_events: Vec<(u64, ConnectionAcquisitionPhase, u8)>,
    pub(crate) acq_dial_links: Vec<(u64, DialAssociation)>,
    pub(crate) request_body_events: u64,
    pub(crate) response_body_events: Vec<ResponseBodyKind>,
    pub(crate) sse_started: u64,
    pub(crate) sse_errors: u64,
    pub(crate) sse_ended: u64,
    pub(crate) sse_abandoned: u64,
    pub(crate) sse_saw_some_stats: bool,
    pub(crate) sse_saw_none_stats: bool,
    pub(crate) sse_last_stats: Option<SseStatisticsSnapshot>,
    pub(crate) sse_max_peak_buffered: usize,
    pub(crate) sse_error_out_of_order: bool,
    pub(crate) channel_handoff_events: u64,
    pub(crate) channel_io_events: u64,
}

impl RequestRecord {
    pub(crate) fn new() -> Self {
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

    pub(crate) fn assert_interest_respect(&self, effective: Interest) {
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
pub(crate) struct ConnectionRecord {
    pub(crate) dial_links: Vec<DialAssociation>,
    pub(crate) connect_started: u32,
    pub(crate) connect_succeeded: u32,
    pub(crate) connect_selected: u32,
    pub(crate) connect_failed: u32,
    pub(crate) connect_cancelled: u32,
    pub(crate) phase_started: u32,
    pub(crate) phase_completed: u32,
    pub(crate) established: u32,
    pub(crate) establishment_failed: u32,
    pub(crate) establishment_cancelled: u32,
    pub(crate) eligibility_changes: Vec<(bool, u64)>,
    pub(crate) closed: u32,
    pub(crate) detached: u32,
    pub(crate) events_after_lifecycle_terminal: u32,
}

impl ConnectionRecord {
    pub(crate) fn establishment_terminals(&self) -> u32 {
        self.established + self.establishment_failed + self.establishment_cancelled
    }

    pub(crate) fn lifecycle_terminals(&self) -> u32 {
        self.closed + self.detached
    }

    pub(crate) fn assert_interest_respect(&self, interest: Interest) {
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

pub(crate) fn precision_from_bits(bits: u32) -> TimingPrecision {
    if bits & (1 << 31) != 0 {
        TimingPrecision::Precise
    } else {
        TimingPrecision::Coarse
    }
}

pub(crate) struct RecordingRequestObs {
    record: Arc<Mutex<RequestRecord>>,
    expected_precision: TimingPrecision,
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
            _ => unreachable!("unexpected RequestFinishReason variant"),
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
                    _ => {}
                }
            }
            AttemptEvent::Backoff { state, at, .. } => {
                assert_eq!(at.precision(), self.expected_precision);
                match state {
                    BackoffState::Started => {
                        rec.attempt_backoff_started += 1;
                    }
                    BackoffState::Completed | BackoffState::Cancelled => {
                        rec.attempt_backoff_ended += 1;
                    }
                    _ => {}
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
            _ => {}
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
            _ => {}
        }
    }

    fn on_request_body(&self, event: &RequestBodyEvent<'_>) {
        let at = match *event {
            RequestBodyEvent::Ended { at, .. } | RequestBodyEvent::Failed { at, .. } => at,
            _ => return,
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
            _ => return,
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
            _ => {}
        }
    }

    fn on_response_channel_handoff(&self, event: &ResponseChannelHandoffEvent<'_>) {
        let at = match *event {
            ResponseChannelHandoffEvent::ChannelHandoffStarted { at, .. }
            | ResponseChannelHandoffEvent::ResponseChannelHandoff { at, .. }
            | ResponseChannelHandoffEvent::ChannelHandoffFailed { at, .. }
            | ResponseChannelHandoffEvent::ChannelHandoffCancelled { at, .. } => at,
            _ => return,
        };
        assert_eq!(at.precision(), self.expected_precision);
        self.record.lock().channel_handoff_events += 1;
    }

    fn on_channel_io(&self, _event: &ChannelIoEvent<'_>) {
        self.record.lock().channel_io_events += 1;
    }
}

pub(crate) struct RecordingConnectionObs {
    record: Arc<Mutex<ConnectionRecord>>,
    expected_precision: TimingPrecision,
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
            _ => return,
        };
        assert_eq!(at.precision(), self.expected_precision);
    }
}

pub(crate) struct RecordingObserver {
    pub(crate) precision: TimingPrecision,
    pub(crate) req_interest: Interest,
    pub(crate) conn_interest: Interest,
    pub(crate) req_record: Arc<Mutex<RequestRecord>>,
    pub(crate) conn_record: Arc<Mutex<ConnectionRecord>>,
}

impl Observer for RecordingObserver {
    type Context = u64;
    type Observation = RecordingRequestObs;
    type ConnectionObservation = RecordingConnectionObs;

    fn timing_precision(&self) -> TimingPrecision {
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

pub(crate) struct ScriptResponseBody {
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

pub(crate) fn attach_and_poll<M: ExecutionMode>(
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
    let response = response_from_body::<M, _>(
        ScriptResponseBody {
            chunks,
            error_at_end,
            errored: false,
        },
        Uri::from_static("https://example.com/"),
    );
    let mut response = handle.count_original_data(response);
    handle.attach_to_response(&mut response, awaiting_handoff);

    let mut polled_bytes = 0u64;
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..(poll_count.min(16)) {
        match response_poll_frame(&mut response, &mut cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    polled_bytes = polled_bytes.saturating_add(data.len() as u64);
                }
            }
            Poll::Ready(Some(Err(_))) | Poll::Ready(None) | Poll::Pending => break,
        }
    }
    if call_handoff {
        response_finish_handoff(&mut response);
    }
    (response, polled_bytes)
}

pub(crate) fn start_attempt(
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
