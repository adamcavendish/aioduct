//! Backend-neutral request, connection and endpoint observations.
//!
//! Configure an [`Observer`] on the engine builder. Aioduct calls
//! [`Observer::begin`] once when a logical request actually executes, and keeps
//! the returned [`RequestObservation`] alive internally through the response
//! body. Returned response and stream types do not depend on the observer type.
//! Exporting to tracing, OTLP, or multiple backends is the user's responsibility.
//!
//! The native 0.3 implementation covers start, selected headers, typed attempt
//! facts, low-frequency connection acquisition, independent channel and
//! connection ownership, finish, and original DATA byte summaries. Upload,
//! remaining acquisition phases and protocol/runtime validation remain in
//! migration. The 0.2 request observer API has been replaced, without a
//! compatibility adapter.
//! Native SSE lifecycle and selected protocol statistics are delivered
//! independently of the HTTP request's terminal summary.
//! For native clients using client-side load balancing,
//! [`Observer::endpoint_interest`] selects discovery and health events for all
//! managed origins, including background refreshes without a waiting request.
//!
//! ```no_run
//! # #[cfg(all(feature = "tokio", not(target_arch = "wasm32")))]
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use aioduct::{Interest, NoopConnectionObservation, Observer,
//!               RequestObservation, RequestInfo, RequestFinish, TokioClient};
//!
//! struct Metrics;
//! struct RequestMetrics { request_id: Option<u64> }
//! impl Observer for Metrics {
//!     type Context = u64;
//!     type Observation = RequestMetrics;
//!     type ConnectionObservation = NoopConnectionObservation;
//!
//!     fn begin(&self, _: RequestInfo<'_>, context: Option<u64>)
//!         -> (Interest, RequestMetrics)
//!     {
//!         (Interest::REQUEST_FINISH | Interest::RESPONSE_BODY_BYTES,
//!          RequestMetrics { request_id: context })
//!     }
//!     fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
//!         (Interest::EMPTY, NoopConnectionObservation)
//!     }
//! }
//! impl RequestObservation for RequestMetrics {
//!     fn on_request_finish(&self, event: &RequestFinish<'_>) {
//!         // Record event.reason, event.response, event.attempt_count,
//!         // event.original_data_bytes and self.request_id in your backend.
//!     }
//! }
//!
//! let client = TokioClient::builder().observer(Metrics).build()?;
//! let response: aioduct::Response = client.get("https://example.com/")?
//!     .observation_context(42).send().await?;
//! let bytes = response.bytes().await?; // Finish follows reliable body completion.
//! let response = client.get("https://example.com/")?
//!     .disable_observation().send().await?; // Skips begin entirely.
//! # Ok(())
//! # }
//! ```

use http::{Method, StatusCode, Uri};
use std::net::SocketAddr;

mod endpoint;
#[cfg(all(
    test,
    not(target_arch = "wasm32"),
    any(feature = "tokio", feature = "smol", feature = "compio")
))]
pub(crate) use endpoint::EndpointRecorder;
pub use endpoint::{EndpointEvent, EndpointEventKind, EndpointIsolationReason};
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use endpoint::{EndpointEvents, EndpointNotification, EndpointSubscription};

mod channel;
pub use channel::{
    ChannelDetachReason, ChannelHandoffInfo, ChannelHandoffMode, ChannelIoEvent,
    ChannelIoOperation, ConnectionAssociation, ResponseChannelHandoffEvent,
};

#[cfg(not(target_arch = "wasm32"))]
mod original_data;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use original_data::OriginalDataBody;

/// Monotonic clock precision selected by an [`Observer`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TimingPrecision {
    /// Low-overhead OS coarse monotonic clock (default).
    #[default]
    Coarse,
    /// Full-resolution [`std::time::Instant`] monotonic clock.
    Precise,
}

impl TimingPrecision {
    /// Sample the current observation timestamp at this precision.
    #[inline]
    pub fn now(self) -> Instant {
        Instant::now_with(self)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum InstantRepr {
    Coarse(crate::clock::CoarseInstant),
    Precise(std::time::Instant),
}

/// Monotonic observation timestamp carrying either [`TimingPrecision::Coarse`]
/// or [`TimingPrecision::Precise`] provenance.
///
/// Duration helpers always return [`std::time::Duration`]. Ordering and checked
/// differences across mismatched precisions return `None` because coarse and
/// precise OS clocks may originate from distinct epochs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Instant(InstantRepr);

impl PartialOrd for Instant {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        match (self.0, other.0) {
            (InstantRepr::Coarse(a), InstantRepr::Coarse(b)) => a.partial_cmp(&b),
            (InstantRepr::Precise(a), InstantRepr::Precise(b)) => Some(a.cmp(&b)),
            _ => None,
        }
    }
}

impl Instant {
    /// Sample the current coarse monotonic timestamp (the default observation
    /// precision).
    ///
    /// [`Observer`] implementations that record their own reference timestamp
    /// (for example, inside [`Observer::begin`]) should prefer
    /// `self.timing_precision().now()` — or capture `RequestStart::at` — so
    /// subtracted timestamps always share the observer's precision rather than
    /// silently saturating to [`Duration::ZERO`](std::time::Duration::ZERO)
    /// when [`TimingPrecision::Precise`] is selected.
    #[inline]
    pub fn now() -> Self {
        Self::now_with(TimingPrecision::Coarse)
    }

    /// Sample the current observation timestamp at the requested `precision`.
    #[inline]
    pub fn now_with(precision: TimingPrecision) -> Self {
        match precision {
            TimingPrecision::Coarse => {
                Self(InstantRepr::Coarse(crate::clock::CoarseInstant::now()))
            }
            TimingPrecision::Precise => Self(InstantRepr::Precise(crate::clock::precise_now())),
        }
    }

    /// Return the clock precision that produced this timestamp.
    #[inline]
    pub const fn precision(self) -> TimingPrecision {
        match self.0 {
            InstantRepr::Coarse(_) => TimingPrecision::Coarse,
            InstantRepr::Precise(_) => TimingPrecision::Precise,
        }
    }

    /// Return the underlying [`std::time::Instant`] when this timestamp was
    /// sampled with [`TimingPrecision::Precise`].
    #[inline]
    pub const fn as_precise(self) -> Option<std::time::Instant> {
        match self.0 {
            InstantRepr::Precise(instant) => Some(instant),
            InstantRepr::Coarse(_) => None,
        }
    }

    /// Return the elapsed duration since `self` on the same clock precision.
    #[inline]
    pub fn elapsed(self) -> std::time::Duration {
        match self.0 {
            InstantRepr::Coarse(start) => start.elapsed(),
            InstantRepr::Precise(start) => {
                crate::clock::precise_now().saturating_duration_since(start)
            }
        }
    }

    /// Return the non-negative duration elapsed from `earlier` to `self`, or
    /// `None` if `self` precedes `earlier` or the two timestamps use different
    /// precisions.
    #[inline]
    pub fn checked_duration_since(self, earlier: Self) -> Option<std::time::Duration> {
        match (self.0, earlier.0) {
            (InstantRepr::Coarse(later), InstantRepr::Coarse(earlier)) => {
                later.checked_duration_since(earlier)
            }
            (InstantRepr::Precise(later), InstantRepr::Precise(earlier)) => {
                later.checked_duration_since(earlier)
            }
            _ => None,
        }
    }

    /// Return the duration elapsed from `earlier` to `self`, saturating to
    /// [`Duration::ZERO`](std::time::Duration::ZERO) when `self` precedes
    /// `earlier` or the two timestamps use different precisions.
    #[inline]
    pub fn saturating_duration_since(self, earlier: Self) -> std::time::Duration {
        match (self.0, earlier.0) {
            (InstantRepr::Coarse(later), InstantRepr::Coarse(earlier)) => {
                later.saturating_duration_since(earlier)
            }
            (InstantRepr::Precise(later), InstantRepr::Precise(earlier)) => {
                later.saturating_duration_since(earlier)
            }
            _ => std::time::Duration::ZERO,
        }
    }

    /// Return the duration elapsed from `earlier` to `self`, saturating to
    /// [`Duration::ZERO`](std::time::Duration::ZERO) when `self` precedes
    /// `earlier` or the two timestamps use different precisions.
    #[inline]
    pub fn duration_since(self, earlier: Self) -> std::time::Duration {
        self.saturating_duration_since(earlier)
    }
}

impl std::ops::Sub for Instant {
    type Output = std::time::Duration;

    #[inline]
    fn sub(self, rhs: Self) -> Self::Output {
        self.saturating_duration_since(rhs)
    }
}

// ── 0.3 request-level observer contract ─────────────────────────────────────

/// The observation categories selected by an observer.
///
/// This is intentionally represented by one `u32`: selecting a summary does
/// not implicitly enable a high-frequency callback, and an empty interest must
/// not create request state in the execution path.
///
/// During the 0.3 migration, native delivery exists for request start, selected
/// response headers, attempt facts, the initial connection-acquisition phases
/// and acquired-resource facts, request finish, original DATA summaries, and
/// SSE lifecycle/statistics. Other categories remain reserved for their typed
/// callbacks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Interest(u32);

impl Interest {
    /// No facts are collected for the selected subscription.
    pub const EMPTY: Self = Self(0);
    /// The logical request start callback.
    pub const REQUEST_START: Self = Self(1 << 0);
    /// The selected response headers callback.
    pub const RESPONSE_HEADERS: Self = Self(1 << 1);
    /// The logical request finish callback.
    pub const REQUEST_FINISH: Self = Self(1 << 2);
    /// Attempt diagnostics.
    pub const ATTEMPT: Self = Self(1 << 3);
    /// Request/attempt connection acquisition diagnostics.
    pub const CONNECTION_ACQUISITION: Self = Self(1 << 4);
    /// Request upload diagnostics.
    pub const REQUEST_BODY: Self = Self(1 << 5);
    /// Explicit response-body lifecycle/progress diagnostics.
    pub const RESPONSE_BODY: Self = Self(1 << 6);
    /// Response-body original DATA byte summary.
    pub const RESPONSE_BODY_BYTES: Self = Self(1 << 7);
    /// SSE establishment, original errors, reliable end, and abandonment.
    pub const SSE_LIFECYCLE: Self = Self(1 << 8);
    /// Response-to-channel handoff diagnostics.
    pub const RESPONSE_CHANNEL_HANDOFF: Self = Self(1 << 9);
    /// Post-handoff channel lifecycle and byte summaries.
    pub const CHANNEL_LIFECYCLE: Self = Self(1 << 10);
    /// SSE protocol statistics, delivered on existing lifecycle events.
    /// Internally enables `SSE_LIFECYCLE`, not per-message callbacks.
    pub const SSE_STATISTICS: Self = Self(1 << 11);
    /// Selected cumulative channel delivery/acceptance at lifecycle events.
    /// Internally enables `CHANNEL_LIFECYCLE`, never per-operation callbacks.
    pub const CHANNEL_BYTES: Self = Self(1 << 12);
    /// Shared-connection lifecycle facts.
    pub const CONNECTION_LIFECYCLE: Self = Self(1 << 13);
    /// Connection-establishment diagnostics.
    pub const CONNECTION_ESTABLISHMENT: Self = Self(1 << 14);
    /// Client-wide discovery and passive health changes. Select this only in
    /// [`Observer::endpoint_interest`].
    pub const ENDPOINT_DISCOVERY: Self = Self(1 << 15);

    /// Returns the raw interest bits.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns whether all bits in `other` are selected.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Returns whether any bit in `other` is selected.
    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// Returns the union of two interest sets.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns whether no category is selected.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    fn with_dependencies(self) -> Self {
        let mut interest = self;
        if interest.contains(Self::RESPONSE_BODY_BYTES) {
            interest = interest.union(Self::REQUEST_FINISH);
        }
        if interest.contains(Self::SSE_STATISTICS) {
            interest = interest.union(Self::SSE_LIFECYCLE);
        }
        if interest.contains(Self::CHANNEL_BYTES) {
            interest = interest.union(Self::CHANNEL_LIFECYCLE);
        }
        interest
    }
}

impl std::ops::BitOr for Interest {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

impl std::ops::BitOrAssign for Interest {
    fn bitor_assign(&mut self, rhs: Self) {
        *self = self.union(rhs);
    }
}

/// The request facts available when an observation begins.
#[derive(Debug, Clone, Copy)]
pub struct RequestInfo<'a> {
    /// The method of the logical request.
    pub method: &'a Method,
    /// The initial URI after base-URL resolution.
    pub initial_uri: &'a Uri,
}

/// The logical request start milestone, collected only when subscribed.
#[derive(Debug, Clone, Copy)]
pub struct RequestStart<'a> {
    /// The method of the logical request.
    pub method: &'a Method,
    /// The initial URI after base-URL resolution.
    pub initial_uri: &'a Uri,
    /// The time at which request execution began.
    pub at: Instant,
}

/// The execution branch that supplied the selected response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResponseSource {
    /// The response was selected from the transport execution path.
    Transport,
    /// The response was selected directly from aioduct's HTTP cache.
    CacheHit,
    /// A 304 revalidation selected the cached response.
    CacheRevalidated,
    /// A stale-if-error branch selected the cached response.
    CacheStaleIfError,
}

/// The low-cost identity of the selected final response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseInfo {
    /// The HTTP status code.
    pub status: StatusCode,
    /// The HTTP version used by the selected response, when the execution
    /// backend can observe it. WASI guests report `None`.
    pub version: Option<http::Version>,
    /// The execution branch that selected the response.
    pub source: ResponseSource,
}

/// The response-headers milestone for a logical request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseHeaders {
    /// The selected response identity.
    pub response: ResponseInfo,
    /// The time at which the milestone occurred.
    pub at: Instant,
}

/// The terminal fact for a logical request.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum RequestFinishReason<'a> {
    /// The selected body and library processing ended reliably.
    Ended,
    /// A real aioduct error ended the request.
    Failed {
        /// The original aioduct error; it is borrowed and not cloned.
        error: &'a crate::error::AioductError,
    },
    /// A returned but not reliably completed body was released.
    ConsumerAbandoned,
    /// Execution ended before a response was handed to the caller.
    ExecutionAbandoned,
    /// An accepted upgrade or tunnel was successfully handed off.
    HandedOff,
}

/// The low-frequency terminal summary for a logical request.
#[derive(Debug, Clone, Copy)]
pub struct RequestFinish<'a> {
    /// The typed terminal reason.
    pub reason: RequestFinishReason<'a>,
    /// The selected final response, if one exists.
    pub response: Option<ResponseInfo>,
    /// The number of HTTP attempts that actually started.
    pub attempt_count: u64,
    /// Original DATA bytes, when `RESPONSE_BODY_BYTES` was selected and the
    /// response body was applicable.
    pub original_data_bytes: Option<u64>,
    /// The time at which the terminal fact occurred.
    pub at: Instant,
}

/// A phase of a physical connection's establishment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectionEstablishmentPhase {
    /// Name resolution for the connection's endpoint.
    Dns,
    /// A TCP connection attempt.
    TcpConnect,
    /// A QUIC connection attempt.
    QuicConnect,
    /// TLS handshake and protocol negotiation.
    TlsHandshake,
    /// An internal proxy CONNECT negotiation.
    ProxyConnect,
}

/// The transport used by one connection-local connect attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransportKind {
    /// A TCP connection, including a TCP connection later wrapped in TLS.
    Tcp,
    /// A QUIC connection used by HTTP/3.
    Quic,
}

/// An opaque link between one HTTP attempt and a managed dial race.
///
/// A race can fail or hand off to an existing sender. Use
/// [`ConnectionAssociation`] to identify a physical connection across reuses.
/// Neither identifier is stable across processes or restarts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DialAssociation(u64);

/// A member of one origin's client-side load balancing pool.
///
/// Compare identities only within the same client and origin. An address that
/// leaves and rejoins the pool receives a new generation. An identity can be
/// shared by several connections and does not keep a member eligible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EndpointIdentity {
    /// The address advertised for this member.
    pub address: SocketAddr,
    /// The membership generation, independent of DNS refreshes.
    pub generation: u64,
}

/// The stable facts identifying one candidate connection attempt.
///
/// `sequence` is local to one physical connection establishment and is not an
/// HTTP attempt number or a process-wide identifier. The address is a
/// diagnostic attribute, not a connection identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectAttempt {
    /// The candidate's ordinal within one connection establishment.
    pub sequence: u32,
    /// The underlying transport used for this candidate.
    pub kind: TransportKind,
    /// The resolved remote address targeted by this candidate.
    pub remote_addr: SocketAddr,
    /// The generation of the targeted member, or `None` for an unmanaged dial.
    pub generation: Option<u64>,
}

/// A low-frequency fact belonging to one physical connection observation.
///
/// The connection owner is independent from every request and stream using
/// the connection.  All callback data is borrowed for the duration of the
/// synchronous callback; aioduct does not retain user-owned errors.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum ConnectionObservationEvent<'a> {
    /// This managed race belongs to the request reporting the matching
    /// [`ConnectionAcquisitionEvent::DialLinked`]. Emitted only when both
    /// request acquisition and connection establishment are observed.
    DialLinked {
        /// The association for this race, including unsuccessful candidates.
        dial: DialAssociation,
        /// The monotonic time at which the observations were linked.
        at: Instant,
    },
    /// A resolved address candidate began its underlying connection attempt.
    ConnectAttemptStarted {
        /// The candidate facts.
        attempt: ConnectAttempt,
        /// The monotonic time at which the candidate began.
        at: Instant,
    },
    /// A candidate's underlying TCP/QUIC connection succeeded.
    ///
    /// This does not by itself mean that TLS or the HTTP protocol handshake
    /// succeeded; `Established` remains the usable-connection milestone.
    ConnectAttemptSucceeded {
        /// The candidate facts.
        attempt: ConnectAttempt,
        /// The monotonic time at which the underlying connect succeeded.
        at: Instant,
    },
    /// The dial race handed this candidate to the next stage of setup.
    ///
    /// A successful connect can lose eligibility before selection. A handoff
    /// to a pooled connection has no winning dial. Even a selected dial may
    /// fail during setup or lose eligibility before the first request claim.
    ConnectAttemptSelected {
        /// The winning candidate, with the same sequence as at start.
        attempt: ConnectAttempt,
        /// The monotonic time of selection.
        at: Instant,
    },
    /// A candidate's underlying connection attempt failed.
    ConnectAttemptFailed {
        /// The candidate facts.
        attempt: ConnectAttempt,
        /// The original aioduct error for this candidate.
        error: &'a crate::error::AioductError,
        /// The monotonic time at which the candidate failed.
        at: Instant,
    },
    /// A candidate was released before its underlying connect completed.
    ///
    /// In a Happy Eyeballs race this normally means another candidate won;
    /// it does not mean that the complete connection establishment was
    /// cancelled.
    ConnectAttemptCancelled {
        /// The candidate facts.
        attempt: ConnectAttempt,
        /// The monotonic time at which the candidate was cancelled.
        at: Instant,
    },
    /// A visible connection-establishment phase began.
    PhaseStarted {
        /// The establishment phase that began.
        phase: ConnectionEstablishmentPhase,
        /// The monotonic time at which the phase began.
        at: Instant,
    },
    /// A visible connection-establishment phase completed.
    PhaseCompleted {
        /// The establishment phase that completed.
        phase: ConnectionEstablishmentPhase,
        /// The monotonic time at which the phase completed.
        at: Instant,
    },
    /// The connection could not become usable.
    EstablishmentFailed {
        /// The original aioduct error.
        error: &'a crate::error::AioductError,
        /// The monotonic time at which establishment failed.
        at: Instant,
    },
    /// Establishment was cancelled before a usable connection existed.
    EstablishmentCancelled {
        /// The monotonic time at which establishment was cancelled.
        at: Instant,
    },
    /// The connection became usable and received its stable association.
    Established {
        /// The stable identity assigned to the physical connection.
        connection: ConnectionAssociation,
        /// The negotiated HTTP version.
        version: http::Version,
        /// The monotonic time at which the connection became usable.
        at: Instant,
    },
    /// The connection's eligibility for new requests changed.
    PoolEligibilityChanged {
        /// Whether the pool may offer this connection to new requests.
        reusable: bool,
        /// Monotonically increasing connection-state revision.
        revision: u64,
        /// The monotonic time at which eligibility changed.
        at: Instant,
    },
    /// The managed connection ended with an optional original error.
    Closed {
        /// The original aioduct error, when closure was error-driven.
        error: Option<&'a crate::error::AioductError>,
        /// The monotonic time at which the connection closed.
        at: Instant,
    },
    /// The connection left aioduct's managed I/O path without proof of close.
    Detached {
        /// The monotonic time at which the connection detached.
        at: Instant,
    },
}

/// A connection-level observation owned by the pool/connection layer.
///
/// Implementations must be `Send + Sync + 'static` so connection lifecycles
/// can be observed uniformly across multi-threaded (`SendMode`) and
/// single-threaded (`LocalMode`) runtimes without thread-local registries.
///
/// ```compile_fail,E0277
/// use std::rc::Rc;
/// use aioduct::ConnectionObservation;
///
/// struct NonSendConn(Rc<()>);
/// impl ConnectionObservation for NonSendConn {}
/// ```
///
/// ```compile_fail,E0277
/// use std::cell::Cell;
/// use aioduct::ConnectionObservation;
///
/// struct NonSyncConn(Cell<u64>);
/// impl ConnectionObservation for NonSyncConn {}
/// ```
pub trait ConnectionObservation: Send + Sync + 'static {
    /// Reports one low-frequency physical connection fact.
    fn on_connection(&self, _event: &ConnectionObservationEvent<'_>) {}
}

#[cfg(not(target_arch = "wasm32"))]
mod connection_owner;
#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
#[doc(hidden)]
pub(crate) mod fuzz_shim;
#[cfg(any(
    feature = "wasi-p2",
    all(feature = "__fuzz", not(target_arch = "wasm32"))
))]
mod host;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod transport;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use connection_owner::{
    ConnectAttemptObserver, ConnectAttemptScope, ConnectionObservationOwner,
    ConnectionObserverFactory, EligibilityChange,
};
#[cfg(feature = "wasi-p2")]
pub(crate) use host::HostRequestObservation;

/// A request-level observation created by [`Observer::begin`].
///
/// Implementations must be `Send + Sync + 'static` so observation handles are
/// shared uniformly across `SendMode`, `LocalMode`, and `wasi-p2` runtimes.
/// Callback methods are synchronous and receive `&self`. Exporters, queues,
/// locking, and fan-out remain the observer implementation's responsibility.
/// Aioduct releases its internal locks before calling these methods. Panics
/// propagate normally; callbacks should be short and non-blocking.
///
/// ```compile_fail,E0277
/// use std::rc::Rc;
/// use aioduct::RequestObservation;
///
/// struct NonSendReq(Rc<()>);
/// impl RequestObservation for NonSendReq {}
/// ```
///
/// ```compile_fail,E0277
/// use std::cell::Cell;
/// use aioduct::RequestObservation;
///
/// struct NonSyncReq(Cell<u64>);
/// impl RequestObservation for NonSyncReq {}
/// ```
pub trait RequestObservation: Send + Sync + 'static {
    /// Reports the logical request start when `Interest::REQUEST_START` is set.
    fn on_request_start(&self, _event: &RequestStart<'_>) {}

    /// Reports the selected response before aioduct's body processing begins.
    fn on_response_headers(&self, _event: &ResponseHeaders) {}

    /// Reports the logical request's single terminal summary.
    fn on_request_finish(&self, _event: &RequestFinish<'_>) {}

    /// Reports attempt execution and intermediate-response disposition.
    fn on_attempt(&self, _event: &AttemptEvent<'_>) {}

    /// Reports request/attempt connection acquisition facts.
    fn on_connection_acquisition(&self, _event: &ConnectionAcquisitionEvent<'_>) {}

    /// Reports low-frequency request upload facts.
    fn on_request_body(&self, _event: &RequestBodyEvent<'_>) {}

    /// Reports low-frequency response-body terminal facts.
    fn on_response_body(&self, _event: &ResponseBodyEvent<'_>) {}

    /// Reports independent SSE lifecycle facts, not successful reads/messages.
    /// Errors and statistics are borrowed only for this synchronous callback.
    fn on_response_sse(&self, _event: ResponseSseEvent<'_>) {}

    /// Reports actual acquisition of an accepted response's channel.
    fn on_response_channel_handoff(&self, _event: &ResponseChannelHandoffEvent<'_>) {}

    /// Reports independent channel errors, EOF, shutdown and detachment.
    fn on_channel_io(&self, _event: &ChannelIoEvent<'_>) {}
}

/// Selected SSE protocol statistics, not application or network-wire metrics.
///
/// Counts saturate at `u64::MAX`. Buffer lengths describe pending parser input,
/// not capacity, delivered message sizes, or total memory usage.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SseStatisticsSnapshot {
    /// Successfully returned Message events, including empty/custom messages.
    pub messages_delivered: u64,
    /// Comment lines actually recognized by the parser; discarded input is excluded.
    pub comment_lines_parsed: u64,
    /// Retry fields successfully parsed as representable intervals, not HTTP retries.
    pub retry_fields_accepted: u64,
    /// Input bytes still held for parsing, including unclosed trailing input.
    pub buffered_input_bytes: usize,
    /// Maximum pending input length within this SSE lifecycle.
    pub peak_buffered_input_bytes: usize,
}

/// A low-frequency SSE fact with its own lifetime, independent of HTTP finish.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum ResponseSseEvent<'a> {
    /// The associated SSE stream was established, before any read is needed.
    Started,
    /// An original error was returned; this does not terminate the SSE stream.
    Error {
        /// The same aioduct error that is returned to the caller, without cloning.
        error: &'a crate::error::AioductError,
        /// Selected statistics, or None when statistics were not collected.
        statistics: Option<&'a SseStatisticsSnapshot>,
    },
    /// The stream reliably confirmed there is no next event.
    Ended {
        /// Final selected statistics, including unprocessed trailing input.
        statistics: Option<&'a SseStatisticsSnapshot>,
    },
    /// The stream was released before reliable SSE end was confirmed.
    Abandoned {
        /// Selected statistics at release; remaining input need not be malformed.
        statistics: Option<&'a SseStatisticsSnapshot>,
    },
}

/// The reason an intermediate response was not delivered to the caller.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum ResponseDisposition {
    Retry,
    Redirect,
    AuthenticationReplay,
    CacheRevalidation,
    StaleIfError,
}

/// Why an attempt became eligible for another execution.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum RetryReason<'a> {
    ResponseStatus(StatusCode),
    Error {
        error: &'a crate::error::AioductError,
    },
    StaleConnection,
    Policy,
}

/// The actual state of an inter-attempt wait, independently of scheduling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BackoffState {
    /// The inter-attempt wait has begun.
    Started,
    /// The wait completed; this does not mean another attempt has begun.
    Completed,
    /// Execution was released while waiting.
    Cancelled,
}

/// Admission by the configured request rate limiter, independently of the pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RateLimitState {
    /// This attempt began trying to obtain execution eligibility.
    Started,
    /// The limiter admitted execution, possibly without a wait.
    Admitted,
    /// Execution was released before admission.
    Cancelled,
}

/// The result of internal disposal of an intermediate response body.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum CleanupState<'a> {
    /// The body reached a reliable end.
    Drained,
    /// Aioduct stopped reading, including cancellation of a drain.
    Stopped,
    /// Internal reading failed, independently of the disposition decision.
    Failed {
        /// The original error, borrowed for the callback only.
        error: &'a crate::error::AioductError,
    },
}

/// The low-frequency facts belonging to one logical HTTP attempt.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum AttemptEvent<'a> {
    Started {
        attempt: u64,
        method: &'a Method,
        uri: &'a Uri,
        at: Instant,
    },
    /// One admission operation, not each rejected check or internal sleep.
    RateLimit {
        attempt: u64,
        state: RateLimitState,
        at: Instant,
    },
    ResponseDisposition {
        attempt: u64,
        disposition: ResponseDisposition,
        response: ResponseInfo,
        at: Instant,
    },
    Failed {
        attempt: u64,
        error: &'a crate::error::AioductError,
        at: Instant,
    },
    RetryScheduled {
        attempt: u64,
        next_attempt: u64,
        reason: RetryReason<'a>,
        at: Instant,
    },
    /// Inter-attempt backoff lifecycle transition.
    Backoff {
        /// One-based attempt index that triggered the backoff wait.
        attempt: u64,
        /// Remaining wait duration after response cleanup: for server
        /// `Retry-After` responses this is `retry_at - now` (clamped to
        /// [`Duration::ZERO`](std::time::Duration::ZERO) when already elapsed,
        /// still emitting [`BackoffState::Started`] followed by
        /// [`BackoffState::Completed`]); for configured exponential backoff it
        /// is the full computed delay; when an inherited deadline (such as
        /// coalesced `421` recovery) has already expired or expires at or
        /// before the target retry instant, both [`BackoffState::Started`] and
        /// [`BackoffState::Cancelled`] carry that remaining target wait
        /// (including [`Duration::ZERO`](std::time::Duration::ZERO) when
        /// `Retry-After` already elapsed before the deadline expired).
        delay: std::time::Duration,
        /// Lifecycle state of this backoff wait.
        state: BackoffState,
        /// Monotonic observation timestamp.
        at: Instant,
    },
    CleanupStarted {
        attempt: u64,
        at: Instant,
    },
    Cleanup {
        attempt: u64,
        state: CleanupState<'a>,
        /// Successfully collected body bytes, when known; not wire bytes.
        bytes: Option<u64>,
        at: Instant,
    },
}

/// The phase of request-side connection acquisition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum ConnectionAcquisitionPhase {
    PoolLookup,
    PoolWait,
    Dns,
    TcpConnect,
    QuicConnect,
    TlsHandshake,
    ProxyConnect,
    StreamAcquire,
}

/// Why a connection-acquisition phase did not occur for this request path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum PhaseSkipReason {
    NotApplicable,
    BypassedByConfiguration,
    Unsupported,
}

/// The resource that a request actually obtained from connection management.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum ConnectionAcquisitionResource {
    /// An HTTP/1 connection that is used exclusively by this request.
    Connection,
    /// A stream obtained from a multiplexed HTTP/2 or HTTP/3 connection.
    Stream,
}

/// The result of looking for a reusable connection before a request attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum PoolLookupResult {
    Hit,
    Coalesced,
    Miss,
}

/// The request-level connection acquisition facts.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum ConnectionAcquisitionEvent<'a> {
    /// A pool lookup completed with its actual candidate result.
    PoolLookup {
        /// The owning HTTP execution attempt, not a physical address candidate.
        attempt: u64,
        result: PoolLookupResult,
        at: Instant,
    },
    PhaseStarted {
        /// The owning HTTP execution attempt, not a physical address candidate.
        attempt: u64,
        phase: ConnectionAcquisitionPhase,
        at: Instant,
    },
    PhaseCompleted {
        /// The owning HTTP execution attempt, not a physical address candidate.
        attempt: u64,
        phase: ConnectionAcquisitionPhase,
        at: Instant,
    },
    Failed {
        /// The owning HTTP execution attempt, not a physical address candidate.
        attempt: u64,
        phase: ConnectionAcquisitionPhase,
        error: &'a crate::error::AioductError,
        at: Instant,
    },
    Cancelled {
        /// The owning HTTP execution attempt, not a physical address candidate.
        attempt: u64,
        phase: ConnectionAcquisitionPhase,
        at: Instant,
    },
    PhaseSkipped {
        /// The owning HTTP execution attempt, not a physical address candidate.
        attempt: u64,
        phase: ConnectionAcquisitionPhase,
        reason: PhaseSkipReason,
    },
    /// A managed TCP or QUIC race is about to run for this HTTP attempt.
    ///
    /// Match `dial` with [`ConnectionObservationEvent::DialLinked`], even if
    /// setup never reaches `Established`. Requires both acquisition and
    /// establishment interest. One HTTP attempt may have multiple races.
    DialLinked {
        /// The owning HTTP execution attempt.
        attempt: u64,
        /// The association for this race.
        dial: DialAssociation,
        /// The monotonic time at which the observations were linked.
        at: Instant,
    },
    /// The request obtained a usable connection or multiplexed stream.
    ///
    /// Match the association to [`ConnectionObservationEvent::Established`].
    /// The association is allocated lazily and does not extend the lifetime
    /// of the connection. Dispatch can still fail before writing any bytes.
    ConnectionAcquired {
        /// The owning HTTP execution attempt, not a physical address candidate.
        attempt: u64,
        resource: ConnectionAcquisitionResource,
        connection: super::ConnectionAssociation,
        /// The member actually claimed for this request. Unmanaged routes
        /// have no membership identity, even when a remote address is known.
        endpoint: Option<EndpointIdentity>,
        /// True when dispatch claimed an existing sender, including a warm
        /// handoff during a dial race. Independent of the initial pool lookup.
        reused: bool,
        version: http::Version,
        at: Instant,
    },
}

/// Low-frequency request upload facts.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum RequestBodyEvent<'a> {
    Ended {
        /// The logical-request attempt whose source reached the end.
        attempt: u64,
        bytes: Option<u64>,
        at: Instant,
    },
    Failed {
        /// The logical-request attempt whose source returned the error.
        attempt: u64,
        error: &'a crate::error::AioductError,
        at: Instant,
    },
}

/// Low-frequency response-body facts. This excludes per-frame progress.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum ResponseBodyEvent<'a> {
    Ended {
        at: Instant,
    },
    Failed {
        error: &'a crate::error::AioductError,
        at: Instant,
    },
    Abandoned {
        at: Instant,
    },
    HandedOff {
        at: Instant,
    },
}

/// A backend-neutral provider for request-level observations.
///
/// The client/engine selects this type with a default [`NoopObserver`]. The
/// associated context and observation types stay attached to the observer;
/// they do not become additional public response or stream type parameters.
///
/// Implementations must be `Send + Sync + 'static` (with `Context: Send + 'static`)
/// so observation handles are shared uniformly across `SendMode`, `LocalMode`,
/// and `wasi-p2` runtimes.
///
/// Non-`Send`, non-`Sync`, or non-`Send`-context implementations are rejected at
/// compile time, while `Send + !Sync` contexts (such as [`std::cell::Cell`]) are
/// accepted because contexts are moved once into [`Observer::begin`]:
///
/// ```compile_fail,E0277
/// use std::rc::Rc;
/// use aioduct::{Interest, NoopConnectionObservation, NoopRequestObservation, Observer, RequestInfo};
///
/// struct NonSendObserver(Rc<()>);
/// impl Observer for NonSendObserver {
///     type Context = ();
///     type Observation = NoopRequestObservation;
///     type ConnectionObservation = NoopConnectionObservation;
///     fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
///         (Interest::EMPTY, NoopRequestObservation)
///     }
///     fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
///         (Interest::EMPTY, NoopConnectionObservation)
///     }
/// }
/// ```
///
/// ```compile_fail,E0277
/// use std::cell::Cell;
/// use aioduct::{Interest, NoopConnectionObservation, NoopRequestObservation, Observer, RequestInfo};
///
/// struct NonSyncObserver(Cell<u64>);
/// impl Observer for NonSyncObserver {
///     type Context = ();
///     type Observation = NoopRequestObservation;
///     type ConnectionObservation = NoopConnectionObservation;
///     fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
///         (Interest::EMPTY, NoopRequestObservation)
///     }
///     fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
///         (Interest::EMPTY, NoopConnectionObservation)
///     }
/// }
/// ```
///
/// ```compile_fail,E0277
/// use std::rc::Rc;
/// use aioduct::{Interest, NoopConnectionObservation, NoopRequestObservation, Observer, RequestInfo};
///
/// struct NonSendContextObserver;
/// impl Observer for NonSendContextObserver {
///     type Context = Rc<()>;
///     type Observation = NoopRequestObservation;
///     type ConnectionObservation = NoopConnectionObservation;
///     fn begin(&self, _: RequestInfo<'_>, _: Option<Rc<()>>) -> (Interest, Self::Observation) {
///         (Interest::EMPTY, NoopRequestObservation)
///     }
///     fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
///         (Interest::EMPTY, NoopConnectionObservation)
///     }
/// }
/// ```
///
/// ```
/// use std::cell::Cell;
/// use aioduct::{Interest, NoopConnectionObservation, NoopRequestObservation, Observer, RequestInfo};
///
/// struct SendNonSyncContextObserver;
/// impl Observer for SendNonSyncContextObserver {
///     type Context = Cell<u64>;
///     type Observation = NoopRequestObservation;
///     type ConnectionObservation = NoopConnectionObservation;
///     fn begin(&self, _: RequestInfo<'_>, ctx: Option<Cell<u64>>) -> (Interest, Self::Observation) {
///         let _ = ctx.map(Cell::into_inner);
///         (Interest::EMPTY, NoopRequestObservation)
///     }
///     fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
///         (Interest::EMPTY, NoopConnectionObservation)
///     }
/// }
/// ```
pub trait Observer: Send + Sync + 'static {
    /// Per-request context supplied by the caller before execution.
    type Context: Send + 'static;
    /// Request-level observation state owned by aioduct after `begin`.
    type Observation: RequestObservation;
    /// Connection-level observation state owned by aioduct's pool/connection
    /// layer. It is independent of `type Observation` and of request disable.
    type ConnectionObservation: ConnectionObservation;

    /// Select the monotonic clock precision used for all observation
    /// timestamps emitted by this observer.
    ///
    /// Defaults to [`TimingPrecision::Coarse`]. Client builders read this once
    /// when constructing an engine or WASI client so every request, connection
    /// and endpoint event for that client shares one consistent clock precision.
    fn timing_precision(&self) -> TimingPrecision {
        TimingPrecision::Coarse
    }

    /// Create the request observation and choose the facts to collect.
    ///
    /// Called before cache lookup, once across retries and redirects. An absent
    /// context still permits observation; `disable_observation()` skips this
    /// method. An empty interest drops the returned observation immediately
    /// without creating a continuation, clock, guard, or background task.
    fn begin(
        &self,
        request: RequestInfo<'_>,
        context: Option<Self::Context>,
    ) -> (Interest, Self::Observation);

    /// Create a physical-connection observation when a new managed connection
    /// starts establishment. The returned interest uses
    /// `CONNECTION_LIFECYCLE` and/or `CONNECTION_ESTABLISHMENT`.
    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation);

    /// Select client-wide events once when building a native load-balanced client.
    ///
    /// Return [`Interest::ENDPOINT_DISCOVERY`] to receive [`Self::on_endpoint_event`].
    /// This subscription is shared by client clones and independent of request
    /// and connection observations, including `disable_observation()`.
    fn endpoint_interest(&self) -> Interest {
        Interest::EMPTY
    }

    /// Observe a change in a managed origin, even during background refresh.
    ///
    /// Called synchronously outside discovery and pool locks. Keep this callback
    /// short. Concurrent callers can deliver changes in a different order from
    /// their [`EndpointEvent::sequence`].
    fn on_endpoint_event(&self, _event: &EndpointEvent<'_>) {}
}

/// The default zero-sized observer.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopObserver;

/// The default zero-sized request context.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopContext;

/// The default zero-sized request observation.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopRequestObservation;

/// The default zero-sized connection observation.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopConnectionObservation;

impl RequestObservation for NoopRequestObservation {}
impl ConnectionObservation for NoopConnectionObservation {}

impl Observer for NoopObserver {
    type Context = NoopContext;
    type Observation = NoopRequestObservation;
    type ConnectionObservation = NoopConnectionObservation;

    #[inline]
    fn begin(
        &self,
        _request: RequestInfo<'_>,
        _context: Option<Self::Context>,
    ) -> (Interest, Self::Observation) {
        (Interest::EMPTY, NoopRequestObservation)
    }

    #[inline]
    fn begin_connection(&self) -> (Interest, NoopConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod continuation;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use continuation::{
    AcquisitionPhases, AttemptObserver, RequestAttemptCounter, RequestObservationHandle,
};

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Instant, NoopObserver, Observer, TimingPrecision};

    #[test]
    fn timing_precision_defaults_to_coarse() {
        assert_eq!(TimingPrecision::default(), TimingPrecision::Coarse);
        assert_eq!(NoopObserver.timing_precision(), TimingPrecision::Coarse);
        assert_eq!(Instant::now().precision(), TimingPrecision::Coarse);
        assert!(Instant::now().as_precise().is_none());

        let precise = Instant::now_with(TimingPrecision::Precise);
        assert_eq!(precise.precision(), TimingPrecision::Precise);
        assert!(precise.as_precise().is_some());
        assert_eq!(
            TimingPrecision::Precise.now().precision(),
            TimingPrecision::Precise
        );
        assert_eq!(
            TimingPrecision::Coarse.now().precision(),
            TimingPrecision::Coarse
        );
    }

    #[test]
    fn instant_same_and_cross_precision_arithmetic() {
        let coarse_a = Instant::now_with(TimingPrecision::Coarse);
        let coarse_b = Instant::now_with(TimingPrecision::Coarse);
        let precise_a = Instant::now_with(TimingPrecision::Precise);
        let precise_b = Instant::now_with(TimingPrecision::Precise);

        assert!(coarse_b >= coarse_a);
        assert!(coarse_b.checked_duration_since(coarse_a).is_some());
        assert_eq!(coarse_a.saturating_duration_since(coarse_a), Duration::ZERO);
        assert_eq!(coarse_a.duration_since(coarse_a), Duration::ZERO);
        assert_eq!(coarse_a - coarse_a, Duration::ZERO);

        assert!(precise_b >= precise_a);
        assert!(precise_b.checked_duration_since(precise_a).is_some());
        assert_eq!(
            precise_a.saturating_duration_since(precise_a),
            Duration::ZERO
        );
        assert_eq!(precise_a - precise_a, Duration::ZERO);

        // Cross-precision comparisons and checked differences return `None`;
        // saturating helpers return `Duration::ZERO` and equality is `false`.
        assert_ne!(coarse_a, precise_a);
        assert_eq!(coarse_a.partial_cmp(&precise_a), None);
        assert_eq!(precise_a.partial_cmp(&coarse_a), None);
        assert_eq!(coarse_b.checked_duration_since(precise_a), None);
        assert_eq!(precise_b.checked_duration_since(coarse_a), None);
        assert_eq!(
            coarse_b.saturating_duration_since(precise_a),
            Duration::ZERO
        );
        assert_eq!(precise_b.duration_since(coarse_a), Duration::ZERO);
        assert_eq!(precise_b - coarse_a, Duration::ZERO);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn instant_advances_deterministically_under_fake_runtime_for_both_precisions() {
        use crate::runtime::RuntimeCompletion;
        use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};

        fn check<R: RuntimeCompletion>(rt: &crate::runtime::fake::FakeHandle) {
            let mono_start = R::now();
            let coarse_start = TimingPrecision::Coarse.now();
            let precise_start = TimingPrecision::Precise.now();
            assert_eq!(coarse_start.precision(), TimingPrecision::Coarse);
            assert_eq!(precise_start.precision(), TimingPrecision::Precise);
            let raw_start = precise_start
                .as_precise()
                .expect("precise timestamp must carry std::time::Instant");

            rt.advance(Duration::from_millis(125));

            let coarse_end = TimingPrecision::Coarse.now();
            let precise_end = TimingPrecision::Precise.now();
            assert!(coarse_start < coarse_end);
            assert!(precise_start < precise_end);
            let raw_end = precise_end
                .as_precise()
                .expect("precise timestamp must carry std::time::Instant");
            assert_eq!(
                raw_end.saturating_duration_since(raw_start),
                Duration::from_millis(125)
            );
            assert_eq!(
                R::now().saturating_duration_since(mono_start),
                Duration::from_millis(125)
            );
            assert_eq!(
                coarse_end.checked_duration_since(coarse_start),
                Some(Duration::from_millis(125))
            );
            assert_eq!(coarse_start.checked_duration_since(coarse_end), None);
            assert_eq!(
                coarse_start.saturating_duration_since(coarse_end),
                Duration::ZERO
            );
            assert_eq!(coarse_start - coarse_end, Duration::ZERO);
            assert_eq!(coarse_start.elapsed(), Duration::from_millis(125));
            assert_eq!(
                precise_end.checked_duration_since(precise_start),
                Some(Duration::from_millis(125))
            );
            assert_eq!(precise_start.checked_duration_since(precise_end), None);
            assert_eq!(
                precise_start.saturating_duration_since(precise_end),
                Duration::ZERO
            );
            assert_eq!(precise_start - precise_end, Duration::ZERO);
            assert_eq!(precise_start.elapsed(), Duration::from_millis(125));
            assert_eq!(precise_end - precise_start, Duration::from_millis(125));
            assert_eq!(coarse_end - coarse_start, Duration::from_millis(125));
            assert_eq!(precise_end.checked_duration_since(coarse_start), None);
            assert_eq!(coarse_end.checked_duration_since(precise_start), None);
        }

        FakeRuntime::enter(check::<FakeRuntime>);
        FakeLocalRuntime::enter(check::<FakeLocalRuntime>);
    }
}
