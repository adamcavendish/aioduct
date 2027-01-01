//! Pooled multiplexed DNS-over-QUIC (RFC 9250) connection driver built over
//! [`crate::dns::driver::quic`] and [`crate::dns::driver::doq`].
//!
//! Runs symmetrically across `TokioRuntime`, `SmolRuntime`, `CompioRuntime`,
//! `FakeRuntime`, and `FakeLocalRuntime` with zero `+ Send` bounds:
//! - Concurrent queries multiplex over sequential client-initiated
//!   bidirectional streams (RFC 9250 §4.2)
//! - Caller cancellation emits `STOP_SENDING(DOQ_REQUEST_CANCELLED)` (and
//!   `RESET_STREAM` if the send half is unfinished) without disturbing sibling
//!   streams (RFC 9250 §4.3.1)
//! - Peer `RESET_STREAM` isolates single-stream abandonment per RFC 9250
//!   §§4.3.2, 4.3.4 with bounded consecutive-reset protection
//! - Stream-credit exhaustion (`open(Dir::Bi) == None` with zero active
//!   streams, RFC 9250 §5.8) marks the handle unusable immediately and retires
//!   cleanly when cancelled or idle
//! - Idle expiration uses lazily anchored `Timeline` / `MonoTime` /
//!   `SleepUntilMono` clamped to `min(local, peer max_idle_timeout)`
//! - Driver cancellation drops in strict order: `retire_guard` -> `handler`
//!   (`fail_all`, marking unsent `queued`/`deferred` queries `Retryable`) ->
//!   `CloseOnDropQuic` (`CONNECTION_CLOSE(DOQ_NO_ERROR)`).

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Waker};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use quinn_proto::{Dir, StreamEvent, StreamId};

use super::sync::{ReplySender, ShutdownSignal, ShutdownSubscription, next_pool_id, reply_channel};
use super::{ConnReuse, RetryDisposition, is_retryable_reused_io_kind};
use crate::core::time::{MonoTime, Timeline};
use crate::dns::config::ValidatedTlsServerName;
use crate::dns::doq_proto::{DOQ_ALPN, DoqStreamDecoder, validate_doq_port};
use crate::dns::driver::doq::{
    REASON_UNEXPECTED_SERVER_STREAM, REASON_UNEXPECTED_STOP_SENDING, RecvProgress, doq_code_varint,
    doq_transport_config, drive_doq_stream_recv, forbidden_server_stream_error, stream_reset_error,
    unexpected_stop_sending_error,
};
use crate::dns::driver::engine::{MonoDeadline, SleepUntilMono};
use crate::dns::driver::quic::{
    CloseOnDropQuic, DnsQuicProto, EstablishedDnsQuic, MAX_CLOSE_FLUSH_PACKETS, QuicSessionHandler,
    QuicStreamWriter, SendProgress, build_dns_quic_client_config, clamp_dns_quic_idle_timeout,
    close_and_flush_dns_quic, close_and_try_flush_dns_quic_sync, compute_usable_quic_idle_window,
    connect_dns_quic, drive_dns_quic, flush_pending_transmits,
};
use crate::dns::driver::tls::DnsTlsConfig;
use crate::dns::driver::transport::DnsTransport;
use crate::dns::{DnsError, DnsQuicKind};

/// Maximum consecutive unsolicited `RESET_STREAM` frames accepted on a pooled
/// DoQ connection before proactively closing and evicting it (RFC 9250 §4.3.2).
const MAX_CONSECUTIVE_STREAM_RESETS: u32 = 8;

fn closed_error(message: &str) -> DnsError {
    DnsError::Quic {
        kind: DnsQuicKind::Closed,
        message: message.to_owned(),
    }
}

/// Establish a verified QUIC + TLS 1.3 connection configured for RFC 9250 DoQ
/// with strict `"doq"` ALPN verification (RFC 9250 §4.1, RFC 9001 §8.1).
pub(super) async fn connect_doq<T: DnsTransport>(
    server_addr: SocketAddr,
    tls_server_name: &ValidatedTlsServerName,
    tls_config: &DnsTlsConfig,
    idle_timeout: Duration,
    timeline: Timeline,
) -> Result<EstablishedDnsQuic<T>, DnsError> {
    validate_doq_port(server_addr)?;
    let client_config = build_dns_quic_client_config(
        tls_config.doq_client_config(),
        doq_transport_config(idle_timeout),
        DOQ_ALPN,
    )?;
    //= references/rfc/rfc9250.txt#section-4.1
    //# During connection establishment, DoQ support is indicated by selecting
    //# the Application-Layer Protocol Negotiation (ALPN) token "doq" in the
    //# crypto handshake.
    connect_dns_quic::<T>(
        server_addr,
        tls_server_name.as_str(),
        client_config,
        timeline,
    )
    .await
}

/// Outcome returned by [`DoqMuxHandle::send_query`], pairing a failure with
/// whether transparent retry on a fresh DoQ connection is permitted.
#[derive(Debug)]
pub(super) enum DoqSendOutcome {
    Reply(Vec<u8>),
    Failed {
        error: DnsError,
        retry: RetryDisposition,
    },
}

/// RFC 9000 §20.1 QUIC transport `NO_ERROR` close code (`0x00`).
const QUIC_TRANSPORT_NO_ERROR: u64 = 0x0;

/// Classify whether a DoQ connection failure on an in-flight stream permits
/// one transparent retry on a fresh QUIC connection.
pub(super) fn is_retryable_doq_connection_error(
    error: &DnsError,
    reuse: ConnReuse,
) -> RetryDisposition {
    if reuse != ConnReuse::Reused {
        return RetryDisposition::Terminal;
    }
    match error {
        DnsError::UnexpectedEof => RetryDisposition::Retryable,
        DnsError::Io { kind, .. } if is_retryable_reused_io_kind(*kind) => {
            RetryDisposition::Retryable
        }
        DnsError::Quic { kind, .. } => match kind {
            DnsQuicKind::TimedOut
            | DnsQuicKind::StatelessReset
            | DnsQuicKind::Closed
            | DnsQuicKind::Transport {
                code: QUIC_TRANSPORT_NO_ERROR,
            } => RetryDisposition::Retryable,
            // RFC 9250 §4.4: a graceful server idle close (`DOQ_NO_ERROR`, or
            // QUIC transport `NO_ERROR` `0x0` above) racing a query sent on a
            // reused connection is safe to retry once on a fresh connection.
            // All other application error codes — including `DOQ_EXCESSIVE_LOAD`,
            // `DOQ_PROTOCOL_ERROR`, and unknown/unexpected codes treated as
            // `DOQ_UNSPECIFIED_ERROR` per RFC 9250 §4.3.4 — plus single-stream
            // `RESET_STREAM` (RFC 9250 §4.3.2) stay terminal.
            DnsQuicKind::ApplicationClose {
                code: DnsQuicKind::DOQ_NO_ERROR,
            } => RetryDisposition::Retryable,
            DnsQuicKind::Protocol
            | DnsQuicKind::VersionMismatch
            | DnsQuicKind::StreamReset { .. }
            | DnsQuicKind::StreamStopped { .. }
            | DnsQuicKind::ApplicationClose { .. }
            | DnsQuicKind::Transport { .. } => RetryDisposition::Terminal,
        },
        _ => RetryDisposition::Terminal,
    }
}

struct PendingDoqQuery {
    query_id: u64,
    frame: Bytes,
    reuse: ConnReuse,
    reply: ReplySender<DoqSendOutcome>,
}

struct ActiveDoqStream {
    query_id: u64,
    writer: QuicStreamWriter,
    reuse: ConnReuse,
    decoder: Option<DoqStreamDecoder>,
    reply: ReplySender<DoqSendOutcome>,
}

struct DoqMuxShared {
    queued: VecDeque<PendingDoqQuery>,
    cancelled: Vec<u64>,
    driver_waker: Option<Waker>,
    last_server_activity: MonoTime,
    last_dns_activity: MonoTime,
    active_streams: usize,
    usable_idle_window: Duration,
    stream_credit_exhausted: bool,
    retire_requested: bool,
    closed: bool,
}

/// `Clone + Send + Sync` handle submitting concurrent DNS queries over a
/// single persistent RFC 9250 DoQ connection driver.
#[derive(Clone)]
pub(super) struct DoqMuxHandle {
    id: u64,
    shared: Arc<Mutex<DoqMuxShared>>,
}

impl DoqMuxHandle {
    pub(super) fn id(&self) -> u64 {
        self.id
    }

    /// Returns `true` while this DoQ connection is open, unretired, has
    /// available bidirectional stream credit, and its idle time remains
    /// sufficiently below the negotiated idle timeout (RFC 9250 §§4.4, 5.8).
    pub(super) fn is_usable(&self, now: MonoTime) -> bool {
        //= references/rfc/rfc9250.txt#section-4.4
        //# When a client prepares to send a new DNS query to the server, it
        //# SHOULD check whether the idle time is sufficiently lower than the
        //# idle timer.  If it is, the client SHOULD send the DNS query over the
        //# existing connection.  If not, the client SHOULD establish a new
        //# connection and send the query over that connection.
        let shared = self.shared.lock();
        !shared.closed
            && !shared.retire_requested
            && !shared.stream_credit_exhausted
            && now.saturating_duration_since(shared.last_server_activity)
                < shared.usable_idle_window
            && (shared.active_streams > 0
                || now.saturating_duration_since(shared.last_dns_activity)
                    < shared.usable_idle_window)
    }

    /// Mark this evicted or replaced pooled DoQ connection for graceful
    /// retirement once any already-in-flight queries finish, waking the
    /// background driver to send `CONNECTION_CLOSE(DOQ_NO_ERROR)` promptly.
    pub(super) fn retire(&self) {
        let waker = {
            let mut shared = self.shared.lock();
            if shared.closed {
                return;
            }
            shared.retire_requested = true;
            shared.driver_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    #[cfg(test)]
    pub(super) fn pending_cancellations_len(&self) -> usize {
        self.shared.lock().cancelled.len()
    }

    /// Submit one validated, 2-octet length-framed DoQ query over this
    /// persistent QUIC connection.
    ///
    /// Dropping the returned future before a response completes synchronously
    /// schedules `STOP_SENDING(DOQ_REQUEST_CANCELLED)` (and `RESET_STREAM` if
    /// the query had not finished sending) per RFC 9250 §4.3.1 without
    /// disturbing sibling concurrent streams.
    pub(super) async fn send_query(&self, framed_query: Bytes, reuse: ConnReuse) -> DoqSendOutcome {
        let query_id = next_pool_id();
        let (reply_rx, driver_waker) = {
            let mut shared = self.shared.lock();
            if shared.closed || shared.retire_requested || shared.stream_credit_exhausted {
                // Query was never queued or transmitted on this connection, so
                // one transparent retry on a fresh connection is always safe.
                // Check before creating `reply_channel` so early return never
                // runs `ReplyReceiver::drop`'s cancellation hook spuriously.
                return DoqSendOutcome::Failed {
                    error: closed_error(
                        "DoQ connection closed, retiring, or stream-credit-exhausted before query submission",
                    ),
                    retry: RetryDisposition::Retryable,
                };
            }
            let cancel_shared = Arc::clone(&self.shared);
            let (reply_tx, reply_rx) = reply_channel(move || {
                let waker = {
                    let mut shared = cancel_shared.lock();
                    if shared.closed {
                        return;
                    }
                    shared.cancelled.push(query_id);
                    shared.driver_waker.take()
                };
                if let Some(waker) = waker {
                    waker.wake();
                }
            });
            shared.queued.push_back(PendingDoqQuery {
                query_id,
                frame: framed_query,
                reuse,
                reply: reply_tx,
            });
            (reply_rx, shared.driver_waker.take())
        };
        if let Some(waker) = driver_waker {
            waker.wake();
        }

        match reply_rx.await {
            Some(outcome) => outcome,
            None => DoqSendOutcome::Failed {
                error: closed_error("DoQ connection driver exited before replying"),
                retry: if reuse == ConnReuse::Reused {
                    RetryDisposition::Retryable
                } else {
                    RetryDisposition::Terminal
                },
            },
        }
    }
}

/// Pair a new [`DoqMuxHandle`] with its owning [`DoqMuxDriver`] for an
/// established DoQ QUIC session, clamping the effective idle timeout to the
/// minimum of our local policy and the server's negotiated `max_idle_timeout`
/// (RFC 9000 §10.1, RFC 9250 §4.4).
pub(super) fn new_doq_mux<T, E>(
    established: EstablishedDnsQuic<T>,
    idle_timeout: Duration,
    max_in_flight: usize,
    shutdown: Arc<ShutdownSignal>,
    on_evict: E,
) -> (DoqMuxHandle, DoqMuxDriver<T, E>)
where
    T: DnsTransport,
    E: FnOnce(u64) + 'static,
{
    let id = next_pool_id();
    let timeline = established.timeline;
    let created_at = timeline.at(T::now());
    let clamped_local_idle = clamp_dns_quic_idle_timeout(idle_timeout);
    let effective_idle = established
        .proto
        .peer_max_idle_timeout()
        .map_or(clamped_local_idle, |peer| clamped_local_idle.min(peer));
    let shared = Arc::new(Mutex::new(DoqMuxShared {
        queued: VecDeque::new(),
        cancelled: Vec::new(),
        driver_waker: None,
        last_server_activity: established.proto.last_server_activity,
        last_dns_activity: created_at,
        active_streams: 0,
        usable_idle_window: compute_usable_quic_idle_window(effective_idle),
        stream_credit_exhausted: false,
        retire_requested: false,
        closed: false,
    }));
    let handle = DoqMuxHandle {
        id,
        shared: Arc::clone(&shared),
    };
    let driver = DoqMuxDriver {
        id,
        established: Some(established),
        shared,
        timeline,
        idle_timeout: effective_idle,
        max_in_flight: max_in_flight.max(1),
        last_activity: created_at,
        shutdown: Some(ShutdownSubscription::new(shutdown)),
        on_evict: Some(on_evict),
    };
    (handle, driver)
}

/// Background driver owning one persistent RFC 9250 DoQ QUIC session and
/// multiplexing concurrent DNS queries over independent client-initiated
/// bidirectional QUIC streams.
pub(super) struct DoqMuxDriver<T, E>
where
    T: DnsTransport,
    E: FnOnce(u64) + 'static,
{
    id: u64,
    established: Option<EstablishedDnsQuic<T>>,
    shared: Arc<Mutex<DoqMuxShared>>,
    timeline: Timeline,
    idle_timeout: Duration,
    max_in_flight: usize,
    last_activity: MonoTime,
    shutdown: Option<ShutdownSubscription>,
    on_evict: Option<E>,
}

enum DoqDriverExit {
    Graceful,
    ProtocolViolation {
        reason: &'static [u8],
        error: DnsError,
    },
    Terminal(DnsError),
}

impl DoqDriverExit {
    fn unexpected_stop_sending(code: Option<u64>) -> Self {
        Self::ProtocolViolation {
            reason: REASON_UNEXPECTED_STOP_SENDING,
            error: unexpected_stop_sending_error(code),
        }
    }
}

struct PooledDoqHandler<T: DnsTransport> {
    shared: Arc<Mutex<DoqMuxShared>>,
    shutdown: ShutdownSubscription,
    deferred: VecDeque<PendingDoqQuery>,
    active: HashMap<StreamId, ActiveDoqStream>,
    timeline: Timeline,
    max_in_flight: usize,
    idle_timeout: Duration,
    last_activity: MonoTime,
    published_dns_activity: MonoTime,
    published_active_streams: usize,
    idle_sleep: Option<Pin<Box<SleepUntilMono<T>>>>,
    consecutive_stream_resets: u32,
    stream_credit_exhausted: bool,
    callers_notified: bool,
}

fn close_and_drain_shared_queued(shared: &Mutex<DoqMuxShared>) -> VecDeque<PendingDoqQuery> {
    let mut drained = VecDeque::new();
    let mut guard = shared.lock();
    guard.closed = true;
    std::mem::swap(&mut guard.queued, &mut drained);
    guard.cancelled.clear();
    guard.driver_waker = None;
    drained
}

impl<T: DnsTransport> PooledDoqHandler<T> {
    fn check_peer_stop_sending(
        &self,
        proto: &mut DnsQuicProto,
        stream_id: Option<StreamId>,
    ) -> ControlFlow<DoqDriverExit> {
        if proto.peer_sent_stop_sending() {
            let code = proto.peer_stop_sending_code(stream_id);
            return ControlFlow::Break(DoqDriverExit::unexpected_stop_sending(code));
        }
        ControlFlow::Continue(())
    }

    fn set_stream_credit_exhausted(&mut self, exhausted: bool) {
        if self.stream_credit_exhausted != exhausted {
            self.stream_credit_exhausted = exhausted;
            self.shared.lock().stream_credit_exhausted = exhausted;
        }
    }

    fn record_dns_activity(&mut self, now: MonoTime) {
        self.last_activity = self.last_activity.max(now);
        self.idle_sleep = None;
    }

    fn publish_dns_activity_if_changed(&mut self) {
        let active_streams = self.active.len();
        if self.last_activity != self.published_dns_activity
            || active_streams != self.published_active_streams
        {
            let mut shared = self.shared.lock();
            shared.last_dns_activity = self.last_activity;
            shared.active_streams = active_streams;
            self.published_dns_activity = self.last_activity;
            self.published_active_streams = active_streams;
        }
    }

    fn sync_server_activity(&self, proto: &DnsQuicProto) {
        let mut shared = self.shared.lock();
        if proto.last_server_activity > shared.last_server_activity {
            shared.last_server_activity = proto.last_server_activity;
        }
    }

    fn apply_cancellations(
        &mut self,
        proto: &mut DnsQuicProto,
        cancelled: Vec<u64>,
        now: MonoTime,
    ) {
        for cancel_id in cancelled {
            // Drop queued queries that have not opened a QUIC stream yet.
            self.deferred.retain(|q| q.query_id != cancel_id);

            let stream_id = self
                .active
                .iter()
                .find_map(|(&sid, st)| (st.query_id == cancel_id).then_some(sid));
            if let Some(sid) = stream_id
                && let Some(stream) = self.active.remove(&sid)
            {
                //= references/rfc/rfc9250.txt#section-4.3.1
                //# If a DoQ client wishes to cancel an outstanding
                //# request, it MUST issue a QUIC STOP_SENDING, and it SHOULD use the
                //# error code DOQ_REQUEST_CANCELLED.
                let cancel_code = doq_code_varint(DnsQuicKind::DOQ_REQUEST_CANCELLED);
                let _ = proto.conn.recv_stream(sid).stop(cancel_code);
                if !stream.writer.finished {
                    let _ = proto.conn.send_stream(sid).reset(cancel_code);
                }
                // Advance DNS activity so cancelling a long-running stream lets
                // `drive_dns_quic` transmit `STOP_SENDING` instead of
                // immediately firing a stale pre-cancel idle timeout.
                self.record_dns_activity(now);
            }
        }
    }

    fn admit_deferred(
        &mut self,
        proto: &mut DnsQuicProto,
        now: MonoTime,
    ) -> ControlFlow<DoqDriverExit> {
        // Discard queries already canceled before opening a stream.
        self.deferred.retain(|q| !q.reply.is_canceled());

        while self.active.len() < self.max_in_flight {
            let Some(next) = self.deferred.front() else {
                break;
            };
            if next.reply.is_canceled() {
                let _ = self.deferred.pop_front();
                continue;
            }
            //= references/rfc/rfc9250.txt#section-4.2
            //# The client MUST select the next available client-initiated
            //# bidirectional stream for each subsequent query on a QUIC connection,
            //# in conformance with the QUIC transport specification [RFC9000].
            let Some(stream_id) = proto.conn.streams().open(Dir::Bi) else {
                // RFC 9250 §5.8: if zero streams are active and the server
                // grants zero bidirectional stream credit, mark this handle
                // unusable immediately so new queries dial fresh instead of
                // piling behind a stream-credit-exhausted connection.
                if self.active.is_empty() {
                    self.set_stream_credit_exhausted(true);
                }
                break;
            };
            self.set_stream_credit_exhausted(false);
            let Some(pending) = self.deferred.pop_front() else {
                break;
            };
            self.record_dns_activity(now);

            let mut writer = QuicStreamWriter::new_with_fin(pending.frame);
            match writer.drive(proto, stream_id) {
                SendProgress::Complete | SendProgress::Blocked => {
                    self.active.insert(
                        stream_id,
                        ActiveDoqStream {
                            query_id: pending.query_id,
                            writer,
                            reuse: pending.reuse,
                            decoder: Some(DoqStreamDecoder::new()),
                            reply: pending.reply,
                        },
                    );
                }
                SendProgress::Stopped(code) => {
                    let err = unexpected_stop_sending_error(Some(code.into_inner()));
                    pending.reply.send(DoqSendOutcome::Failed {
                        error: err.clone(),
                        retry: RetryDisposition::Terminal,
                    });
                    return ControlFlow::Break(DoqDriverExit::ProtocolViolation {
                        reason: REASON_UNEXPECTED_STOP_SENDING,
                        error: err,
                    });
                }
                SendProgress::ClosedStream => {
                    let _ = proto
                        .conn
                        .recv_stream(stream_id)
                        .stop(doq_code_varint(DnsQuicKind::DOQ_NO_ERROR));
                    Self::fail_stream_eof(pending.reply, pending.reuse);
                }
            }
        }
        ControlFlow::Continue(())
    }

    fn fail_stream_eof(reply: ReplySender<DoqSendOutcome>, reuse: ConnReuse) {
        let error = DnsError::UnexpectedEof;
        let retry = is_retryable_doq_connection_error(&error, reuse);
        reply.send(DoqSendOutcome::Failed { error, retry });
    }

    fn fail_deferred_retryable(&mut self, error: &DnsError) {
        for pending in self.deferred.drain(..) {
            pending.reply.send(DoqSendOutcome::Failed {
                error: error.clone(),
                retry: RetryDisposition::Retryable,
            });
        }
    }

    fn fail_all(&mut self, error: &DnsError) {
        self.callers_notified = true;
        let drained_queued = close_and_drain_shared_queued(&self.shared);
        // Queued and deferred queries were never transmitted on this QUIC
        // connection and are always safe to retry on a fresh connection.
        for pending in drained_queued {
            pending.reply.send(DoqSendOutcome::Failed {
                error: error.clone(),
                retry: RetryDisposition::Retryable,
            });
        }
        self.fail_deferred_retryable(error);
        //= references/rfc/rfc9250.txt#section-4.4
        //# If a connection fails, all the
        //# in-progress transactions on that connection MUST be abandoned.
        for (_, stream) in self.active.drain() {
            let retry = is_retryable_doq_connection_error(error, stream.reuse);
            stream.reply.send(DoqSendOutcome::Failed {
                error: error.clone(),
                retry,
            });
        }
    }
}

impl<T: DnsTransport> Drop for PooledDoqHandler<T> {
    fn drop(&mut self) {
        if !self.callers_notified {
            // Ensure cancelling `DoqMuxDriver::run` still drains `shared.queued`
            // and `self.deferred` as `RetryDisposition::Retryable` (even for
            // `ConnReuse::Fresh`) BEFORE `CloseOnDropQuic::drop` flushes
            // `CONNECTION_CLOSE(DOQ_NO_ERROR)`.
            let err = closed_error("DoQ connection driver cancelled");
            self.fail_all(&err);
        }
    }
}

impl<T: DnsTransport> QuicSessionHandler for PooledDoqHandler<T> {
    type Output = DoqDriverExit;

    fn on_poll(
        &mut self,
        proto: &mut DnsQuicProto,
        cx: &mut Context<'_>,
        now: MonoTime,
    ) -> ControlFlow<Self::Output> {
        self.check_peer_stop_sending(proto, None)?;

        if self.shutdown.poll_triggered(cx) {
            return ControlFlow::Break(DoqDriverExit::Graceful);
        }

        // Single atomic critical section syncing server activity, draining both
        // cancellations and newly queued queries, and installing `driver_waker`
        // so concurrent `ReplyReceiver::drop` / `send_query` / `retire` calls
        // can never observe a window with `driver_waker == None`.
        let (cancelled, retire_requested) = {
            let mut shared = self.shared.lock();
            if proto.last_server_activity > shared.last_server_activity {
                shared.last_server_activity = proto.last_server_activity;
            }
            let cancelled = if shared.cancelled.is_empty() {
                Vec::new()
            } else {
                std::mem::take(&mut shared.cancelled)
            };
            while let Some(q) = shared.queued.pop_front() {
                self.deferred.push_back(q);
            }
            if !shared.closed {
                shared.driver_waker = Some(cx.waker().clone());
            }
            (cancelled, shared.retire_requested)
        };
        if !cancelled.is_empty() {
            self.apply_cancellations(proto, cancelled, now);
        }
        if retire_requested {
            // Never open new streams on a retired/evicted/idle-expired DoQ
            // connection (RFC 9250 §4.4): release any unsent deferred queries
            // immediately as Retryable so callers coalesce onto a fresh
            // connection while already-in-flight streams finish gracefully.
            if !self.deferred.is_empty() {
                let err = closed_error("DoQ connection retiring before query transmission");
                self.fail_deferred_retryable(&err);
            }
        } else {
            self.admit_deferred(proto, now)?;
        }
        self.publish_dns_activity_if_changed();

        // Honor retirement / stream-credit exhaustion when idle, and keep the
        // idle timer armed whenever zero streams are active (including while a
        // deferred query is stalled waiting on server `MAX_STREAMS_BIDI` so an
        // exhausted connection never suppresses idle expiry).
        if self.active.is_empty() {
            let should_retire =
                retire_requested || (self.deferred.is_empty() && self.stream_credit_exhausted);
            if should_retire {
                return ControlFlow::Break(DoqDriverExit::Graceful);
            }
            let deadline = self.last_activity.saturating_add(self.idle_timeout);
            let sleep = self.idle_sleep.get_or_insert_with(|| {
                Box::pin(MonoDeadline::new(self.timeline, deadline).sleep::<T>())
            });
            if sleep.as_mut().poll(cx).is_ready() {
                self.idle_sleep = None;
                return ControlFlow::Break(DoqDriverExit::Graceful);
            }
        } else {
            self.idle_sleep = None;
        }

        ControlFlow::Continue(())
    }

    fn on_stream_event(
        &mut self,
        proto: &mut DnsQuicProto,
        event: StreamEvent,
        now: MonoTime,
    ) -> ControlFlow<Self::Output> {
        self.sync_server_activity(proto);
        match event {
            StreamEvent::Opened { dir } => {
                let _ = proto.conn.streams().accept(dir);
                ControlFlow::Break(DoqDriverExit::ProtocolViolation {
                    reason: REASON_UNEXPECTED_SERVER_STREAM,
                    error: forbidden_server_stream_error(dir),
                })
            }
            StreamEvent::Available { dir: Dir::Bi } => {
                // Server replenished `MAX_STREAMS_BIDI`; clear exhaustion so
                // `on_poll` on the next pass admits deferred queries cleanly.
                self.set_stream_credit_exhausted(false);
                ControlFlow::Continue(())
            }
            StreamEvent::Available { dir: Dir::Uni } => ControlFlow::Continue(()),
            StreamEvent::Writable { id } => {
                let Some(stream) = self.active.get_mut(&id) else {
                    return ControlFlow::Continue(());
                };
                if stream.writer.finished {
                    return ControlFlow::Continue(());
                }
                match stream.writer.drive(proto, id) {
                    SendProgress::Complete | SendProgress::Blocked => ControlFlow::Continue(()),
                    SendProgress::Stopped(code) => ControlFlow::Break(
                        DoqDriverExit::unexpected_stop_sending(Some(code.into_inner())),
                    ),
                    SendProgress::ClosedStream => {
                        if let Some(removed) = self.active.remove(&id) {
                            self.record_dns_activity(now);
                            self.publish_dns_activity_if_changed();
                            let _ = proto
                                .conn
                                .recv_stream(id)
                                .stop(doq_code_varint(DnsQuicKind::DOQ_NO_ERROR));
                            Self::fail_stream_eof(removed.reply, removed.reuse);
                        }
                        ControlFlow::Continue(())
                    }
                }
            }
            StreamEvent::Readable { id } => {
                let Some(stream) = self.active.get_mut(&id) else {
                    // Stream was already locally canceled via `STOP_SENDING`.
                    return ControlFlow::Continue(());
                };
                match drive_doq_stream_recv(proto, id, &mut stream.decoder) {
                    RecvProgress::Pending => ControlFlow::Continue(()),
                    RecvProgress::Finished(payload) => {
                        self.check_peer_stop_sending(proto, Some(id))?;
                        self.record_dns_activity(now);
                        self.consecutive_stream_resets = 0;
                        if let Some(mut done) = self.active.remove(&id) {
                            self.publish_dns_activity_if_changed();
                            if !done.writer.finished {
                                match done.writer.drive(proto, id) {
                                    SendProgress::Complete => {}
                                    SendProgress::Stopped(code) => {
                                        let err =
                                            unexpected_stop_sending_error(Some(code.into_inner()));
                                        done.reply.send(DoqSendOutcome::Failed {
                                            error: err.clone(),
                                            retry: RetryDisposition::Terminal,
                                        });
                                        return ControlFlow::Break(
                                            DoqDriverExit::ProtocolViolation {
                                                reason: REASON_UNEXPECTED_STOP_SENDING,
                                                error: err,
                                            },
                                        );
                                    }
                                    SendProgress::Blocked | SendProgress::ClosedStream => {
                                        // RFC 9250 §§4.2, 4.3.1, 4.3.3: server already sent the
                                        // complete response + FIN while our send half is still
                                        // flow-control blocked. Reset our send half with
                                        // DOQ_NO_ERROR so it neither lingers half-open without
                                        // FIN nor leaks stream state on this pooled connection.
                                        let _ = proto
                                            .conn
                                            .send_stream(id)
                                            .reset(doq_code_varint(DnsQuicKind::DOQ_NO_ERROR));
                                    }
                                }
                            }
                            done.reply.send(DoqSendOutcome::Reply(payload));
                        }
                        ControlFlow::Continue(())
                    }
                    RecvProgress::Reset(code) => {
                        self.check_peer_stop_sending(proto, Some(id))?;
                        //= references/rfc/rfc9250.txt#section-4.3.4
                        //# Because new error codes can be defined without negotiation, use of an
                        //# error code in an unexpected context or receipt of an unknown error
                        //# code MUST be treated as equivalent to DOQ_UNSPECIFIED_ERROR.
                        // RFC 9250 §§4.3.2, 4.3.4: peer `RESET_STREAM` abandons
                        // only this single DNS transaction; an unexpected error
                        // code such as `DOQ_PROTOCOL_ERROR` on `RESET_STREAM`
                        // MUST be treated identically to `DOQ_UNSPECIFIED_ERROR`.
                        self.record_dns_activity(now);
                        let error = stream_reset_error(code.into_inner());
                        if let Some(removed) = self.active.remove(&id) {
                            self.publish_dns_activity_if_changed();
                            if !removed.writer.finished {
                                let _ = proto
                                    .conn
                                    .send_stream(id)
                                    .reset(doq_code_varint(DnsQuicKind::DOQ_REQUEST_CANCELLED));
                            }
                            let retry = is_retryable_doq_connection_error(&error, removed.reuse);
                            removed.reply.send(DoqSendOutcome::Failed { error, retry });
                        }
                        self.consecutive_stream_resets =
                            self.consecutive_stream_resets.saturating_add(1);
                        if self.consecutive_stream_resets >= MAX_CONSECUTIVE_STREAM_RESETS {
                            return ControlFlow::Break(DoqDriverExit::Graceful);
                        }
                        ControlFlow::Continue(())
                    }
                    RecvProgress::Violation(violation) => {
                        let error = violation.into_dns_error();
                        ControlFlow::Break(DoqDriverExit::ProtocolViolation {
                            reason: violation.close_reason(),
                            error,
                        })
                    }
                    RecvProgress::ClosedStream => {
                        if let Some(removed) = self.active.remove(&id) {
                            self.record_dns_activity(now);
                            self.publish_dns_activity_if_changed();
                            if !removed.writer.finished {
                                let _ = proto
                                    .conn
                                    .send_stream(id)
                                    .reset(doq_code_varint(DnsQuicKind::DOQ_NO_ERROR));
                            }
                            Self::fail_stream_eof(removed.reply, removed.reuse);
                        }
                        ControlFlow::Continue(())
                    }
                }
            }
            StreamEvent::Stopped { error_code, .. } => {
                // RFC 9250 §4.3.3 & RFC 9000 §3.5: peers respond to client
                // `STOP_SENDING` with `RESET_STREAM`, never `STOP_SENDING`.
                // Any `STOP_SENDING` received by a DoQ client is fatal.
                ControlFlow::Break(DoqDriverExit::unexpected_stop_sending(Some(
                    error_code.into_inner(),
                )))
            }
            StreamEvent::Finished { .. } => ControlFlow::Continue(()),
        }
    }

    fn on_terminal_error(
        &mut self,
        _proto: &mut DnsQuicProto,
        error: DnsError,
        _now: MonoTime,
    ) -> Self::Output {
        DoqDriverExit::Terminal(error)
    }
}

impl<T, E> DoqMuxDriver<T, E>
where
    T: DnsTransport,
    E: FnOnce(u64) + 'static,
{
    /// Run the pooled DoQ connection driver until idle timeout, retirement,
    /// resolver shutdown, peer closure, or protocol/transport error.
    pub(super) async fn run(mut self) {
        let Some(EstablishedDnsQuic {
            sock,
            proto,
            timeline,
        }) = self.established.take()
        else {
            return;
        };
        let Some(shutdown) = self.shutdown.take() else {
            return;
        };

        // Declaration order determines reverse drop order on cancellation:
        // 1. `retire_guard` marks `shared.closed = true` and runs `on_evict` FIRST.
        // 2. `handler` runs `Drop` -> `fail_all`, draining `shared.queued` and
        //    `deferred` as `Retryable` (and `active` via reuse policy) AFTER
        //    eviction so waking callers immediately dial fresh.
        // 3. `session` (`CloseOnDropQuic`) flushes synchronous
        //    `CONNECTION_CLOSE(DOQ_NO_ERROR)` over the still-open UDP socket LAST.
        let mut session = CloseOnDropQuic::<T> {
            sock,
            proto,
            timeline,
            close_code: doq_code_varint(DnsQuicKind::DOQ_NO_ERROR),
            closed: false,
        };
        let mut handler = PooledDoqHandler::<T> {
            shared: Arc::clone(&self.shared),
            shutdown,
            deferred: VecDeque::new(),
            active: HashMap::new(),
            timeline: self.timeline,
            max_in_flight: self.max_in_flight,
            idle_timeout: self.idle_timeout,
            last_activity: self.last_activity,
            published_dns_activity: self.last_activity,
            published_active_streams: 0,
            idle_sleep: None,
            consecutive_stream_resets: 0,
            stream_credit_exhausted: false,
            callers_notified: false,
        };

        struct RetireOnDrop<E: FnOnce(u64)> {
            id: u64,
            shared: Arc<Mutex<DoqMuxShared>>,
            on_evict: Option<E>,
        }
        impl<E: FnOnce(u64)> Drop for RetireOnDrop<E> {
            fn drop(&mut self) {
                {
                    let mut shared = self.shared.lock();
                    shared.closed = true;
                    shared.driver_waker = None;
                }
                if let Some(evict) = self.on_evict.take() {
                    evict(self.id);
                }
            }
        }
        let retire_guard = RetireOnDrop {
            id: self.id,
            shared: Arc::clone(&self.shared),
            on_evict: self.on_evict.take(),
        };

        let exit = drive_dns_quic::<T, _>(
            &session.sock,
            &mut session.proto,
            session.timeline,
            &mut handler,
        )
        .await;
        session.closed = true;

        // Mark closed & evict BEFORE waking callers or flushing `CONNECTION_CLOSE`
        // so concurrent lookups immediately stop targeting this retiring connection.
        drop(retire_guard);

        match exit {
            DoqDriverExit::Graceful => {
                let err = closed_error("DoQ connection closed gracefully");
                handler.fail_all(&err);
                //= references/rfc/rfc9250.txt#section-4.4
                //# A client that has outstanding queries SHOULD close
                //# the connection explicitly using QUIC's CONNECTION_CLOSE mechanism and
                //# the DoQ error code DOQ_NO_ERROR.
                close_and_flush_dns_quic::<T>(
                    &session.sock,
                    &mut session.proto,
                    session.timeline,
                    doq_code_varint(DnsQuicKind::DOQ_NO_ERROR),
                    b"idle or shutdown",
                )
                .await;
            }
            DoqDriverExit::ProtocolViolation { reason, error } => {
                handler.fail_all(&error);
                close_and_flush_dns_quic::<T>(
                    &session.sock,
                    &mut session.proto,
                    session.timeline,
                    doq_code_varint(DnsQuicKind::DOQ_PROTOCOL_ERROR),
                    reason,
                )
                .await;
            }
            DoqDriverExit::Terminal(error) => {
                handler.fail_all(&error);
                flush_pending_transmits::<T>(
                    &session.sock,
                    &mut session.proto,
                    session.timeline,
                    MAX_CLOSE_FLUSH_PACKETS,
                )
                .await;
            }
        }
    }
}

impl<T, E> Drop for DoqMuxDriver<T, E>
where
    T: DnsTransport,
    E: FnOnce(u64) + 'static,
{
    fn drop(&mut self) {
        let drained_queued = close_and_drain_shared_queued(&self.shared);
        if let Some(evict) = self.on_evict.take() {
            evict(self.id);
        }
        if let Some(mut est) = self.established.take()
            && est.proto.is_connected()
        {
            close_and_try_flush_dns_quic_sync::<T>(
                &est.sock,
                &mut est.proto,
                est.timeline,
                doq_code_varint(DnsQuicKind::DOQ_NO_ERROR),
                b"unpolled driver dropped",
            );
        }
        let err = closed_error("DoQ connection driver dropped");
        for pending in drained_queued {
            pending.reply.send(DoqSendOutcome::Failed {
                error: err.clone(),
                retry: RetryDisposition::Retryable,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::doq_proto::DOQ_ERROR_RESERVED;

    #[test]
    fn retryable_doq_connection_error_respects_rfc9250_abandonment_and_idle_close() {
        let idle_close = DnsError::Quic {
            kind: DnsQuicKind::ApplicationClose {
                code: DnsQuicKind::DOQ_NO_ERROR,
            },
            message: "idle close".to_owned(),
        };
        assert_eq!(
            is_retryable_doq_connection_error(&idle_close, ConnReuse::Reused),
            RetryDisposition::Retryable
        );
        assert_eq!(
            is_retryable_doq_connection_error(&idle_close, ConnReuse::Fresh),
            RetryDisposition::Terminal
        );

        let transport_no_error = DnsError::Quic {
            kind: DnsQuicKind::Transport { code: 0 },
            message: "QUIC transport NO_ERROR".to_owned(),
        };
        assert_eq!(
            is_retryable_doq_connection_error(&transport_no_error, ConnReuse::Reused),
            RetryDisposition::Retryable
        );
        assert_eq!(
            is_retryable_doq_connection_error(&transport_no_error, ConnReuse::Fresh),
            RetryDisposition::Terminal
        );

        let stateless_reset = DnsError::Quic {
            kind: DnsQuicKind::StatelessReset,
            message: "stateless reset".to_owned(),
        };
        assert_eq!(
            is_retryable_doq_connection_error(&stateless_reset, ConnReuse::Reused),
            RetryDisposition::Retryable
        );

        // RFC 9250 §4.3.2: single-stream RESET_STREAM must abandon the
        // transaction instead of evicting the pooled connection for a retry.
        for code in [
            DnsQuicKind::DOQ_INTERNAL_ERROR,
            DnsQuicKind::DOQ_PROTOCOL_ERROR,
            DnsQuicKind::DOQ_UNSPECIFIED_ERROR,
            DOQ_ERROR_RESERVED,
        ] {
            let reset = DnsError::Quic {
                kind: DnsQuicKind::StreamReset { code },
                message: "reset".to_owned(),
            };
            assert_eq!(
                is_retryable_doq_connection_error(&reset, ConnReuse::Reused),
                RetryDisposition::Terminal,
                "StreamReset code 0x{code:x} must not trigger pooled reconnect retry"
            );
        }

        // Excessive load / protocol error / internal error connection closes stay terminal
        // so ExchangeMachine fails over cleanly instead of hammering the same peer.
        for code in [
            DnsQuicKind::DOQ_EXCESSIVE_LOAD,
            DnsQuicKind::DOQ_PROTOCOL_ERROR,
            DnsQuicKind::DOQ_INTERNAL_ERROR,
        ] {
            let app_close = DnsError::Quic {
                kind: DnsQuicKind::ApplicationClose { code },
                message: "app close".to_owned(),
            };
            assert_eq!(
                is_retryable_doq_connection_error(&app_close, ConnReuse::Reused),
                RetryDisposition::Terminal
            );
        }
    }

    #[test]
    fn compute_usable_idle_window_leaves_safety_margin_below_idle_timeout() {
        assert_eq!(
            compute_usable_quic_idle_window(Duration::from_secs(30)),
            Duration::from_secs(29)
        );
        assert_eq!(
            compute_usable_quic_idle_window(Duration::from_secs(2)),
            Duration::from_secs(1)
        );
        assert_eq!(
            compute_usable_quic_idle_window(Duration::from_millis(800)),
            Duration::from_millis(400)
        );
    }

    #[test]
    fn doq_mux_handle_is_usable_evaluates_virtual_mono_time_boundaries() {
        let origin = MonoTime::ZERO.plus(Duration::from_secs(1_000));
        let usable_window = compute_usable_quic_idle_window(Duration::from_secs(10)); // 9s
        let shared = Arc::new(Mutex::new(DoqMuxShared {
            queued: VecDeque::new(),
            cancelled: Vec::new(),
            driver_waker: None,
            last_server_activity: origin,
            last_dns_activity: origin,
            active_streams: 0,
            usable_idle_window: usable_window,
            stream_credit_exhausted: false,
            retire_requested: false,
            closed: false,
        }));
        let handle = DoqMuxHandle {
            id: 1,
            shared: Arc::clone(&shared),
        };

        // Concurrent sample slightly earlier than `origin` saturates to 0s -> usable.
        assert!(handle.is_usable(origin.minus(Duration::from_millis(5))));
        assert!(handle.is_usable(origin));
        assert!(handle.is_usable(origin.plus(Duration::from_secs(8) + Duration::from_millis(999))));

        // At and beyond `usable_idle_window` (9s) -> unusable when idle.
        assert!(!handle.is_usable(origin.plus(Duration::from_secs(9))));
        assert!(!handle.is_usable(MonoTime::MAX));

        // Active stream keeps connection usable while `last_server_activity` is
        // still fresh even if `last_dns_activity` aged past `usable_idle_window`.
        {
            let mut guard = shared.lock();
            guard.active_streams = 1;
            guard.last_server_activity = origin.plus(Duration::from_secs(5));
        }
        assert!(handle.is_usable(origin.plus(Duration::from_secs(10))));
        // Once `last_server_activity` ages past `usable_idle_window`, unusable even with active stream.
        assert!(!handle.is_usable(origin.plus(Duration::from_secs(14))));

        // Stream-credit exhaustion, retirement, and close each flip usability off immediately.
        {
            let mut guard = shared.lock();
            guard.active_streams = 0;
            guard.last_server_activity = origin;
            guard.last_dns_activity = origin;
            guard.stream_credit_exhausted = true;
        }
        assert!(!handle.is_usable(origin));

        shared.lock().stream_credit_exhausted = false;
        assert!(handle.is_usable(origin));
        handle.retire();
        assert!(!handle.is_usable(origin));

        {
            let mut guard = shared.lock();
            guard.retire_requested = false;
            guard.closed = true;
        }
        assert!(!handle.is_usable(origin));
    }
}
