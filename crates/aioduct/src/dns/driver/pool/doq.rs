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
//!   [`ArmedMonoSleep`] clamped to `min(local, peer max_idle_timeout)`
//! - Driver cancellation drops in strict order: `retire_guard` ->
//!   `CloseOnDropQuic` (`CONNECTION_CLOSE(DOQ_NO_ERROR)`) -> `handler`
//!   (`fail_all`, marking unsent `queued`/`deferred` queries `Retryable`).

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::task::{Context, Waker};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use quinn_proto::{Dir, StreamEvent, StreamId};

use super::sync::{ReplySender, ShutdownSignal, ShutdownSubscription, next_pool_id, reply_channel};
use super::{ConnReuse, RetryDisposition};
use crate::core::time::MonoTime;
use crate::dns::config::ValidatedTlsServerName;
use crate::dns::driver::doq::{
    REASON_UNEXPECTED_SERVER_STREAM, REASON_UNEXPECTED_STOP_SENDING, RecvProgress, doq_code_varint,
    doq_transport_config, drive_doq_stream_recv, forbidden_server_stream_error, stream_reset_error,
    unexpected_stop_sending_error,
};
use crate::dns::driver::engine::ArmedMonoSleep;
use crate::dns::driver::quic::{
    CloseOnDropQuic, DnsQuicProto, EstablishedDnsQuic, MAX_CLOSE_FLUSH_PACKETS, QuicSessionHandler,
    QuicStreamWriter, SendProgress, build_dns_quic_client_config, close_and_flush_dns_quic,
    close_and_try_flush_dns_quic_sync, connect_dns_quic, drive_dns_quic, flush_pending_transmits,
};
use crate::dns::driver::tls::DnsTlsConfig;
use crate::dns::driver::transport::DnsTransport;
use crate::dns::proto::doq::{
    DOQ_ALPN, DoqStreamDecoder, classify_doq_connection_retry, validate_doq_port,
};
use crate::dns::proto::pool_conn::{
    QuicConnLiveness, QuicDriverLifecycle, QuicIdleDecision, QuicResetAction, QuicRetirement,
    QuicStreamCredit, effective_quic_idle_timeout,
};
use crate::dns::{DnsError, DnsQuicKind};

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
    connect_dns_quic::<T>(server_addr, tls_server_name.as_str(), client_config).await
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
    liveness: QuicConnLiveness,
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
        self.shared.lock().liveness.is_usable(now)
    }

    /// Mark this evicted or replaced pooled DoQ connection for graceful
    /// retirement once any already-in-flight queries finish, waking the
    /// background driver to send `CONNECTION_CLOSE(DOQ_NO_ERROR)` promptly.
    pub(super) fn retire(&self) {
        let waker = {
            let mut shared = self.shared.lock();
            if !shared.liveness.request_retirement() {
                return;
            }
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
            if !shared.liveness.can_accept_submission() {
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
                    if shared.liveness.is_closed() {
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
    let created_at = T::now();
    let effective_idle =
        effective_quic_idle_timeout(idle_timeout, established.proto.peer_max_idle_timeout());
    let shared = Arc::new(Mutex::new(DoqMuxShared {
        queued: VecDeque::new(),
        cancelled: Vec::new(),
        driver_waker: None,
        liveness: QuicConnLiveness::new(
            created_at,
            established.proto.last_server_activity,
            effective_idle,
        ),
    }));
    let handle = DoqMuxHandle {
        id,
        shared: Arc::clone(&shared),
    };
    let driver = DoqMuxDriver {
        id,
        established: Some(established),
        shared,
        lifecycle: QuicDriverLifecycle::new(created_at, effective_idle, max_in_flight),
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
    lifecycle: QuicDriverLifecycle,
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
    lifecycle: QuicDriverLifecycle,
    idle_sleep: ArmedMonoSleep<T>,
    callers_notified: bool,
}

fn close_and_drain_shared_queued(shared: &Mutex<DoqMuxShared>) -> VecDeque<PendingDoqQuery> {
    let mut drained = VecDeque::new();
    let mut guard = shared.lock();
    guard.liveness.mark_closed();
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

    fn publish_credit_change(&self, change: Option<QuicStreamCredit>) {
        if let Some(credit) = change {
            self.shared.lock().liveness.set_stream_credit(credit);
        }
    }

    fn publish_dns_activity_if_changed(&mut self) {
        if let Some((last_dns_activity, active_streams)) =
            self.lifecycle.take_published_update(self.active.len())
        {
            self.shared
                .lock()
                .liveness
                .sync_driver_state(last_dns_activity, active_streams);
        }
    }

    fn sync_server_activity(&self, proto: &DnsQuicProto) {
        self.shared
            .lock()
            .liveness
            .record_server_activity(proto.last_server_activity);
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
                self.lifecycle.record_activity(now);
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

        while self.lifecycle.can_admit_stream(self.active.len()) {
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
                let change = self.lifecycle.on_stream_credit_denied(self.active.len());
                self.publish_credit_change(change);
                break;
            };
            let change = self.lifecycle.on_stream_credit_available();
            self.publish_credit_change(change);
            let Some(pending) = self.deferred.pop_front() else {
                break;
            };
            self.lifecycle.record_activity(now);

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
                    // Keep the stream in `self.active` so `DoqMuxDriver::run`
                    // drops `retire_guard` and flushes
                    // `CONNECTION_CLOSE(DOQ_PROTOCOL_ERROR)` BEFORE `fail_all`
                    // wakes the caller.
                    self.active.insert(
                        stream_id,
                        ActiveDoqStream {
                            query_id: pending.query_id,
                            writer,
                            reuse: pending.reuse,
                            decoder: None,
                            reply: pending.reply,
                        },
                    );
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
        let retry = classify_doq_connection_retry(&error, reuse);
        reply.send(DoqSendOutcome::Failed { error, retry });
    }

    fn request_retirement(&self) {
        let mut shared = self.shared.lock();
        shared.liveness.request_retirement();
    }

    fn fail_pending_sends(
        pending_sends: impl IntoIterator<Item = PendingDoqQuery>,
        error: &DnsError,
        unsent_fresh_retry: RetryDisposition,
    ) {
        for pending in pending_sends {
            let retry = match pending.reuse {
                ConnReuse::Fresh => unsent_fresh_retry,
                ConnReuse::Reused => RetryDisposition::Retryable,
            };
            pending.reply.send(DoqSendOutcome::Failed {
                error: error.clone(),
                retry,
            });
        }
    }

    fn fail_deferred_retryable(&mut self, error: &DnsError) {
        Self::fail_pending_sends(self.deferred.drain(..), error, RetryDisposition::Retryable);
    }

    fn fail_all(&mut self, error: &DnsError, unsent_fresh_retry: RetryDisposition) {
        self.callers_notified = true;
        let drained_queued = close_and_drain_shared_queued(&self.shared);
        Self::fail_pending_sends(drained_queued, error, unsent_fresh_retry);
        Self::fail_pending_sends(self.deferred.drain(..), error, unsent_fresh_retry);
        //= references/rfc/rfc9250.txt#section-4.4
        //# If a connection fails, all the
        //# in-progress transactions on that connection MUST be abandoned.
        for (_, stream) in self.active.drain() {
            let retry = classify_doq_connection_retry(error, stream.reuse);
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
            // Runs AFTER `CloseOnDropQuic::drop` has flushed synchronous
            // `CONNECTION_CLOSE(DOQ_NO_ERROR)` so waking callers never tear
            // down a per-session blocking runtime before the close datagram is
            // sent.
            let err = closed_error("DoQ connection driver cancelled");
            self.fail_all(&err, RetryDisposition::Retryable);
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
        let (cancelled, retirement) = {
            let mut shared = self.shared.lock();
            shared
                .liveness
                .record_server_activity(proto.last_server_activity);
            let cancelled = if shared.cancelled.is_empty() {
                Vec::new()
            } else {
                std::mem::take(&mut shared.cancelled)
            };
            while let Some(q) = shared.queued.pop_front() {
                self.deferred.push_back(q);
            }
            if !shared.liveness.is_closed() {
                shared.driver_waker = Some(cx.waker().clone());
            }
            (cancelled, shared.liveness.retirement())
        };
        if !cancelled.is_empty() {
            self.apply_cancellations(proto, cancelled, now);
        }
        if retirement == QuicRetirement::Requested {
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
        match self
            .lifecycle
            .poll_idle(now, self.active.len(), self.deferred.len(), retirement)
        {
            QuicIdleDecision::Active => {
                self.idle_sleep.clear();
            }
            QuicIdleDecision::ExitGracefully => {
                self.idle_sleep.clear();
                return ControlFlow::Break(DoqDriverExit::Graceful);
            }
            QuicIdleDecision::WaitIdleUntil(deadline) => {
                if self.idle_sleep.poll_deadline(deadline, cx).is_ready() {
                    return ControlFlow::Break(DoqDriverExit::Graceful);
                }
            }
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
                let change = self.lifecycle.on_stream_credit_available();
                self.publish_credit_change(change);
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
                            self.lifecycle.record_activity(now);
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
                        self.lifecycle.on_stream_finished(now);
                        if let Some(mut done) = self.active.remove(&id) {
                            self.publish_dns_activity_if_changed();
                            if !done.writer.finished {
                                match done.writer.drive(proto, id) {
                                    SendProgress::Complete => {}
                                    SendProgress::Stopped(code) => {
                                        let err =
                                            unexpected_stop_sending_error(Some(code.into_inner()));
                                        // Re-insert into `self.active` so
                                        // `DoqMuxDriver::run` evicts and flushes
                                        // `CONNECTION_CLOSE(DOQ_PROTOCOL_ERROR)`
                                        // BEFORE `fail_all` wakes the caller.
                                        self.active.insert(id, done);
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
                        let error = stream_reset_error(code.into_inner());
                        let mut should_exit_gracefully = false;
                        if let Some(removed) = self.active.remove(&id) {
                            if self.lifecycle.on_peer_stream_reset(now)
                                == QuicResetAction::RetireThresholdReached
                            {
                                // Publish retirement BEFORE waking `removed.reply` so a
                                // multi-threaded caller retrying immediately observes
                                // `!handle.is_usable()` and dials a fresh connection,
                                // while healthy concurrent sibling streams drain cleanly.
                                self.request_retirement();
                                self.fail_deferred_retryable(&closed_error(
                                    "DoQ connection retired after consecutive stream resets",
                                ));
                                should_exit_gracefully = self.active.is_empty();
                            }
                            self.publish_dns_activity_if_changed();
                            if !removed.writer.finished {
                                let _ = proto
                                    .conn
                                    .send_stream(id)
                                    .reset(doq_code_varint(DnsQuicKind::DOQ_REQUEST_CANCELLED));
                            }
                            let retry = classify_doq_connection_retry(&error, removed.reuse);
                            removed.reply.send(DoqSendOutcome::Failed { error, retry });
                        } else {
                            self.lifecycle.record_activity(now);
                        }
                        if should_exit_gracefully {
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
                            self.lifecycle.record_activity(now);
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
        let Some(EstablishedDnsQuic { sock, proto }) = self.established.take() else {
            return;
        };
        let Some(shutdown) = self.shutdown.take() else {
            return;
        };

        // Strict reverse drop order on cancellation:
        // 1. `retire_guard` marks `shared.liveness.mark_closed()` and runs `on_evict` FIRST.
        // 2. `session` (`CloseOnDropQuic`) flushes synchronous
        //    `CONNECTION_CLOSE(DOQ_NO_ERROR)` over the still-open UDP socket SECOND.
        // 3. `handler` runs `Drop` -> `fail_all` LAST, waking callers only after
        //    eviction and `CONNECTION_CLOSE` transmission have completed.
        let mut handler = PooledDoqHandler::<T> {
            shared: Arc::clone(&self.shared),
            shutdown,
            deferred: VecDeque::new(),
            active: HashMap::new(),
            lifecycle: self.lifecycle,
            idle_sleep: ArmedMonoSleep::new(),
            callers_notified: false,
        };
        let mut session = CloseOnDropQuic::<T> {
            sock,
            proto,
            close_code: doq_code_varint(DnsQuicKind::DOQ_NO_ERROR),
            closed: false,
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
                    shared.liveness.mark_closed();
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

        let exit = drive_dns_quic::<T, _>(&session.sock, &mut session.proto, &mut handler).await;

        // Mark closed & evict BEFORE flushing `CONNECTION_CLOSE` or waking
        // callers so concurrent lookups immediately stop targeting this
        // retiring connection.
        drop(retire_guard);

        match exit {
            DoqDriverExit::Graceful => {
                // Flush `CONNECTION_CLOSE(DOQ_NO_ERROR)` BEFORE waking callers
                // so dropping a per-session blocking runtime right after wakeup
                // never drops the close datagram, and keep `session.closed = false`
                // until flushed so mid-flush cancellation falls back to Drop.
                //= references/rfc/rfc9250.txt#section-4.4
                //# A client that has outstanding queries SHOULD close
                //# the connection explicitly using QUIC's CONNECTION_CLOSE mechanism and
                //# the DoQ error code DOQ_NO_ERROR.
                close_and_flush_dns_quic::<T>(
                    &session.sock,
                    &mut session.proto,
                    doq_code_varint(DnsQuicKind::DOQ_NO_ERROR),
                    b"idle or shutdown",
                )
                .await;
                session.closed = true;
                let err = closed_error("DoQ connection closed gracefully");
                handler.fail_all(&err, RetryDisposition::Retryable);
            }
            DoqDriverExit::ProtocolViolation { reason, error } => {
                session.close_code = doq_code_varint(DnsQuicKind::DOQ_PROTOCOL_ERROR);
                close_and_flush_dns_quic::<T>(
                    &session.sock,
                    &mut session.proto,
                    session.close_code,
                    reason,
                )
                .await;
                session.closed = true;
                handler.fail_all(&error, RetryDisposition::Terminal);
            }
            DoqDriverExit::Terminal(error) => {
                session.closed = true;
                flush_pending_transmits::<T>(
                    &session.sock,
                    &mut session.proto,
                    MAX_CLOSE_FLUSH_PACKETS,
                )
                .await;
                handler.fail_all(&error, RetryDisposition::Terminal);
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

    #[test]
    fn doq_mux_handle_is_usable_evaluates_virtual_mono_time_boundaries() {
        let origin = MonoTime::ZERO.plus(Duration::from_secs(1_000));
        let shared = Arc::new(Mutex::new(DoqMuxShared {
            queued: VecDeque::new(),
            cancelled: Vec::new(),
            driver_waker: None,
            liveness: QuicConnLiveness::new(origin, origin, Duration::from_secs(10)),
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
            guard.liveness.sync_driver_state(origin, 1);
            guard
                .liveness
                .record_server_activity(origin.plus(Duration::from_secs(5)));
        }
        assert!(handle.is_usable(origin.plus(Duration::from_secs(10))));
        // Once `last_server_activity` ages past `usable_idle_window`, unusable even with active stream.
        assert!(!handle.is_usable(origin.plus(Duration::from_secs(14))));

        // Stream-credit exhaustion, retirement, and close each flip usability off immediately.
        {
            let mut guard = shared.lock();
            guard.liveness = QuicConnLiveness::new(origin, origin, Duration::from_secs(10));
            guard
                .liveness
                .set_stream_credit(QuicStreamCredit::Exhausted);
        }
        assert!(!handle.is_usable(origin));

        shared
            .lock()
            .liveness
            .set_stream_credit(QuicStreamCredit::Available);
        assert!(handle.is_usable(origin));
        handle.retire();
        assert!(!handle.is_usable(origin));

        {
            let mut guard = shared.lock();
            guard.liveness = QuicConnLiveness::new(origin, origin, Duration::from_secs(10));
            guard.liveness.mark_closed();
        }
        assert!(!handle.is_usable(origin));
    }
}
