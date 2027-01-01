//! Pooled multiplexed DNS-over-HTTP/3 (RFC 8484 over RFC 9114 / RFC 9204)
//! connection driver built over [`crate::dns::driver::quic`] and
//! [`crate::dns::driver::doh3`].
//!
//! Runs symmetrically across `TokioRuntime`, `SmolRuntime`, `CompioRuntime`,
//! `FakeRuntime`, and `FakeLocalRuntime` with zero `+ Send` bounds:
//! - Opens the client HTTP/3 control stream (`0x00` + `SETTINGS`) once without
//!   `FIN` and keeps it open for the lifetime of the connection (RFC 9114 §6.2.1)
//! - Multiplexes concurrent DNS `POST` queries over sequential client-initiated
//!   bidirectional QUIC streams without head-of-line blocking
//! - Honors monotonic `GOAWAY(last_stream_id)` (RFC 9114 §5.2): immediately
//!   stops admitting new queries, releases unsent `deferred` and unprocessed
//!   streams (`stream_id >= last_stream_id`) as `Retryable` even on
//!   `ConnReuse::Fresh`, and lets already-admitted streams (`stream_id <
//!   last_stream_id`) finish before sending `CONNECTION_CLOSE(H3_NO_ERROR)`
//! - Treats `RESET_STREAM(H3_REQUEST_REJECTED = 0x010b)` as guaranteed
//!   unprocessed and retryable once (RFC 9114 §8.1), while keeping all other
//!   stream resets (including `H3_VERSION_FALLBACK = 0x0110`) terminal
//! - Tolerates peer `STOP_SENDING` on request streams for early responses
//!   (RFC 9114 §4.1) while terminating on `STOP_SENDING` for the client control
//!   stream (`H3_CLOSED_CRITICAL_STREAM`)
//! - Caller cancellation emits `STOP_SENDING(H3_REQUEST_CANCELLED)` (and
//!   `RESET_STREAM` if the request send half is unfinished) without disturbing
//!   sibling streams (RFC 9114 §4.1.1)
//! - Idle expiration uses `Timeline` / `MonoTime` / [`ArmedMonoSleep`] clamped to
//!   `min(local, peer max_idle_timeout)`
//! - Driver cancellation drops in strict order: `retire_guard` ->
//!   `CloseOnDropQuic(H3_NO_ERROR)` -> `handler` (`fail_all`).

#![forbid(unsafe_code)]

use std::borrow::Cow;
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
use crate::core::time::{MonoTime, Timeline};
use crate::dns::config::ValidatedDohEndpoint;
use crate::dns::driver::doh3::{
    ClientControlStream, Doh3RecvProgress, doh3_transport_config, drive_all_peer_uni_streams,
    drive_doh3_response_stream, drive_peer_uni_stream, h3_code_varint,
};
use crate::dns::driver::engine::ArmedMonoSleep;
use crate::dns::driver::quic::{
    CloseOnDropQuic, DnsQuicProto, EstablishedDnsQuic, MAX_CLOSE_FLUSH_PACKETS, QuicSessionHandler,
    QuicStreamWriter, SendProgress, build_dns_quic_client_config, close_and_flush_dns_quic,
    close_and_try_flush_dns_quic_sync, connect_dns_quic, drive_dns_quic, flush_pending_transmits,
};
use crate::dns::driver::tls::DnsTlsConfig;
use crate::dns::driver::transport::DnsTransport;
use crate::dns::proto::doh::{DohExchangeReply, DohRequestPhase};
use crate::dns::proto::doh3::{
    DOH3_ALPN, Doh3ConnectionState, Doh3ResponseDecoder, Doh3StreamRejection,
    classify_doh3_connection_retry, classify_doh3_stream_reset_retry, encode_doh3_request,
    h3_goaway_error, h3_stream_reset_error, map_doh3_quic_error,
    map_h3_connection_close_to_dns_error,
};
use crate::dns::proto::pool_conn::{
    QuicConnLiveness, QuicDriverLifecycle, QuicIdleDecision, QuicResetAction, QuicRetirement,
    QuicStreamCredit, effective_quic_idle_timeout,
};
use crate::dns::{DnsError, DnsQuicKind};
use crate::h3_proto::error::{H3ConnectionClose, H3ErrorCode};

fn closed_error(message: &str) -> DnsError {
    DnsError::Quic {
        kind: DnsQuicKind::Closed,
        message: message.to_owned(),
    }
}

/// Establish a verified QUIC + TLS 1.3 connection configured for RFC 8484
/// DNS-over-HTTP/3 with strict `"h3"` ALPN verification (RFC 9114 §3.1,
/// RFC 9001 §8.1).
pub(super) async fn connect_doh3<T: DnsTransport>(
    server_addr: SocketAddr,
    tls_server_name: &str,
    tls_config: &DnsTlsConfig,
    idle_timeout: Duration,
    timeline: Timeline,
) -> Result<EstablishedDnsQuic<T>, DnsError> {
    let client_config = build_dns_quic_client_config(
        tls_config.doh3_client_config(),
        doh3_transport_config(idle_timeout),
        DOH3_ALPN,
    )?;
    connect_dns_quic::<T>(server_addr, tls_server_name, client_config, timeline)
        .await
        .map_err(map_doh3_quic_error)
}

/// Outcome returned by [`Doh3MuxHandle::send_query`], pairing a failure with
/// whether transparent retry on a fresh DoH3 connection is permitted.
#[derive(Debug)]
pub(super) enum Doh3SendOutcome {
    Reply(DohExchangeReply),
    Failed {
        error: DnsError,
        retry: RetryDisposition,
    },
}

struct PendingDoh3Query {
    query_id: u64,
    endpoint: Arc<ValidatedDohEndpoint>,
    packet: Bytes,
    reuse: ConnReuse,
    reply: ReplySender<Doh3SendOutcome>,
}

struct ActiveDoh3Stream {
    query_id: u64,
    writer: QuicStreamWriter,
    reuse: ConnReuse,
    decoder: Option<Doh3ResponseDecoder>,
    reply: ReplySender<Doh3SendOutcome>,
}

struct Doh3MuxShared {
    queued: VecDeque<PendingDoh3Query>,
    cancelled: Vec<u64>,
    driver_waker: Option<Waker>,
    liveness: QuicConnLiveness,
}

/// `Clone + Send + Sync` handle submitting concurrent DNS `POST` queries over
/// a single persistent RFC 8484 DNS-over-HTTP/3 connection driver.
#[derive(Clone)]
pub(super) struct Doh3MuxHandle {
    id: u64,
    shared: Arc<Mutex<Doh3MuxShared>>,
}

impl Doh3MuxHandle {
    pub(super) fn id(&self) -> u64 {
        self.id
    }

    /// Returns `true` while this DoH3 connection is open, unretired (no
    /// `GOAWAY` or eviction), has available bidirectional stream credit, and
    /// its idle time remains sufficiently below the negotiated idle timeout.
    pub(super) fn is_usable(&self, now: MonoTime) -> bool {
        self.shared.lock().liveness.is_usable(now)
    }

    /// Mark this evicted or replaced pooled DoH3 connection for graceful
    /// retirement once any already-in-flight queries finish, waking the
    /// background driver to send `CONNECTION_CLOSE(H3_NO_ERROR)` promptly.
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

    /// Submit one validated DNS wire query over this persistent HTTP/3
    /// connection.
    ///
    /// Dropping the returned future before a response completes synchronously
    /// schedules `STOP_SENDING(H3_REQUEST_CANCELLED)` (and `RESET_STREAM` if
    /// the send half is unfinished) per RFC 9114 §4.1.1 without disturbing
    /// sibling concurrent streams.
    pub(super) async fn send_query(
        &self,
        endpoint: Arc<ValidatedDohEndpoint>,
        packet: Bytes,
        reuse: ConnReuse,
    ) -> Doh3SendOutcome {
        let query_id = next_pool_id();
        let (reply_rx, driver_waker) = {
            let mut shared = self.shared.lock();
            if !shared.liveness.can_accept_submission() {
                return Doh3SendOutcome::Failed {
                    error: closed_error(
                        "DoH3 connection closed, retiring, or stream-credit-exhausted before query submission",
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
            shared.queued.push_back(PendingDoh3Query {
                query_id,
                endpoint,
                packet,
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
            None => Doh3SendOutcome::Failed {
                error: closed_error("DoH3 connection driver exited before replying"),
                retry: if reuse == ConnReuse::Reused {
                    RetryDisposition::Retryable
                } else {
                    RetryDisposition::Terminal
                },
            },
        }
    }
}

/// Pair a new [`Doh3MuxHandle`] with its owning [`Doh3MuxDriver`] for an
/// established DoH3 QUIC session, clamping the effective idle timeout to the
/// minimum of our local policy and the server's negotiated `max_idle_timeout`.
pub(super) fn new_doh3_mux<T, E>(
    established: EstablishedDnsQuic<T>,
    idle_timeout: Duration,
    max_in_flight: usize,
    shutdown: Arc<ShutdownSignal>,
    on_evict: E,
) -> (Doh3MuxHandle, Doh3MuxDriver<T, E>)
where
    T: DnsTransport,
    E: FnOnce(u64) + 'static,
{
    let id = next_pool_id();
    let timeline = established.timeline;
    let created_at = timeline.at(T::now());
    let effective_idle =
        effective_quic_idle_timeout(idle_timeout, established.proto.peer_max_idle_timeout());
    let shared = Arc::new(Mutex::new(Doh3MuxShared {
        queued: VecDeque::new(),
        cancelled: Vec::new(),
        driver_waker: None,
        liveness: QuicConnLiveness::new(
            created_at,
            established.proto.last_server_activity,
            effective_idle,
        ),
    }));
    let handle = Doh3MuxHandle {
        id,
        shared: Arc::clone(&shared),
    };
    let driver = Doh3MuxDriver {
        id,
        established: Some(established),
        shared,
        timeline,
        lifecycle: QuicDriverLifecycle::new(created_at, effective_idle, max_in_flight),
        shutdown: Some(ShutdownSubscription::new(shutdown)),
        on_evict: Some(on_evict),
    };
    (handle, driver)
}

/// Background driver owning one persistent RFC 8484 DNS-over-HTTP/3 session
/// and multiplexing concurrent DNS `POST` queries over independent
/// client-initiated bidirectional QUIC streams.
pub(super) struct Doh3MuxDriver<T, E>
where
    T: DnsTransport,
    E: FnOnce(u64) + 'static,
{
    id: u64,
    established: Option<EstablishedDnsQuic<T>>,
    shared: Arc<Mutex<Doh3MuxShared>>,
    timeline: Timeline,
    lifecycle: QuicDriverLifecycle,
    shutdown: Option<ShutdownSubscription>,
    on_evict: Option<E>,
}

enum Doh3DriverExit {
    Graceful,
    ProtocolViolation {
        code: H3ErrorCode,
        reason: Cow<'static, str>,
        error: DnsError,
    },
    Terminal(DnsError),
}

impl Doh3DriverExit {
    fn from_close(close: H3ConnectionClose) -> Self {
        let error = map_h3_connection_close_to_dns_error(&close);
        Self::ProtocolViolation {
            code: close.code,
            reason: close.reason,
            error,
        }
    }
}

struct PooledDoh3Handler<T: DnsTransport> {
    shared: Arc<Mutex<Doh3MuxShared>>,
    shutdown: ShutdownSubscription,
    h3: Doh3ConnectionState,
    control: ClientControlStream,
    peer_uni_ids_scratch: Vec<u64>,
    deferred: VecDeque<PendingDoh3Query>,
    active: HashMap<StreamId, ActiveDoh3Stream>,
    timeline: Timeline,
    lifecycle: QuicDriverLifecycle,
    idle_sleep: ArmedMonoSleep<T>,
    callers_notified: bool,
}

fn close_and_drain_shared_queued(shared: &Mutex<Doh3MuxShared>) -> VecDeque<PendingDoh3Query> {
    let mut drained = VecDeque::new();
    let mut guard = shared.lock();
    guard.liveness.mark_closed();
    std::mem::swap(&mut guard.queued, &mut drained);
    guard.cancelled.clear();
    guard.driver_waker = None;
    drained
}

impl<T: DnsTransport> PooledDoh3Handler<T> {
    fn publish_credit_change(&self, change: Option<QuicStreamCredit>) {
        if let Some(credit) = change {
            self.shared.lock().liveness.set_stream_credit(credit);
        }
    }

    fn request_retirement(&self) {
        let _ = self.shared.lock().liveness.request_retirement();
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
        let cancel_code = h3_code_varint(H3ErrorCode::H3_REQUEST_CANCELLED);
        for cancel_id in cancelled {
            self.deferred.retain(|q| q.query_id != cancel_id);

            let stream_id = self
                .active
                .iter()
                .find_map(|(&sid, st)| (st.query_id == cancel_id).then_some(sid));
            if let Some(sid) = stream_id
                && let Some(stream) = self.active.remove(&sid)
            {
                //= references/rfc/rfc9114.txt#section-4.1.1
                //# Client SHOULD use the error code H3_REQUEST_CANCELLED to cancel
                //# requests.
                let _ = proto.conn.recv_stream(sid).stop(cancel_code);
                if !stream.writer.finished {
                    let _ = proto.conn.send_stream(sid).reset(cancel_code);
                }
                self.lifecycle.record_activity(now);
            }
        }
    }

    fn handle_goaway(&mut self, proto: &mut DnsQuicProto, last_stream_id: u64, now: MonoTime) {
        //= references/rfc/rfc9114.txt#section-5.2
        //# Upon receipt of a GOAWAY frame, if the client has already sent
        //# requests with a stream ID greater than or equal to the identifier
        //# contained in the GOAWAY frame, those requests will not be
        //# processed.  Clients can safely retry unprocessed requests on a
        //# different HTTP connection.
        self.request_retirement();
        let err = h3_goaway_error(last_stream_id);
        self.fail_deferred_retryable(&err);

        let cancel_code = h3_code_varint(H3ErrorCode::H3_REQUEST_CANCELLED);
        let rejected_ids: Vec<StreamId> = self
            .active
            .keys()
            .copied()
            .filter(|&sid| u64::from(sid) >= last_stream_id)
            .collect();
        for sid in rejected_ids {
            if let Some(stream) = self.active.remove(&sid) {
                let _ = proto.conn.recv_stream(sid).stop(cancel_code);
                if !stream.writer.finished {
                    let _ = proto.conn.send_stream(sid).reset(cancel_code);
                }
                let received_head = stream
                    .decoder
                    .as_ref()
                    .is_some_and(Doh3ResponseDecoder::received_response_head);
                let retry = if received_head {
                    RetryDisposition::Terminal
                } else {
                    RetryDisposition::Retryable
                };
                stream.reply.send(Doh3SendOutcome::Failed {
                    error: err.clone(),
                    retry,
                });
            }
        }
        self.lifecycle.record_activity(now);
        self.publish_dns_activity_if_changed();
    }

    fn drive_peer_uni(
        &mut self,
        proto: &mut DnsQuicProto,
        now: MonoTime,
    ) -> ControlFlow<Doh3DriverExit> {
        match drive_all_peer_uni_streams(proto, &mut self.h3, &mut self.peer_uni_ids_scratch) {
            Ok(Some(goaway_id)) => {
                self.handle_goaway(proto, goaway_id, now);
                ControlFlow::Continue(())
            }
            Ok(None) => ControlFlow::Continue(()),
            Err(close) => ControlFlow::Break(Doh3DriverExit::from_close(close)),
        }
    }

    fn admit_deferred(&mut self, proto: &mut DnsQuicProto, now: MonoTime) {
        // RFC 9114 §§3.2, 6.2.1: do not open request streams until the client
        // HTTP/3 control stream + SETTINGS preface has been written.
        if !self.control.is_ready() {
            return;
        }
        self.deferred.retain(|q| !q.reply.is_canceled());

        while self.lifecycle.can_admit_stream(self.active.len()) {
            let Some(next) = self.deferred.front() else {
                break;
            };
            if next.reply.is_canceled() {
                let _ = self.deferred.pop_front();
                continue;
            }
            // Enforce peer `SETTINGS_MAX_FIELD_SECTION_SIZE` BEFORE claiming
            // QUIC bidirectional stream credit (RFC 9114 §4.2.2).
            let encoded = match encode_doh3_request(
                &next.endpoint,
                &next.packet,
                self.h3.peer_max_field_section_size(),
            ) {
                Ok(bytes) => bytes,
                Err(error) => {
                    if let Some(pending) = self.deferred.pop_front() {
                        pending.reply.send(Doh3SendOutcome::Failed {
                            error,
                            retry: RetryDisposition::Terminal,
                        });
                    }
                    continue;
                }
            };
            let Some(stream_id) = proto.conn.streams().open(Dir::Bi) else {
                let change = self.lifecycle.on_stream_credit_denied(self.active.len());
                self.publish_credit_change(change);
                break;
            };
            let change = self.lifecycle.on_stream_credit_available();
            self.publish_credit_change(change);
            let Some(pending) = self.deferred.pop_front() else {
                break;
            };
            self.h3.record_opened_request_stream();
            self.lifecycle.record_activity(now);

            let mut writer = QuicStreamWriter::new_with_fin(encoded);
            match writer.drive(proto, stream_id) {
                SendProgress::Complete | SendProgress::Blocked => {}
                SendProgress::Stopped(code) => {
                    // RFC 9000 §3.5 & RFC 9114 §§4.1, 4.1.1: acknowledge peer
                    // STOP_SENDING with RESET_STREAM(code) and still read any
                    // complete response or reset from the response half.
                    let _ = proto.conn.send_stream(stream_id).reset(code);
                    writer.mark_finished();
                }
                SendProgress::ClosedStream => {
                    writer.mark_finished();
                }
            }
            self.active.insert(
                stream_id,
                ActiveDoh3Stream {
                    query_id: pending.query_id,
                    writer,
                    reuse: pending.reuse,
                    decoder: Some(Doh3ResponseDecoder::new()),
                    reply: pending.reply,
                },
            );
        }
    }

    fn fail_stream_eof(reply: ReplySender<Doh3SendOutcome>, reuse: ConnReuse, received_head: bool) {
        let error = DnsError::UnexpectedEof;
        let retry = if received_head {
            RetryDisposition::Terminal
        } else {
            classify_doh3_connection_retry(&error, reuse)
        };
        reply.send(Doh3SendOutcome::Failed { error, retry });
    }

    fn fail_deferred_retryable(&mut self, error: &DnsError) {
        for pending in self.deferred.drain(..) {
            pending.reply.send(Doh3SendOutcome::Failed {
                error: error.clone(),
                retry: RetryDisposition::Retryable,
            });
        }
    }

    fn fail_all(&mut self, error: &DnsError, unsent_fresh_retry: RetryDisposition) {
        self.callers_notified = true;
        let drained_queued = close_and_drain_shared_queued(&self.shared);
        for pending in drained_queued {
            let retry = match pending.reuse {
                ConnReuse::Reused => RetryDisposition::Retryable,
                ConnReuse::Fresh => unsent_fresh_retry,
            };
            pending.reply.send(Doh3SendOutcome::Failed {
                error: error.clone(),
                retry,
            });
        }
        for pending in self.deferred.drain(..) {
            let retry = match pending.reuse {
                ConnReuse::Reused => RetryDisposition::Retryable,
                ConnReuse::Fresh => unsent_fresh_retry,
            };
            pending.reply.send(Doh3SendOutcome::Failed {
                error: error.clone(),
                retry,
            });
        }
        for (_, stream) in self.active.drain() {
            let received_head = stream
                .decoder
                .as_ref()
                .is_some_and(Doh3ResponseDecoder::received_response_head);
            let retry = if received_head {
                RetryDisposition::Terminal
            } else {
                classify_doh3_connection_retry(error, stream.reuse)
            };
            stream.reply.send(Doh3SendOutcome::Failed {
                error: error.clone(),
                retry,
            });
        }
    }
}

impl<T: DnsTransport> Drop for PooledDoh3Handler<T> {
    fn drop(&mut self) {
        if !self.callers_notified {
            let err = closed_error("DoH3 connection driver cancelled");
            self.fail_all(&err, RetryDisposition::Retryable);
        }
    }
}

impl<T: DnsTransport> QuicSessionHandler for PooledDoh3Handler<T> {
    type Output = Doh3DriverExit;

    fn on_poll(
        &mut self,
        proto: &mut DnsQuicProto,
        cx: &mut Context<'_>,
        now: MonoTime,
    ) -> ControlFlow<Self::Output> {
        if self.shutdown.poll_triggered(cx) {
            return ControlFlow::Break(Doh3DriverExit::Graceful);
        }

        if let Err(close) = self.control.open_and_drive(proto) {
            return ControlFlow::Break(Doh3DriverExit::from_close(close));
        }

        // Accept and drain all peer unidirectional streams (including 0.5-RTT
        // or split server SETTINGS / GOAWAY / QPACK frames) before admitting
        // new request streams.
        self.drive_peer_uni(proto, now)?;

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
            if !self.deferred.is_empty() {
                let err = match self.h3.goaway_id() {
                    Some(goaway_id) => h3_goaway_error(goaway_id),
                    None => closed_error("DoH3 connection retiring before query transmission"),
                };
                self.fail_deferred_retryable(&err);
            }
        } else {
            self.admit_deferred(proto, now);
        }
        self.publish_dns_activity_if_changed();

        match self
            .lifecycle
            .poll_idle(now, self.active.len(), self.deferred.len(), retirement)
        {
            QuicIdleDecision::Active => {
                self.idle_sleep.clear();
            }
            QuicIdleDecision::ExitGracefully => {
                self.idle_sleep.clear();
                return ControlFlow::Break(Doh3DriverExit::Graceful);
            }
            QuicIdleDecision::WaitIdleUntil(deadline) => {
                if self
                    .idle_sleep
                    .poll_deadline(self.timeline, deadline, cx)
                    .is_ready()
                {
                    return ControlFlow::Break(Doh3DriverExit::Graceful);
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
            StreamEvent::Opened { dir: Dir::Bi } => {
                let _ = proto.conn.streams().accept(Dir::Bi);
                ControlFlow::Break(Doh3DriverExit::from_close(
                    H3ConnectionClose::stream_creation(
                        "HTTP/3 server initiated forbidden bidirectional stream (RFC 9114 §6.1)",
                    ),
                ))
            }
            StreamEvent::Opened { dir: Dir::Uni } => self.drive_peer_uni(proto, now),
            StreamEvent::Available { dir: Dir::Bi } => {
                let change = self.lifecycle.on_stream_credit_available();
                self.publish_credit_change(change);
                ControlFlow::Continue(())
            }
            StreamEvent::Available { dir: Dir::Uni } => {
                if let Err(close) = self.control.open_and_drive(proto) {
                    return ControlFlow::Break(Doh3DriverExit::from_close(close));
                }
                ControlFlow::Continue(())
            }
            StreamEvent::Writable { id } => {
                if self.control.id() == Some(id) {
                    if let Err(close) = self.control.open_and_drive(proto) {
                        return ControlFlow::Break(Doh3DriverExit::from_close(close));
                    }
                    return ControlFlow::Continue(());
                }
                let Some(stream) = self.active.get_mut(&id) else {
                    return ControlFlow::Continue(());
                };
                if stream.writer.finished {
                    return ControlFlow::Continue(());
                }
                match stream.writer.drive(proto, id) {
                    SendProgress::Complete | SendProgress::Blocked => ControlFlow::Continue(()),
                    SendProgress::Stopped(code) => {
                        let _ = proto.conn.send_stream(id).reset(code);
                        stream.writer.mark_finished();
                        ControlFlow::Continue(())
                    }
                    SendProgress::ClosedStream => {
                        stream.writer.mark_finished();
                        ControlFlow::Continue(())
                    }
                }
            }
            StreamEvent::Readable { id } => {
                if self.h3.is_tracked_peer_uni(u64::from(id)) {
                    return match drive_peer_uni_stream(proto, id, &mut self.h3) {
                        Ok(Some(goaway_id)) => {
                            self.handle_goaway(proto, goaway_id, now);
                            ControlFlow::Continue(())
                        }
                        Ok(None) => ControlFlow::Continue(()),
                        Err(close) => ControlFlow::Break(Doh3DriverExit::from_close(close)),
                    };
                }
                let Some(stream) = self.active.get_mut(&id) else {
                    return ControlFlow::Continue(());
                };
                match drive_doh3_response_stream(proto, id, &mut stream.decoder) {
                    Doh3RecvProgress::Pending => ControlFlow::Continue(()),
                    Doh3RecvProgress::Finished(reply) => {
                        self.lifecycle.on_stream_finished(now);
                        if let Some(mut done) = self.active.remove(&id) {
                            self.publish_dns_activity_if_changed();
                            if !done.writer.finished {
                                match done.writer.drive(proto, id) {
                                    SendProgress::Complete | SendProgress::ClosedStream => {}
                                    SendProgress::Stopped(code) => {
                                        let _ = proto.conn.send_stream(id).reset(code);
                                    }
                                    SendProgress::Blocked => {
                                        // RFC 9114 §4.1: peer finished a complete early
                                        // response while our send half is flow-control
                                        // blocked; reset send half with H3_NO_ERROR so
                                        // it cannot linger open on this pooled connection.
                                        let _ = proto
                                            .conn
                                            .send_stream(id)
                                            .reset(h3_code_varint(H3ErrorCode::H3_NO_ERROR));
                                    }
                                }
                            }
                            done.reply.send(Doh3SendOutcome::Reply(reply));
                        }
                        ControlFlow::Continue(())
                    }
                    Doh3RecvProgress::Reset(code) => {
                        // Drain peer control/uni streams BEFORE classifying the
                        // reset so coalesced `GOAWAY` + `RESET_STREAM` frames
                        // retire the connection first and preserve proven-
                        // unprocessed retryability (RFC 9114 §§5.2, 6).
                        self.drive_peer_uni(proto, now)?;
                        let mut should_exit_gracefully = false;
                        if let Some(removed) = self.active.remove(&id) {
                            if self.lifecycle.on_peer_stream_reset(now)
                                == QuicResetAction::RetireThresholdReached
                            {
                                // Publish retirement BEFORE waking `removed.reply` so a
                                // multi-threaded caller retrying (for example on an 8th
                                // `H3_REQUEST_REJECTED`) immediately observes
                                // `!handle.is_usable()` and dials a fresh connection,
                                // while healthy sibling streams drain cleanly.
                                self.request_retirement();
                                self.fail_deferred_retryable(&closed_error(
                                    "DoH3 connection retired after consecutive stream resets",
                                ));
                                should_exit_gracefully = self.active.is_empty();
                            }
                            self.publish_dns_activity_if_changed();
                            if !removed.writer.finished {
                                let _ = proto
                                    .conn
                                    .send_stream(id)
                                    .reset(h3_code_varint(H3ErrorCode::H3_REQUEST_CANCELLED));
                            }
                            let raw_code = code.into_inner();
                            let error = h3_stream_reset_error(raw_code);
                            let phase = if removed
                                .decoder
                                .as_ref()
                                .is_some_and(Doh3ResponseDecoder::received_response_head)
                            {
                                DohRequestPhase::AfterHeaders
                            } else {
                                DohRequestPhase::BeforeHeaders
                            };
                            let retry = classify_doh3_stream_reset_retry(raw_code, phase);
                            removed.reply.send(Doh3SendOutcome::Failed { error, retry });
                        } else {
                            self.lifecycle.record_activity(now);
                        }
                        if should_exit_gracefully {
                            return ControlFlow::Break(Doh3DriverExit::Graceful);
                        }
                        ControlFlow::Continue(())
                    }
                    Doh3RecvProgress::Rejection(Doh3StreamRejection::Stream {
                        stop_code,
                        error,
                    }) => {
                        self.lifecycle.record_activity(now);
                        if let Some(removed) = self.active.remove(&id) {
                            self.publish_dns_activity_if_changed();
                            let _ = proto.conn.recv_stream(id).stop(h3_code_varint(stop_code));
                            if !removed.writer.finished {
                                let _ = proto
                                    .conn
                                    .send_stream(id)
                                    .reset(h3_code_varint(H3ErrorCode::H3_REQUEST_CANCELLED));
                            }
                            removed.reply.send(Doh3SendOutcome::Failed {
                                error,
                                retry: RetryDisposition::Terminal,
                            });
                        }
                        ControlFlow::Continue(())
                    }
                    Doh3RecvProgress::Rejection(Doh3StreamRejection::Connection {
                        close,
                        error,
                    }) => ControlFlow::Break(Doh3DriverExit::ProtocolViolation {
                        code: close.code,
                        reason: close.reason,
                        error,
                    }),
                    Doh3RecvProgress::ClosedStream => {
                        self.drive_peer_uni(proto, now)?;
                        if let Some(removed) = self.active.remove(&id) {
                            self.lifecycle.record_activity(now);
                            self.publish_dns_activity_if_changed();
                            if !removed.writer.finished {
                                let _ = proto
                                    .conn
                                    .send_stream(id)
                                    .reset(h3_code_varint(H3ErrorCode::H3_NO_ERROR));
                            }
                            let received_head = removed
                                .decoder
                                .as_ref()
                                .is_some_and(Doh3ResponseDecoder::received_response_head);
                            Self::fail_stream_eof(removed.reply, removed.reuse, received_head);
                        }
                        ControlFlow::Continue(())
                    }
                }
            }
            StreamEvent::Stopped { id, error_code } => {
                if self.control.id() == Some(id) {
                    return ControlFlow::Break(Doh3DriverExit::from_close(
                        H3ConnectionClose::closed_critical_stream(
                            "peer sent STOP_SENDING on client HTTP/3 control stream",
                        ),
                    ));
                }
                if let Some(stream) = self.active.get_mut(&id) {
                    // RFC 9000 §3.5 & RFC 9114 §§4.1, 4.1.1: acknowledge peer
                    // STOP_SENDING with RESET_STREAM(error_code) so QUIC frees
                    // send-stream state and replenishes MAX_STREAMS_BIDI while
                    // we continue reading the response stream.
                    let _ = proto.conn.send_stream(id).reset(error_code);
                    stream.writer.mark_finished();
                }
                ControlFlow::Continue(())
            }
            StreamEvent::Finished { .. } => ControlFlow::Continue(()),
        }
    }

    fn on_terminal_error(
        &mut self,
        proto: &mut DnsQuicProto,
        error: DnsError,
        now: MonoTime,
    ) -> Self::Output {
        // Drain any buffered peer unidirectional frames (`GOAWAY` or
        // protocol violations) that arrived in the same flight as
        // `CONNECTION_CLOSE` so streams `>= last_stream_id` retain
        // `RetryDisposition::Retryable` and coalesced HTTP/3 protocol errors
        // are never misclassified as retryable `DnsHttpKind::Transport`.
        match drive_all_peer_uni_streams(proto, &mut self.h3, &mut self.peer_uni_ids_scratch) {
            Ok(Some(goaway_id)) => self.handle_goaway(proto, goaway_id, now),
            Ok(None) => {}
            Err(close) => {
                return Doh3DriverExit::Terminal(map_h3_connection_close_to_dns_error(&close));
            }
        }
        Doh3DriverExit::Terminal(map_doh3_quic_error(error))
    }
}

impl<T, E> Doh3MuxDriver<T, E>
where
    T: DnsTransport,
    E: FnOnce(u64) + 'static,
{
    /// Run the pooled DoH3 connection driver until idle timeout, `GOAWAY`
    /// drain completion, retirement, resolver shutdown, peer closure, or
    /// protocol/transport error.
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

        // Strict reverse drop order on cancellation:
        // 1. `retire_guard` marks `shared.liveness.mark_closed()` and runs `on_evict` FIRST.
        // 2. `session` (`CloseOnDropQuic`) flushes synchronous
        //    `CONNECTION_CLOSE(H3_NO_ERROR)` over the still-open UDP socket SECOND.
        // 3. `handler` runs `Drop` -> `fail_all` LAST, waking callers only after
        //    eviction and `CONNECTION_CLOSE` transmission have completed.
        let mut handler = PooledDoh3Handler::<T> {
            shared: Arc::clone(&self.shared),
            shutdown,
            h3: Doh3ConnectionState::new(),
            control: ClientControlStream::new(),
            peer_uni_ids_scratch: Vec::new(),
            deferred: VecDeque::new(),
            active: HashMap::new(),
            timeline: self.timeline,
            lifecycle: self.lifecycle,
            idle_sleep: ArmedMonoSleep::new(),
            callers_notified: false,
        };
        let mut session = CloseOnDropQuic::<T> {
            sock,
            proto,
            timeline,
            close_code: h3_code_varint(H3ErrorCode::H3_NO_ERROR),
            closed: false,
        };

        struct RetireOnDrop<E: FnOnce(u64)> {
            id: u64,
            shared: Arc<Mutex<Doh3MuxShared>>,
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

        let exit = drive_dns_quic::<T, _>(
            &session.sock,
            &mut session.proto,
            session.timeline,
            &mut handler,
        )
        .await;

        drop(retire_guard);

        match exit {
            Doh3DriverExit::Graceful => {
                // Flush `CONNECTION_CLOSE(H3_NO_ERROR)` BEFORE waking callers so
                // dropping a per-session blocking runtime right after wakeup
                // never drops the close datagram, and keep `session.closed = false`
                // until flushed so mid-flush cancellation falls back to Drop.
                close_and_flush_dns_quic::<T>(
                    &session.sock,
                    &mut session.proto,
                    session.timeline,
                    h3_code_varint(H3ErrorCode::H3_NO_ERROR),
                    b"idle or shutdown",
                )
                .await;
                session.closed = true;
                let err = closed_error("DoH3 connection closed gracefully");
                handler.fail_all(&err, RetryDisposition::Retryable);
            }
            Doh3DriverExit::ProtocolViolation {
                code,
                reason,
                error,
            } => {
                session.close_code = h3_code_varint(code);
                close_and_flush_dns_quic::<T>(
                    &session.sock,
                    &mut session.proto,
                    session.timeline,
                    session.close_code,
                    reason.as_bytes(),
                )
                .await;
                session.closed = true;
                handler.fail_all(&error, RetryDisposition::Terminal);
            }
            Doh3DriverExit::Terminal(error) => {
                session.closed = true;
                flush_pending_transmits::<T>(
                    &session.sock,
                    &mut session.proto,
                    session.timeline,
                    MAX_CLOSE_FLUSH_PACKETS,
                )
                .await;
                handler.fail_all(&error, RetryDisposition::Terminal);
            }
        }
    }
}

impl<T, E> Drop for Doh3MuxDriver<T, E>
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
                h3_code_varint(H3ErrorCode::H3_NO_ERROR),
                b"unpolled driver dropped",
            );
        }
        let err = closed_error("DoH3 connection driver dropped");
        for pending in drained_queued {
            pending.reply.send(Doh3SendOutcome::Failed {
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
    fn doh3_mux_handle_is_usable_evaluates_virtual_mono_time_boundaries() {
        let origin = MonoTime::ZERO.plus(Duration::from_secs(1_000));
        let shared = Arc::new(Mutex::new(Doh3MuxShared {
            queued: VecDeque::new(),
            cancelled: Vec::new(),
            driver_waker: None,
            liveness: QuicConnLiveness::new(origin, origin, Duration::from_secs(10)),
        }));
        let handle = Doh3MuxHandle {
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

        // Stream-credit exhaustion, retirement (including GOAWAY), and close each flip usability off immediately.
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
