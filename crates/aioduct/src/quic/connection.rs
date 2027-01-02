//! Sans-IO QUIC connection core plus thin Poll (readiness) and Completion
//! (`compio`) single-task connection driver shells built directly on
//! `quinn_proto::Connection`.

#![forbid(unsafe_code)]

#[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
use std::cell::Cell;
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::io;
use std::ops::Deref;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use atomic_waker::AtomicWaker;
use bytes::Bytes;
use parking_lot::Mutex;
#[cfg(any(
    all(feature = "http3", feature = "rustls"),
    all(test, any(feature = "tokio", feature = "smol", feature = "compio"))
))]
use quinn_proto::ConnectionStats;
use quinn_proto::{
    Connection, ConnectionError, ConnectionEvent, ConnectionHandle, Dir, EndpointEvent, Event,
    FinishError, ReadError, ReadableError, StreamEvent, StreamId, VarInt, WriteError,
};
#[cfg(all(feature = "http3", feature = "rustls"))]
use rustls::pki_types::CertificateDer;

use super::QuinnInstantBridge;
#[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
use super::compio_udp::CompioUdpSocket;
use super::driver_state::{Driver, DriverRole, HandleOwner, SocketOperation, should_record_io};
use super::endpoint::{EndpointCore, LocalUdpSocket, QuicDatagram};
use super::runtime::{BoxUnitFuture, LocalBoxUnitFuture, LocalQuicRuntime, QuicRuntime};
use super::stream::{
    FinishRejection, QuicChunk, QuicRecvStream, QuicSendStream, ReadRejection, RecvState,
    StoppedRejection, WriteRejection,
};
use super::udp::ecn_from_proto;
use super::udp_api::{H3UdpSender, H3UdpSocket};
use crate::core::time::MonoTime;

/// Maximum segments requested in a single GSO transmit batch (matches upstream
/// `quinn` to bound per-connection buffer allocation and avoid kernel GSO limits).
const MAX_TRANSMIT_SEGMENTS: usize = 10;

/// Maximum UDP payload size for a single GSO `sendmsg` (`65535 - 48`, safely
/// below both IPv4's 65,507-byte and IPv6's 65,487-byte datagram ceilings),
/// preventing `EMSGSIZE` / `WSAEMSGSIZE` even on jumbo-MTU links.
const MAX_GSO_PAYLOAD_BYTES: usize = 65_487;

/// Maximum individual datagrams transmitted per transmit pass before
/// cooperatively yielding to the executor so receive ACKs and sibling tasks
/// stay responsive.
const MAX_TRANSMIT_DATAGRAMS: usize = 20;

/// Maximum consecutive `ErrorKind::Interrupted` retries inside one readiness
/// transmit pass before cooperatively yielding to the executor.
const MAX_DRIVE_EINTR_RETRIES: usize = 8;

/// Maximum consecutive drive rounds inside one connection driver poll before
/// self-waking and yielding.
const MAX_DRIVE_ROUNDS_PER_POLL: usize = 8;

/// Thread-local handoff slot delivering a `!Send` attached protocol supervisor
/// task from [`LocalQuicConnection::attach_driver_task`] into the connection's
/// single background driver task.
pub(super) type LocalAttachSlot = Rc<RefCell<Option<LocalBoxUnitFuture>>>;

/// Output of one pure synchronous Sans-IO [`ConnectionShared::step_protocol`]
/// pass over `quinn_proto::Connection`.
pub(super) struct ProtocolStep {
    pub(super) wakers: Vec<Waker>,
    pub(super) ep_events: Vec<EndpointEvent>,
    pub(super) ep_events_has_drained: bool,
    pub(super) endpoint_lost: bool,
    pub(super) drained: bool,
    pub(super) close_reason: Option<ConnectionError>,
    pub(super) received_while_closed: bool,
    pub(super) inbox_processed: bool,
    /// `quinn-proto` timestamp at which `handle_timeout` ran in this step with
    /// zero pending-close or inbox state changes, used to detect stuck
    /// `deadline <= quinn_now` timers when no transmit progressed.
    pub(super) stuck_timeout_quinn_now: Option<Instant>,
}

/// Pure RFC 9000 §10.2.2 transmit-discard predicate shared by both Poll and
/// Completion shells.
///
/// Returns `true` when an unsent or unexecuted datagram must be discarded
/// because the connection transitioned into Closing/Draining (pre-close
/// `STREAM`/GSO datagram) or received a peer event while already closed
/// (`Closed -> Draining` suppresses further packets; non-close packets in
/// `Closed` re-arm `quinn-proto`'s close packet cleanly).
#[inline]
pub(super) fn should_discard_pending_tx(
    generated_while_closed: bool,
    is_closed: bool,
    received_while_closed: bool,
) -> bool {
    (!generated_while_closed && is_closed) || (generated_while_closed && received_while_closed)
}

/// Compute bounded GSO segment count safe under both IPv4 and IPv6 UDP ceilings.
#[inline]
fn bounded_gso_segments(max_socket_segments: usize, mtu: u16) -> usize {
    let mtu = usize::from(mtu).max(1);
    max_socket_segments
        .clamp(1, MAX_TRANSMIT_SEGMENTS)
        .min((MAX_GSO_PAYLOAD_BYTES / mtu).max(1))
        .max(1)
}

/// Mode-independent, clock-free, socket-free QUIC connection core shared across
/// `SendMode` ([`QuicConnection`]) and `LocalMode` ([`LocalQuicConnection`]).
pub(super) struct ConnectionShared {
    handle: ConnectionHandle,
    endpoint: Weak<EndpointCore>,
    driver: Driver,
    driver_waker: AtomicWaker,
    tx_flush_in_progress: AtomicBool,
    state: Mutex<ConnState>,
}

impl fmt::Debug for ConnectionShared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionShared")
            .field("driver", &self.driver)
            .finish_non_exhaustive()
    }
}

/// 0-RTT early-data lifecycle for a QUIC connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ZeroRttState {
    /// Normal 1-RTT connection (0-RTT keys were not available on connect).
    None,
    /// 0-RTT keys loaded; awaiting `Event::Connected` for server acceptance decision.
    Pending,
    /// `Event::Connected` completed with `accepted_0rtt() == true`.
    Accepted,
    /// `Event::Connected` completed with `accepted_0rtt() == false`; `quinn-proto`
    /// has cleared all 0-RTT client streams and reset `next[dir] = 0`.
    Rejected,
}

/// Stream map key separating 0-RTT streams (`true`) from 1-RTT / server-initiated
/// streams (`false`) so `StreamId` reuse after 0-RTT rejection never collides.
type StreamKey = (StreamId, bool);

struct ConnState {
    conn: Connection,
    bridge: QuinnInstantBridge,
    /// Latched `(mono_target, quinn_deadline)` for `Timer::Close` when a closed
    /// connection's drain timer lies past bridge saturation or `MonoTime::MAX`.
    overflowed_close: Option<(MonoTime, Instant)>,
    inbox: VecDeque<ConnectionEvent>,
    connected: bool,
    zero_rtt_state: ZeroRttState,
    pending_close: Option<(VarInt, Bytes)>,
    close_reason: Option<ConnectionError>,
    endpoint_lost: bool,
    driver_finished: bool,
    needs_drive: bool,
    pending_attachment: Option<BoxUnitFuture>,
    next_waiter_id: u64,
    handshake_waiter: Option<Waker>,
    zero_rtt_waiters: HashMap<u64, Waker>,
    closed_waiters: HashMap<u64, Waker>,
    open_bi_waiters: HashMap<u64, Waker>,
    open_uni_waiters: HashMap<u64, Waker>,
    accept_bi_waiters: HashMap<u64, Waker>,
    accept_uni_waiters: HashMap<u64, Waker>,
    send_writable: HashMap<StreamKey, Waker>,
    send_stopped: HashMap<StreamKey, Vec<(u64, Waker)>>,
    recv_readable: HashMap<StreamKey, Waker>,
}

impl ConnState {
    fn has_pending_work(&self) -> bool {
        self.needs_drive
            || !self.inbox.is_empty()
            || self.endpoint_lost
            || self.pending_close.is_some()
    }

    #[inline]
    fn is_rejected_0rtt_stream(&self, is_0rtt: bool) -> bool {
        is_0rtt && self.zero_rtt_state == ZeroRttState::Rejected
    }

    fn alloc_waiter_id(&mut self) -> u64 {
        let id = self.next_waiter_id;
        self.next_waiter_id = id.wrapping_add(1);
        id
    }

    fn take_zero_rtt_stream_waiters(&mut self, out: &mut Vec<Waker>) {
        self.send_writable.retain(|&(_, is_0rtt), waker| {
            if is_0rtt {
                out.push(waker.clone());
                false
            } else {
                true
            }
        });
        self.send_stopped.retain(|&(_, is_0rtt), list| {
            if is_0rtt {
                out.extend(list.drain(..).map(|(_, w)| w));
                false
            } else {
                true
            }
        });
        self.recv_readable.retain(|&(_, is_0rtt), waker| {
            if is_0rtt {
                out.push(waker.clone());
                false
            } else {
                true
            }
        });
    }

    fn take_all_waiters(&mut self, out: &mut Vec<Waker>) {
        if let Some(w) = self.handshake_waiter.take() {
            out.push(w);
        }
        out.extend(self.zero_rtt_waiters.drain().map(|(_, w)| w));
        out.extend(self.closed_waiters.drain().map(|(_, w)| w));
        out.extend(self.open_bi_waiters.drain().map(|(_, w)| w));
        out.extend(self.open_uni_waiters.drain().map(|(_, w)| w));
        out.extend(self.accept_bi_waiters.drain().map(|(_, w)| w));
        out.extend(self.accept_uni_waiters.drain().map(|(_, w)| w));
        out.extend(self.send_writable.drain().map(|(_, w)| w));
        for (_, list) in self.send_stopped.drain() {
            out.extend(list.into_iter().map(|(_, w)| w));
        }
        out.extend(self.recv_readable.drain().map(|(_, w)| w));
    }

    fn open_waiters_mut(&mut self, dir: Dir) -> &mut HashMap<u64, Waker> {
        match dir {
            Dir::Bi => &mut self.open_bi_waiters,
            Dir::Uni => &mut self.open_uni_waiters,
        }
    }

    fn accept_waiters_mut(&mut self, dir: Dir) -> &mut HashMap<u64, Waker> {
        match dir {
            Dir::Bi => &mut self.accept_bi_waiters,
            Dir::Uni => &mut self.accept_uni_waiters,
        }
    }

    fn remove_stopped_waiter(&mut self, key: StreamKey, waiter_id: u64) -> Option<Waker> {
        let list = self.send_stopped.get_mut(&key)?;
        let pos = list.iter().position(|(id, _)| *id == waiter_id)?;
        let (_, removed) = list.swap_remove(pos);
        if list.is_empty() {
            self.send_stopped.remove(&key);
        }
        Some(removed)
    }
}

impl ConnectionShared {
    #[cfg(test)]
    pub(super) fn handle(&self) -> ConnectionHandle {
        self.handle
    }

    #[cfg(test)]
    pub(super) fn wake_driver(&self) {
        self.state.lock().needs_drive = true;
        self.driver_waker.wake();
    }

    #[cfg(test)]
    pub(super) fn notify_driver_waker(&self) {
        self.driver_waker.wake();
    }

    #[cfg(test)]
    pub(super) fn send_stopped_waiter_count(&self, stream_id: Option<StreamId>) -> usize {
        let state = self.state.lock();
        match stream_id {
            Some(id) => {
                state.send_stopped.get(&(id, false)).map_or(0, Vec::len)
                    + state.send_stopped.get(&(id, true)).map_or(0, Vec::len)
            }
            None => state.send_stopped.len(),
        }
    }

    pub(super) fn push_event(&self, event: ConnectionEvent) {
        let mut state = self.state.lock();
        state.inbox.push_back(event);
        state.needs_drive = true;
        drop(state);
        self.driver_waker.wake();
    }

    pub(super) fn on_endpoint_lost(&self) {
        let mut wakers = Vec::new();
        {
            let mut state = self.state.lock();
            state.endpoint_lost = true;
            state.needs_drive = true;
            state
                .close_reason
                .get_or_insert(ConnectionError::LocallyClosed);
            state.take_all_waiters(&mut wakers);
        }
        for waker in wakers {
            waker.wake();
        }
        self.driver_waker.wake();
    }

    /// Record a clock-free local close intent applied by the driver shell at
    /// the next [`Self::step_protocol`] timestamp.
    pub(super) fn close_local(&self, error_code: VarInt, reason: Bytes) {
        let mut wakers = Vec::new();
        let wake_driver = {
            let mut state = self.state.lock();
            if state.pending_close.is_none() && !state.conn.is_closed() {
                state.pending_close = Some((error_code, reason));
            }
            state
                .close_reason
                .get_or_insert(ConnectionError::LocallyClosed);
            state.needs_drive = true;
            state.take_all_waiters(&mut wakers);
            !state.driver_finished
        };
        for waker in wakers {
            waker.wake();
        }
        if wake_driver {
            self.driver_waker.wake();
        }
    }

    /// Pure synchronous Sans-IO protocol step: applies any queued local close,
    /// due timeout, inbox events, endpoint events, and `quinn_proto::Connection`
    /// state transitions in one critical section and returns pure outputs for
    /// the calling I/O shell.
    pub(super) fn step_protocol(&self, now: MonoTime, mut timeout_due: bool) -> ProtocolStep {
        let mut wakers = Vec::new();
        let mut ep_events = Vec::new();
        let mut ep_events_has_drained = false;
        let mut drained = false;
        let mut received_while_closed = false;
        let mut inbox_processed = false;
        let mut stuck_timeout_quinn_now = None;
        let endpoint_lost;
        let close_reason;

        {
            let mut state = self.state.lock();
            state.needs_drive = false;
            endpoint_lost = state.endpoint_lost;
            let quinn_now = state.bridge.to_quinn(now);

            // Apply queued local close intent before timeouts and inbox events
            // so `quinn-proto` enters Closing with the caller's code/reason and
            // queues a `CONNECTION_CLOSE` packet before a peer packet can move
            // it to Draining.
            let mut pending_close_applied = false;
            if let Some((code, reason)) = state.pending_close.take() {
                state.overflowed_close = None;
                state.conn.close(quinn_now, code, reason);
                pending_close_applied = true;
            }

            // If a closed connection's `Timer::Close` overflowed the bridge's
            // host `Instant` headroom or `MonoTime::MAX`, fire it at the
            // latched `quinn-proto` deadline once `now >= target` so the
            // connection deterministically drains instead of leaking.
            if let Some((target, fire_quinn)) = state.overflowed_close {
                if !state.conn.is_closed()
                    || state.conn.is_drained()
                    || state.conn.poll_timeout() != Some(fire_quinn)
                {
                    state.overflowed_close = None;
                } else if now >= target {
                    state.overflowed_close = None;
                    timeout_due = false;
                    state.conn.handle_timeout(fire_quinn);
                }
            }

            // Handle any due timeout atomically inside the state lock BEFORE
            // polling `conn` so a concurrent `close()` cannot overwrite
            // `ConnectionError::TimedOut` with `LocallyClosed` and a due
            // deadline can never be lost across cooperative yields.
            let mut ran_timeout = false;
            if !state.conn.is_drained()
                && (timeout_due || state.conn.poll_timeout().is_some_and(|d| d <= quinn_now))
            {
                timeout_due = false;
                ran_timeout = true;
                state.conn.handle_timeout(quinn_now);
            }
            let _ = timeout_due;

            // Drain already-queued `inbox` events even when `endpoint_lost` is
            // set so buffered TLS alerts or coalesced GOAWAY + CONNECTION_CLOSE
            // frames are never lost, but skip feeding events to an already-
            // drained connection (which cannot transition out of `Drained`).
            if state.conn.is_drained() {
                state.inbox.clear();
            } else {
                while let Some(ev) = state.inbox.pop_front() {
                    inbox_processed = true;
                    if state.conn.is_closed() {
                        received_while_closed = true;
                    }
                    state.conn.handle_event(ev);
                }
            }

            while let Some(ep_ev) = state.conn.poll_endpoint_events() {
                if ep_ev.is_drained() {
                    ep_events_has_drained = true;
                    drained = true;
                }
                ep_events.push(ep_ev);
            }

            while let Some(ev) = state.conn.poll() {
                match ev {
                    Event::HandshakeDataReady => {}
                    Event::Connected => {
                        state.connected = true;
                        if state.zero_rtt_state == ZeroRttState::Pending {
                            if state.conn.accepted_0rtt() {
                                state.zero_rtt_state = ZeroRttState::Accepted;
                            } else {
                                state.zero_rtt_state = ZeroRttState::Rejected;
                                state.take_zero_rtt_stream_waiters(&mut wakers);
                            }
                        }
                        if let Some(w) = state.handshake_waiter.take() {
                            wakers.push(w);
                        }
                        wakers.extend(state.zero_rtt_waiters.drain().map(|(_, w)| w));
                        // 1-RTT completion applies the peer's full transport
                        // parameters (and resets stream counters on 0-RTT
                        // rejection) without emitting `StreamEvent::Available`.
                        wakers.extend(state.open_bi_waiters.drain().map(|(_, w)| w));
                        wakers.extend(state.open_uni_waiters.drain().map(|(_, w)| w));
                    }
                    Event::ConnectionLost { reason } => {
                        // A real protocol close decoded from buffered datagrams
                        // must supersede a synthetic `endpoint_lost`
                        // `LocallyClosed`.
                        let replace_synthetic = state.endpoint_lost
                            && matches!(state.close_reason, Some(ConnectionError::LocallyClosed));
                        if state.close_reason.is_none() || replace_synthetic {
                            state.close_reason = Some(reason);
                        }
                        state.take_all_waiters(&mut wakers);
                    }
                    Event::Stream(StreamEvent::Opened { dir: Dir::Bi }) => {
                        wakers.extend(state.accept_bi_waiters.drain().map(|(_, w)| w));
                    }
                    Event::Stream(StreamEvent::Opened { dir: Dir::Uni }) => {
                        wakers.extend(state.accept_uni_waiters.drain().map(|(_, w)| w));
                    }
                    Event::Stream(StreamEvent::Available { dir: Dir::Bi }) => {
                        wakers.extend(state.open_bi_waiters.drain().map(|(_, w)| w));
                    }
                    Event::Stream(StreamEvent::Available { dir: Dir::Uni }) => {
                        wakers.extend(state.open_uni_waiters.drain().map(|(_, w)| w));
                    }
                    Event::Stream(StreamEvent::Readable { id }) => {
                        if let Some(w) = state.recv_readable.remove(&(id, false)) {
                            wakers.push(w);
                        }
                        if state.zero_rtt_state != ZeroRttState::Rejected
                            && let Some(w) = state.recv_readable.remove(&(id, true))
                        {
                            wakers.push(w);
                        }
                    }
                    Event::Stream(StreamEvent::Writable { id }) => {
                        if let Some(w) = state.send_writable.remove(&(id, false)) {
                            wakers.push(w);
                        }
                        if state.zero_rtt_state != ZeroRttState::Rejected
                            && let Some(w) = state.send_writable.remove(&(id, true))
                        {
                            wakers.push(w);
                        }
                    }
                    Event::Stream(StreamEvent::Stopped { id, .. }) => {
                        if let Some(w) = state.send_writable.remove(&(id, false)) {
                            wakers.push(w);
                        }
                        if let Some(list) = state.send_stopped.remove(&(id, false)) {
                            wakers.extend(list.into_iter().map(|(_, w)| w));
                        }
                        if state.zero_rtt_state != ZeroRttState::Rejected {
                            if let Some(w) = state.send_writable.remove(&(id, true)) {
                                wakers.push(w);
                            }
                            if let Some(list) = state.send_stopped.remove(&(id, true)) {
                                wakers.extend(list.into_iter().map(|(_, w)| w));
                            }
                        }
                    }
                    Event::Stream(StreamEvent::Finished { id }) => {
                        if let Some(list) = state.send_stopped.remove(&(id, false)) {
                            wakers.extend(list.into_iter().map(|(_, w)| w));
                        }
                        if state.zero_rtt_state != ZeroRttState::Rejected
                            && let Some(list) = state.send_stopped.remove(&(id, true))
                        {
                            wakers.extend(list.into_iter().map(|(_, w)| w));
                        }
                    }
                    Event::DatagramReceived | Event::DatagramsUnblocked => {}
                }
            }

            if drained || state.conn.is_drained() {
                drained = true;
            }
            if ran_timeout && !pending_close_applied && !inbox_processed && !drained {
                stuck_timeout_quinn_now = Some(quinn_now);
            }
            if endpoint_lost {
                state
                    .close_reason
                    .get_or_insert(ConnectionError::LocallyClosed);
                state.take_all_waiters(&mut wakers);
            }
            close_reason = state.close_reason.clone();
        }

        ProtocolStep {
            wakers,
            ep_events,
            ep_events_has_drained,
            endpoint_lost,
            drained,
            close_reason,
            received_while_closed,
            inbox_processed,
            stuck_timeout_quinn_now,
        }
    }

    /// Pure synchronous Sans-IO outbound datagram pull: computes the bounded
    /// GSO ceiling and returns an owned [`QuicDatagram`] (reusing `recycle_buf`
    /// capacity) without exposing `quinn_proto` or locks to I/O backends.
    pub(super) fn poll_next_datagram(
        &self,
        now: MonoTime,
        max_socket_segments: usize,
        recycle_buf: &mut Vec<u8>,
    ) -> Option<QuicDatagram> {
        let mut buf = std::mem::take(recycle_buf);
        buf.clear();
        let (tx, is_closed) = {
            let mut state = self.state.lock();
            let quinn_now = state.bridge.to_quinn(now);
            let max_gso = bounded_gso_segments(max_socket_segments, state.conn.current_mtu());
            let is_closed = state.conn.is_closed();
            match state.conn.poll_transmit(quinn_now, max_gso, &mut buf) {
                Some(tx) => (tx, is_closed),
                None => {
                    *recycle_buf = buf;
                    return None;
                }
            }
        };
        let end = tx.size.min(buf.len());
        buf.truncate(end);
        Some(QuicDatagram {
            destination: tx.destination,
            ecn: ecn_from_proto(tx.ecn),
            segment_size: tx.segment_size,
            src_ip: tx.src_ip,
            payload: buf,
            generated_while_closed: is_closed,
        })
    }

    fn poll_timeout(&self, now: MonoTime) -> QuicTimeout {
        let mut state = self.state.lock();
        let Some(deadline_quinn) = state.conn.poll_timeout() else {
            state.overflowed_close = None;
            return QuicTimeout::None;
        };
        let (quinn_now, saturated) = state.bridge.to_quinn_checked(now);
        if deadline_quinn <= quinn_now {
            state.overflowed_close = None;
            return QuicTimeout::Due {
                deadline_quinn: Some(deadline_quinn),
                saturated,
            };
        }
        if !saturated && let Some(target) = state.bridge.to_mono_checked(deadline_quinn) {
            state.overflowed_close = None;
            return QuicTimeout::At(target);
        }
        // Either the bridge saturated at its host `Instant` headroom ceiling or
        // `deadline_quinn` maps past `MonoTime::MAX`.
        //
        // For a closed (Closing/Draining) connection, `Timer::Close` is the sole
        // armed timer in `quinn-proto`: latch its relative duration onto
        // `MonoTime` so the connection deterministically transitions to
        // `State::Drained` instead of leaking its driver, socket, and pool slot.
        if state.conn.is_closed() && !state.conn.is_drained() {
            let target = match state.overflowed_close {
                Some((latched_target, latched_q)) if latched_q == deadline_quinn => latched_target,
                _ => {
                    let delta = deadline_quinn.saturating_duration_since(quinn_now);
                    // Saturate at `MonoTime::MAX` so closing slightly before
                    // `MonoTime::MAX` still waits the remaining timeline span,
                    // while closing at `MonoTime::MAX` fires after the transmit
                    // pass has had its turn to emit `CONNECTION_CLOSE`.
                    let target = now.saturating_add(delta);
                    state.overflowed_close = Some((target, deadline_quinn));
                    target
                }
            };
            return if now >= target {
                QuicTimeout::Due {
                    deadline_quinn: None,
                    saturated,
                }
            } else {
                QuicTimeout::At(target)
            };
        }
        // Open connection with an unreachable deadline past bridge saturation
        // or `MonoTime::MAX`: park cleanly rather than busy-spinning.
        state.overflowed_close = None;
        QuicTimeout::None
    }

    #[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
    fn has_pending_work(&self) -> bool {
        self.state.lock().has_pending_work()
    }

    pub(super) fn poll_send_write(
        &self,
        id: StreamId,
        is_0rtt: bool,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, WriteRejection>> {
        let key = (id, is_0rtt);
        let (outcome, old_waker, wake) = {
            let mut state = self.state.lock();
            if state.is_rejected_0rtt_stream(is_0rtt) {
                let removed = state.send_writable.remove(&key);
                (
                    Poll::Ready(Err(WriteRejection::ZeroRttRejected)),
                    removed,
                    false,
                )
            } else if let Some(err) = state.close_reason.clone() {
                let removed = state.send_writable.remove(&key);
                (
                    Poll::Ready(Err(WriteRejection::ConnectionLost(err))),
                    removed,
                    false,
                )
            } else {
                match state.conn.send_stream(id).write(buf) {
                    Ok(n) => {
                        state.needs_drive = true;
                        (Poll::Ready(Ok(n)), None, true)
                    }
                    Err(WriteError::Blocked) => {
                        let old = state.send_writable.insert(key, cx.waker().clone());
                        // Wake driver so DATA_BLOCKED / STREAM_DATA_BLOCKED can flush.
                        state.needs_drive = true;
                        (Poll::Pending, old, true)
                    }
                    Err(WriteError::Stopped(code)) => {
                        let removed = state.send_writable.remove(&key);
                        (
                            Poll::Ready(Err(WriteRejection::Stopped(code))),
                            removed,
                            false,
                        )
                    }
                    Err(WriteError::ClosedStream) => {
                        let removed = state.send_writable.remove(&key);
                        (
                            Poll::Ready(Err(WriteRejection::ClosedStream)),
                            removed,
                            false,
                        )
                    }
                }
            }
        };
        drop(old_waker);
        if wake {
            self.driver_waker.wake();
        }
        outcome
    }

    pub(super) fn finish_send_stream(
        &self,
        id: StreamId,
        is_0rtt: bool,
    ) -> Result<(), FinishRejection> {
        let result = {
            let mut state = self.state.lock();
            if state.is_rejected_0rtt_stream(is_0rtt) {
                Err(FinishRejection::ZeroRttRejected)
            } else {
                match state.conn.send_stream(id).finish() {
                    Ok(()) => {
                        state.needs_drive = true;
                        Ok(())
                    }
                    Err(FinishError::ClosedStream) => Err(FinishRejection::ClosedStream),
                    Err(FinishError::Stopped(code)) => Err(FinishRejection::Stopped(code)),
                }
            }
        };
        if result.is_ok() {
            self.driver_waker.wake();
        }
        result
    }

    pub(super) fn reset_send_stream(
        &self,
        id: StreamId,
        is_0rtt: bool,
        locally_reset: &AtomicBool,
        error_code: VarInt,
    ) -> bool {
        let key = (id, is_0rtt);
        let (sent, old_writable, stopped_wakers) = {
            let mut state = self.state.lock();
            let old_writable = state.send_writable.remove(&key);
            let sent = if state.is_rejected_0rtt_stream(is_0rtt) {
                false
            } else {
                match state.conn.send_stream(id).reset(error_code) {
                    Ok(()) => {
                        state.needs_drive = true;
                        locally_reset.store(true, Ordering::Release);
                        true
                    }
                    Err(_) => false,
                }
            };
            let stopped_wakers = state.send_stopped.remove(&key);
            (sent, old_writable, stopped_wakers)
        };
        drop(old_writable);
        if let Some(list) = stopped_wakers {
            for (_, waker) in list {
                waker.wake();
            }
        }
        if sent {
            self.driver_waker.wake();
        }
        sent
    }

    pub(super) fn drop_send_stream(&self, id: StreamId, is_0rtt: bool) {
        let key = (id, is_0rtt);
        let (old_writable, wake) = {
            let mut state = self.state.lock();
            let old_writable = state.send_writable.remove(&key);
            let wake = if state.close_reason.is_some() || state.is_rejected_0rtt_stream(is_0rtt) {
                false
            } else {
                match state.conn.send_stream(id).finish() {
                    Ok(()) => {
                        state.needs_drive = true;
                        true
                    }
                    Err(FinishError::Stopped(reason)) => {
                        // RFC 9000 §3.5: an endpoint that receives STOP_SENDING
                        // MUST send RESET_STREAM so the peer can release its
                        // receive half and replenish MAX_STREAMS credit.
                        if state.conn.send_stream(id).reset(reason).is_ok() {
                            state.needs_drive = true;
                            true
                        } else {
                            false
                        }
                    }
                    Err(FinishError::ClosedStream) => false,
                }
            };
            (old_writable, wake)
        };
        drop(old_writable);
        if wake {
            self.driver_waker.wake();
        }
    }

    pub(super) fn poll_send_stopped(
        &self,
        id: StreamId,
        is_0rtt: bool,
        locally_reset: &AtomicBool,
        waiter_id: &mut Option<u64>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<VarInt>, StoppedRejection>> {
        let key = (id, is_0rtt);
        let (outcome, old_waker) = {
            let mut state = self.state.lock();
            if state.is_rejected_0rtt_stream(is_0rtt) {
                let removed = waiter_id
                    .take()
                    .and_then(|wid| state.remove_stopped_waiter(key, wid));
                (Poll::Ready(Err(StoppedRejection::ZeroRttRejected)), removed)
            } else {
                match state.conn.send_stream(id).stopped() {
                    Ok(Some(code)) => {
                        let removed = waiter_id
                            .take()
                            .and_then(|wid| state.remove_stopped_waiter(key, wid));
                        (Poll::Ready(Ok(Some(code))), removed)
                    }
                    // `quinn-proto` returns `Err(ClosedStream)` only when the send
                    // stream has been fully acknowledged and removed (or reset ACKed),
                    // even if the connection subsequently closed.
                    Err(_) => {
                        let removed = waiter_id
                            .take()
                            .and_then(|wid| state.remove_stopped_waiter(key, wid));
                        (Poll::Ready(Ok(None)), removed)
                    }
                    Ok(None) if locally_reset.load(Ordering::Acquire) => {
                        let removed = waiter_id
                            .take()
                            .and_then(|wid| state.remove_stopped_waiter(key, wid));
                        (Poll::Ready(Ok(None)), removed)
                    }
                    Ok(None) => {
                        if let Some(err) = state.close_reason.clone() {
                            let removed = waiter_id
                                .take()
                                .and_then(|wid| state.remove_stopped_waiter(key, wid));
                            (
                                Poll::Ready(Err(StoppedRejection::ConnectionLost(err))),
                                removed,
                            )
                        } else {
                            let wid = *waiter_id.get_or_insert_with(|| state.alloc_waiter_id());
                            let list = state.send_stopped.entry(key).or_default();
                            let old = if let Some((_, existing)) =
                                list.iter_mut().find(|(k, _)| *k == wid)
                            {
                                Some(std::mem::replace(existing, cx.waker().clone()))
                            } else {
                                list.push((wid, cx.waker().clone()));
                                None
                            };
                            (Poll::Pending, old)
                        }
                    }
                }
            }
        };
        drop(old_waker);
        outcome
    }

    pub(super) fn cancel_send_stopped(&self, id: StreamId, is_0rtt: bool, waiter_id: u64) {
        let removed = self
            .state
            .lock()
            .remove_stopped_waiter((id, is_0rtt), waiter_id);
        drop(removed);
    }

    pub(super) fn poll_recv_chunk(
        &self,
        id: StreamId,
        is_0rtt: bool,
        recv_state: &mut RecvState,
        cx: &mut Context<'_>,
        max_length: usize,
    ) -> Poll<Result<Option<QuicChunk>, ReadRejection>> {
        let key = (id, is_0rtt);
        let (outcome, old_waker, should_transmit) = {
            let mut state = self.state.lock();
            if state.is_rejected_0rtt_stream(is_0rtt) {
                *recv_state = RecvState::ZeroRttRejected;
                let removed = state.recv_readable.remove(&key);
                (
                    Poll::Ready(Err(ReadRejection::ZeroRttRejected)),
                    removed,
                    false,
                )
            } else {
                let read_result = match state.conn.recv_stream(id).read(true) {
                    Err(err) => Err(err),
                    Ok(mut chunks) => {
                        let next = chunks.next(max_length);
                        let should_transmit = chunks.finalize().should_transmit();
                        Ok((next, should_transmit))
                    }
                };
                match read_result {
                    Err(ReadableError::ClosedStream | ReadableError::IllegalOrderedRead) => {
                        let removed = state.recv_readable.remove(&key);
                        let err = match state.close_reason.clone() {
                            Some(cause) => {
                                *recv_state = RecvState::ConnectionLost(cause.clone());
                                ReadRejection::ConnectionLost(cause)
                            }
                            None => {
                                *recv_state = RecvState::Stopped;
                                ReadRejection::ClosedStream
                            }
                        };
                        (Poll::Ready(Err(err)), removed, false)
                    }
                    Ok((next, should_transmit)) => {
                        let (outcome, old_waker) = match next {
                            Ok(Some(chunk)) => (Poll::Ready(Ok(Some(chunk))), None),
                            Ok(None) => {
                                *recv_state = RecvState::Eof;
                                let removed = state.recv_readable.remove(&key);
                                (Poll::Ready(Ok(None)), removed)
                            }
                            Err(ReadError::Blocked) => {
                                if let Some(cause) = state.close_reason.clone() {
                                    *recv_state = RecvState::ConnectionLost(cause.clone());
                                    let removed = state.recv_readable.remove(&key);
                                    (
                                        Poll::Ready(Err(ReadRejection::ConnectionLost(cause))),
                                        removed,
                                    )
                                } else {
                                    let old = state.recv_readable.insert(key, cx.waker().clone());
                                    (Poll::Pending, old)
                                }
                            }
                            Err(ReadError::Reset(code)) => {
                                *recv_state = RecvState::Reset(code);
                                let removed = state.recv_readable.remove(&key);
                                (Poll::Ready(Err(ReadRejection::Reset(code))), removed)
                            }
                        };
                        if should_transmit {
                            state.needs_drive = true;
                        }
                        (outcome, old_waker, should_transmit)
                    }
                }
            }
        };

        drop(old_waker);
        if should_transmit {
            self.driver_waker.wake();
        }
        outcome
    }

    pub(super) fn stop_recv_stream(
        &self,
        id: StreamId,
        is_0rtt: bool,
        recv_state: &mut RecvState,
        error_code: VarInt,
    ) -> bool {
        if !matches!(recv_state, RecvState::Open) {
            return false;
        }
        let key = (id, is_0rtt);
        let (sent, old_waker, rejected) = {
            let mut state = self.state.lock();
            let old_waker = state.recv_readable.remove(&key);
            if state.is_rejected_0rtt_stream(is_0rtt) {
                (false, old_waker, true)
            } else {
                let sent = match state.conn.recv_stream(id).stop(error_code) {
                    Ok(()) => {
                        state.needs_drive = true;
                        true
                    }
                    Err(_) => false,
                };
                (sent, old_waker, false)
            }
        };
        drop(old_waker);
        *recv_state = if rejected {
            RecvState::ZeroRttRejected
        } else {
            RecvState::Stopped
        };
        if sent {
            self.driver_waker.wake();
        }
        sent
    }

    pub(super) fn drop_recv_stream(&self, id: StreamId, is_0rtt: bool, recv_state: &RecvState) {
        let key = (id, is_0rtt);
        let (old_waker, wake) = {
            let mut state = self.state.lock();
            let old_waker = state.recv_readable.remove(&key);
            let wake = if state.close_reason.is_none()
                && !state.is_rejected_0rtt_stream(is_0rtt)
                && matches!(recv_state, RecvState::Open)
                && state.conn.recv_stream(id).stop(VarInt::from_u32(0)).is_ok()
            {
                state.needs_drive = true;
                true
            } else {
                false
            };
            (old_waker, wake)
        };
        drop(old_waker);
        if wake {
            self.driver_waker.wake();
        }
    }

    fn poll_open_id(
        &self,
        dir: Dir,
        waiter_id: &mut Option<u64>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(StreamId, bool), ConnectionError>> {
        let (outcome, old_waker, wake_driver) = {
            let mut state = self.state.lock();
            if let Some(err) = state.close_reason.clone() {
                let removed = waiter_id
                    .take()
                    .and_then(|id| state.open_waiters_mut(dir).remove(&id));
                (Poll::Ready(Err(err)), removed, false)
            } else if let Some(id) = state.conn.streams().open(dir) {
                let is_0rtt =
                    state.zero_rtt_state == ZeroRttState::Pending && state.conn.is_handshaking();
                let removed = waiter_id
                    .take()
                    .and_then(|wid| state.open_waiters_mut(dir).remove(&wid));
                state.needs_drive = true;
                (Poll::Ready(Ok((id, is_0rtt))), removed, true)
            } else {
                let wid = *waiter_id.get_or_insert_with(|| state.alloc_waiter_id());
                let old = state.open_waiters_mut(dir).insert(wid, cx.waker().clone());
                // Wake driver so `STREAMS_BLOCKED` is transmitted promptly.
                state.needs_drive = true;
                (Poll::Pending, old, true)
            }
        };
        drop(old_waker);
        if wake_driver {
            self.driver_waker.wake();
        }
        outcome
    }

    fn cancel_open_waiter(&self, dir: Dir, waiter_id: u64) {
        let removed = self.state.lock().open_waiters_mut(dir).remove(&waiter_id);
        drop(removed);
    }

    fn poll_accept_id(
        &self,
        dir: Dir,
        waiter_id: &mut Option<u64>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<StreamId, ConnectionError>> {
        let (outcome, old_waker) = {
            let mut state = self.state.lock();
            if let Some(id) = state.conn.streams().accept(dir) {
                let removed = waiter_id
                    .take()
                    .and_then(|wid| state.accept_waiters_mut(dir).remove(&wid));
                (Poll::Ready(Ok(id)), removed)
            } else if let Some(err) = state.close_reason.clone() {
                let removed = waiter_id
                    .take()
                    .and_then(|wid| state.accept_waiters_mut(dir).remove(&wid));
                (Poll::Ready(Err(err)), removed)
            } else {
                let wid = *waiter_id.get_or_insert_with(|| state.alloc_waiter_id());
                let old = state
                    .accept_waiters_mut(dir)
                    .insert(wid, cx.waker().clone());
                (Poll::Pending, old)
            }
        };
        drop(old_waker);
        outcome
    }

    fn cancel_accept_waiter(&self, dir: Dir, waiter_id: u64) {
        let removed = self.state.lock().accept_waiters_mut(dir).remove(&waiter_id);
        drop(removed);
    }

    fn close_state_and_wake_waiters(
        &self,
        before_unlock: impl FnOnce(Option<&ConnectionError>),
    ) -> Option<ConnectionError> {
        let mut wakers = Vec::new();
        let close_reason = {
            let mut state = self.state.lock();
            state.driver_finished = true;
            state
                .close_reason
                .get_or_insert(ConnectionError::LocallyClosed);
            state.take_all_waiters(&mut wakers);
            before_unlock(state.close_reason.as_ref());
            state.close_reason.clone()
        };
        // Publish `DriverState::exit` under `state.lock()` above (lock-free
        // `OnceLock::set`) and notify observers outside the lock so neither a
        // `driver.terminated()` observer nor a woken stream waiter can ever
        // observe a half-closed state.
        self.driver.notify_changed();
        for waker in wakers {
            waker.wake();
        }
        close_reason
    }
}

/// Shared lifetime guard held by `QuicConnecting`, `QuicConnection`, streams,
/// and waiters. Declared so `HandleOwner` fires only after every application
/// handle has dropped, and closes the QUIC connection cleanly if still open
/// when the final handle drops.
#[derive(Debug)]
pub(super) struct ConnectionHandles {
    shared: Arc<ConnectionShared>,
    _owner: HandleOwner,
}

impl Deref for ConnectionHandles {
    type Target = ConnectionShared;

    fn deref(&self) -> &ConnectionShared {
        &self.shared
    }
}

impl Drop for ConnectionHandles {
    fn drop(&mut self) {
        let should_close = self.shared.state.lock().close_reason.is_none();
        if should_close {
            self.shared.close_local(VarInt::from_u32(0), Bytes::new());
        }
    }
}

/// Future resolving to an established [`QuicConnection`] once the QUIC TLS 1.3
/// handshake completes.
///
/// Field declaration order puts `shared` before `handles`: dropping an
/// unpromoted `QuicConnecting` drops the sole `ConnectionHandles` guard, which
/// closes the QUIC handshake promptly and fires `handles_disposed()`.
#[derive(Debug)]
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct QuicConnecting {
    shared: Arc<ConnectionShared>,
    handles: Option<Arc<ConnectionHandles>>,
}

impl QuicConnecting {
    pub(super) fn new(
        handle: ConnectionHandle,
        conn: Connection,
        bridge: QuinnInstantBridge,
        endpoint: Weak<EndpointCore>,
        driver: Driver,
    ) -> (Self, Arc<ConnectionShared>) {
        let zero_rtt_state = if conn.has_0rtt() {
            ZeroRttState::Pending
        } else {
            ZeroRttState::None
        };
        let shared = Arc::new(ConnectionShared {
            handle,
            endpoint,
            driver: driver.clone(),
            driver_waker: AtomicWaker::new(),
            tx_flush_in_progress: AtomicBool::new(false),
            state: Mutex::new(ConnState {
                conn,
                bridge,
                overflowed_close: None,
                inbox: VecDeque::new(),
                connected: false,
                zero_rtt_state,
                pending_close: None,
                close_reason: None,
                endpoint_lost: false,
                driver_finished: false,
                needs_drive: true,
                pending_attachment: None,
                next_waiter_id: 1,
                handshake_waiter: None,
                zero_rtt_waiters: HashMap::new(),
                closed_waiters: HashMap::new(),
                open_bi_waiters: HashMap::new(),
                open_uni_waiters: HashMap::new(),
                accept_bi_waiters: HashMap::new(),
                accept_uni_waiters: HashMap::new(),
                send_writable: HashMap::new(),
                send_stopped: HashMap::new(),
                recv_readable: HashMap::new(),
            }),
        });
        let handles = Arc::new(ConnectionHandles {
            shared: Arc::clone(&shared),
            _owner: HandleOwner { driver },
        });
        (
            Self {
                shared: Arc::clone(&shared),
                handles: Some(handles),
            },
            shared,
        )
    }

    /// Return the connection driver's lifecycle tracker.
    pub fn driver(&self) -> &Driver {
        &self.shared.driver
    }

    /// Promote this connecting handshake into a 0-RTT [`QuicConnection`] plus
    /// a [`QuicZeroRttAccepted`] completion future when 0-RTT early data is
    /// available and has not already failed or been rejected.
    #[cfg_attr(not(all(feature = "http3", feature = "rustls")), allow(dead_code))]
    pub(crate) fn into_0rtt(mut self) -> Result<(QuicConnection, QuicZeroRttAccepted), Self> {
        let eligible = {
            let state = self.shared.state.lock();
            state.close_reason.is_none()
                && state.conn.has_0rtt()
                && state.zero_rtt_state != ZeroRttState::Rejected
        };
        if !eligible {
            return Err(self);
        }
        let Some(handles) = self.handles.take() else {
            return Err(self);
        };
        let accepted = QuicZeroRttAccepted {
            handles: Arc::clone(&handles),
            waiter_id: None,
        };
        let conn = QuicConnection { handles };
        Ok((conn, accepted))
    }
}

impl Future for QuicConnecting {
    type Output = Result<QuicConnection, ConnectionError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let old_waker;
        {
            let mut state = self.shared.state.lock();
            if let Some(err) = state.close_reason.clone() {
                old_waker = state.handshake_waiter.take();
                drop(state);
                drop(old_waker);
                return Poll::Ready(Err(err));
            }
            if state.connected {
                old_waker = state.handshake_waiter.take();
                drop(state);
                drop(old_waker);
                let Some(handles) = self.handles.take() else {
                    return Poll::Ready(Err(ConnectionError::LocallyClosed));
                };
                return Poll::Ready(Ok(QuicConnection { handles }));
            }
            old_waker = state.handshake_waiter.replace(cx.waker().clone());
        }
        drop(old_waker);
        Poll::Pending
    }
}

/// `!Send` future resolving to an established [`LocalQuicConnection`] once the
/// QUIC TLS 1.3 handshake completes.
#[must_use = "futures do nothing unless you `.await` or poll them"]
#[allow(dead_code)] // Consumed by thread-local HTTP/3 transport and local QUIC unit tests.
pub(crate) struct LocalQuicConnecting {
    inner: QuicConnecting,
    local_attachment: LocalAttachSlot,
}

impl fmt::Debug for LocalQuicConnecting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalQuicConnecting")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

#[allow(dead_code)] // Consumed by thread-local HTTP/3 transport and local QUIC unit tests.
impl LocalQuicConnecting {
    pub(super) fn from_quic(inner: QuicConnecting) -> (Self, LocalAttachSlot) {
        let slot: LocalAttachSlot = Rc::new(RefCell::new(None));
        (
            Self {
                inner,
                local_attachment: Rc::clone(&slot),
            },
            slot,
        )
    }

    /// Return the connection driver's lifecycle tracker.
    pub(crate) fn driver(&self) -> &Driver {
        self.inner.driver()
    }

    /// Promote this connecting handshake into a 0-RTT [`LocalQuicConnection`]
    /// plus a [`QuicZeroRttAccepted`] completion future when 0-RTT is available.
    pub(crate) fn into_0rtt(self) -> Result<(LocalQuicConnection, QuicZeroRttAccepted), Self> {
        let Self {
            inner,
            local_attachment,
        } = self;
        match inner.into_0rtt() {
            Ok((conn, accepted)) => Ok((
                LocalQuicConnection {
                    inner: conn,
                    local_attachment,
                },
                accepted,
            )),
            Err(inner) => Err(Self {
                inner,
                local_attachment,
            }),
        }
    }
}

impl Future for LocalQuicConnecting {
    type Output = Result<LocalQuicConnection, ConnectionError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.inner)
            .poll(cx)
            .map_ok(|conn| LocalQuicConnection {
                inner: conn,
                local_attachment: Rc::clone(&self.local_attachment),
            })
    }
}

/// Cloneable `Send + Sync` handle to an established QUIC connection backed by
/// `quinn-proto`.
#[derive(Clone, Debug)]
pub struct QuicConnection {
    handles: Arc<ConnectionHandles>,
}

impl QuicConnection {
    #[inline]
    pub(super) fn shared(&self) -> &ConnectionShared {
        &self.handles.shared
    }

    /// Return the connection driver's lifecycle tracker.
    pub fn driver(&self) -> &Driver {
        &self.shared().driver
    }

    /// Attach a protocol-level driver future (such as HTTP/3 control/QPACK
    /// supervision) directly onto this connection's single background driver
    /// task so no second per-connection task is spawned.
    ///
    /// If the QUIC driver has already finished, `task` is dropped immediately
    /// outside the connection lock so its destructor finalizes synchronously.
    pub fn attach_driver_task(&self, task: BoxUnitFuture) {
        let (dropped_task, wake) = {
            let mut state = self.shared().state.lock();
            if state.driver_finished {
                (Some(task), false)
            } else {
                let prev = state.pending_attachment.replace(task);
                state.needs_drive = true;
                (prev, true)
            }
        };
        drop(dropped_task);
        if wake {
            self.shared().driver_waker.wake();
        }
    }

    /// Return `true` while the QUIC driver is actively flushing an in-progress
    /// transmit burst, completion-I/O send, or newly queued local stream signal
    /// so graceful shutdown and pool retirement defer closing until queued
    /// frames hit the wire.
    pub fn tx_flush_in_progress(&self) -> bool {
        let shared = self.shared();
        if shared.tx_flush_in_progress.load(Ordering::Acquire) {
            return true;
        }
        let state = shared.state.lock();
        state.needs_drive && state.close_reason.is_none() && state.pending_close.is_none()
    }

    /// Close the QUIC connection with application `error_code` and `reason`.
    pub fn close(&self, error_code: VarInt, reason: &[u8]) {
        self.shared()
            .close_local(error_code, Bytes::copy_from_slice(reason));
    }

    /// Return the terminal [`ConnectionError`] if this connection has already closed.
    pub fn close_reason(&self) -> Option<ConnectionError> {
        self.shared().state.lock().close_reason.clone()
    }

    /// Return `true` once the 1-RTT QUIC TLS handshake has completed.
    #[cfg_attr(not(all(feature = "http3", feature = "rustls")), allow(dead_code))]
    pub(crate) fn is_connected(&self) -> bool {
        self.shared().state.lock().connected
    }

    /// Return a future resolving to `Ok(true)` if 0-RTT was accepted, `Ok(false)`
    /// if 0-RTT was rejected (or never used), or `Err(ConnectionError)` if the
    /// connection closed before the handshake completed.
    #[cfg_attr(not(all(feature = "http3", feature = "rustls")), allow(dead_code))]
    pub(crate) fn zero_rtt_accepted(&self) -> QuicZeroRttAccepted {
        QuicZeroRttAccepted {
            handles: Arc::clone(&self.handles),
            waiter_id: None,
        }
    }

    /// Wait until this QUIC connection closes and return the [`ConnectionError`].
    pub fn closed(&self) -> QuicClosed {
        QuicClosed {
            handles: Arc::clone(&self.handles),
            waiter_id: None,
        }
    }

    /// Open a client-initiated bidirectional QUIC stream, waiting for peer
    /// `MAX_STREAMS` credit when exhausted.
    pub fn open_bi(&self) -> QuicOpenBi {
        QuicOpenBi {
            handles: Arc::clone(&self.handles),
            waiter_id: None,
        }
    }

    /// Open a client-initiated unidirectional QUIC stream, waiting for peer
    /// `MAX_STREAMS` credit when exhausted.
    pub fn open_uni(&self) -> QuicOpenUni {
        QuicOpenUni {
            handles: Arc::clone(&self.handles),
            waiter_id: None,
        }
    }

    /// Create a reusable acceptor for peer-initiated bidirectional QUIC streams.
    pub fn accept_bi(&self) -> QuicAcceptBi {
        QuicAcceptBi {
            handles: Arc::clone(&self.handles),
            waiter_id: None,
        }
    }

    /// Create a reusable acceptor for peer-initiated unidirectional QUIC streams.
    pub fn accept_uni(&self) -> QuicAcceptUni {
        QuicAcceptUni {
            handles: Arc::clone(&self.handles),
            waiter_id: None,
        }
    }

    /// Return the negotiated TLS ALPN protocol bytes (for example `b"h3"`).
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) fn alpn_protocol(&self) -> Option<Vec<u8>> {
        let state = self.shared().state.lock();
        state
            .conn
            .crypto_session()
            .handshake_data()
            .and_then(|hs| {
                hs.downcast::<quinn_proto::crypto::rustls::HandshakeData>()
                    .ok()
            })
            .and_then(|hs| hs.protocol)
    }

    /// Return the peer's TLS certificate chain once the handshake completes.
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) fn peer_certificates(&self) -> Option<Vec<CertificateDer<'static>>> {
        let state = self.shared().state.lock();
        state
            .conn
            .crypto_session()
            .peer_identity()
            .and_then(|id| id.downcast::<Vec<CertificateDer<'static>>>().ok())
            .map(|chain| *chain)
    }

    /// Send an unreliable QUIC datagram (RFC 9221), waking the connection driver.
    #[cfg(test)]
    pub(crate) fn send_datagram(&self, data: Bytes) -> Result<(), quinn_proto::SendDatagramError> {
        let res = {
            let mut state = self.shared().state.lock();
            state.conn.datagrams().send(data, true)
        };
        if res.is_ok() {
            self.shared().wake_driver();
        }
        res
    }

    /// Return current QUIC connection statistics.
    #[cfg(any(
        all(feature = "http3", feature = "rustls"),
        all(test, any(feature = "tokio", feature = "smol", feature = "compio"))
    ))]
    pub(crate) fn stats(&self) -> ConnectionStats {
        self.shared().state.lock().conn.stats()
    }

    /// Override the connection's maximum unacknowledged send window (test helper).
    #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
    pub(crate) fn set_send_window(&self, send_window: u64) {
        self.shared().state.lock().conn.set_send_window(send_window);
        self.shared().wake_driver();
    }
}

/// Cloneable `!Send` handle to an established thread-local QUIC connection
/// backed by `quinn-proto`.
///
/// Mirrors [`QuicConnection`] 1:1 while allowing `!Send` protocol driver tasks
/// to be attached onto the connection's single thread-local background task.
#[derive(Clone)]
#[allow(dead_code)] // Consumed by thread-local HTTP/3 transport and local QUIC unit tests.
pub(crate) struct LocalQuicConnection {
    inner: QuicConnection,
    local_attachment: LocalAttachSlot,
}

impl fmt::Debug for LocalQuicConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalQuicConnection")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

#[allow(dead_code)] // Consumed by thread-local HTTP/3 transport and local QUIC unit tests.
impl LocalQuicConnection {
    /// Borrow the mode-independent [`QuicConnection`] handle backing stream
    /// operations and protocol state.
    pub(crate) fn as_quic(&self) -> &QuicConnection {
        &self.inner
    }

    /// Return the connection driver's lifecycle tracker.
    pub(crate) fn driver(&self) -> &Driver {
        self.inner.driver()
    }

    /// Attach a `!Send` protocol-level driver future directly onto this
    /// connection's single thread-local background driver task.
    ///
    /// If the QUIC driver has already finished, `task` is dropped immediately
    /// outside the connection lock so its destructor finalizes synchronously.
    pub(crate) fn attach_driver_task(&self, task: LocalBoxUnitFuture) {
        let (dropped_task, wake) = {
            let mut state = self.inner.shared().state.lock();
            if state.driver_finished {
                (Some(task), false)
            } else {
                let prev = self.local_attachment.borrow_mut().replace(task);
                state.needs_drive = true;
                (prev, true)
            }
        };
        drop(dropped_task);
        if wake {
            self.inner.shared().driver_waker.wake();
        }
    }

    /// Return `true` while the QUIC driver is actively flushing queued frames.
    pub(crate) fn tx_flush_in_progress(&self) -> bool {
        self.inner.tx_flush_in_progress()
    }

    /// Close the QUIC connection with application `error_code` and `reason`.
    pub(crate) fn close(&self, error_code: VarInt, reason: &[u8]) {
        self.inner.close(error_code, reason);
    }

    /// Return the terminal [`ConnectionError`] if this connection has already closed.
    pub(crate) fn close_reason(&self) -> Option<ConnectionError> {
        self.inner.close_reason()
    }

    /// Return `true` once the 1-RTT QUIC TLS handshake has completed.
    pub(crate) fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }

    /// Return a future resolving when the 0-RTT handshake completes.
    pub(crate) fn zero_rtt_accepted(&self) -> QuicZeroRttAccepted {
        self.inner.zero_rtt_accepted()
    }

    /// Wait until this QUIC connection closes and return the [`ConnectionError`].
    pub(crate) fn closed(&self) -> QuicClosed {
        self.inner.closed()
    }

    /// Open a client-initiated bidirectional QUIC stream.
    pub(crate) fn open_bi(&self) -> QuicOpenBi {
        self.inner.open_bi()
    }

    /// Open a client-initiated unidirectional QUIC stream.
    pub(crate) fn open_uni(&self) -> QuicOpenUni {
        self.inner.open_uni()
    }

    /// Create a reusable acceptor for peer-initiated bidirectional QUIC streams.
    pub(crate) fn accept_bi(&self) -> QuicAcceptBi {
        self.inner.accept_bi()
    }

    /// Create a reusable acceptor for peer-initiated unidirectional QUIC streams.
    pub(crate) fn accept_uni(&self) -> QuicAcceptUni {
        self.inner.accept_uni()
    }

    /// Return the negotiated TLS ALPN protocol bytes.
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) fn alpn_protocol(&self) -> Option<Vec<u8>> {
        self.inner.alpn_protocol()
    }

    /// Return the peer's TLS certificate chain once the handshake completes.
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) fn peer_certificates(&self) -> Option<Vec<CertificateDer<'static>>> {
        self.inner.peer_certificates()
    }

    /// Return current QUIC connection statistics.
    #[cfg(any(
        all(feature = "http3", feature = "rustls"),
        all(test, any(feature = "tokio", feature = "compio"))
    ))]
    pub(crate) fn stats(&self) -> ConnectionStats {
        self.inner.stats()
    }

    /// Override the connection's maximum unacknowledged send window (test helper).
    #[cfg(all(test, any(feature = "tokio", feature = "compio")))]
    pub(crate) fn set_send_window(&self, send_window: u64) {
        self.inner.set_send_window(send_window);
    }
}

/// Future resolving when the QUIC TLS handshake completes on a 0-RTT
/// connection, yielding `Ok(true)` if the peer accepted 0-RTT early data,
/// `Ok(false)` if 0-RTT was rejected (the connection continues at 1-RTT), or
/// `Err(ConnectionError)` if the connection closed before handshake completion.
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub(crate) struct QuicZeroRttAccepted {
    handles: Arc<ConnectionHandles>,
    waiter_id: Option<u64>,
}

impl Future for QuicZeroRttAccepted {
    type Output = Result<bool, ConnectionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let (outcome, old_waker) = {
            let mut state = this.handles.state.lock();
            match state.zero_rtt_state {
                ZeroRttState::Accepted => {
                    let removed = this
                        .waiter_id
                        .take()
                        .and_then(|id| state.zero_rtt_waiters.remove(&id));
                    (Poll::Ready(Ok(true)), removed)
                }
                ZeroRttState::Rejected => {
                    let removed = this
                        .waiter_id
                        .take()
                        .and_then(|id| state.zero_rtt_waiters.remove(&id));
                    (Poll::Ready(Ok(false)), removed)
                }
                ZeroRttState::None if state.connected => {
                    let removed = this
                        .waiter_id
                        .take()
                        .and_then(|id| state.zero_rtt_waiters.remove(&id));
                    (Poll::Ready(Ok(false)), removed)
                }
                ZeroRttState::Pending | ZeroRttState::None => {
                    if let Some(err) = state.close_reason.clone() {
                        let removed = this
                            .waiter_id
                            .take()
                            .and_then(|id| state.zero_rtt_waiters.remove(&id));
                        (Poll::Ready(Err(err)), removed)
                    } else {
                        let id = *this
                            .waiter_id
                            .get_or_insert_with(|| state.alloc_waiter_id());
                        let old = state.zero_rtt_waiters.insert(id, cx.waker().clone());
                        (Poll::Pending, old)
                    }
                }
            }
        };
        drop(old_waker);
        outcome
    }
}

impl Drop for QuicZeroRttAccepted {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            let removed = self.handles.state.lock().zero_rtt_waiters.remove(&id);
            drop(removed);
        }
    }
}

/// Future returned by [`QuicConnection::closed`] / [`LocalQuicConnection::closed`].
/// Cleans up its waiter slot on drop.
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct QuicClosed {
    handles: Arc<ConnectionHandles>,
    waiter_id: Option<u64>,
}

impl Future for QuicClosed {
    type Output = ConnectionError;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let (outcome, old_waker) = {
            let mut state = this.handles.state.lock();
            if let Some(err) = state.close_reason.clone() {
                let removed = this
                    .waiter_id
                    .take()
                    .and_then(|id| state.closed_waiters.remove(&id));
                (Poll::Ready(err), removed)
            } else {
                let id = *this
                    .waiter_id
                    .get_or_insert_with(|| state.alloc_waiter_id());
                let old = state.closed_waiters.insert(id, cx.waker().clone());
                (Poll::Pending, old)
            }
        };
        drop(old_waker);
        outcome
    }
}

impl Drop for QuicClosed {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            let removed = self.handles.state.lock().closed_waiters.remove(&id);
            drop(removed);
        }
    }
}

/// Future returned by [`QuicConnection::open_bi`] / [`LocalQuicConnection::open_bi`].
/// Cleans up its waiter slot on drop.
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct QuicOpenBi {
    handles: Arc<ConnectionHandles>,
    waiter_id: Option<u64>,
}

impl Future for QuicOpenBi {
    type Output = Result<(QuicSendStream, QuicRecvStream), ConnectionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        this.handles
            .poll_open_id(Dir::Bi, &mut this.waiter_id, cx)
            .map_ok(|(id, is_0rtt)| {
                (
                    QuicSendStream::new(id, is_0rtt, Arc::clone(&this.handles)),
                    QuicRecvStream::new(id, is_0rtt, Arc::clone(&this.handles)),
                )
            })
    }
}

impl Drop for QuicOpenBi {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            self.handles.cancel_open_waiter(Dir::Bi, id);
        }
    }
}

/// Future returned by [`QuicConnection::open_uni`] / [`LocalQuicConnection::open_uni`].
/// Cleans up its waiter slot on drop.
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct QuicOpenUni {
    handles: Arc<ConnectionHandles>,
    waiter_id: Option<u64>,
}

impl Future for QuicOpenUni {
    type Output = Result<QuicSendStream, ConnectionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        this.handles
            .poll_open_id(Dir::Uni, &mut this.waiter_id, cx)
            .map_ok(|(id, is_0rtt)| QuicSendStream::new(id, is_0rtt, Arc::clone(&this.handles)))
    }
}

impl Drop for QuicOpenUni {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            self.handles.cancel_open_waiter(Dir::Uni, id);
        }
    }
}

/// Reusable multi-waiter acceptor for peer-initiated bidirectional QUIC streams.
/// Cleans up its waiter slot on drop.
#[must_use = "stream acceptors do nothing unless polled"]
pub struct QuicAcceptBi {
    handles: Arc<ConnectionHandles>,
    waiter_id: Option<u64>,
}

impl QuicAcceptBi {
    /// Poll for the next peer-initiated bidirectional stream.
    pub fn poll_accept(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(QuicSendStream, QuicRecvStream), ConnectionError>> {
        self.handles
            .poll_accept_id(Dir::Bi, &mut self.waiter_id, cx)
            .map_ok(|id| {
                (
                    QuicSendStream::new(id, false, Arc::clone(&self.handles)),
                    QuicRecvStream::new(id, false, Arc::clone(&self.handles)),
                )
            })
    }
}

impl Drop for QuicAcceptBi {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            self.handles.cancel_accept_waiter(Dir::Bi, id);
        }
    }
}

/// Reusable multi-waiter acceptor for peer-initiated unidirectional QUIC streams.
/// Cleans up its waiter slot on drop.
#[must_use = "stream acceptors do nothing unless polled"]
pub struct QuicAcceptUni {
    handles: Arc<ConnectionHandles>,
    waiter_id: Option<u64>,
}

impl QuicAcceptUni {
    /// Poll for the next peer-initiated unidirectional receive stream.
    pub fn poll_accept(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<QuicRecvStream, ConnectionError>> {
        self.handles
            .poll_accept_id(Dir::Uni, &mut self.waiter_id, cx)
            .map_ok(|id| QuicRecvStream::new(id, false, Arc::clone(&self.handles)))
    }
}

impl Drop for QuicAcceptUni {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            self.handles.cancel_accept_waiter(Dir::Uni, id);
        }
    }
}

// ── Shared driver exit & timer helpers ──

enum ConnectionExit {
    Finished(Option<ConnectionError>),
    EndpointLost,
    Io(io::Error),
    Stopped,
}

#[derive(Clone, Copy)]
enum PollTxOutcome {
    Idle,
    Sent { more_possible: bool },
    Blocked,
}

fn send_drained_once(shared: &ConnectionShared, drained_sent: &mut bool) {
    if *drained_sent {
        return;
    }
    *drained_sent = true;
    if let Some(endpoint) = shared.endpoint.upgrade() {
        endpoint.notify_connection_dropped_without_drain(shared.handle);
    }
}

struct StepEffects {
    endpoint_lost: bool,
    drained: bool,
    close_reason: Option<ConnectionError>,
    received_while_closed: bool,
    inbox_processed: bool,
    stuck_timeout_quinn_now: Option<Instant>,
}

fn apply_protocol_step_side_effects(
    shared: &ConnectionShared,
    step: ProtocolStep,
    drained_sent: &mut bool,
) -> StepEffects {
    let mut endpoint_lost = step.endpoint_lost;
    if !step.ep_events.is_empty() {
        if step.ep_events_has_drained {
            *drained_sent = true;
        }
        if let Some(endpoint) = shared.endpoint.upgrade() {
            endpoint.push_endpoint_events(shared.handle, step.ep_events);
        } else {
            endpoint_lost = true;
        }
    }
    for waker in step.wakers {
        waker.wake();
    }
    StepEffects {
        endpoint_lost,
        drained: step.drained,
        close_reason: step.close_reason,
        received_while_closed: step.received_while_closed,
        inbox_processed: step.inbox_processed,
        stuck_timeout_quinn_now: step.stuck_timeout_quinn_now,
    }
}

fn finish_attached_task<T: Future<Output = ()> + Unpin>(
    shared: &ConnectionShared,
    attached_task: &mut Option<T>,
    take_late: impl FnOnce(&mut ConnState) -> Option<T>,
    cx: Option<&mut Context<'_>>,
) {
    let late = {
        let mut state = shared.state.lock();
        state.driver_finished = true;
        take_late(&mut state)
    };
    if let Some(task) = late {
        let prev = attached_task.replace(task);
        drop(prev);
    }
    if let Some(cx) = cx
        && let Some(task) = attached_task.as_mut()
        && Pin::new(task).poll(cx).is_ready()
    {
        *attached_task = None;
    }
    // Drop any still-pending attached task BEFORE releasing socket/driver
    // resources so its destructor drains buffered streams and drops its
    // `TaskGroup` guard synchronously.
    drop(attached_task.take());
}

fn record_connection_exit<T: Future<Output = ()> + Unpin>(
    shared: &ConnectionShared,
    exit: ConnectionExit,
    drained_sent: &mut bool,
    attached_task: &mut Option<T>,
    take_late_attachment: impl FnOnce(&mut ConnState) -> Option<T>,
    cx: Option<&mut Context<'_>>,
) {
    shared.tx_flush_in_progress.store(false, Ordering::Release);

    match exit {
        ConnectionExit::Finished(close_reason) => {
            send_drained_once(shared, drained_sent);
            let _ = shared.close_state_and_wake_waiters(|final_reason| {
                shared
                    .driver
                    .set_finished_without_notify(close_reason.or_else(|| final_reason.cloned()));
            });
            finish_attached_task(shared, attached_task, take_late_attachment, cx);
        }
        ConnectionExit::EndpointLost => {
            let _ = shared.close_state_and_wake_waiters(|final_reason| {
                shared
                    .driver
                    .set_finished_without_notify(final_reason.cloned());
            });
            finish_attached_task(shared, attached_task, take_late_attachment, cx);
        }
        ConnectionExit::Io(error) => {
            let _ = shared.close_state_and_wake_waiters(|_| {
                shared.driver.set_io_without_notify(error);
            });
            finish_attached_task(shared, attached_task, take_late_attachment, cx);
            send_drained_once(shared, drained_sent);
        }
        ConnectionExit::Stopped => {
            let _ = shared.close_state_and_wake_waiters(|_| {
                shared.driver.set_stopped_without_notify();
            });
            finish_attached_task(shared, attached_task, take_late_attachment, None);
            send_drained_once(shared, drained_sent);
        }
    }
    // Wake termination observers BEFORE dropping socket handles so
    // `terminated()` never stalls behind a slow destructor.
    shared.driver.notify_changed();
}

/// Backoff bounds when `quinn-proto` keeps returning an already-expired
/// deadline (`deadline <= handled_quinn_now`) with zero transmit/inbox progress
/// (e.g. `Timer::LossDetection` masked by `Timer::Pacing` or blocked TX).
///
/// Starting at `quinn-proto`'s 1ms `TIMER_GRANULARITY` on idle pacing ensures
/// real OS clocks genuinely park instead of hot-spinning while keeping
/// `loss_probes` bounded; starting at 100ms (capped at 1s) while TX is blocked
/// avoids spinning while still letting RFC 9000 §10.1 `Timer::Idle` fire
/// promptly even under sustained socket backpressure.
const STUCK_IDLE_BACKOFF_MIN: Duration = Duration::from_millis(1);
const STUCK_IDLE_BACKOFF_MAX: Duration = Duration::from_millis(100);
const STUCK_TX_BLOCKED_BACKOFF_MIN: Duration = Duration::from_millis(100);
const STUCK_TX_BLOCKED_BACKOFF_MAX: Duration = Duration::from_secs(1);
const MAX_STUCK_BACKOFF_SHIFT: u8 = 10;

struct ConnectionTimer<T> {
    sleep: Option<T>,
    deadline: Option<MonoTime>,
    stuck_shift: u8,
}

impl<T: Future<Output = ()> + Unpin> ConnectionTimer<T> {
    fn new() -> Self {
        Self {
            sleep: None,
            deadline: None,
            stuck_shift: 0,
        }
    }

    fn clear(&mut self) {
        self.deadline = None;
        self.sleep = None;
    }

    fn reset_stuck_backoff(&mut self) {
        self.stuck_shift = 0;
    }

    fn poll_existing(&mut self, cx: &mut Context<'_>) -> bool {
        if let Some(active) = self.sleep.as_mut()
            && Pin::new(active).poll(cx).is_ready()
        {
            self.clear();
            return true;
        }
        false
    }

    fn take_if_due(&mut self, now: MonoTime) -> bool {
        if self.deadline.is_some_and(|d| d <= now) {
            self.clear();
            return true;
        }
        false
    }

    fn arm_at(
        &mut self,
        make_timer: impl FnOnce(MonoTime) -> T,
        cx: &mut Context<'_>,
        deadline: MonoTime,
    ) -> bool {
        if self.deadline != Some(deadline) {
            self.deadline = Some(deadline);
            self.sleep = Some(make_timer(deadline));
        }
        self.poll_existing(cx)
    }

    /// Arm a backed-off wake timer for a stuck `deadline <= handled_quinn_now`
    /// without pushing an already-armed future deadline further out on
    /// unrelated wakeups.
    fn arm_stuck_backoff(
        &mut self,
        make_timer: impl FnOnce(MonoTime) -> T,
        cx: &mut Context<'_>,
        now: MonoTime,
        min_backoff: Duration,
        max_backoff: Duration,
    ) -> bool {
        if let Some(existing) = self.deadline
            && existing > now
            && existing <= now.saturating_add(max_backoff)
        {
            return self.poll_existing(cx);
        }
        let shift = u32::from(self.stuck_shift.min(MAX_STUCK_BACKOFF_SHIFT));
        let factor = 1u32 << shift;
        let backoff = min_backoff.saturating_mul(factor).min(max_backoff);
        self.stuck_shift = self
            .stuck_shift
            .saturating_add(1)
            .min(MAX_STUCK_BACKOFF_SHIFT);
        match now.checked_add(backoff) {
            Some(target) => self.arm_at(make_timer, cx, target),
            None => {
                self.clear();
                false
            }
        }
    }
}

enum QuicTimeout {
    None,
    Due {
        /// Underlying `quinn-proto` deadline when `deadline_quinn <= quinn_now`,
        /// or `None` when a latched `overflowed_close` is ready to drain.
        deadline_quinn: Option<Instant>,
        saturated: bool,
    },
    At(MonoTime),
}

#[derive(Clone, Copy)]
enum TimerContext {
    /// Outbound TX sent packets or hit the per-poll transmit budget.
    TxProgressed,
    /// Outbound TX is currently blocked (`Poll::Pending` / in-flight send).
    TxBlocked { stuck_at: Option<Instant> },
    /// No outbound TX was blocked or sent this round.
    Idle { stuck_at: Option<Instant> },
}

enum TimerAction {
    /// Re-enter the protocol loop immediately with `timeout_due = true`.
    FireNow,
    /// Yield once so an in-flight `CONNECTION_CLOSE` send can flush before
    /// draining at `MonoTime::MAX`.
    YieldOnce,
    /// Park cleanly (`Poll::Pending`); timer or socket waker is registered.
    Park,
}

fn arm_or_check_timer<T: Future<Output = ()> + Unpin>(
    shared: &ConnectionShared,
    timer: &mut ConnectionTimer<T>,
    make_timer: impl FnOnce(MonoTime) -> T,
    cx: &mut Context<'_>,
    now: MonoTime,
    context: TimerContext,
) -> TimerAction {
    match shared.poll_timeout(now) {
        QuicTimeout::Due {
            deadline_quinn: None,
            ..
        } => {
            timer.clear();
            timer.reset_stuck_backoff();
            if matches!(context, TimerContext::TxBlocked { .. }) {
                TimerAction::YieldOnce
            } else {
                TimerAction::FireNow
            }
        }
        QuicTimeout::Due {
            deadline_quinn: Some(deadline_q),
            saturated,
        } => {
            let stuck_bounds = match context {
                TimerContext::TxBlocked {
                    stuck_at: Some(handled),
                } if deadline_q <= handled => {
                    Some((STUCK_TX_BLOCKED_BACKOFF_MIN, STUCK_TX_BLOCKED_BACKOFF_MAX))
                }
                TimerContext::Idle {
                    stuck_at: Some(handled),
                } if deadline_q <= handled => {
                    Some((STUCK_IDLE_BACKOFF_MIN, STUCK_IDLE_BACKOFF_MAX))
                }
                _ => None,
            };
            if let Some((min_backoff, max_backoff)) = stuck_bounds {
                if saturated {
                    timer.clear();
                    timer.reset_stuck_backoff();
                    return TimerAction::Park;
                }
                return if timer.arm_stuck_backoff(make_timer, cx, now, min_backoff, max_backoff) {
                    TimerAction::FireNow
                } else {
                    TimerAction::Park
                };
            }
            timer.clear();
            timer.reset_stuck_backoff();
            TimerAction::FireNow
        }
        QuicTimeout::At(deadline) => {
            timer.reset_stuck_backoff();
            if timer.arm_at(make_timer, cx, deadline) {
                TimerAction::FireNow
            } else {
                TimerAction::Park
            }
        }
        QuicTimeout::None => {
            timer.clear();
            timer.reset_stuck_backoff();
            TimerAction::Park
        }
    }
}

// ── Poll (readiness) connection shell (shared by `SendMode` and `LocalUdpSocket::Poll`) ──

/// Pure I/O readiness transmit sink: knows only [`H3UdpSocket`], [`H3UdpSender`],
/// and [`QuicDatagram`] (zero `ConnectionShared` or `quinn_proto` coupling).
struct PollTxSink {
    socket: Option<Arc<dyn H3UdpSocket>>,
    sender: Option<Pin<Box<dyn H3UdpSender>>>,
}

impl PollTxSink {
    fn new(socket: Arc<dyn H3UdpSocket>) -> Self {
        let sender = Arc::clone(&socket).create_sender();
        Self {
            socket: Some(socket),
            sender: Some(sender),
        }
    }

    #[inline]
    fn max_transmit_segments(&self) -> Option<usize> {
        self.socket
            .as_ref()
            .map(|sock| sock.max_transmit_segments())
    }

    fn poll_send(&mut self, cx: &mut Context<'_>, dgram: &QuicDatagram) -> Poll<io::Result<()>> {
        let Some(sender) = self.sender.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        let tx = dgram.as_udp_transmit();
        sender.as_mut().poll_send(cx, &tx)
    }

    fn release(&mut self) {
        drop(self.sender.take());
        drop(self.socket.take());
    }
}

trait PollDriverEnv: Unpin {
    type Task: Future<Output = ()> + Unpin;
    type Timer: Future<Output = ()> + Unpin;

    fn now(&self) -> MonoTime;
    fn sleep_until(&self, deadline: MonoTime) -> Self::Timer;
    fn take_pending_attachment(&mut self, state: &mut ConnState) -> Option<Self::Task>;
    fn has_pending_attachment(&self, state: &ConnState) -> bool;
}

struct SendPollEnv(Arc<dyn QuicRuntime>);

impl PollDriverEnv for SendPollEnv {
    type Task = BoxUnitFuture;
    type Timer = BoxUnitFuture;

    fn now(&self) -> MonoTime {
        self.0.now()
    }

    fn sleep_until(&self, deadline: MonoTime) -> Self::Timer {
        self.0.sleep_until(deadline)
    }

    fn take_pending_attachment(&mut self, state: &mut ConnState) -> Option<Self::Task> {
        state.pending_attachment.take()
    }

    fn has_pending_attachment(&self, state: &ConnState) -> bool {
        state.pending_attachment.is_some()
    }
}

struct LocalPollEnv {
    runtime: Rc<dyn LocalQuicRuntime>,
    local_attachment: LocalAttachSlot,
}

impl PollDriverEnv for LocalPollEnv {
    type Task = LocalBoxUnitFuture;
    type Timer = LocalBoxUnitFuture;

    fn now(&self) -> MonoTime {
        self.runtime.now()
    }

    fn sleep_until(&self, deadline: MonoTime) -> Self::Timer {
        self.runtime.sleep_until(deadline)
    }

    fn take_pending_attachment(&mut self, _state: &mut ConnState) -> Option<Self::Task> {
        self.local_attachment.borrow_mut().take()
    }

    fn has_pending_attachment(&self, _state: &ConnState) -> bool {
        self.local_attachment.borrow().is_some()
    }
}

struct PollConnectionDriver<E: PollDriverEnv> {
    shared: Arc<ConnectionShared>,
    env: E,
    tx_sink: PollTxSink,
    pending_tx: Option<QuicDatagram>,
    recycle_buf: Vec<u8>,
    attached_task: Option<E::Task>,
    timer: ConnectionTimer<E::Timer>,
    drained_sent: bool,
    finished: bool,
}

impl<E: PollDriverEnv> PollConnectionDriver<E> {
    fn new(shared: Arc<ConnectionShared>, env: E, socket: Arc<dyn H3UdpSocket>) -> Self {
        Self {
            shared,
            env,
            tx_sink: PollTxSink::new(socket),
            pending_tx: None,
            recycle_buf: Vec::new(),
            attached_task: None,
            timer: ConnectionTimer::new(),
            drained_sent: false,
            finished: false,
        }
    }

    fn poll_attached_task(&mut self, cx: &mut Context<'_>) {
        if let Some(task) = self.attached_task.as_mut()
            && Pin::new(task).poll(cx).is_ready()
        {
            self.attached_task = None;
        }
    }

    fn drive_transmits(
        &mut self,
        cx: &mut Context<'_>,
        now: MonoTime,
    ) -> Result<PollTxOutcome, io::Error> {
        let Some(max_segments) = self.tx_sink.max_transmit_segments() else {
            return Ok(PollTxOutcome::Idle);
        };

        let mut sent_datagrams = 0usize;
        let mut eintr_retries = 0usize;

        while sent_datagrams < MAX_TRANSMIT_DATAGRAMS {
            let dgram = match self.pending_tx.take() {
                Some(tx) => tx,
                None => {
                    let Some(tx) =
                        self.shared
                            .poll_next_datagram(now, max_segments, &mut self.recycle_buf)
                    else {
                        return Ok(if sent_datagrams > 0 {
                            PollTxOutcome::Sent {
                                more_possible: false,
                            }
                        } else {
                            PollTxOutcome::Idle
                        });
                    };
                    tx
                }
            };

            match self.tx_sink.poll_send(cx, &dgram) {
                Poll::Ready(Ok(())) => {
                    eintr_retries = 0;
                    sent_datagrams = sent_datagrams.saturating_add(dgram.datagram_count());
                    self.recycle_buf = dgram.payload;
                }
                Poll::Pending => {
                    self.pending_tx = Some(dgram);
                    return Ok(PollTxOutcome::Blocked);
                }
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => {
                    self.pending_tx = Some(dgram);
                    eintr_retries += 1;
                    if eintr_retries >= MAX_DRIVE_EINTR_RETRIES {
                        cx.waker().wake_by_ref();
                        return Ok(PollTxOutcome::Blocked);
                    }
                    continue;
                }
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::WouldBlock => {
                    // Defensive fallback for custom `H3UdpSender` implementations
                    // that surface `WouldBlock` instead of `Poll::Pending`.
                    self.pending_tx = Some(dgram);
                    cx.waker().wake_by_ref();
                    return Ok(PollTxOutcome::Blocked);
                }
                Poll::Ready(Err(err)) => {
                    self.recycle_buf = dgram.payload;
                    if should_record_io(DriverRole::Connection, SocketOperation::Send, err.kind()) {
                        return Err(err);
                    }
                }
            }
        }

        Ok(PollTxOutcome::Sent {
            more_possible: true,
        })
    }

    fn teardown(&mut self, exit: ConnectionExit, cx: Option<&mut Context<'_>>) {
        self.finished = true;
        let env = &mut self.env;
        record_connection_exit(
            &self.shared,
            exit,
            &mut self.drained_sent,
            &mut self.attached_task,
            |state| env.take_pending_attachment(state),
            cx,
        );
        self.timer.clear();
        self.pending_tx = None;
        self.tx_sink.release();
        self.shared.driver.mark_disposed();
    }
}

impl<E: PollDriverEnv> Future for PollConnectionDriver<E> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        if this.finished {
            return Poll::Ready(());
        }

        this.shared.driver_waker.register(cx.waker());
        let mut timeout_due = this.timer.poll_existing(cx);

        for round in 0..MAX_DRIVE_ROUNDS_PER_POLL {
            let now = this.env.now();
            if this.timer.take_if_due(now) {
                timeout_due = true;
            }

            let new_attachment = {
                let mut state = this.shared.state.lock();
                this.env.take_pending_attachment(&mut state)
            };
            if let Some(task) = new_attachment {
                let prev = this.attached_task.replace(task);
                drop(prev);
            }

            let step = this.shared.step_protocol(now, timeout_due);
            timeout_due = false;
            let StepEffects {
                endpoint_lost,
                drained,
                close_reason,
                received_while_closed,
                inbox_processed,
                stuck_timeout_quinn_now,
            } = apply_protocol_step_side_effects(&this.shared, step, &mut this.drained_sent);
            if inbox_processed {
                this.timer.reset_stuck_backoff();
            }

            if endpoint_lost {
                this.teardown(ConnectionExit::EndpointLost, Some(cx));
                return Poll::Ready(());
            }
            if drained {
                this.teardown(ConnectionExit::Finished(close_reason), Some(cx));
                return Poll::Ready(());
            }

            //= references/rfc/rfc9000.txt#section-10.2.2
            //# While otherwise identical to the closing state, an
            //# endpoint in the draining state MUST NOT send any packets.
            if let Some(pending) = this.pending_tx.as_ref()
                && should_discard_pending_tx(
                    pending.generated_while_closed,
                    close_reason.is_some(),
                    received_while_closed,
                )
                && let Some(discarded) = this.pending_tx.take()
            {
                this.recycle_buf = discarded.payload;
            }

            let tx_outcome = match this.drive_transmits(cx, now) {
                Ok(step) => step,
                Err(err) => {
                    this.teardown(ConnectionExit::Io(err), Some(cx));
                    return Poll::Ready(());
                }
            };

            let flushing = matches!(
                tx_outcome,
                PollTxOutcome::Sent {
                    more_possible: true
                }
            );
            this.shared
                .tx_flush_in_progress
                .store(flushing, Ordering::Release);
            this.poll_attached_task(cx);
            if flushing {
                this.shared
                    .tx_flush_in_progress
                    .store(false, Ordering::Release);
            }

            let mut should_loop = false;
            match tx_outcome {
                PollTxOutcome::Sent {
                    more_possible: true,
                } => {
                    let _ = arm_or_check_timer(
                        &this.shared,
                        &mut this.timer,
                        |d| this.env.sleep_until(d),
                        cx,
                        this.env.now(),
                        TimerContext::TxProgressed,
                    );
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                PollTxOutcome::Blocked => {
                    match arm_or_check_timer(
                        &this.shared,
                        &mut this.timer,
                        |d| this.env.sleep_until(d),
                        cx,
                        this.env.now(),
                        TimerContext::TxBlocked {
                            stuck_at: stuck_timeout_quinn_now,
                        },
                    ) {
                        TimerAction::FireNow => {
                            timeout_due = true;
                            should_loop = true;
                        }
                        TimerAction::YieldOnce => {
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        TimerAction::Park => return Poll::Pending,
                    }
                }
                PollTxOutcome::Sent {
                    more_possible: false,
                } => {
                    should_loop = true;
                }
                PollTxOutcome::Idle => {}
            }

            if !matches!(tx_outcome, PollTxOutcome::Blocked) {
                let has_work = {
                    let state = this.shared.state.lock();
                    state.has_pending_work() || this.env.has_pending_attachment(&state)
                };
                if has_work {
                    should_loop = true;
                }
                let context = if matches!(tx_outcome, PollTxOutcome::Idle) {
                    TimerContext::Idle {
                        stuck_at: stuck_timeout_quinn_now,
                    }
                } else {
                    TimerContext::TxProgressed
                };
                match arm_or_check_timer(
                    &this.shared,
                    &mut this.timer,
                    |d| this.env.sleep_until(d),
                    cx,
                    this.env.now(),
                    context,
                ) {
                    TimerAction::FireNow => {
                        timeout_due = true;
                        should_loop = true;
                    }
                    TimerAction::YieldOnce => {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    TimerAction::Park => {}
                }
            }

            if !should_loop {
                return Poll::Pending;
            }
            if round + 1 == MAX_DRIVE_ROUNDS_PER_POLL {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }

        Poll::Pending
    }
}

impl<E: PollDriverEnv> Drop for PollConnectionDriver<E> {
    fn drop(&mut self) {
        if !self.finished {
            self.teardown(ConnectionExit::Stopped, None);
        }
    }
}

// ── Native Completion I/O shell for `CompioRuntime` (zero per-packet `Box::pin`) ──

#[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
enum CompioSendResult {
    Completed(io::Result<()>, Vec<u8>),
    Cancelled,
}

/// Stack-local coordination between the Sans-IO protocol loop and the
/// stack-pinned straight-line `tx_loop` inside [`run_compio_connection`].
#[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
struct CompioTxLink {
    next_tx: RefCell<Option<QuicDatagram>>,
    recycle_buf: RefCell<Vec<u8>>,
    in_flight: Cell<bool>,
    in_flight_closed: Cell<bool>,
    cancel_in_flight: Cell<bool>,
    yield_after_eintr: Cell<bool>,
    fatal_err: RefCell<Option<io::Error>>,
}

#[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
impl CompioTxLink {
    fn new() -> Self {
        Self {
            next_tx: RefCell::new(None),
            recycle_buf: RefCell::new(Vec::new()),
            in_flight: Cell::new(false),
            in_flight_closed: Cell::new(false),
            cancel_in_flight: Cell::new(false),
            yield_after_eintr: Cell::new(false),
            fatal_err: RefCell::new(None),
        }
    }
}

/// RAII teardown guard ensuring `run_compio_connection` drops in-flight sends
/// and its `CompioUdpSocket` clone BEFORE calling `driver.mark_disposed()` on
/// both normal exit and external cancellation.
#[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
struct CompioConnectionTeardown {
    shared: Arc<ConnectionShared>,
    local_attachment: LocalAttachSlot,
    attached_task: Option<LocalBoxUnitFuture>,
    timer: ConnectionTimer<LocalBoxUnitFuture>,
    drained_sent: bool,
    torn_down: bool,
    disposed: bool,
}

#[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
impl CompioConnectionTeardown {
    fn new(shared: Arc<ConnectionShared>, local_attachment: LocalAttachSlot) -> Self {
        Self {
            shared,
            local_attachment,
            attached_task: None,
            timer: ConnectionTimer::new(),
            drained_sent: false,
            torn_down: false,
            disposed: false,
        }
    }

    fn poll_attached_task(&mut self, cx: &mut Context<'_>) {
        if let Some(task) = self.attached_task.as_mut()
            && Pin::new(task).poll(cx).is_ready()
        {
            self.attached_task = None;
        }
    }

    fn teardown_before_socket_drop(&mut self, exit: ConnectionExit, cx: Option<&mut Context<'_>>) {
        if self.torn_down {
            return;
        }
        self.torn_down = true;
        let local_attachment = &self.local_attachment;
        record_connection_exit(
            &self.shared,
            exit,
            &mut self.drained_sent,
            &mut self.attached_task,
            |_state| local_attachment.borrow_mut().take(),
            cx,
        );
        self.timer.clear();
    }

    fn finish_disposed(mut self) {
        self.disposed = true;
        self.shared.driver.mark_disposed();
    }
}

#[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
impl Drop for CompioConnectionTeardown {
    fn drop(&mut self) {
        if !self.torn_down {
            self.teardown_before_socket_drop(ConnectionExit::Stopped, None);
        }
        if !self.disposed {
            self.disposed = true;
            self.shared.driver.mark_disposed();
        }
    }
}

/// Single-task completion-native QUIC connection shell over [`CompioUdpSocket`].
///
/// Runs the pure Sans-IO protocol core alongside a stack-pinned straight-line
/// `tx_loop` calling `&socket.send_datagram(dgram).await` directly — zero
/// per-packet `Box::pin`, zero per-packet `socket.clone()`, and exact in-flight
/// flush visibility without heuristic deferral counters.
#[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
async fn run_compio_connection(
    shared: Arc<ConnectionShared>,
    local_attachment: LocalAttachSlot,
    socket: CompioUdpSocket,
    runtime: Rc<dyn LocalQuicRuntime>,
) {
    // Declaration order guarantees reverse drop order on cancellation:
    // inner `tx_fut` drops first -> `socket` drops second -> `teardown` drops
    // last and calls `driver.mark_disposed()`.
    let mut teardown = CompioConnectionTeardown::new(shared, local_attachment);
    let socket = socket;

    let exit = {
        let socket_ref = &socket;
        let runtime_ref = &*runtime;
        let link = CompioTxLink::new();

        let mut tx_fut = std::pin::pin!(async {
            loop {
                let dgram = std::future::poll_fn(|_cx| match link.next_tx.borrow_mut().take() {
                    Some(d) => Poll::Ready(d),
                    None => Poll::Pending,
                })
                .await;

                link.in_flight.set(true);
                link.in_flight_closed.set(dgram.generated_while_closed);
                link.cancel_in_flight.set(false);

                let outcome = {
                    let mut send_fut = std::pin::pin!(socket_ref.send_datagram(dgram));
                    std::future::poll_fn(|cx| {
                        if link.cancel_in_flight.get() {
                            return Poll::Ready(CompioSendResult::Cancelled);
                        }
                        match send_fut.as_mut().poll(cx) {
                            Poll::Ready((res, buf)) => {
                                Poll::Ready(CompioSendResult::Completed(res, buf))
                            }
                            Poll::Pending => Poll::Pending,
                        }
                    })
                    .await
                };

                link.in_flight.set(false);
                match outcome {
                    CompioSendResult::Completed(Ok(()), buf) => {
                        *link.recycle_buf.borrow_mut() = buf;
                    }
                    CompioSendResult::Completed(Err(err), buf) => {
                        *link.recycle_buf.borrow_mut() = buf;
                        if err.kind() == io::ErrorKind::Interrupted {
                            link.yield_after_eintr.set(true);
                        } else if should_record_io(
                            DriverRole::Connection,
                            SocketOperation::Send,
                            err.kind(),
                        ) {
                            *link.fatal_err.borrow_mut() = Some(err);
                            return;
                        }
                    }
                    CompioSendResult::Cancelled => {}
                }
            }
        });

        let mut in_flight_count = 0usize;
        let mut staged_tx: Option<QuicDatagram> = None;
        let mut stage_buf: Vec<u8> = Vec::new();

        std::future::poll_fn(|cx| {
            teardown.shared.driver_waker.register(cx.waker());
            let mut timeout_due = teardown.timer.poll_existing(cx);

            for round in 0..MAX_DRIVE_ROUNDS_PER_POLL {
                let now = runtime_ref.now();
                if teardown.timer.take_if_due(now) {
                    timeout_due = true;
                }

                if let Some(task) = teardown.local_attachment.borrow_mut().take() {
                    let prev = teardown.attached_task.replace(task);
                    drop(prev);
                }

                let step = teardown.shared.step_protocol(now, timeout_due);
                timeout_due = false;
                let StepEffects {
                    endpoint_lost,
                    drained,
                    close_reason,
                    received_while_closed,
                    inbox_processed,
                    stuck_timeout_quinn_now,
                } = apply_protocol_step_side_effects(
                    &teardown.shared,
                    step,
                    &mut teardown.drained_sent,
                );
                if inbox_processed {
                    teardown.timer.reset_stuck_backoff();
                }

                if endpoint_lost {
                    return Poll::Ready(ConnectionExit::EndpointLost);
                }
                if drained {
                    return Poll::Ready(ConnectionExit::Finished(close_reason));
                }

                //= references/rfc/rfc9000.txt#section-10.2.2
                //# While otherwise identical to the closing state, an
                //# endpoint in the draining state MUST NOT send any packets.
                if link.in_flight.get()
                    && should_discard_pending_tx(
                        link.in_flight_closed.get(),
                        close_reason.is_some(),
                        received_while_closed,
                    )
                {
                    link.cancel_in_flight.set(true);
                    let _ = tx_fut.as_mut().poll(cx);
                    in_flight_count = 0;
                }
                if let Some(staged) = staged_tx.as_ref()
                    && should_discard_pending_tx(
                        staged.generated_while_closed,
                        close_reason.is_some(),
                        received_while_closed,
                    )
                    && let Some(discarded) = staged_tx.take()
                {
                    stage_buf = discarded.payload;
                }

                let mut sent_datagrams = 0usize;
                let mut yielded_eintr = false;

                // First harvest any previously in-flight completion.
                if link.in_flight.get() {
                    let _ = tx_fut.as_mut().poll(cx);
                    if let Some(err) = link.fatal_err.borrow_mut().take() {
                        return Poll::Ready(ConnectionExit::Io(err));
                    }
                    if link.yield_after_eintr.replace(false) {
                        in_flight_count = 0;
                        cx.waker().wake_by_ref();
                        yielded_eintr = true;
                    } else if !link.in_flight.get() {
                        sent_datagrams = sent_datagrams.saturating_add(in_flight_count);
                        in_flight_count = 0;
                    }
                }

                // Pull fresh Sans-IO datagrams and hand them to the stack-pinned
                // `tx_loop` until idle, budget reached, or a kernel send pends.
                if !yielded_eintr {
                    while !link.in_flight.get() && sent_datagrams < MAX_TRANSMIT_DATAGRAMS {
                        let dgram = if let Some(staged) = staged_tx.take() {
                            if stage_buf.capacity() == 0 {
                                std::mem::swap(&mut stage_buf, &mut *link.recycle_buf.borrow_mut());
                            }
                            staged
                        } else {
                            let mut buf = std::mem::take(&mut *link.recycle_buf.borrow_mut());
                            let maybe_dgram = teardown.shared.poll_next_datagram(
                                now,
                                socket_ref.max_transmit_segments(),
                                &mut buf,
                            );
                            let Some(dgram) = maybe_dgram else {
                                *link.recycle_buf.borrow_mut() = buf;
                                break;
                            };
                            dgram
                        };
                        let count = dgram.datagram_count();
                        *link.next_tx.borrow_mut() = Some(dgram);
                        let _ = tx_fut.as_mut().poll(cx);

                        if let Some(err) = link.fatal_err.borrow_mut().take() {
                            return Poll::Ready(ConnectionExit::Io(err));
                        }
                        if link.yield_after_eintr.replace(false) {
                            cx.waker().wake_by_ref();
                            yielded_eintr = true;
                            break;
                        }
                        if link.in_flight.get() {
                            in_flight_count = count;
                            break;
                        }
                        sent_datagrams = sent_datagrams.saturating_add(count);
                    }

                    // Under completion-based I/O (`io_uring` / `IOCP`), a single
                    // datagram leaves `link.in_flight == true` before
                    // `quinn-proto::Connection::poll_transmit` observes an empty
                    // send queue and marks `app_limited = true`. Without a
                    // lookahead probe, an ACK arriving before the next transmit
                    // drives BBR with `app_limited = false` and triggers an
                    // immediate `ProbeRtt` (`cwnd = 4 * MTU`) on the first flight.
                    // Staging at most one next datagram lets `poll_transmit`
                    // classify app-limited flights accurately and readies the
                    // next burst packet without extra locking.
                    if !yielded_eintr && link.in_flight.get() && staged_tx.is_none() {
                        staged_tx = teardown.shared.poll_next_datagram(
                            now,
                            socket_ref.max_transmit_segments(),
                            &mut stage_buf,
                        );
                    }
                }

                let tx_blocked = yielded_eintr || link.in_flight.get();
                let hit_budget = !tx_blocked && sent_datagrams >= MAX_TRANSMIT_DATAGRAMS;
                let flushing = hit_budget || tx_blocked || staged_tx.is_some();

                teardown
                    .shared
                    .tx_flush_in_progress
                    .store(flushing, Ordering::Release);
                teardown.poll_attached_task(cx);
                if flushing {
                    teardown
                        .shared
                        .tx_flush_in_progress
                        .store(false, Ordering::Release);
                }

                let mut should_loop = false;
                if hit_budget {
                    let _ = arm_or_check_timer(
                        &teardown.shared,
                        &mut teardown.timer,
                        |d| runtime_ref.sleep_until(d),
                        cx,
                        runtime_ref.now(),
                        TimerContext::TxProgressed,
                    );
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                } else if tx_blocked {
                    match arm_or_check_timer(
                        &teardown.shared,
                        &mut teardown.timer,
                        |d| runtime_ref.sleep_until(d),
                        cx,
                        runtime_ref.now(),
                        TimerContext::TxBlocked {
                            stuck_at: stuck_timeout_quinn_now,
                        },
                    ) {
                        TimerAction::FireNow => {
                            timeout_due = true;
                            should_loop = true;
                        }
                        TimerAction::YieldOnce => {
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        TimerAction::Park => return Poll::Pending,
                    }
                } else {
                    if sent_datagrams > 0
                        || teardown.shared.has_pending_work()
                        || teardown.local_attachment.borrow().is_some()
                    {
                        should_loop = true;
                    }
                    let context = if sent_datagrams > 0 {
                        TimerContext::TxProgressed
                    } else {
                        TimerContext::Idle {
                            stuck_at: stuck_timeout_quinn_now,
                        }
                    };
                    match arm_or_check_timer(
                        &teardown.shared,
                        &mut teardown.timer,
                        |d| runtime_ref.sleep_until(d),
                        cx,
                        runtime_ref.now(),
                        context,
                    ) {
                        TimerAction::FireNow => {
                            timeout_due = true;
                            should_loop = true;
                        }
                        TimerAction::YieldOnce => {
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        TimerAction::Park => {}
                    }
                }

                if !should_loop {
                    return Poll::Pending;
                }
                if round + 1 == MAX_DRIVE_ROUNDS_PER_POLL {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
            }

            Poll::Pending
        })
        .await
    };

    // Inner `tx_fut` has already dropped, cancelling any in-flight kernel send.
    // Give any attached protocol supervisor one final poll & synchronous drop,
    // release our `CompioUdpSocket` clone, and finally mark disposed.
    let mut exit = Some(exit);
    std::future::poll_fn(|cx| {
        if let Some(exit) = exit.take() {
            teardown.teardown_before_socket_drop(exit, Some(cx));
        }
        Poll::Ready(())
    })
    .await;
    drop(socket);
    teardown.finish_disposed();
}

// ── Shell spawners ──

pub(super) fn spawn_connection_driver(
    shared: Arc<ConnectionShared>,
    socket: Arc<dyn H3UdpSocket>,
    runtime: Arc<dyn QuicRuntime>,
) {
    let driver = PollConnectionDriver::new(shared, SendPollEnv(Arc::clone(&runtime)), socket);
    runtime.spawn(Box::pin(driver));
}

#[allow(dead_code)] // Consumed by `LocalQuicEndpoint::connect` and local QUIC unit tests.
pub(super) fn spawn_local_connection_driver(
    shared: Arc<ConnectionShared>,
    local_attachment: LocalAttachSlot,
    socket: LocalUdpSocket,
    runtime: Rc<dyn LocalQuicRuntime>,
) {
    match socket {
        #[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
        LocalUdpSocket::Compio(socket) => {
            runtime.spawn_local(Box::pin(run_compio_connection(
                shared,
                local_attachment,
                socket,
                Rc::clone(&runtime),
            )));
        }
        LocalUdpSocket::Poll(socket) => {
            let driver = PollConnectionDriver::new(
                shared,
                LocalPollEnv {
                    runtime: Rc::clone(&runtime),
                    local_attachment,
                },
                socket,
            );
            runtime.spawn_local(Box::pin(driver));
        }
    }
}
