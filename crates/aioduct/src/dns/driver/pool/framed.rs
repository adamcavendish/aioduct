//! Generic RFC 7766 §6.2 / §7 and RFC 7858 §3.4 pipelined DNS frame
//! multiplexer for persistent DNS-over-TCP and DNS-over-TLS connections.
//!
//! Drives any `hyper::rt::Read + hyper::rt::Write + Unpin + 'static` stream
//! (plain TCP or `rustls::TlsStream`) inside a single `poll_fn` loop without
//! splitting the stream, with `#![forbid(unsafe_code)]`, bounded concurrency,
//! RFC 7766 §6.2.1 in-flight Message ID collision deferral, RFC 7766 §7
//! out-of-order response demultiplexing, cancellation-safe frame draining,
//! idle timeout eviction via `T::now` / `T::sleep_until`, and immediate
//! shutdown when the owning [`super::DnsConnPool`] drops.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::io;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use super::sync::{ReplySender, ShutdownSignal, ShutdownSubscription, next_pool_id, reply_channel};
use super::{ConnReuse, RetryDisposition};
use crate::dns::driver::engine::SleepUntil;
use crate::dns::driver::transport::{DnsTransport, FramedDnsQuery};
use crate::dns::machine::exchange::ExchangeTransportError;
use crate::dns::wire::{TCP_LENGTH_PREFIX_LEN, TcpFrameDecode, decode_tcp_frame};

/// Maximum single DNS TCP/DoT frame size: 2-byte length prefix + 65,535-byte
/// DNS wire message.
const MAX_DNS_TCP_FRAME_BYTES: usize = TCP_LENGTH_PREFIX_LEN + (u16::MAX as usize);

/// Initial read buffer size (holds typical DNS responses without reallocation).
const INITIAL_READ_BUF_BYTES: usize = 4096;

/// Maximum consecutive ready passes inside one `poll()` before cooperatively
/// yielding back to single-threaded executors (`CompioRuntime`, `SmolRuntime`,
/// `FakeRuntime`).
const MAX_DRIVER_PASSES: usize = 16;

/// Outcome returned by [`FramedMuxHandle::send_query`], pairing a transport
/// failure with whether a transparent retry on a fresh connection is safe
/// (RFC 7766 §6.2.4, RFC 7858 §3.4).
#[derive(Debug)]
pub(super) enum FramedSendOutcome {
    Reply(Vec<u8>),
    Failed {
        error: ExchangeTransportError,
        retry: RetryDisposition,
    },
}

/// Atomic lifecycle state shared between a caller's cancellation hook and the
/// connection driver so mid-flight cancellation synchronously marks a socket
/// tainted (`orphaned_in_flight > 0`) while keeping the normal reply path
/// lock-free.
const QUERY_QUEUED: u8 = 0;
const QUERY_IN_FLIGHT: u8 = 1;
const QUERY_COMPLETED: u8 = 2;
const QUERY_ORPHANED: u8 = 3;

struct PendingSend {
    txid: u16,
    frame: Vec<u8>,
    reuse: ConnReuse,
    wire_state: Arc<AtomicU8>,
    reply: ReplySender<FramedSendOutcome>,
}

struct InFlightSlot {
    txid: u16,
    reuse: ConnReuse,
    wire_state: Arc<AtomicU8>,
    reply: ReplySender<FramedSendOutcome>,
}

struct MuxShared {
    queued: VecDeque<PendingSend>,
    driver_waker: Option<Waker>,
    orphaned_in_flight: usize,
    closed: bool,
}

/// `Clone + Send + Sync` handle submitting length-prefixed DNS queries onto a
/// single persistent TCP or DoT connection driver.
#[derive(Clone)]
pub(super) struct FramedMuxHandle {
    id: u64,
    shared: Arc<Mutex<MuxShared>>,
}

impl FramedMuxHandle {
    pub(super) fn id(&self) -> u64 {
        self.id
    }

    /// Returns `true` while this connection is open and has no unacknowledged
    /// canceled/timed-out queries in flight on the wire.
    pub(super) fn is_usable(&self) -> bool {
        let shared = self.shared.lock();
        !shared.closed && shared.orphaned_in_flight == 0
    }

    /// Submit one pre-framed DNS query over this persistent connection.
    ///
    /// Pass [`ConnReuse::Fresh`] only for the first query submitted by the
    /// fresh dial leader; pass [`ConnReuse::Reused`] for all queries reusing an
    /// established pooled connection or coalescing onto an in-flight dial.
    pub(super) async fn send_query(
        &self,
        query: FramedDnsQuery,
        reuse: ConnReuse,
    ) -> FramedSendOutcome {
        let frame = query.into_bytes();
        if frame.len() < TCP_LENGTH_PREFIX_LEN + 2 {
            return FramedSendOutcome::Failed {
                error: ExchangeTransportError::Framing {
                    message: "DNS TCP/DoT query frame is shorter than 2-byte header ID".to_owned(),
                },
                retry: RetryDisposition::Terminal,
            };
        }
        let txid = u16::from_be_bytes([
            frame[TCP_LENGTH_PREFIX_LEN],
            frame[TCP_LENGTH_PREFIX_LEN + 1],
        ]);

        let wire_state = Arc::new(AtomicU8::new(QUERY_QUEUED));
        let cancel_shared = Arc::clone(&self.shared);
        let cancel_wire_state = Arc::clone(&wire_state);
        let (reply_tx, reply_rx) = reply_channel(move || {
            let waker = {
                let mut shared = cancel_shared.lock();
                if cancel_wire_state
                    .compare_exchange(
                        QUERY_QUEUED,
                        QUERY_COMPLETED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    shared.driver_waker.take()
                } else if cancel_wire_state
                    .compare_exchange(
                        QUERY_IN_FLIGHT,
                        QUERY_ORPHANED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    shared.orphaned_in_flight = shared.orphaned_in_flight.saturating_add(1);
                    shared.driver_waker.take()
                } else {
                    None
                }
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        });

        let driver_waker = {
            let mut shared = self.shared.lock();
            if shared.closed || shared.orphaned_in_flight > 0 {
                return FramedSendOutcome::Failed {
                    error: ExchangeTransportError::UnexpectedEof,
                    retry: RetryDisposition::Retryable,
                };
            }
            shared.queued.push_back(PendingSend {
                txid,
                frame,
                reuse,
                wire_state,
                reply: reply_tx,
            });
            shared.driver_waker.take()
        };
        if let Some(waker) = driver_waker {
            waker.wake();
        }

        match reply_rx.await {
            Some(outcome) => outcome,
            None => FramedSendOutcome::Failed {
                error: ExchangeTransportError::UnexpectedEof,
                retry: RetryDisposition::Retryable,
            },
        }
    }
}

/// Pair a new [`FramedMuxHandle`] with its owning [`FramedMuxDriver`] for
/// stream `stream`.
pub(super) fn new_framed_mux<S, T, E>(
    stream: S,
    idle_timeout: Duration,
    max_in_flight: usize,
    shutdown: Arc<ShutdownSignal>,
    on_evict: E,
) -> (FramedMuxHandle, FramedMuxDriver<S, T, E>)
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
    E: FnOnce(u64) + 'static,
{
    let id = next_pool_id();
    let shared = Arc::new(Mutex::new(MuxShared {
        queued: VecDeque::new(),
        driver_waker: None,
        orphaned_in_flight: 0,
        closed: false,
    }));
    let handle = FramedMuxHandle {
        id,
        shared: Arc::clone(&shared),
    };
    let driver = FramedMuxDriver {
        id,
        stream,
        shared,
        deferred: VecDeque::new(),
        in_flight: Vec::new(),
        write_buf: Vec::new(),
        write_pos: 0,
        needs_flush: false,
        read_buf: vec![0u8; INITIAL_READ_BUF_BYTES],
        read_filled: 0,
        completed_replies: 0,
        last_activity: T::now(),
        idle_timeout,
        max_in_flight: max_in_flight.max(1),
        idle_sleep: None,
        shutdown: ShutdownSubscription::new(shutdown),
        on_evict: Some(on_evict),
        finished: false,
        _transport: PhantomData,
    };
    (handle, driver)
}

/// Background driver owning one persistent TCP or DoT stream and multiplexing
/// concurrent pipelined DNS exchanges over it.
pub(super) struct FramedMuxDriver<S, T, E>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
    E: FnOnce(u64) + 'static,
{
    id: u64,
    stream: S,
    shared: Arc<Mutex<MuxShared>>,
    deferred: VecDeque<PendingSend>,
    in_flight: Vec<InFlightSlot>,
    write_buf: Vec<u8>,
    write_pos: usize,
    needs_flush: bool,
    read_buf: Vec<u8>,
    read_filled: usize,
    completed_replies: usize,
    last_activity: Instant,
    idle_timeout: Duration,
    max_in_flight: usize,
    idle_sleep: Option<Pin<Box<SleepUntil<T>>>>,
    shutdown: ShutdownSubscription,
    on_evict: Option<E>,
    finished: bool,
    _transport: PhantomData<fn() -> T>,
}

enum CloseReason {
    Graceful,
    Error(ExchangeTransportError),
}

impl<S, T, E> FramedMuxDriver<S, T, E>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
    E: FnOnce(u64) + 'static,
{
    /// Run the connection driver until idle timeout, resolver shutdown, peer
    /// EOF, or transport/framing error.
    pub(super) async fn run(mut self) {
        poll_fn(|cx| self.poll_drive(cx)).await;
    }

    fn poll_drive(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if self.finished {
            return Poll::Ready(());
        }

        for pass in 0..MAX_DRIVER_PASSES {
            if self.shutdown.poll_triggered(cx) {
                self.close_and_evict(CloseReason::Graceful);
                return Poll::Ready(());
            }

            // If every query already written to the wire has been canceled or
            // timed out without a reply (and no live sibling remains), close
            // and evict immediately so a blackholed/stalled TCP/DoT connection
            // neither leaks until idle timeout nor poisons later lookups.
            if self.has_only_orphaned_in_flight() {
                self.close_and_evict(CloseReason::Graceful);
                return Poll::Ready(());
            }

            let mut progressed = false;

            if self.admit_queued_queries(cx) {
                progressed = true;
            }

            match self.poll_write_and_flush(cx) {
                Ok(true) => progressed = true,
                Ok(false) => {}
                Err(err) => {
                    self.close_and_evict(CloseReason::Error(err));
                    return Poll::Ready(());
                }
            }

            match self.poll_read_and_dispatch(cx) {
                ReadOutcome::Progressed => {
                    progressed = true;
                    if self.has_only_orphaned_in_flight() {
                        self.close_and_evict(CloseReason::Graceful);
                        return Poll::Ready(());
                    }
                    // Completing an in-flight TXID may unblock deferred queries.
                    if self.admit_queued_queries(cx) {
                        progressed = true;
                    }
                }
                ReadOutcome::Pending => {}
                ReadOutcome::Close(reason) => {
                    self.close_and_evict(reason);
                    return Poll::Ready(());
                }
            }

            if self.has_only_orphaned_in_flight() {
                self.close_and_evict(CloseReason::Graceful);
                return Poll::Ready(());
            }

            // Re-check queue under lock and arm driver_waker if no more work
            // is immediately ready.
            if self.all_live_callers_idle() {
                if let Some(deadline) = self.last_activity.checked_add(self.idle_timeout) {
                    let sleep = self
                        .idle_sleep
                        .get_or_insert_with(|| Box::pin(SleepUntil::<T>::new(deadline)));
                    if sleep.as_mut().poll(cx).is_ready() {
                        //= references/rfc/rfc7766.txt#section-6.2.3
                        //# To mitigate the risk of unintentional server overload, DNS clients
                        //# MUST take care to minimise the idle time of established DNS-over-TCP
                        //# sessions made to any individual server.  DNS clients SHOULD close the
                        //# TCP connection of an idle session, unless an idle timeout has been
                        //# established using some other signalling mechanism, for example,
                        //# [edns-tcp-keepalive].
                        self.close_and_evict(CloseReason::Graceful);
                        return Poll::Ready(());
                    }
                } else {
                    self.idle_sleep = None;
                }
            } else {
                self.idle_sleep = None;
            }

            if !progressed {
                return Poll::Pending;
            }
            if pass + 1 == MAX_DRIVER_PASSES {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
        Poll::Pending
    }

    fn has_only_orphaned_in_flight(&self) -> bool {
        !self.in_flight.is_empty() && self.in_flight.iter().all(|s| s.reply.is_canceled())
    }

    fn complete_in_flight_slot(&self, slot: &InFlightSlot) {
        if slot
            .wire_state
            .compare_exchange(
                QUERY_IN_FLIGHT,
                QUERY_COMPLETED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            // Caller dropped while the query was on the wire and incremented
            // `orphaned_in_flight` while holding `self.shared` across its CAS.
            let mut shared = self.shared.lock();
            shared.orphaned_in_flight = shared.orphaned_in_flight.saturating_sub(1);
        }
    }

    /// Returns `true` when there are no live callers waiting for responses.
    fn all_live_callers_idle(&self) -> bool {
        self.deferred.iter().all(|q| q.reply.is_canceled())
            && self.in_flight.iter().all(|s| s.reply.is_canceled())
            && self.write_pos == self.write_buf.len()
            && !self.needs_flush
    }

    /// Pull queued queries from `self.shared` and admit non-colliding queries
    /// into `self.write_buf` / `self.in_flight` up to `self.max_in_flight`.
    fn admit_queued_queries(&mut self, cx: &mut Context<'_>) -> bool {
        let mut progressed = false;

        // First drop canceled deferred queries without sending bytes on the wire.
        let before_def = self.deferred.len();
        self.deferred.retain(|q| !q.reply.is_canceled());
        if self.deferred.len() != before_def {
            progressed = true;
        }

        // Pull newly submitted queries and register driver_waker atomically.
        let mut incoming = {
            let mut shared = self.shared.lock();
            shared.driver_waker = Some(cx.waker().clone());
            std::mem::take(&mut shared.queued)
        };

        // Try deferred queries first (FIFO fairness once their TXID frees up),
        // then newly arrived queries.
        let deferred_count = self.deferred.len();
        for _ in 0..deferred_count {
            let Some(query) = self.deferred.pop_front() else {
                break;
            };
            if query.reply.is_canceled() {
                progressed = true;
                continue;
            }
            if self.try_admit(query) {
                progressed = true;
            }
        }

        while let Some(query) = incoming.pop_front() {
            if query.reply.is_canceled() {
                progressed = true;
                continue;
            }
            if self.try_admit(query) {
                progressed = true;
            }
        }

        progressed
    }

    /// Admit `query` onto the wire if capacity allows and its 16-bit Message ID
    /// is not currently in flight on this connection (RFC 7766 §6.2.1);
    /// otherwise park it in `self.deferred`.
    fn try_admit(&mut self, query: PendingSend) -> bool {
        //= references/rfc/rfc7766.txt#section-6.2.1
        //# When sending multiple queries over a TCP connection, clients MUST NOT
        //# reuse the DNS Message ID of an in-flight query on that connection in
        //# order to avoid Message ID collisions.  This is especially important
        //# if the server could be performing out-of-order processing (see
        //# Section 7).
        //= references/rfc/rfc7766.txt#section-6.2.1.1
        //# In order to achieve performance on par with UDP, DNS clients SHOULD
        //# pipeline their queries.  When a DNS client sends multiple queries to
        //# a server, it SHOULD NOT wait for an outstanding reply before sending
        //# the next query.
        if self.in_flight.len() >= self.max_in_flight
            || self.in_flight.iter().any(|slot| slot.txid == query.txid)
        {
            self.deferred.push_back(query);
            return false;
        }

        if query
            .wire_state
            .compare_exchange(
                QUERY_QUEUED,
                QUERY_IN_FLIGHT,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            // Caller canceled before bytes were written to the wire.
            return false;
        }

        if self.write_pos == self.write_buf.len() {
            self.write_buf.clear();
            self.write_pos = 0;
        }
        self.write_buf.extend_from_slice(&query.frame);
        self.needs_flush = true;
        self.in_flight.push(InFlightSlot {
            txid: query.txid,
            reuse: query.reuse,
            wire_state: query.wire_state,
            reply: query.reply,
        });
        self.last_activity = T::now();
        self.idle_sleep = None;
        true
    }

    fn poll_write_and_flush(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Result<bool, ExchangeTransportError> {
        let mut progressed = false;

        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.stream).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Err(ExchangeTransportError::Io {
                        message: "failed to write complete DNS stream frame".to_owned(),
                    });
                }
                Poll::Ready(Ok(n)) => {
                    self.write_pos += n;
                    progressed = true;
                }
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(Err(err)) => {
                    return Err(ExchangeTransportError::Io {
                        message: err.to_string(),
                    });
                }
                Poll::Pending => return Ok(progressed),
            }
        }

        if self.write_pos == self.write_buf.len() && !self.write_buf.is_empty() {
            self.write_buf.clear();
            self.write_pos = 0;
            if self.write_buf.capacity() > 64 * 1024 {
                self.write_buf.shrink_to(INITIAL_READ_BUF_BYTES);
            }
        }

        if self.needs_flush {
            loop {
                match Pin::new(&mut self.stream).poll_flush(cx) {
                    Poll::Ready(Ok(())) => {
                        self.needs_flush = false;
                        progressed = true;
                        break;
                    }
                    Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Poll::Ready(Err(err)) => {
                        return Err(ExchangeTransportError::Io {
                            message: err.to_string(),
                        });
                    }
                    Poll::Pending => break,
                }
            }
        }

        Ok(progressed)
    }

    fn poll_read_and_dispatch(&mut self, cx: &mut Context<'_>) -> ReadOutcome {
        // Ensure room for at least the remaining bytes of the active frame
        // (`drain_decoded_frames` drains every complete frame immediately after
        // each read, so `read_buf[..read_filled]` is always incomplete here).
        if let TcpFrameDecode::Incomplete { needed } =
            decode_tcp_frame(&self.read_buf[..self.read_filled])
        {
            let target = self
                .read_filled
                .saturating_add(needed)
                .min(MAX_DNS_TCP_FRAME_BYTES);
            if self.read_buf.len() < target {
                self.read_buf.resize(target, 0);
            }
        }

        let read_res = loop {
            let mut rbuf = hyper::rt::ReadBuf::new(&mut self.read_buf[self.read_filled..]);
            match Pin::new(&mut self.stream).poll_read(cx, rbuf.unfilled()) {
                Poll::Ready(Ok(())) => break Poll::Ready(Ok(rbuf.filled().len())),
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(Err(err)) => break Poll::Ready(Err(err)),
                Poll::Pending => break Poll::Pending,
            }
        };

        match read_res {
            Poll::Ready(Ok(0)) => {
                // Clean peer EOF (e.g. idle timeout or close-after-reply).
                if self.in_flight.is_empty() && self.deferred.is_empty() {
                    return ReadOutcome::Close(CloseReason::Graceful);
                }
                ReadOutcome::Close(CloseReason::Error(ExchangeTransportError::UnexpectedEof))
            }
            Poll::Ready(Ok(n)) => {
                self.read_filled += n;
                match self.drain_decoded_frames() {
                    None => ReadOutcome::Progressed,
                    Some(reason) => ReadOutcome::Close(reason),
                }
            }
            Poll::Ready(Err(err)) => {
                if self.in_flight.is_empty() && self.deferred.is_empty() {
                    return ReadOutcome::Close(CloseReason::Graceful);
                }
                let transport_err = if err.kind() == io::ErrorKind::UnexpectedEof {
                    ExchangeTransportError::UnexpectedEof
                } else {
                    ExchangeTransportError::Io {
                        message: err.to_string(),
                    }
                };
                ReadOutcome::Close(CloseReason::Error(transport_err))
            }
            Poll::Pending => ReadOutcome::Pending,
        }
    }

    fn drain_decoded_frames(&mut self) -> Option<CloseReason> {
        loop {
            match decode_tcp_frame(&self.read_buf[..self.read_filled]) {
                TcpFrameDecode::Ready { frame, consumed } => {
                    let pkt = frame.to_vec();
                    let remaining = self.read_filled - consumed;
                    if remaining > 0 {
                        self.read_buf.copy_within(consumed..self.read_filled, 0);
                    }
                    self.read_filled = remaining;
                    if self.read_filled == 0 && self.read_buf.len() > INITIAL_READ_BUF_BYTES {
                        self.read_buf.truncate(INITIAL_READ_BUF_BYTES);
                        self.read_buf.shrink_to(INITIAL_READ_BUF_BYTES);
                    }

                    if let Some(close_reason) = self.dispatch_response_frame(pkt) {
                        return Some(close_reason);
                    }
                }
                TcpFrameDecode::InvalidLength => {
                    return Some(CloseReason::Error(ExchangeTransportError::Framing {
                        message: "DNS stream response carried zero-length frame".to_owned(),
                    }));
                }
                TcpFrameDecode::Incomplete { .. } => return None,
            }
        }
    }

    fn dispatch_response_frame(&mut self, pkt: Vec<u8>) -> Option<CloseReason> {
        self.last_activity = T::now();
        self.idle_sleep = None;

        if self.in_flight.is_empty() {
            // Unsolicited frame on an idle connection: close and evict cleanly.
            return Some(CloseReason::Graceful);
        }

        //= references/rfc/rfc7766.txt#section-7
        //# Since pipelined responses can arrive out of order, clients MUST match
        //# responses to outstanding queries on the same TCP connection using the
        //# Message ID.  If the response contains a question section, the client
        //# MUST match the QNAME, QCLASS, and QTYPE fields.
        // Because in-flight Message IDs are strictly unique per connection
        // (RFC 7766 §6.2.1), matching by Message ID routes each response to its
        // owning `ExchangeMachine`, which performs full RFC 5452 QNAME/0x20,
        // QTYPE, and QCLASS verification.
        if pkt.len() >= 2 {
            let resp_txid = u16::from_be_bytes([pkt[0], pkt[1]]);
            if let Some(idx) = self.in_flight.iter().position(|s| s.txid == resp_txid) {
                let slot = self.in_flight.swap_remove(idx);
                self.complete_in_flight_slot(&slot);
                self.completed_replies = self.completed_replies.saturating_add(1);
                slot.reply.send(FramedSendOutcome::Reply(pkt));
                return None;
            }
        }

        // Frame either truncated below 2 bytes or carried an unknown Message ID.
        if self.in_flight.len() == 1 {
            // Deliver to the sole in-flight waiter so `ExchangeMachine` reports
            // the exact `MalformedResponse` / `MismatchedResponse`, then close
            // this desynchronized connection instead of reusing it.
            let slot = self.in_flight.remove(0);
            self.complete_in_flight_slot(&slot);
            slot.reply.send(FramedSendOutcome::Reply(pkt));
            return Some(CloseReason::Graceful);
        }

        Some(CloseReason::Error(ExchangeTransportError::Framing {
            message: "DNS stream delivered unsolicited or mismatched pipelined frame".to_owned(),
        }))
    }

    fn close_and_evict(&mut self, reason: CloseReason) {
        if self.finished {
            return;
        }
        self.finished = true;

        let queued = {
            let mut shared = self.shared.lock();
            shared.closed = true;
            shared.driver_waker = None;
            std::mem::take(&mut shared.queued)
        };

        // Evict from the pool bucket OUTSIDE `shared` lock so callers cannot
        // grab this closed handle again.
        if let Some(evict) = self.on_evict.take() {
            evict(self.id);
        }

        let terminal_err = match reason {
            CloseReason::Graceful => ExchangeTransportError::UnexpectedEof,
            CloseReason::Error(err) => err,
        };
        let is_close_or_io = matches!(
            terminal_err,
            ExchangeTransportError::UnexpectedEof | ExchangeTransportError::Io { .. }
        );
        let completed_any = self.completed_replies > 0;

        // Queries never written to the wire are always safe to retry on a fresh
        // connection.
        for pending in self.deferred.drain(..).chain(queued) {
            pending.reply.send(FramedSendOutcome::Failed {
                error: terminal_err.clone(),
                retry: RetryDisposition::Retryable,
            });
        }

        //= references/rfc/rfc7766.txt#section-6.2.4
        //# DNS clients SHOULD retry unanswered queries if the connection closes
        //# before receiving all outstanding responses.
        //= references/rfc/rfc7858.txt#section-3.4
        //# As with current DNS over TCP, clients
        //# MUST handle abrupt closes and be prepared to reestablish connections
        //# and/or retry queries.
        for slot in self.in_flight.drain(..) {
            slot.wire_state.store(QUERY_COMPLETED, Ordering::Release);
            let retry = if is_close_or_io && (completed_any || slot.reuse == ConnReuse::Reused) {
                RetryDisposition::Retryable
            } else {
                RetryDisposition::Terminal
            };
            slot.reply.send(FramedSendOutcome::Failed {
                error: terminal_err.clone(),
                retry,
            });
        }
    }
}

impl<S, T, E> Drop for FramedMuxDriver<S, T, E>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
    E: FnOnce(u64) + 'static,
{
    fn drop(&mut self) {
        self.close_and_evict(CloseReason::Graceful);
    }
}

enum ReadOutcome {
    Progressed,
    Pending,
    Close(CloseReason),
}
