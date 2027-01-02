//! Pure Sans-IO RFC 7766 §6.2 / §7 and RFC 7858 §3.4 pipelined DNS-over-TCP
//! and DNS-over-TLS frame multiplexer state machine.
//!
//! Runtime-free, socket-free, lock-free, `async`-free, and
//! `#![forbid(unsafe_code)]`, with all time flowing through explicit
//! [`MonoTime`] arguments so every 2-octet length-framing boundary, RFC 7766
//! §6.2.1 Message ID collision deferral, RFC 7766 §7 out-of-order response
//! demultiplexing rule, orphan tracking transition, idle timeout, and RFC 7766
//! §6.2.4 / RFC 7858 §3.4 close/retry decision is deterministically verifiable
//! under unit tests, libFuzzer, and Miri across all targets (including
//! `wasm32`).

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::Duration;

use super::{ConnReuse, RetryDisposition, is_retryable_reused_io_kind};
use crate::core::time::MonoTime;
use crate::dns::config::DEFAULT_DNS_PORT;
use crate::dns::wire::{TCP_LENGTH_PREFIX_LEN, TcpFrameDecode, decode_tcp_frame, encode_tcp_frame};
use crate::dns::{DnsEncryptedProtocol, DnsError, DnsFramingKind, DnsWireKind};

/// Maximum single DNS TCP/DoT frame size: 2-byte length prefix + 65,535-byte
/// DNS wire message (RFC 1035 §4.2.2).
const MAX_DNS_TCP_FRAME_BYTES: usize = TCP_LENGTH_PREFIX_LEN + (u16::MAX as usize);

/// Initial read buffer size (holds typical DNS responses without reallocation).
const INITIAL_READ_BUF_BYTES: usize = 4096;

/// Dead-prefix compaction threshold and post-drain shrink target for `write_buf`.
const WRITE_BUF_COMPACT_THRESHOLD: usize = 4096;

/// Write buffer capacity threshold above which a drained or compacted write
/// buffer shrinks back down to [`WRITE_BUF_COMPACT_THRESHOLD`].
const WRITE_BUF_SHRINK_THRESHOLD: usize = 64 * 1024;

/// Opaque per-connection query identifier issued by [`FramedDnsMachine::enqueue`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct FramedQueryId(u64);

/// Validated 2-octet length-prefixed outbound DNS-over-TCP / DNS-over-TLS
/// query frame carrying its parsed 16-bit big-endian DNS Message ID
/// (RFC 1035 §4.2.2, RFC 7766 §8, RFC 7858 §3.3).
///
/// Guarantees:
/// - `2 <= payload.len() <= 65_535`
/// - Leading 2-octet big-endian length prefix equals `payload.len()`
/// - `txid` equals the big-endian `u16` Message ID at `frame[2..4]`
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FramedDnsQuery {
    frame: Vec<u8>,
    txid: u16,
}

impl FramedDnsQuery {
    /// Validate and encode a raw DNS wire query with its 2-octet big-endian
    /// length prefix before opening any socket.
    pub(crate) fn encode(packet: &[u8]) -> Result<Self, DnsError> {
        if packet.is_empty() {
            return Err(DnsError::Wire(DnsWireKind::InvalidTcpFrameLength));
        }
        if packet.len() < 2 {
            return Err(DnsError::Framing(DnsFramingKind::QueryFrameTooShort {
                actual: packet.len(),
            }));
        }
        let txid = u16::from_be_bytes([packet[0], packet[1]]);
        let frame = encode_tcp_frame(packet)?;
        Ok(Self { frame, txid })
    }

    /// Parse and validate an already length-prefixed wire frame (for tests and
    /// fuzz harnesses exercising raw framing boundaries).
    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn from_wire_frame(frame: Vec<u8>) -> Result<Self, DnsError> {
        if frame.len() < TCP_LENGTH_PREFIX_LEN + 2 {
            return Err(DnsError::Framing(DnsFramingKind::QueryFrameTooShort {
                actual: frame.len().saturating_sub(TCP_LENGTH_PREFIX_LEN),
            }));
        }
        let declared_len = usize::from(u16::from_be_bytes([frame[0], frame[1]]));
        if frame.len() > MAX_DNS_TCP_FRAME_BYTES
            || declared_len.checked_add(TCP_LENGTH_PREFIX_LEN) != Some(frame.len())
        {
            return Err(DnsError::Wire(DnsWireKind::InvalidTcpFrameLength));
        }
        let txid = u16::from_be_bytes([
            frame[TCP_LENGTH_PREFIX_LEN],
            frame[TCP_LENGTH_PREFIX_LEN + 1],
        ]);
        Ok(Self { frame, txid })
    }

    /// Complete 2-octet length-prefixed wire bytes ready for socket writing.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.frame
    }

    /// Consume this query and return its owned 2-octet length-prefixed wire
    /// buffer (used by completion-based I/O such as `compio`).
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.frame
    }

    /// Parsed 16-bit big-endian DNS Message ID carried by this query frame.
    pub(crate) const fn txid(&self) -> u16 {
        self.txid
    }

    /// Returns `true` when `reply` carries at least a 2-octet DNS Message ID
    /// matching this query's encoded Message ID. Truncated or mismatched
    /// responses indicate a desynchronized peer stream that must be dropped
    /// rather than returned to an idle pool.
    pub(crate) fn matches_reply_txid(&self, reply: &[u8]) -> bool {
        reply.len() >= 2 && u16::from_be_bytes([reply[0], reply[1]]) == self.txid
    }

    fn into_parts(self) -> (Vec<u8>, u16) {
        (self.frame, self.txid)
    }
}

/// Reason a [`FramedDnsMachine`] transitioned into its terminal closed state.
#[derive(Clone, Debug, PartialEq, Eq)]
enum FramedCloseReason {
    /// Clean shutdown, idle timeout, peer idle FIN, unsolicited idle bytes or
    /// frames, sole-waiter desynchronization close, or all-orphaned eviction.
    Graceful,
    /// Transport, framing, or unexpected-EOF error while queries were active.
    Error(DnsError),
}

/// Output events emitted by [`FramedDnsMachine`] for its driving I/O shell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FramedDnsEvent {
    /// A complete DNS wire payload matched live in-flight query `id` (or was
    /// delivered to the sole live in-flight waiter on a desynchronized frame
    /// immediately before closing).
    Reply { id: FramedQueryId, packet: Vec<u8> },
    /// A late response arrived for previously canceled (orphaned) in-flight
    /// query `id`, clearing one orphan slot.
    OrphanReplyDrained { id: FramedQueryId },
    /// Live query `id` failed when the connection closed or errored.
    Failed {
        id: FramedQueryId,
        error: DnsError,
        retry: RetryDisposition,
    },
    /// The connection entered its terminal closed state (emitted at most once).
    Closed,
}

/// Reject cleartext DNS port 53 for DNS-over-TLS per RFC 7858 §3.1.
pub(crate) fn validate_dot_port(server_addr: SocketAddr) -> Result<(), DnsError> {
    //= references/rfc/rfc7858.txt#section-3.1
    //# Such another port MUST NOT be
    //# port 53 but MAY be from the "first-come, first-served" port range.
    if server_addr.port() == DEFAULT_DNS_PORT {
        return Err(DnsError::ForbiddenPlaintextPort {
            protocol: DnsEncryptedProtocol::DoT,
            port: DEFAULT_DNS_PORT,
        });
    }
    Ok(())
}

/// Returns `true` when `err` represents a connection close or broken-socket
/// transport failure eligible for a transparent retry on a reused or
/// previously productive persistent TCP/DoT connection (RFC 7766 §6.2.4,
/// RFC 7858 §3.4).
pub(crate) fn is_retryable_framed_close(err: &DnsError) -> bool {
    match err {
        DnsError::UnexpectedEof => true,
        DnsError::Io { kind, .. } => is_retryable_reused_io_kind(*kind),
        _ => false,
    }
}

struct DeferredQuery {
    id: FramedQueryId,
    txid: u16,
    frame: Vec<u8>,
    reuse: ConnReuse,
}

struct InFlightQuery {
    id: FramedQueryId,
    txid: u16,
    reuse: ConnReuse,
    orphaned: bool,
}

/// Pure Sans-IO RFC 7766 / RFC 7858 pipelined TCP/DoT DNS multiplexer state
/// machine.
///
/// The owning driver feeds I/O events (`enqueue`, `next_admittable`/`admit`,
/// `cancel`, `on_bytes_written`, `on_flushed`, `on_write_error`,
/// `read_buffer`/`on_bytes_read`, `on_read_error`, `on_timeout`, `on_shutdown`)
/// and drains emitted [`FramedDnsEvent`]s via [`Self::poll_event`].
pub(crate) struct FramedDnsMachine {
    next_query_id: u64,
    deferred: VecDeque<DeferredQuery>,
    in_flight: Vec<InFlightQuery>,
    orphaned_in_flight: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
    needs_flush: bool,
    read_buf: Vec<u8>,
    read_filled: usize,
    completed_replies: usize,
    last_activity: MonoTime,
    idle_timeout: Duration,
    max_in_flight: usize,
    retired: bool,
    closed: bool,
    terminal_error: Option<DnsError>,
    events: VecDeque<FramedDnsEvent>,
}

impl FramedDnsMachine {
    /// Construct a new framed DNS multiplexer state machine anchored at
    /// `created_at` with idle timeout `idle_timeout` and concurrency cap
    /// `max_in_flight` (clamped to at least 1).
    pub(crate) fn new(created_at: MonoTime, idle_timeout: Duration, max_in_flight: usize) -> Self {
        Self {
            next_query_id: 1,
            deferred: VecDeque::new(),
            in_flight: Vec::new(),
            orphaned_in_flight: 0,
            write_buf: Vec::new(),
            write_pos: 0,
            needs_flush: false,
            read_buf: vec![0u8; INITIAL_READ_BUF_BYTES],
            read_filled: 0,
            completed_replies: 0,
            last_activity: created_at,
            idle_timeout,
            max_in_flight: max_in_flight.max(1),
            retired: false,
            closed: false,
            terminal_error: None,
            events: VecDeque::new(),
        }
    }

    /// Returns `true` once the connection has entered its terminal closed
    /// state.
    pub(crate) fn is_closed(&self) -> bool {
        self.closed
    }

    /// Returns `true` while the connection is open, not retiring, and has no
    /// orphaned (canceled/timed-out) queries still in flight on the wire.
    fn is_usable(&self) -> bool {
        !self.closed && !self.retired && self.orphaned_in_flight == 0
    }

    fn close_if_retired_and_idle(&mut self) {
        if !self.closed
            && self.retired
            && self.deferred.is_empty()
            && self.in_flight.is_empty()
            && self.write_pos == self.write_buf.len()
            && !self.needs_flush
        {
            self.close(FramedCloseReason::Graceful);
        }
    }

    /// Upper bound on queued unwritten bytes before backpressure pauses further
    /// query admission (prevents unbounded outbound growth if replies clear
    /// `in_flight` slots while socket writes stall).
    fn max_pending_write_bytes(&self) -> usize {
        self.max_in_flight.saturating_mul(MAX_DNS_TCP_FRAME_BYTES)
    }

    /// Returns `true` when the machine may admit another deferred query onto
    /// the wire (open, untainted, below `max_in_flight`, and below the pending
    /// write byte bound).
    fn can_admit(&self) -> bool {
        self.is_usable()
            && self.in_flight.len() < self.max_in_flight
            && self.pending_write().len() < self.max_pending_write_bytes()
    }

    /// Returns `true` when at least one query is in flight on the wire and
    /// every in-flight query has been canceled by its caller.
    fn has_only_orphaned_in_flight(&self) -> bool {
        !self.in_flight.is_empty() && self.orphaned_in_flight == self.in_flight.len()
    }

    /// Terminal error associated with the closed state, if closed.
    pub(crate) fn terminal_error(&self) -> Option<&DnsError> {
        self.terminal_error.as_ref()
    }

    /// Unwritten outbound wire bytes awaiting socket write progress.
    pub(crate) fn pending_write(&self) -> &[u8] {
        if self.closed {
            &[]
        } else {
            &self.write_buf[self.write_pos..]
        }
    }

    /// Returns `true` when the outbound stream requires a flush after writing
    /// buffered frames.
    pub(crate) fn needs_flush(&self) -> bool {
        !self.closed && self.needs_flush
    }

    /// Monotonic idle expiration deadline when the connection has no pending
    /// work (no deferred queries, no in-flight queries, no unwritten bytes, and
    /// no pending flush). Returns `None` while active, already closed, or when
    /// `last_activity + idle_timeout` overflows [`MonoTime::MAX`].
    pub(crate) fn idle_deadline(&self) -> Option<MonoTime> {
        if !self.closed
            && self.deferred.is_empty()
            && self.in_flight.is_empty()
            && self.write_pos == self.write_buf.len()
            && !self.needs_flush
        {
            self.last_activity.checked_add(self.idle_timeout)
        } else {
            None
        }
    }

    /// Pop the next emitted [`FramedDnsEvent`] in FIFO order.
    pub(crate) fn poll_event(&mut self) -> Option<FramedDnsEvent> {
        self.events.pop_front()
    }

    /// Enqueue a validated outbound TCP/DoT DNS query frame into the deferred
    /// admission queue.
    ///
    /// Returns `None` without mutating query queues when the connection is
    /// already closed or tainted by an orphaned in-flight query; the caller
    /// should retry on a fresh connection with `(DnsError::UnexpectedEof,
    /// RetryDisposition::Retryable)`.
    ///
    /// Call [`Self::next_admittable`] and [`Self::admit`] to move eligible
    /// deferred queries onto the wire. Separating `enqueue` from `admit` lets
    /// multi-threaded drivers atomically flip per-caller cancellation state
    /// immediately before committing bytes to the wire buffer.
    pub(crate) fn enqueue(
        &mut self,
        query: FramedDnsQuery,
        reuse: ConnReuse,
    ) -> Option<FramedQueryId> {
        if !self.is_usable() {
            return None;
        }
        let Some(next_id) = self.next_query_id.checked_add(1) else {
            self.close(FramedCloseReason::Graceful);
            return None;
        };
        let (frame, txid) = query.into_parts();
        let id = FramedQueryId(self.next_query_id);
        self.next_query_id = next_id;
        self.deferred.push_back(DeferredQuery {
            id,
            txid,
            frame,
            reuse,
        });
        Some(id)
    }

    /// Return the next deferred query eligible for wire admission in FIFO
    /// order without mutating state, respecting `max_in_flight`, orphan taint,
    /// and RFC 7766 §6.2.1 in-flight Message ID uniqueness.
    pub(crate) fn next_admittable(&self) -> Option<FramedQueryId> {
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
        if !self.can_admit() {
            return None;
        }
        self.deferred
            .iter()
            .find(|query| !self.in_flight.iter().any(|slot| slot.txid == query.txid))
            .map(|query| query.id)
    }

    /// Commit deferred query `id` onto the wire write buffer and in-flight
    /// table at timestamp `now`.
    ///
    /// Returns `true` if `id` was admitted, or `false` if `id` is no longer
    /// eligible (closed, tainted, at capacity, colliding TXID, or unknown `id`).
    pub(crate) fn admit(&mut self, id: FramedQueryId, now: MonoTime) -> bool {
        if !self.can_admit() {
            return false;
        }
        let Some(idx) = self.deferred.iter().position(|query| query.id == id) else {
            return false;
        };
        let txid = self.deferred[idx].txid;
        if self.in_flight.iter().any(|slot| slot.txid == txid) {
            return false;
        }
        let Some(query) = self.deferred.remove(idx) else {
            return false;
        };

        self.compact_write_buf_for(query.frame.len());
        self.write_buf.extend_from_slice(&query.frame);
        self.needs_flush = true;
        self.in_flight.push(InFlightQuery {
            id: query.id,
            txid: query.txid,
            reuse: query.reuse,
            orphaned: false,
        });
        self.last_activity = self.last_activity.max(now);
        true
    }

    /// Admit all currently eligible deferred queries in FIFO order (test helper).
    #[cfg(test)]
    fn admit_ready(&mut self, now: MonoTime) -> usize {
        let mut admitted = 0usize;
        while let Some(id) = self.next_admittable() {
            if self.admit(id, now) {
                admitted += 1;
            } else {
                break;
            }
        }
        admitted
    }

    /// Record caller cancellation for query `id`.
    ///
    /// - If `id` is still in the deferred queue (never admitted to the wire),
    ///   it is dropped cleanly without tainting the connection.
    /// - If `id` is already in flight on the wire, it is marked orphaned. If
    ///   every remaining in-flight query is now orphaned, the connection closes
    ///   immediately with [`FramedCloseReason::Graceful`].
    ///
    /// Returns `true` if `cancel` changed machine state (idempotent if `id` was
    /// already canceled, completed, or unknown).
    pub(crate) fn cancel(&mut self, id: FramedQueryId) -> bool {
        if self.closed {
            return false;
        }
        if let Some(idx) = self.deferred.iter().position(|query| query.id == id) {
            let _ = self.deferred.remove(idx);
            return true;
        }
        if let Some(slot) = self.in_flight.iter_mut().find(|slot| slot.id == id) {
            if slot.orphaned {
                return false;
            }
            slot.orphaned = true;
            self.orphaned_in_flight = self.orphaned_in_flight.saturating_add(1);
            if self.has_only_orphaned_in_flight() {
                self.close(FramedCloseReason::Graceful);
            }
            return true;
        }
        false
    }

    /// Record that `written` bytes from the front of [`Self::pending_write`]
    /// were accepted by the underlying transport.
    ///
    /// Passing `0` while bytes remain pending closes the connection with
    /// [`ErrorKind::WriteZero`].
    pub(crate) fn on_bytes_written(&mut self, written: usize) {
        if self.closed {
            return;
        }
        let remaining = self.write_buf.len().saturating_sub(self.write_pos);
        if remaining == 0 {
            return;
        }
        if written == 0 {
            self.close(FramedCloseReason::Error(DnsError::Io {
                kind: ErrorKind::WriteZero,
                os_code: None,
                message: "failed to write complete DNS stream frame".to_owned(),
            }));
            return;
        }
        self.write_pos += written.min(remaining);
        self.needs_flush = true;
        self.compact_write_buf_for(0);
    }

    /// Compact or reset `write_buf` so sustained pipelining with partial writes
    /// never accumulates an unbounded dead prefix before `write_pos`, and
    /// reclaim any dead prefix before an `incoming` write triggers reallocation.
    fn compact_write_buf_for(&mut self, incoming: usize) {
        if self.write_pos == self.write_buf.len() {
            if !self.write_buf.is_empty() {
                self.write_buf.clear();
                self.write_pos = 0;
                if self.write_buf.capacity() > WRITE_BUF_SHRINK_THRESHOLD {
                    self.write_buf.shrink_to(WRITE_BUF_COMPACT_THRESHOLD);
                }
            }
            return;
        }

        let would_reallocate = self.write_pos > 0
            && self.write_buf.len().saturating_add(incoming) > self.write_buf.capacity();
        let half_dead = self.write_pos >= WRITE_BUF_COMPACT_THRESHOLD
            && self.write_pos >= self.write_buf.len() / 2;
        if would_reallocate || half_dead {
            let remaining = self.write_buf.len() - self.write_pos;
            self.write_buf.copy_within(self.write_pos.., 0);
            self.write_buf.truncate(remaining);
            self.write_pos = 0;
            if self.write_buf.capacity() > WRITE_BUF_SHRINK_THRESHOLD
                && remaining.saturating_add(incoming) <= WRITE_BUF_COMPACT_THRESHOLD
            {
                self.write_buf.shrink_to(WRITE_BUF_COMPACT_THRESHOLD);
            }
        }
    }

    /// Record that the underlying transport completed flushing pending writes.
    ///
    /// Ignored while unwritten bytes remain in `write_buf` so a buffered
    /// transport cannot skip flushing trailing bytes.
    pub(crate) fn on_flushed(&mut self) {
        if !self.closed && self.write_pos == self.write_buf.len() {
            self.needs_flush = false;
            self.close_if_retired_and_idle();
        }
    }

    /// Record a fatal transport write or flush error.
    pub(crate) fn on_write_error(&mut self, error: DnsError) {
        self.close(FramedCloseReason::Error(error));
    }

    /// Return the writable tail of the internal read buffer for the next
    /// transport read, growing it up to [`MAX_DNS_TCP_FRAME_BYTES`] as needed
    /// for the active incomplete frame.
    pub(crate) fn read_buffer(&mut self) -> &mut [u8] {
        if self.closed {
            return &mut [];
        }
        // Ensure room for at least the remaining bytes of the active frame
        // (`on_bytes_read` drains every complete frame immediately after each
        // read, so `read_buf[..read_filled]` is always incomplete here).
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
        &mut self.read_buf[self.read_filled..]
    }

    /// Process `n` newly read bytes placed into the front of
    /// [`Self::read_buffer`] at timestamp `now`.
    ///
    /// Passing `n == 0` signals peer EOF: closes gracefully when idle, or with
    /// [`DnsError::UnexpectedEof`] when any query is in flight or deferred.
    pub(crate) fn on_bytes_read(&mut self, n: usize, now: MonoTime) {
        if self.closed {
            return;
        }
        if n == 0 {
            if self.in_flight.is_empty() && self.deferred.is_empty() {
                self.close(FramedCloseReason::Graceful);
            } else {
                self.close(FramedCloseReason::Error(DnsError::UnexpectedEof));
            }
            return;
        }

        // Unsolicited bytes arriving on an idle connection cannot belong to any
        // in-flight query; close immediately rather than buffering stray bytes
        // that would desynchronize a subsequent reused query.
        if self.in_flight.is_empty() {
            self.close(FramedCloseReason::Graceful);
            return;
        }

        let avail = self.read_buf.len().saturating_sub(self.read_filled);
        debug_assert!(
            n <= avail,
            "on_bytes_read count ({n}) exceeded read_buffer capacity ({avail})"
        );
        self.read_filled += n.min(avail);

        self.drain_decoded_frames(now);

        if !self.closed && self.has_only_orphaned_in_flight() {
            self.close(FramedCloseReason::Graceful);
        }
    }

    /// Record a transport read error.
    ///
    /// Closes gracefully when idle (no in-flight or deferred queries);
    /// otherwise closes with `error`.
    pub(crate) fn on_read_error(&mut self, error: DnsError) {
        if self.closed {
            return;
        }
        if self.in_flight.is_empty() && self.deferred.is_empty() {
            self.close(FramedCloseReason::Graceful);
        } else {
            self.close(FramedCloseReason::Error(error));
        }
    }

    /// Check the idle timeout at timestamp `now` (RFC 7766 §6.2.3).
    ///
    /// Closes gracefully and returns `true` when the connection is idle and
    /// `now >= idle_deadline`.
    pub(crate) fn on_timeout(&mut self, now: MonoTime) -> bool {
        if self.idle_deadline().is_some_and(|deadline| now >= deadline) {
            //= references/rfc/rfc7766.txt#section-6.2.3
            //# To mitigate the risk of unintentional server overload, DNS clients
            //# MUST take care to minimise the idle time of established DNS-over-TCP
            //# sessions made to any individual server.  DNS clients SHOULD close the
            //# TCP connection of an idle session, unless an idle timeout has been
            //# established using some other signalling mechanism, for example,
            //# [edns-tcp-keepalive].
            self.close(FramedCloseReason::Graceful);
            return true;
        }
        false
    }

    /// Trigger immediate graceful shutdown (for example when the owning pool
    /// or driver is dropped).
    pub(crate) fn on_shutdown(&mut self) {
        self.close(FramedCloseReason::Graceful);
    }

    /// Mark this connection as retiring (for example after LRU eviction,
    /// replacement, or system DNS topology generation rotation).
    ///
    /// Rejects any unsent deferred queries immediately as retryable, refuses
    /// new queries, lets already-in-flight queries finish cleanly, and closes
    /// gracefully as soon as all in-flight queries drain and outbound writes
    /// flush.
    pub(crate) fn on_retire(&mut self) {
        if self.closed || self.retired {
            return;
        }
        self.retired = true;
        for pending in self.deferred.drain(..) {
            self.events.push_back(FramedDnsEvent::Failed {
                id: pending.id,
                error: DnsError::UnexpectedEof,
                retry: RetryDisposition::Retryable,
            });
        }
        self.close_if_retired_and_idle();
    }

    /// Transition the connection into its terminal closed state, emitting
    /// [`FramedDnsEvent::Failed`] for every deferred and live in-flight query
    /// followed by [`FramedDnsEvent::Closed`]. Idempotent once closed.
    fn close(&mut self, reason: FramedCloseReason) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.write_buf.clear();
        self.write_pos = 0;
        self.needs_flush = false;
        self.read_buf.clear();
        self.read_filled = 0;

        let terminal_err = match reason {
            FramedCloseReason::Graceful => DnsError::UnexpectedEof,
            FramedCloseReason::Error(err) => err,
        };
        let is_close_or_io = is_retryable_framed_close(&terminal_err);
        let completed_any = self.completed_replies > 0;
        self.terminal_error = Some(terminal_err.clone());

        // Queries never written to the wire are always safe to retry on a fresh
        // connection.
        for pending in self.deferred.drain(..) {
            self.events.push_back(FramedDnsEvent::Failed {
                id: pending.id,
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
            if slot.orphaned {
                continue;
            }
            let retry = if is_close_or_io && (completed_any || slot.reuse == ConnReuse::Reused) {
                RetryDisposition::Retryable
            } else {
                RetryDisposition::Terminal
            };
            self.events.push_back(FramedDnsEvent::Failed {
                id: slot.id,
                error: terminal_err.clone(),
                retry,
            });
        }
        self.orphaned_in_flight = 0;
        self.events.push_back(FramedDnsEvent::Closed);
    }

    fn drain_decoded_frames(&mut self, now: MonoTime) {
        while !self.closed {
            if self.in_flight.is_empty() {
                // Any trailing bytes (partial or complete) left after the final
                // in-flight reply are unsolicited; close gracefully without
                // decoding them so chunk boundaries never change close reason.
                if self.read_filled > 0 {
                    self.close(FramedCloseReason::Graceful);
                } else {
                    self.close_if_retired_and_idle();
                }
                return;
            }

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

                    self.dispatch_response_frame(pkt, now);
                }
                TcpFrameDecode::InvalidLength => {
                    self.close(FramedCloseReason::Error(DnsError::Framing(
                        DnsFramingKind::ZeroLengthFrame,
                    )));
                    return;
                }
                TcpFrameDecode::Incomplete { .. } => return,
            }
        }
    }

    fn emit_matched_slot_reply(&mut self, slot: InFlightQuery, packet: Vec<u8>) {
        if slot.orphaned {
            self.orphaned_in_flight = self.orphaned_in_flight.saturating_sub(1);
            self.events
                .push_back(FramedDnsEvent::OrphanReplyDrained { id: slot.id });
        } else {
            self.events.push_back(FramedDnsEvent::Reply {
                id: slot.id,
                packet,
            });
        }
    }

    fn dispatch_response_frame(&mut self, pkt: Vec<u8>, now: MonoTime) {
        // Caller `drain_decoded_frames` guarantees `!self.in_flight.is_empty()`.
        self.last_activity = self.last_activity.max(now);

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
                self.completed_replies = self.completed_replies.saturating_add(1);
                self.emit_matched_slot_reply(slot, pkt);
                return;
            }
        }

        // Frame either truncated below 2 bytes or carried an unknown Message ID.
        if self.in_flight.len() == 1 {
            // If the sole remaining waiter is already orphaned, close cleanly
            // without emitting a misleading `OrphanReplyDrained` for mismatched
            // bytes; otherwise deliver to the sole live waiter so
            // `ExchangeMachine` reports exact `MalformedResponse` /
            // `ResponseMismatch`, then close this desynchronized connection.
            if !self.in_flight[0].orphaned {
                let slot = self.in_flight.remove(0);
                self.events.push_back(FramedDnsEvent::Reply {
                    id: slot.id,
                    packet: pkt,
                });
            }
            self.close(FramedCloseReason::Graceful);
            return;
        }

        let framing_kind = if pkt.len() < 2 {
            DnsFramingKind::ResponseFrameTooShort { actual: pkt.len() }
        } else {
            DnsFramingKind::UnexpectedMessageId {
                actual: u16::from_be_bytes([pkt[0], pkt[1]]),
            }
        };
        self.close(FramedCloseReason::Error(DnsError::Framing(framing_kind)));
    }

    #[cfg(any(test, feature = "__fuzz"))]
    fn in_flight_len(&self) -> usize {
        self.in_flight.len()
    }

    #[cfg(any(test, feature = "__fuzz"))]
    fn deferred_len(&self) -> usize {
        self.deferred.len()
    }

    #[cfg(any(test, feature = "__fuzz"))]
    fn orphaned_in_flight(&self) -> usize {
        self.orphaned_in_flight
    }

    #[cfg(any(test, feature = "__fuzz"))]
    fn completed_replies(&self) -> usize {
        self.completed_replies
    }

    #[cfg(any(test, feature = "__fuzz"))]
    fn read_buf_len(&self) -> usize {
        self.read_buf.len()
    }

    #[cfg(any(test, feature = "__fuzz"))]
    fn write_buf_capacity(&self) -> usize {
        self.write_buf.capacity()
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::collections::{HashMap, HashSet, VecDeque};
    use std::io::ErrorKind;
    use std::time::Duration;

    use super::{
        ConnReuse, FramedDnsEvent, FramedDnsMachine, FramedDnsQuery, FramedQueryId,
        MAX_DNS_TCP_FRAME_BYTES, RetryDisposition, is_retryable_framed_close,
    };
    use crate::core::time::MonoTime;
    use crate::dns::wire::{
        TCP_LENGTH_PREFIX_LEN, TcpFrameDecode, decode_tcp_frame, encode_tcp_frame,
    };
    use crate::dns::{DnsError, DnsFramingKind, DnsWireKind};

    /// Pure synchronous fuzz operation driving [`FramedDnsMachine`] directly
    /// without sockets, locks, or async executors.
    #[derive(Clone, Debug)]
    pub enum FuzzFramedMachineOp {
        EnqueueValid {
            txid: u16,
            payload_len: u16,
            reuse: bool,
        },
        EnqueueRaw {
            raw: Vec<u8>,
            reuse: bool,
        },
        AdmitNext,
        AdmitAll,
        Cancel {
            idx: u8,
        },
        WriteStep {
            max_bytes: u16,
            write_zero: bool,
        },
        Flush,
        WriteError {
            kind: u8,
        },
        ReadValidReply {
            txid: u16,
            extra_len: u16,
            chunk_size: u16,
        },
        ReadRaw {
            bytes: Vec<u8>,
            chunk_size: u16,
        },
        ReadEof,
        ReadError {
            kind: u8,
        },
        AdvanceTime {
            ms: u64,
            check_timeout: bool,
        },
        SaturateClock,
        Retire,
        Shutdown,
    }

    #[derive(Clone, Copy, Debug)]
    struct TrackedQuery {
        txid: u16,
        reuse: ConnReuse,
        admitted: bool,
        canceled: bool,
    }

    #[derive(Default)]
    struct FuzzOracleState {
        tracked: HashMap<FramedQueryId, TrackedQuery>,
        order: Vec<FramedQueryId>,
        wire_in_flight_txids: HashSet<u16>,
        admitted_txids: VecDeque<u16>,
        closed_events: usize,
        sole_mismatch_deliveries: usize,
        retired: bool,
    }

    impl FuzzOracleState {
        fn deferred_count(&self) -> usize {
            self.tracked
                .values()
                .filter(|meta| !meta.admitted && !meta.canceled)
                .count()
        }

        fn orphaned_count(&self) -> usize {
            self.tracked
                .values()
                .filter(|meta| meta.admitted && meta.canceled)
                .count()
        }

        fn record_enqueue(
            &mut self,
            machine: &mut FramedDnsMachine,
            query: FramedDnsQuery,
            txid: u16,
            reuse: ConnReuse,
        ) -> Result<(), String> {
            match machine.enqueue(query, reuse) {
                Some(id) => {
                    if !machine.is_usable() {
                        return Err("enqueue succeeded while machine reported unusable".to_owned());
                    }
                    self.tracked.insert(
                        id,
                        TrackedQuery {
                            txid,
                            reuse,
                            admitted: false,
                            canceled: false,
                        },
                    );
                    self.order.push(id);
                }
                None if machine.is_usable() => {
                    return Err("enqueue returned None on usable machine".to_owned());
                }
                None => {}
            }
            Ok(())
        }

        fn admit_one(
            &mut self,
            machine: &mut FramedDnsMachine,
            id: FramedQueryId,
            now: MonoTime,
        ) -> Result<(), String> {
            if !machine.admit(id, now) {
                return Err(format!(
                    "next_admittable returned {id:?} but admit returned false"
                ));
            }
            let Some(meta) = self.tracked.get_mut(&id) else {
                return Err(format!("admitted unknown query id {id:?}"));
            };
            if meta.admitted || meta.canceled {
                return Err(format!(
                    "admitted already-admitted or canceled query {id:?}"
                ));
            }
            meta.admitted = true;
            if !self.wire_in_flight_txids.insert(meta.txid) {
                return Err(format!(
                    "RFC 7766 §6.2.1 violation: duplicate TXID 0x{:04x} admitted in flight",
                    meta.txid
                ));
            }
            self.admitted_txids.push_back(meta.txid);
            Ok(())
        }

        fn drain_and_verify(&mut self, machine: &mut FramedDnsMachine) -> Result<(), String> {
            while let Some(ev) = machine.poll_event() {
                match ev {
                    FramedDnsEvent::Reply { id, packet } => {
                        let Some(meta) = self.tracked.remove(&id) else {
                            return Err(format!(
                                "Reply emitted for unknown or duplicate query id {id:?}"
                            ));
                        };
                        if !meta.admitted {
                            return Err("Reply emitted for unadmitted deferred query".to_owned());
                        }
                        if meta.canceled {
                            return Err("Reply emitted for canceled query".to_owned());
                        }
                        if !self.wire_in_flight_txids.remove(&meta.txid) {
                            return Err(format!(
                                "in-flight TXID 0x{:04x} missing on Reply",
                                meta.txid
                            ));
                        }
                        let matches_txid = packet.len() >= 2
                            && u16::from_be_bytes([packet[0], packet[1]]) == meta.txid;
                        if !matches_txid {
                            self.sole_mismatch_deliveries += 1;
                            if self.sole_mismatch_deliveries != 1 {
                                return Err(
                                    "delivered more than one sole-waiter mismatched/truncated reply"
                                        .to_owned(),
                                );
                            }
                            if !machine.is_closed() {
                                return Err(
                                    "machine must close immediately after sole-waiter mismatched reply"
                                        .to_owned(),
                                );
                            }
                        }
                    }
                    FramedDnsEvent::OrphanReplyDrained { id } => {
                        let Some(meta) = self.tracked.remove(&id) else {
                            return Err(format!(
                                "OrphanReplyDrained emitted for unknown query id {id:?}"
                            ));
                        };
                        if !(meta.admitted && meta.canceled) {
                            return Err(
                                "OrphanReplyDrained emitted for non-orphaned query".to_owned()
                            );
                        }
                        if !self.wire_in_flight_txids.remove(&meta.txid) {
                            return Err(format!(
                                "in-flight TXID 0x{:04x} missing on OrphanReplyDrained",
                                meta.txid
                            ));
                        }
                    }
                    FramedDnsEvent::Failed { id, error, retry } => {
                        let Some(meta) = self.tracked.remove(&id) else {
                            return Err(format!(
                                "Failed emitted for unknown or duplicate query id {id:?}"
                            ));
                        };
                        if meta.canceled {
                            return Err("Failed emitted for already-canceled query".to_owned());
                        }
                        if meta.admitted {
                            if !self.wire_in_flight_txids.remove(&meta.txid) {
                                return Err(format!(
                                    "in-flight TXID 0x{:04x} missing on Failed",
                                    meta.txid
                                ));
                            }
                            let expected = if is_retryable_framed_close(&error)
                                && (machine.completed_replies() > 0
                                    || meta.reuse == ConnReuse::Reused)
                            {
                                RetryDisposition::Retryable
                            } else {
                                RetryDisposition::Terminal
                            };
                            if retry != expected {
                                return Err(format!(
                                    "in-flight retry disposition mismatch: got {retry:?}, expected {expected:?}"
                                ));
                            }
                        } else if retry != RetryDisposition::Retryable {
                            return Err(format!(
                                "unadmitted deferred query must be Retryable, got {retry:?}"
                            ));
                        }
                    }
                    FramedDnsEvent::Closed => {
                        self.closed_events += 1;
                        if self.closed_events != 1 {
                            return Err(format!(
                                "Closed event emitted {} times (expected at most once)",
                                self.closed_events
                            ));
                        }
                        if !machine.is_closed() {
                            return Err("machine reported open after Closed event".to_owned());
                        }
                        for (_, meta) in self.tracked.drain() {
                            if !(meta.admitted && meta.canceled) {
                                return Err("live query was not settled before Closed".to_owned());
                            }
                            let _ = self.wire_in_flight_txids.remove(&meta.txid);
                        }
                    }
                }
            }
            Ok(())
        }
    }

    fn map_fuzz_error(kind: u8) -> DnsError {
        match kind % 8 {
            0 => DnsError::UnexpectedEof,
            1 => DnsError::Io {
                kind: ErrorKind::ConnectionReset,
                os_code: None,
                message: "reset".to_owned(),
            },
            2 => DnsError::Io {
                kind: ErrorKind::BrokenPipe,
                os_code: None,
                message: "pipe".to_owned(),
            },
            3 => DnsError::Io {
                kind: ErrorKind::ConnectionAborted,
                os_code: None,
                message: "aborted".to_owned(),
            },
            4 => DnsError::Io {
                kind: ErrorKind::WriteZero,
                os_code: None,
                message: "write-zero".to_owned(),
            },
            5 => DnsError::Io {
                kind: ErrorKind::TimedOut,
                os_code: None,
                message: "timed-out".to_owned(),
            },
            6 => DnsError::Io {
                kind: ErrorKind::PermissionDenied,
                os_code: None,
                message: "denied".to_owned(),
            },
            _ => DnsError::Framing(DnsFramingKind::ZeroLengthFrame),
        }
    }

    fn make_framed_query(txid: u16, extra_len: u16) -> Result<FramedDnsQuery, String> {
        let len = (2usize + usize::from(extra_len)).min(usize::from(u16::MAX));
        let mut payload = vec![0u8; len];
        payload[0..2].copy_from_slice(&txid.to_be_bytes());
        FramedDnsQuery::encode(&payload)
            .map_err(|err| format!("valid payload of len {len} failed encode: {err:?}"))
    }

    fn make_framed_packet(txid: u16, extra_len: u16) -> Vec<u8> {
        let len = (2usize + usize::from(extra_len)).min(usize::from(u16::MAX));
        let mut payload = vec![0u8; len];
        payload[0..2].copy_from_slice(&txid.to_be_bytes());
        encode_tcp_frame(&payload).unwrap_or_default()
    }

    fn feed_read_bytes(
        machine: &mut FramedDnsMachine,
        bytes: &[u8],
        chunk_size: usize,
        now: MonoTime,
    ) -> Result<(), String> {
        let chunk_size = chunk_size.max(1);
        let mut offset = 0usize;
        while offset < bytes.len() && !machine.is_closed() {
            let dst = machine.read_buffer();
            if dst.len() > MAX_DNS_TCP_FRAME_BYTES {
                return Err(format!(
                    "read_buffer len {} exceeded MAX_DNS_TCP_FRAME_BYTES ({MAX_DNS_TCP_FRAME_BYTES})",
                    dst.len()
                ));
            }
            if dst.is_empty() {
                return Err("open FramedDnsMachine returned empty read_buffer".to_owned());
            }
            let take = (bytes.len() - offset).min(chunk_size).min(dst.len());
            dst[..take].copy_from_slice(&bytes[offset..offset + take]);
            offset += take;
            machine.on_bytes_read(take, now);
        }
        Ok(())
    }

    /// Execute an arbitrary synchronous operation sequence against
    /// [`FramedDnsMachine`], checking RFC 7766 / RFC 7858 framing, TXID
    /// uniqueness, orphan accounting, shadow-state parity, retry
    /// classification, and terminal close invariants after every step.
    pub fn run_framed_dns_machine_sequence(
        idle_timeout_ms: u64,
        max_in_flight: usize,
        ops: &[FuzzFramedMachineOp],
    ) -> Result<(), String> {
        let cap = max_in_flight.clamp(1, 8);
        let idle_timeout = Duration::from_millis(idle_timeout_ms.min(60_000));
        let mut now = MonoTime::ZERO;
        let mut machine = FramedDnsMachine::new(now, idle_timeout, cap);
        let mut oracle = FuzzOracleState::default();
        let mut outbound_wire: Vec<u8> = Vec::new();

        for op in ops.iter().take(64) {
            match op {
                FuzzFramedMachineOp::EnqueueValid {
                    txid,
                    payload_len,
                    reuse,
                } => {
                    let query = make_framed_query(*txid, *payload_len)?;
                    if query.txid() != *txid {
                        return Err(format!(
                            "FramedDnsQuery::encode txid mismatch: got 0x{:04x}, expected 0x{:04x}",
                            query.txid(),
                            *txid
                        ));
                    }
                    let reuse = if *reuse {
                        ConnReuse::Reused
                    } else {
                        ConnReuse::Fresh
                    };
                    oracle.record_enqueue(&mut machine, query, *txid, reuse)?;
                }
                FuzzFramedMachineOp::EnqueueRaw { raw, reuse } => {
                    let reuse = if *reuse {
                        ConnReuse::Reused
                    } else {
                        ConnReuse::Fresh
                    };
                    match FramedDnsQuery::from_wire_frame(raw.clone()) {
                        Ok(query) => {
                            let txid = query.txid();
                            if query.as_bytes() != raw.as_slice() {
                                return Err("from_wire_frame mutated wire bytes".to_owned());
                            }
                            oracle.record_enqueue(&mut machine, query, txid, reuse)?;
                        }
                        Err(err) => {
                            let ok_err = if raw.len() < TCP_LENGTH_PREFIX_LEN + 2 {
                                matches!(
                                    err,
                                    DnsError::Framing(DnsFramingKind::QueryFrameTooShort { actual })
                                        if actual == raw.len().saturating_sub(TCP_LENGTH_PREFIX_LEN)
                                )
                            } else {
                                err == DnsError::Wire(DnsWireKind::InvalidTcpFrameLength)
                            };
                            if !ok_err {
                                return Err(format!(
                                    "unexpected from_wire_frame error for raw len {}: {err:?}",
                                    raw.len()
                                ));
                            }
                        }
                    }
                }
                FuzzFramedMachineOp::AdmitNext => {
                    if let Some(id) = machine.next_admittable() {
                        oracle.admit_one(&mut machine, id, now)?;
                    }
                }
                FuzzFramedMachineOp::AdmitAll => {
                    while let Some(id) = machine.next_admittable() {
                        oracle.admit_one(&mut machine, id, now)?;
                    }
                }
                FuzzFramedMachineOp::Cancel { idx } => {
                    if !oracle.order.is_empty() {
                        let id = oracle.order[usize::from(*idx) % oracle.order.len()];
                        let was_open = !machine.is_closed();
                        let changed = machine.cancel(id);
                        if let Some(meta) = oracle.tracked.get_mut(&id) {
                            if was_open && !meta.canceled && !changed {
                                return Err(format!(
                                    "cancel returned false for live tracked query {id:?}"
                                ));
                            }
                            if changed {
                                if meta.canceled {
                                    return Err(
                                        "cancel returned true twice for same query".to_owned()
                                    );
                                }
                                meta.canceled = true;
                                if !meta.admitted {
                                    oracle.tracked.remove(&id);
                                }
                            }
                        } else if changed {
                            return Err("cancel returned true for untracked query".to_owned());
                        }
                    }
                }
                FuzzFramedMachineOp::WriteStep {
                    max_bytes,
                    write_zero,
                } => {
                    if *write_zero {
                        machine.on_bytes_written(0);
                    } else {
                        let pending = machine.pending_write();
                        if !pending.is_empty() {
                            let take = pending.len().min(usize::from(*max_bytes).max(1));
                            outbound_wire.extend_from_slice(&pending[..take]);
                            machine.on_bytes_written(take);
                        }
                    }
                }
                FuzzFramedMachineOp::Flush => machine.on_flushed(),
                FuzzFramedMachineOp::WriteError { kind } => {
                    machine.on_write_error(map_fuzz_error(*kind));
                }
                FuzzFramedMachineOp::ReadValidReply {
                    txid,
                    extra_len,
                    chunk_size,
                } => {
                    let frame = make_framed_packet(*txid, *extra_len);
                    feed_read_bytes(&mut machine, &frame, usize::from(*chunk_size).max(1), now)?;
                }
                FuzzFramedMachineOp::ReadRaw { bytes, chunk_size } => {
                    let capped = &bytes[..bytes.len().min(128)];
                    feed_read_bytes(&mut machine, capped, usize::from(*chunk_size).max(1), now)?;
                }
                FuzzFramedMachineOp::ReadEof => machine.on_bytes_read(0, now),
                FuzzFramedMachineOp::ReadError { kind } => {
                    machine.on_read_error(map_fuzz_error(*kind));
                }
                FuzzFramedMachineOp::AdvanceTime { ms, check_timeout } => {
                    now = now.saturating_add(Duration::from_millis((*ms).min(120_000)));
                    if *check_timeout {
                        let expected_close = machine.idle_deadline().is_some_and(|d| now >= d);
                        let closed_now = machine.on_timeout(now);
                        if closed_now != expected_close {
                            return Err(format!(
                                "on_timeout returned {closed_now}, expected {expected_close}"
                            ));
                        }
                    }
                }
                FuzzFramedMachineOp::SaturateClock => {
                    now = MonoTime::MAX;
                    let _ = machine.on_timeout(now);
                }
                FuzzFramedMachineOp::Retire => {
                    oracle.retired = true;
                    machine.on_retire();
                    if oracle.wire_in_flight_txids.is_empty()
                        && machine.pending_write().is_empty()
                        && !machine.needs_flush()
                        && !machine.is_closed()
                    {
                        return Err("idle retired machine must close immediately".to_owned());
                    }
                }
                FuzzFramedMachineOp::Shutdown => machine.on_shutdown(),
            }

            oracle.drain_and_verify(&mut machine)?;

            // Global & exact shadow-state invariants after every single transition.
            if machine.in_flight_len() > cap {
                return Err(format!(
                    "in_flight exceeded max_in_flight ({} > {cap})",
                    machine.in_flight_len()
                ));
            }
            if machine.in_flight_len() != oracle.wire_in_flight_txids.len() {
                return Err(format!(
                    "in_flight_len {} != shadow {}",
                    machine.in_flight_len(),
                    oracle.wire_in_flight_txids.len()
                ));
            }
            let expected_deferred = oracle.deferred_count();
            if machine.deferred_len() != expected_deferred {
                return Err(format!(
                    "deferred_len {} != shadow {expected_deferred}",
                    machine.deferred_len()
                ));
            }
            let expected_orphaned = oracle.orphaned_count();
            if machine.orphaned_in_flight() != expected_orphaned {
                return Err(format!(
                    "orphaned_in_flight {} != shadow {expected_orphaned}",
                    machine.orphaned_in_flight()
                ));
            }
            let expected_usable = !machine.is_closed() && !oracle.retired && expected_orphaned == 0;
            if machine.is_usable() != expected_usable {
                return Err(format!(
                    "is_usable {} != shadow {expected_usable}",
                    machine.is_usable()
                ));
            }
            if !machine.is_closed() {
                if machine.has_only_orphaned_in_flight() {
                    return Err(
                        "open machine must never remain with only orphaned in-flight queries"
                            .to_owned(),
                    );
                }
                let expected_idle = expected_deferred == 0
                    && machine.in_flight_len() == 0
                    && machine.pending_write().is_empty()
                    && !machine.needs_flush();
                if machine.idle_deadline().is_some() != expected_idle {
                    return Err(format!(
                        "idle_deadline presence {} != expected_idle {expected_idle}",
                        machine.idle_deadline().is_some()
                    ));
                }
            } else if machine.is_usable()
                || !machine.pending_write().is_empty()
                || machine.needs_flush()
                || machine.idle_deadline().is_some()
                || machine.in_flight_len() != 0
                || machine.deferred_len() != 0
                || machine.orphaned_in_flight() != 0
            {
                return Err("closed machine retained non-terminal state".to_owned());
            }
            if machine.read_buf_len() > MAX_DNS_TCP_FRAME_BYTES {
                return Err(format!(
                    "read_buf_len {} exceeded MAX_DNS_TCP_FRAME_BYTES ({MAX_DNS_TCP_FRAME_BYTES})",
                    machine.read_buf_len()
                ));
            }
            let max_pending_bytes = (cap + 1) * MAX_DNS_TCP_FRAME_BYTES;
            if machine.pending_write().len() > max_pending_bytes {
                return Err(format!(
                    "pending_write len {} exceeded bounded cap {max_pending_bytes}",
                    machine.pending_write().len()
                ));
            }
            if machine.write_buf_capacity() > 2 * max_pending_bytes {
                return Err(format!(
                    "write_buf_capacity {} exceeded 2x bounded cap {}",
                    machine.write_buf_capacity(),
                    2 * max_pending_bytes
                ));
            }
        }

        // Shutdown teardown must settle every remaining query and emit Closed exactly once.
        machine.on_shutdown();
        machine.on_shutdown();
        oracle.drain_and_verify(&mut machine)?;
        if oracle.closed_events != 1
            || !oracle.tracked.is_empty()
            || !oracle.wire_in_flight_txids.is_empty()
        {
            return Err(format!(
                "teardown invariant violated: closed_events={}, tracked={}, txids={}",
                oracle.closed_events,
                oracle.tracked.len(),
                oracle.wire_in_flight_txids.len()
            ));
        }

        // Every complete frame emitted onto the wire must be structurally valid
        // and carry the exact TXID order of admitted queries.
        let mut off = 0usize;
        while off < outbound_wire.len() {
            match decode_tcp_frame(&outbound_wire[off..]) {
                TcpFrameDecode::Ready { frame, consumed } => {
                    if frame.len() < 2 || consumed != TCP_LENGTH_PREFIX_LEN + frame.len() {
                        return Err(format!(
                            "emitted outbound TCP frame has invalid length {} (consumed {consumed})",
                            frame.len()
                        ));
                    }
                    let wire_txid = u16::from_be_bytes([frame[0], frame[1]]);
                    let Some(expected_txid) = oracle.admitted_txids.pop_front() else {
                        return Err(format!(
                            "wire emitted extra frame with TXID 0x{wire_txid:04x} beyond admitted list"
                        ));
                    };
                    if wire_txid != expected_txid {
                        return Err(format!(
                            "wire TXID order mismatch: got 0x{wire_txid:04x}, expected 0x{expected_txid:04x}"
                        ));
                    }
                    off += consumed;
                }
                TcpFrameDecode::Incomplete { .. } => break,
                TcpFrameDecode::InvalidLength => {
                    return Err(
                        "FramedDnsMachine emitted zero-length outbound TCP frame".to_owned()
                    );
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_query_frame(txid: u16, tag: u8) -> FramedDnsQuery {
        let mut pkt = vec![0u8; 12];
        pkt[0..2].copy_from_slice(&txid.to_be_bytes());
        pkt[2] = 0x01; // RD
        pkt[11] = tag;
        FramedDnsQuery::encode(&pkt).expect("12-byte DNS query fits u16")
    }

    fn make_reply_frame(txid: u16, tag: u8) -> Vec<u8> {
        let mut pkt = vec![0u8; 12];
        pkt[0..2].copy_from_slice(&txid.to_be_bytes());
        pkt[2] = 0x81; // QR | RD
        pkt[3] = 0x80; // RA
        pkt[11] = tag;
        encode_tcp_frame(&pkt).expect("12-byte DNS reply fits u16")
    }

    fn feed_chunks(machine: &mut FramedDnsMachine, bytes: &[u8], chunk_size: usize, now: MonoTime) {
        let mut offset = 0usize;
        while offset < bytes.len() && !machine.is_closed() {
            let dst = machine.read_buffer();
            let n = (bytes.len() - offset).min(chunk_size).min(dst.len());
            dst[..n].copy_from_slice(&bytes[offset..offset + n]);
            offset += n;
            machine.on_bytes_read(n, now);
        }
    }

    fn drain_all_events(machine: &mut FramedDnsMachine) -> Vec<FramedDnsEvent> {
        let mut out = Vec::new();
        while let Some(ev) = machine.poll_event() {
            out.push(ev);
        }
        out
    }

    #[test]
    fn pipelining_out_of_order_demux_txid_collision_and_fifo_fairness() {
        //= references/rfc/rfc7766.txt#section-6.2.1
        //= type=test
        //# When sending multiple queries over a TCP connection, clients MUST NOT
        //# reuse the DNS Message ID of an in-flight query on that connection in
        //# order to avoid Message ID collisions.  This is especially important
        //# if the server could be performing out-of-order processing (see
        //# Section 7).
        //= references/rfc/rfc7766.txt#section-6.2.1.1
        //= type=test
        //# In order to achieve performance on par with UDP, DNS clients SHOULD
        //# pipeline their queries.  When a DNS client sends multiple queries to
        //# a server, it SHOULD NOT wait for an outstanding reply before sending
        //# the next query.
        //= references/rfc/rfc7766.txt#section-7
        //= type=test
        //# Since pipelined responses can arrive out of order, clients MUST match
        //# responses to outstanding queries on the same TCP connection using the
        //# Message ID.  If the response contains a question section, the client
        //# MUST match the QNAME, QCLASS, and QTYPE fields.
        let t0 = MonoTime::ZERO;
        let mut m = FramedDnsMachine::new(t0, Duration::from_secs(10), 2);

        // Q1 (0x1111, tag 1), Q2 (0x1111, tag 2 - collides!), Q3 (0x1111, tag 3 - collides!),
        // Q4 (0x2222, tag 4), Q5 (0x3333, tag 5 - capacity blocked at max_in_flight=2).
        let q1 = m
            .enqueue(make_query_frame(0x1111, 1), ConnReuse::Fresh)
            .unwrap();
        let q2 = m
            .enqueue(make_query_frame(0x1111, 2), ConnReuse::Reused)
            .unwrap();
        let q3 = m
            .enqueue(make_query_frame(0x1111, 3), ConnReuse::Reused)
            .unwrap();
        let q4 = m
            .enqueue(make_query_frame(0x2222, 4), ConnReuse::Reused)
            .unwrap();
        let q5 = m
            .enqueue(make_query_frame(0x3333, 5), ConnReuse::Reused)
            .unwrap();

        // Admit skips colliding Q2 and Q3, pipelines Q1 + Q4, and stops at max_in_flight=2.
        assert_eq!(m.admit_ready(t0), 2);
        assert_eq!(m.in_flight_len(), 2);
        assert_eq!(m.deferred_len(), 3);
        assert!(m.needs_flush());
        assert_eq!(m.idle_deadline(), None);

        // Verify the two frames written onto the wire carry distinct TXIDs 0x1111 and 0x2222.
        let wire = m.pending_write().to_vec();
        let TcpFrameDecode::Ready {
            frame: f1,
            consumed: c1,
        } = decode_tcp_frame(&wire)
        else {
            panic!("expected first frame");
        };
        let TcpFrameDecode::Ready {
            frame: f2,
            consumed: c2,
        } = decode_tcp_frame(&wire[c1..])
        else {
            panic!("expected second frame");
        };
        assert_eq!(c1 + c2, wire.len());
        assert_eq!(u16::from_be_bytes([f1[0], f1[1]]), 0x1111);
        assert_eq!(f1[11], 1);
        assert_eq!(u16::from_be_bytes([f2[0], f2[1]]), 0x2222);
        assert_eq!(f2[11], 4);
        m.on_bytes_written(wire.len());
        m.on_flushed();
        assert!(m.pending_write().is_empty());

        // Reply OUT OF ORDER to Q4 (0x2222) first, delivered 1 byte at a time!
        let t1 = t0.saturating_add(Duration::from_millis(50));
        feed_chunks(&mut m, &make_reply_frame(0x2222, 4), 1, t1);
        let evs = drain_all_events(&mut m);
        assert_eq!(evs.len(), 1);
        assert!(
            matches!(&evs[0], FramedDnsEvent::Reply { id, packet } if *id == q4 && packet[11] == 4)
        );

        // Now Q5 (0x3333) is admittable while Q2/Q3 remain blocked by Q1's 0x1111!
        assert_eq!(m.next_admittable(), Some(q5));
        assert_eq!(m.admit_ready(t1), 1);
        let w2 = m.pending_write().to_vec();
        m.on_bytes_written(w2.len());
        m.on_flushed();

        // Reply to Q1 (0x1111) -> frees TXID 0x1111 so Q2 (FIFO ahead of Q3!) is admitted!
        let t2 = t1.saturating_add(Duration::from_millis(50));
        feed_chunks(&mut m, &make_reply_frame(0x1111, 1), 3, t2);
        let evs = drain_all_events(&mut m);
        assert!(
            matches!(&evs[0], FramedDnsEvent::Reply { id, packet } if *id == q1 && packet[11] == 1)
        );
        assert_eq!(
            m.next_admittable(),
            Some(q2),
            "colliding deferred queries must preserve FIFO order (Q2 before Q3)"
        );
        assert_eq!(m.admit_ready(t2), 1);
        let w3 = m.pending_write().to_vec();
        m.on_bytes_written(w3.len());
        m.on_flushed();

        // Coalesce replies for Q5 and Q2 in a single read chunk -> Q3 finally unblocks.
        let mut combined = make_reply_frame(0x3333, 5);
        combined.extend_from_slice(&make_reply_frame(0x1111, 2));
        let t3 = t2.saturating_add(Duration::from_millis(50));
        feed_chunks(&mut m, &combined, 64, t3);
        let evs = drain_all_events(&mut m);
        assert_eq!(evs.len(), 2);
        assert!(
            matches!(&evs[0], FramedDnsEvent::Reply { id, packet } if *id == q5 && packet[11] == 5)
        );
        assert!(
            matches!(&evs[1], FramedDnsEvent::Reply { id, packet } if *id == q2 && packet[11] == 2)
        );

        assert_eq!(m.next_admittable(), Some(q3));
        assert_eq!(m.admit_ready(t3), 1);
        let w4 = m.pending_write().to_vec();
        m.on_bytes_written(w4.len());
        m.on_flushed();

        let t4 = t3.saturating_add(Duration::from_millis(50));
        feed_chunks(&mut m, &make_reply_frame(0x1111, 3), 64, t4);
        let evs = drain_all_events(&mut m);
        assert!(
            matches!(&evs[0], FramedDnsEvent::Reply { id, packet } if *id == q3 && packet[11] == 3)
        );
        assert_eq!(m.completed_replies(), 5);
        assert_eq!(
            m.idle_deadline(),
            Some(t4.saturating_add(Duration::from_secs(10)))
        );
    }

    #[test]
    fn cancellation_pre_wire_sibling_orphan_recovery_and_all_orphaned_eviction() {
        let t0 = MonoTime::ZERO;
        let mut m = FramedDnsMachine::new(t0, Duration::from_secs(10), 4);

        let q1 = m
            .enqueue(make_query_frame(0xAAAA, 1), ConnReuse::Fresh)
            .unwrap();
        let q_def = m
            .enqueue(make_query_frame(0xAAAA, 2), ConnReuse::Reused)
            .unwrap();
        assert_eq!(m.admit_ready(t0), 1);

        // Cancel deferred colliding query before wire admission -> stays usable, idempotent.
        assert!(m.cancel(q_def));
        assert!(!m.cancel(q_def));
        assert!(m.is_usable());
        assert_eq!(m.deferred_len(), 0);
        assert_eq!(m.orphaned_in_flight(), 0);

        // Admit Q2 + Q_orphan alongside Q1.
        let q2 = m
            .enqueue(make_query_frame(0xBBBB, 3), ConnReuse::Reused)
            .unwrap();
        let q_orphan = m
            .enqueue(make_query_frame(0xCCCC, 4), ConnReuse::Reused)
            .unwrap();
        assert_eq!(m.admit_ready(t0), 2);
        let w = m.pending_write().to_vec();
        m.on_bytes_written(w.len());
        m.on_flushed();

        // Cancel Q_orphan while Q1 & Q2 are live -> tainted, rejects new queries, siblings live.
        assert!(m.cancel(q_orphan));
        assert!(!m.cancel(q_orphan));
        assert!(!m.is_usable());
        assert!(!m.is_closed());
        assert_eq!(m.orphaned_in_flight(), 1);
        assert_eq!(
            m.enqueue(make_query_frame(0xDDDD, 5), ConnReuse::Reused),
            None
        );

        // Late reply for Q_orphan clears taint and restores usability.
        let t1 = t0.saturating_add(Duration::from_millis(10));
        feed_chunks(&mut m, &make_reply_frame(0xCCCC, 4), 64, t1);
        assert_eq!(
            drain_all_events(&mut m),
            vec![FramedDnsEvent::OrphanReplyDrained { id: q_orphan }]
        );
        assert!(m.is_usable());
        assert_eq!(m.orphaned_in_flight(), 0);

        // Answer Q1 + Q2.
        feed_chunks(&mut m, &make_reply_frame(0xAAAA, 1), 64, t1);
        feed_chunks(&mut m, &make_reply_frame(0xBBBB, 3), 64, t1);
        let q12 = drain_all_events(&mut m);
        assert_eq!(q12.len(), 2);
        assert!(
            matches!(&q12[0], FramedDnsEvent::Reply { id, packet } if *id == q1 && packet[11] == 1)
        );
        assert!(
            matches!(&q12[1], FramedDnsEvent::Reply { id, packet } if *id == q2 && packet[11] == 3)
        );

        // Test 2-frames-in-one-read where frame 1 completes the last live sibling
        // and frame 2 in the SAME chunk drains the orphan -> stays open and healthy!
        let qa = m
            .enqueue(make_query_frame(0x1010, 6), ConnReuse::Reused)
            .unwrap();
        let qb = m
            .enqueue(make_query_frame(0x2020, 7), ConnReuse::Reused)
            .unwrap();
        assert_eq!(m.admit_ready(t1), 2);
        let w2 = m.pending_write().to_vec();
        m.on_bytes_written(w2.len());
        m.on_flushed();
        assert!(m.cancel(qb));
        assert!(!m.is_usable());

        let mut both = make_reply_frame(0x1010, 6);
        both.extend_from_slice(&make_reply_frame(0x2020, 7));
        feed_chunks(&mut m, &both, 64, t1);
        let evs = drain_all_events(&mut m);
        assert_eq!(evs.len(), 2);
        assert!(matches!(&evs[0], FramedDnsEvent::Reply { id, .. } if *id == qa));
        assert_eq!(evs[1], FramedDnsEvent::OrphanReplyDrained { id: qb });
        assert!(m.is_usable());
        assert!(!m.is_closed());

        // Test coalesced `[Reply(live_sibling), MismatchedFrame]` when only an
        // orphan remains: delivers live reply and closes WITHOUT emitting a
        // misleading `OrphanReplyDrained` for mismatched bytes.
        {
            let mut m_mis = FramedDnsMachine::new(t1, Duration::from_secs(10), 4);
            let q_live = m_mis
                .enqueue(make_query_frame(0x3030, 1), ConnReuse::Reused)
                .unwrap();
            let q_orph = m_mis
                .enqueue(make_query_frame(0x4040, 2), ConnReuse::Reused)
                .unwrap();
            assert_eq!(m_mis.admit_ready(t1), 2);
            assert!(m_mis.cancel(q_orph));

            let mut coalesced = make_reply_frame(0x3030, 1);
            coalesced.extend_from_slice(&make_reply_frame(0x9999, 9));
            feed_chunks(&mut m_mis, &coalesced, 64, t1);
            let evs = drain_all_events(&mut m_mis);
            assert_eq!(evs.len(), 2);
            assert!(matches!(&evs[0], FramedDnsEvent::Reply { id, .. } if *id == q_live));
            assert_eq!(evs[1], FramedDnsEvent::Closed);
            assert!(m_mis.is_closed());
        }

        // Finally, cancel the sole in-flight query -> immediate graceful close.
        let q_sole = m
            .enqueue(make_query_frame(0xEEEE, 8), ConnReuse::Reused)
            .unwrap();
        assert_eq!(m.admit_ready(t1), 1);
        assert!(m.cancel(q_sole));
        assert!(m.is_closed());
        assert_eq!(drain_all_events(&mut m), vec![FramedDnsEvent::Closed]);
    }

    #[test]
    fn deferred_query_is_not_admitted_while_tainted_and_retries_if_live_sibling_finishes() {
        let t0 = MonoTime::ZERO;
        let mut m = FramedDnsMachine::new(t0, Duration::from_secs(10), 2);
        let q1 = m
            .enqueue(make_query_frame(0x0001, 1), ConnReuse::Fresh)
            .unwrap();
        let q2 = m
            .enqueue(make_query_frame(0x0002, 2), ConnReuse::Reused)
            .unwrap();
        let q3 = m
            .enqueue(make_query_frame(0x0003, 3), ConnReuse::Reused)
            .unwrap();
        assert_eq!(m.admit_ready(t0), 2);

        // Q1 becomes orphaned while Q2 is live and Q3 is deferred.
        assert!(m.cancel(q1));
        assert_eq!(m.next_admittable(), None);

        // Q2 finishes -> only orphan Q1 remains -> connection closes immediately and Q3 is Retryable!
        feed_chunks(&mut m, &make_reply_frame(0x0002, 2), 64, t0);
        let evs = drain_all_events(&mut m);
        assert_eq!(evs.len(), 3);
        assert!(matches!(&evs[0], FramedDnsEvent::Reply { id, .. } if *id == q2));
        assert_eq!(
            evs[1],
            FramedDnsEvent::Failed {
                id: q3,
                error: DnsError::UnexpectedEof,
                retry: RetryDisposition::Retryable,
            }
        );
        assert_eq!(evs[2], FramedDnsEvent::Closed);
    }

    #[test]
    fn idle_timeout_exact_boundary_activity_reset_and_monotime_max_saturation() {
        //= references/rfc/rfc7766.txt#section-6.2.3
        //= type=test
        //# To mitigate the risk of unintentional server overload, DNS clients
        //# MUST take care to minimise the idle time of established DNS-over-TCP
        //# sessions made to any individual server.  DNS clients SHOULD close the
        //# TCP connection of an idle session, unless an idle timeout has been
        //# established using some other signalling mechanism, for example,
        //# [edns-tcp-keepalive].
        let t0 = MonoTime::ZERO;
        let idle = Duration::from_secs(10);
        let mut m = FramedDnsMachine::new(t0, idle, 4);

        assert_eq!(m.idle_deadline(), Some(t0.saturating_add(idle)));
        // 1 ms early does not close.
        assert!(!m.on_timeout(t0.saturating_add(Duration::from_millis(9_999))));
        assert!(!m.is_closed());

        // Activity at t=9.999s resets idle deadline; idle_deadline is None while flush pending.
        let t1 = t0.saturating_add(Duration::from_millis(9_999));
        let q1 = m
            .enqueue(make_query_frame(0x1001, 1), ConnReuse::Fresh)
            .unwrap();
        assert_eq!(m.admit_ready(t1), 1);
        assert_eq!(m.idle_deadline(), None);
        let w = m.pending_write().to_vec();
        m.on_bytes_written(w.len());
        // Still needs flush -> not idle yet even if reply arrives early.
        let t2 = t1.saturating_add(Duration::from_millis(1));
        feed_chunks(&mut m, &make_reply_frame(0x1001, 1), 64, t2);
        assert!(
            matches!(drain_all_events(&mut m)[0], FramedDnsEvent::Reply { id, .. } if id == q1)
        );
        assert_eq!(m.idle_deadline(), None);
        m.on_flushed();

        let expected_deadline = t2.saturating_add(idle);
        assert_eq!(m.idle_deadline(), Some(expected_deadline));
        assert!(!m.on_timeout(t2.saturating_add(Duration::from_secs(5))));
        assert!(m.on_timeout(expected_deadline));
        assert!(m.is_closed());
        assert_eq!(drain_all_events(&mut m), vec![FramedDnsEvent::Closed]);

        // Zero idle timeout expires immediately when idle.
        let mut m_zero = FramedDnsMachine::new(t0, Duration::ZERO, 1);
        assert_eq!(m_zero.idle_deadline(), Some(t0));
        assert!(m_zero.on_timeout(t0));
        assert!(m_zero.is_closed());

        // MonoTime::MAX overflow parks cleanly without premature eviction;
        // zero idle timeout at MonoTime::MAX still expires immediately.
        let mut m_max = FramedDnsMachine::new(MonoTime::MAX, Duration::from_secs(30), 2);
        assert_eq!(m_max.idle_deadline(), None);
        assert!(!m_max.on_timeout(MonoTime::MAX));
        assert!(!m_max.is_closed());

        let mut m_max_zero = FramedDnsMachine::new(MonoTime::MAX, Duration::ZERO, 2);
        assert_eq!(m_max_zero.idle_deadline(), Some(MonoTime::MAX));
        assert!(m_max_zero.on_timeout(MonoTime::MAX));
        assert!(m_max_zero.is_closed());
    }

    #[test]
    fn rfc7766_close_retry_classification_fresh_vs_reused_vs_productive_and_framing() {
        //= references/rfc/rfc7766.txt#section-6.2.4
        //= type=test
        //# DNS clients SHOULD retry unanswered queries if the connection closes
        //# before receiving all outstanding responses.
        //= references/rfc/rfc7858.txt#section-3.4
        //= type=test
        //# As with current DNS over TCP, clients
        //# MUST handle abrupt closes and be prepared to reestablish connections
        //# and/or retry queries.
        let t0 = MonoTime::ZERO;

        // 1. Fresh connection with 0 completed replies + EOF -> Terminal (no error masking),
        //    while deferred (never written) query is Retryable.
        {
            let mut m = FramedDnsMachine::new(t0, Duration::from_secs(10), 1);
            let q_fresh = m
                .enqueue(make_query_frame(0x0101, 1), ConnReuse::Fresh)
                .unwrap();
            let q_def = m
                .enqueue(make_query_frame(0x0102, 2), ConnReuse::Fresh)
                .unwrap();
            assert_eq!(m.admit_ready(t0), 1);
            m.on_bytes_read(0, t0);
            let evs = drain_all_events(&mut m);
            assert_eq!(
                evs,
                vec![
                    FramedDnsEvent::Failed {
                        id: q_def,
                        error: DnsError::UnexpectedEof,
                        retry: RetryDisposition::Retryable,
                    },
                    FramedDnsEvent::Failed {
                        id: q_fresh,
                        error: DnsError::UnexpectedEof,
                        retry: RetryDisposition::Terminal,
                    },
                    FramedDnsEvent::Closed,
                ]
            );
        }

        // 2. Reused connection with 0 completed replies + ConnectionReset -> Retryable.
        {
            let mut m = FramedDnsMachine::new(t0, Duration::from_secs(10), 2);
            let q_reused = m
                .enqueue(make_query_frame(0x0201, 1), ConnReuse::Reused)
                .unwrap();
            assert_eq!(m.admit_ready(t0), 1);
            let err = DnsError::Io {
                kind: ErrorKind::ConnectionReset,
                os_code: None,
                message: "reset".to_owned(),
            };
            m.on_read_error(err.clone());
            let evs = drain_all_events(&mut m);
            assert_eq!(
                evs,
                vec![
                    FramedDnsEvent::Failed {
                        id: q_reused,
                        error: err,
                        retry: RetryDisposition::Retryable,
                    },
                    FramedDnsEvent::Closed,
                ]
            );
        }

        // 3. Fresh query on a connection that already completed 1 sibling reply ->
        //    abrupt EOF becomes Retryable (legacy close-after-one server).
        {
            let mut m = FramedDnsMachine::new(t0, Duration::from_secs(10), 2);
            let q1 = m
                .enqueue(make_query_frame(0x0301, 1), ConnReuse::Fresh)
                .unwrap();
            let q2 = m
                .enqueue(make_query_frame(0x0302, 2), ConnReuse::Fresh)
                .unwrap();
            assert_eq!(m.admit_ready(t0), 2);
            feed_chunks(&mut m, &make_reply_frame(0x0301, 1), 64, t0);
            assert!(
                matches!(drain_all_events(&mut m)[0], FramedDnsEvent::Reply { id, .. } if id == q1)
            );

            m.on_bytes_read(0, t0);
            let evs = drain_all_events(&mut m);
            assert_eq!(
                evs,
                vec![
                    FramedDnsEvent::Failed {
                        id: q2,
                        error: DnsError::UnexpectedEof,
                        retry: RetryDisposition::Retryable,
                    },
                    FramedDnsEvent::Closed,
                ]
            );
        }

        // 4. Framing error (ZeroLengthFrame) is ALWAYS Terminal even on a reused/productive conn.
        {
            let mut m = FramedDnsMachine::new(t0, Duration::from_secs(10), 2);
            let q1 = m
                .enqueue(make_query_frame(0x0401, 1), ConnReuse::Reused)
                .unwrap();
            assert_eq!(m.admit_ready(t0), 1);
            feed_chunks(&mut m, &[0x00, 0x00], 2, t0);
            let evs = drain_all_events(&mut m);
            assert_eq!(
                evs,
                vec![
                    FramedDnsEvent::Failed {
                        id: q1,
                        error: DnsError::Framing(DnsFramingKind::ZeroLengthFrame),
                        retry: RetryDisposition::Terminal,
                    },
                    FramedDnsEvent::Closed,
                ]
            );
        }

        // 5. WriteZero closes with Io(WriteZero); non-retryable I/O error (PermissionDenied) is Terminal.
        {
            let mut m = FramedDnsMachine::new(t0, Duration::from_secs(10), 2);
            let q1 = m
                .enqueue(make_query_frame(0x0501, 1), ConnReuse::Reused)
                .unwrap();
            assert_eq!(m.admit_ready(t0), 1);
            m.on_bytes_written(0);
            let evs = drain_all_events(&mut m);
            assert!(matches!(
                &evs[0],
                FramedDnsEvent::Failed {
                    id,
                    error: DnsError::Io { kind: ErrorKind::WriteZero, .. },
                    retry: RetryDisposition::Retryable,
                } if *id == q1
            ));
            assert_eq!(evs[1], FramedDnsEvent::Closed);

            let mut m2 = FramedDnsMachine::new(t0, Duration::from_secs(10), 2);
            let q2 = m2
                .enqueue(make_query_frame(0x0502, 2), ConnReuse::Reused)
                .unwrap();
            assert_eq!(m2.admit_ready(t0), 1);
            m2.on_write_error(DnsError::Io {
                kind: ErrorKind::PermissionDenied,
                os_code: None,
                message: "denied".to_owned(),
            });
            let evs2 = drain_all_events(&mut m2);
            assert!(matches!(
                &evs2[0],
                FramedDnsEvent::Failed {
                    id,
                    retry: RetryDisposition::Terminal,
                    ..
                } if *id == q2
            ));
        }
    }

    #[test]
    fn desync_frames_and_unsolicited_idle_bytes_chunk_invariance() {
        let t0 = MonoTime::ZERO;

        // 1a. Unsolicited complete frame on idle connection closes gracefully.
        {
            let mut m = FramedDnsMachine::new(t0, Duration::from_secs(10), 2);
            feed_chunks(&mut m, &make_reply_frame(0x9999, 1), 64, t0);
            assert!(m.is_closed());
            assert_eq!(drain_all_events(&mut m), vec![FramedDnsEvent::Closed]);
            assert_eq!(m.terminal_error(), Some(&DnsError::UnexpectedEof));
        }

        // 1b. Unsolicited PARTIAL bytes (e.g. `[0xFF, 0xFF]`) on idle connection
        //     must close immediately rather than leaving `is_usable() == true`
        //     with a desynchronized read buffer.
        {
            let mut m = FramedDnsMachine::new(t0, Duration::from_secs(10), 2);
            feed_chunks(&mut m, &[0xFF, 0xFF], 2, t0);
            assert!(m.is_closed());
            assert!(!m.is_usable());
            assert_eq!(drain_all_events(&mut m), vec![FramedDnsEvent::Closed]);
        }

        // 1c. Trailing unsolicited bytes coalesced after the last in-flight reply
        //     deliver that reply and immediately close with the same `Graceful`
        //     reason regardless of chunk boundaries (including trailing `[0x00, 0x00]`).
        for trailing in [&[0xFFu8, 0xFF][..], &[0x00u8, 0x00][..]] {
            // Single coalesced read
            let mut m1 = FramedDnsMachine::new(t0, Duration::from_secs(10), 2);
            let q1 = m1
                .enqueue(make_query_frame(0x1234, 1), ConnReuse::Reused)
                .unwrap();
            assert_eq!(m1.admit_ready(t0), 1);
            let mut payload = make_reply_frame(0x1234, 1);
            payload.extend_from_slice(trailing);
            feed_chunks(&mut m1, &payload, 64, t0);
            let evs1 = drain_all_events(&mut m1);
            assert_eq!(evs1.len(), 2);
            assert!(
                matches!(&evs1[0], FramedDnsEvent::Reply { id, packet } if *id == q1 && packet[11] == 1)
            );
            assert_eq!(evs1[1], FramedDnsEvent::Closed);
            assert_eq!(m1.terminal_error(), Some(&DnsError::UnexpectedEof));
            assert!(m1.is_closed());
            assert!(!m1.is_usable());

            // Split into two separate reads -> identical outcome
            let mut m2 = FramedDnsMachine::new(t0, Duration::from_secs(10), 2);
            let q2 = m2
                .enqueue(make_query_frame(0x1234, 1), ConnReuse::Reused)
                .unwrap();
            assert_eq!(m2.admit_ready(t0), 1);
            feed_chunks(&mut m2, &make_reply_frame(0x1234, 1), 64, t0);
            feed_chunks(&mut m2, trailing, 2, t0);
            let evs2 = drain_all_events(&mut m2);
            assert_eq!(evs2.len(), 2);
            assert!(
                matches!(&evs2[0], FramedDnsEvent::Reply { id, packet } if *id == q2 && packet[11] == 1)
            );
            assert_eq!(evs2[1], FramedDnsEvent::Closed);
            assert_eq!(m2.terminal_error(), Some(&DnsError::UnexpectedEof));
        }

        // 2. Sole in-flight waiter receives mismatched/truncated reply for ExchangeMachine
        //    validation, and connection closes immediately afterward.
        {
            let mut m = FramedDnsMachine::new(t0, Duration::from_secs(10), 2);
            let q1 = m
                .enqueue(make_query_frame(0x1111, 1), ConnReuse::Reused)
                .unwrap();
            assert_eq!(m.admit_ready(t0), 1);
            feed_chunks(&mut m, &make_reply_frame(0x9999, 9), 64, t0);
            let evs = drain_all_events(&mut m);
            assert_eq!(evs.len(), 2);
            assert!(matches!(
                &evs[0],
                FramedDnsEvent::Reply { id, packet }
                    if *id == q1 && u16::from_be_bytes([packet[0], packet[1]]) == 0x9999
            ));
            assert_eq!(evs[1], FramedDnsEvent::Closed);
            assert!(m.is_closed());
        }

        // 3. Multi-waiter unknown TXID and short (< 2-byte) frames emit structured DnsFramingKind.
        {
            let mut m = FramedDnsMachine::new(t0, Duration::from_secs(10), 4);
            let _q1 = m
                .enqueue(make_query_frame(0x1111, 1), ConnReuse::Reused)
                .unwrap();
            let _q2 = m
                .enqueue(make_query_frame(0x2222, 2), ConnReuse::Reused)
                .unwrap();
            assert_eq!(m.admit_ready(t0), 2);
            feed_chunks(&mut m, &make_reply_frame(0x7777, 1), 64, t0);
            let evs = drain_all_events(&mut m);
            assert_eq!(evs.len(), 3);
            assert!(matches!(
                &evs[0],
                FramedDnsEvent::Failed {
                    error: DnsError::Framing(DnsFramingKind::UnexpectedMessageId {
                        actual: 0x7777
                    }),
                    retry: RetryDisposition::Terminal,
                    ..
                }
            ));

            let mut m2 = FramedDnsMachine::new(t0, Duration::from_secs(10), 4);
            let _a = m2
                .enqueue(make_query_frame(0x1111, 1), ConnReuse::Reused)
                .unwrap();
            let _b = m2
                .enqueue(make_query_frame(0x2222, 2), ConnReuse::Reused)
                .unwrap();
            assert_eq!(m2.admit_ready(t0), 2);
            feed_chunks(&mut m2, &[0x00, 0x01, 0xAB], 3, t0);
            let evs2 = drain_all_events(&mut m2);
            assert!(matches!(
                &evs2[0],
                FramedDnsEvent::Failed {
                    error: DnsError::Framing(DnsFramingKind::ResponseFrameTooShort { actual: 1 }),
                    retry: RetryDisposition::Terminal,
                    ..
                }
            ));
        }
    }

    #[test]
    fn bounded_read_and_write_buffers_compaction_and_pending_write_backpressure() {
        let t0 = MonoTime::ZERO;

        // 1. Max-size 65,535-byte response grows read_buf and shrinks back to INITIAL_READ_BUF_BYTES;
        //    write_buf > 64 KiB shrinks back after full drain.
        {
            let mut m = FramedDnsMachine::new(t0, Duration::from_secs(10), 4);
            let mut huge_query = vec![0x5Au8; 65_535];
            huge_query[0..2].copy_from_slice(&0xCAFEu16.to_be_bytes());
            let q_huge = m
                .enqueue(
                    FramedDnsQuery::encode(&huge_query).unwrap(),
                    ConnReuse::Fresh,
                )
                .unwrap();
            let q_extra = m
                .enqueue(make_query_frame(0xBEEF, 1), ConnReuse::Reused)
                .unwrap();
            assert_eq!(m.admit_ready(t0), 2);
            assert!(m.write_buf_capacity() > WRITE_BUF_SHRINK_THRESHOLD);
            let w_len = m.pending_write().len();
            m.on_bytes_written(w_len);
            m.on_flushed();
            assert!(
                m.write_buf_capacity() <= INITIAL_READ_BUF_BYTES * 2,
                "write_buf must shrink after draining > 64 KiB"
            );

            let huge_reply = encode_tcp_frame(&huge_query).unwrap();
            assert_eq!(huge_reply.len(), MAX_DNS_TCP_FRAME_BYTES);
            feed_chunks(&mut m, &huge_reply, 4096, t0);
            let evs = drain_all_events(&mut m);
            assert!(
                matches!(&evs[0], FramedDnsEvent::Reply { id, packet } if *id == q_huge && packet.len() == 65_535)
            );
            assert_eq!(
                m.read_buf_len(),
                INITIAL_READ_BUF_BYTES,
                "read_buf must shrink back to INITIAL_READ_BUF_BYTES once drained"
            );

            feed_chunks(&mut m, &make_reply_frame(0xBEEF, 1), 64, t0);
            assert!(
                matches!(drain_all_events(&mut m)[0], FramedDnsEvent::Reply { id, .. } if id == q_extra)
            );
        }

        // 2. Sustained pipelining with partial writes never leaves write_buf
        //    growing unboundedly even when write_pos never catches write_buf.len().
        {
            let mut m = FramedDnsMachine::new(t0, Duration::from_secs(10), 2);
            let make_100b_query = |txid: u16| {
                let mut payload = vec![0u8; 98];
                payload[0..2].copy_from_slice(&txid.to_be_bytes());
                FramedDnsQuery::encode(&payload).unwrap() // exactly 100 bytes on wire
            };
            let _ = m.enqueue(make_100b_query(1), ConnReuse::Fresh).unwrap();
            let _ = m.enqueue(make_100b_query(2), ConnReuse::Reused).unwrap();
            assert_eq!(m.admit_ready(t0), 2);
            // Partial write: all of Q1 + first half of Q2 (150 bytes of 200).
            m.on_bytes_written(150);

            for next_txid in 3u16..=400 {
                let completed_txid = next_txid - 2;
                feed_chunks(&mut m, &make_reply_frame(completed_txid, 0), 64, t0);
                let evs = drain_all_events(&mut m);
                assert_eq!(evs.len(), 1);
                let _ = m
                    .enqueue(make_100b_query(next_txid), ConnReuse::Reused)
                    .unwrap();
                assert_eq!(m.admit_ready(t0), 1);
                // Always write 100 bytes, leaving 50 bytes pending so write_pos != write_buf.len().
                m.on_bytes_written(100);
            }
            assert!(
                m.write_buf_capacity() <= WRITE_BUF_SHRINK_THRESHOLD,
                "write_buf_capacity ({}) grew unboundedly under sustained partial writes",
                m.write_buf_capacity()
            );
        }

        // 3. Pre-reallocation compaction reclaims a <50% dead prefix before
        //    extending `write_buf`, avoiding unnecessary 2x capacity doubling.
        {
            let mut m = FramedDnsMachine::new(t0, Duration::from_secs(10), 3);
            let make_sized_query = |txid: u16, payload_len: usize| {
                let mut payload = vec![0u8; payload_len];
                payload[0..2].copy_from_slice(&txid.to_be_bytes());
                FramedDnsQuery::encode(&payload).unwrap()
            };
            let _ = m
                .enqueue(make_sized_query(1, 65_533), ConnReuse::Fresh)
                .unwrap();
            let _ = m
                .enqueue(make_sized_query(2, 65_533), ConnReuse::Reused)
                .unwrap();
            let _ = m
                .enqueue(make_sized_query(3, 65_535), ConnReuse::Reused)
                .unwrap();
            assert_eq!(m.admit_ready(t0), 3);
            let cap_before = m.write_buf_capacity();
            // Drain Q1 (65,535 B < 50% of 196,607 B), answer Q1, and admit Q4 (65,537 B).
            m.on_bytes_written(65_535);
            feed_chunks(&mut m, &make_reply_frame(1, 0), 64, t0);
            let _ = drain_all_events(&mut m);
            let _ = m
                .enqueue(make_sized_query(4, 65_535), ConnReuse::Reused)
                .unwrap();
            assert_eq!(m.admit_ready(t0), 1);
            assert_eq!(
                m.write_buf_capacity(),
                cap_before,
                "admit must compact dead prefix before triggering a 2x write_buf reallocation"
            );
        }

        // 4. Pending-write byte bound stops admission when replies arrive before
        //    writes drain, and unblocks as soon as `on_bytes_written` frees space.
        {
            let mut m = FramedDnsMachine::new(t0, Duration::from_secs(10), 1);
            let make_max_query = |txid: u16| {
                let mut payload = vec![0u8; 65_535];
                payload[0..2].copy_from_slice(&txid.to_be_bytes());
                FramedDnsQuery::encode(&payload).unwrap()
            };
            let q1 = m.enqueue(make_max_query(0xA001), ConnReuse::Fresh).unwrap();
            assert_eq!(m.admit_ready(t0), 1);
            // Peer replies before any bytes of q1 are written -> in_flight empties,
            // but pending_write().len() == MAX_DNS_TCP_FRAME_BYTES == max_pending_write_bytes().
            feed_chunks(&mut m, &make_reply_frame(0xA001, 1), 64, t0);
            assert!(
                matches!(drain_all_events(&mut m)[0], FramedDnsEvent::Reply { id, .. } if id == q1)
            );
            let q2 = m
                .enqueue(make_max_query(0xA002), ConnReuse::Reused)
                .unwrap();
            assert_eq!(
                m.next_admittable(),
                None,
                "admission must pause while pending_write is at or above max_pending_write_bytes"
            );
            // Draining even 1 byte drops pending_write below the bound and unblocks q2;
            // premature `on_flushed()` while bytes remain must keep `needs_flush() == true`.
            m.on_bytes_written(1);
            m.on_flushed();
            assert!(
                m.needs_flush(),
                "on_flushed must not clear needs_flush while pending_write is non-empty"
            );
            assert_eq!(m.next_admittable(), Some(q2));
            assert_eq!(m.admit_ready(t0), 1);
        }
    }

    #[test]
    fn outbound_query_validation_and_idempotent_shutdown() {
        let t0 = MonoTime::ZERO;

        // Outbound query validation rejects empty, 1-byte, oversized, short
        // wire (< 4), and mismatched length-prefix frames up front before
        // touching any connection.
        assert_eq!(
            FramedDnsQuery::encode(&[]),
            Err(DnsError::Wire(DnsWireKind::InvalidTcpFrameLength))
        );
        assert_eq!(
            FramedDnsQuery::encode(&[0xAA]),
            Err(DnsError::Framing(DnsFramingKind::QueryFrameTooShort {
                actual: 1
            }))
        );
        assert_eq!(
            FramedDnsQuery::encode(&vec![0u8; usize::from(u16::MAX) + 1]),
            Err(DnsError::Wire(DnsWireKind::MessageTooLarge {
                len: usize::from(u16::MAX) + 1,
                max: usize::from(u16::MAX),
            }))
        );
        let min_valid = FramedDnsQuery::encode(&[0x12, 0x34]).unwrap();
        assert_eq!(min_valid.txid(), 0x1234);
        assert!(min_valid.matches_reply_txid(&[0x12, 0x34, 0x81, 0x80]));
        assert!(!min_valid.matches_reply_txid(&[0x12, 0x35, 0x81, 0x80]));
        assert!(!min_valid.matches_reply_txid(&[0x12]));
        assert!(!min_valid.matches_reply_txid(&[]));
        assert_eq!(min_valid.as_bytes(), &[0x00, 0x02, 0x12, 0x34]);
        assert_eq!(min_valid.into_bytes(), vec![0x00, 0x02, 0x12, 0x34]);

        assert_eq!(
            FramedDnsQuery::from_wire_frame(vec![0x00, 0x01, 0xAA]),
            Err(DnsError::Framing(DnsFramingKind::QueryFrameTooShort {
                actual: 1
            }))
        );
        assert_eq!(
            FramedDnsQuery::from_wire_frame(vec![0x00, 0x05, 0x12, 0x34]),
            Err(DnsError::Wire(DnsWireKind::InvalidTcpFrameLength))
        );
        let parsed = FramedDnsQuery::from_wire_frame(vec![0x00, 0x02, 0xAB, 0xCD]).unwrap();
        assert_eq!(parsed.txid(), 0xABCD);
        assert_eq!(parsed.as_bytes(), &[0x00, 0x02, 0xAB, 0xCD]);

        // Idempotent shutdown settles deferred + in-flight queries and rejects subsequent submissions.
        let mut m = FramedDnsMachine::new(t0, Duration::from_secs(10), 1);
        let q_live = m
            .enqueue(make_query_frame(0x4141, 1), ConnReuse::Reused)
            .unwrap();
        let q_def = m
            .enqueue(make_query_frame(0x4242, 2), ConnReuse::Fresh)
            .unwrap();
        assert_eq!(m.admit_ready(t0), 1);
        m.on_shutdown();
        m.on_shutdown();
        let evs = drain_all_events(&mut m);
        assert_eq!(
            evs,
            vec![
                FramedDnsEvent::Failed {
                    id: q_def,
                    error: DnsError::UnexpectedEof,
                    retry: RetryDisposition::Retryable,
                },
                FramedDnsEvent::Failed {
                    id: q_live,
                    error: DnsError::UnexpectedEof,
                    retry: RetryDisposition::Retryable,
                },
                FramedDnsEvent::Closed,
            ]
        );
        assert_eq!(
            m.enqueue(make_query_frame(0x4343, 3), ConnReuse::Reused),
            None
        );

        //= references/rfc/rfc7858.txt#section-3.1
        //= type=test
        //# Such another port MUST NOT be
        //# port 53 but MAY be from the "first-come, first-served" port range.
        assert_eq!(
            validate_dot_port("127.0.0.1:53".parse().unwrap()),
            Err(DnsError::ForbiddenPlaintextPort {
                protocol: DnsEncryptedProtocol::DoT,
                port: DEFAULT_DNS_PORT,
            })
        );
        assert!(validate_dot_port("127.0.0.1:853".parse().unwrap()).is_ok());
        assert!(validate_dot_port("[::1]:8853".parse().unwrap()).is_ok());
    }

    #[test]
    fn on_retire_drains_in_flight_fails_deferred_and_closes_immediately_when_idle() {
        let t0 = MonoTime::ZERO;

        // 1. Retiring an idle machine closes immediately without waiting for idle_timeout.
        let mut idle = FramedDnsMachine::new(t0, Duration::from_secs(30), 4);
        idle.on_retire();
        assert!(idle.is_closed());
        assert_eq!(drain_all_events(&mut idle), vec![FramedDnsEvent::Closed]);

        // 2. Retiring with 1 in-flight query and 1 deferred query fails deferred
        //    immediately as Retryable, refuses new queries, lets the in-flight
        //    query finish cleanly, and closes as soon as the final reply arrives.
        let mut busy = FramedDnsMachine::new(t0, Duration::from_secs(30), 1);
        let q1 = busy
            .enqueue(make_query_frame(0x5151, 1), ConnReuse::Reused)
            .unwrap();
        let q2 = busy
            .enqueue(make_query_frame(0x5252, 2), ConnReuse::Fresh)
            .unwrap();
        assert_eq!(busy.admit_ready(t0), 1);
        let written = busy.pending_write().len();
        busy.on_bytes_written(written);
        busy.on_flushed();

        busy.on_retire();
        assert!(!busy.is_closed());
        assert!(!busy.is_usable());
        assert_eq!(
            busy.enqueue(make_query_frame(0x5353, 3), ConnReuse::Reused),
            None
        );
        assert_eq!(
            drain_all_events(&mut busy),
            vec![FramedDnsEvent::Failed {
                id: q2,
                error: DnsError::UnexpectedEof,
                retry: RetryDisposition::Retryable,
            }]
        );

        let t1 = t0.saturating_add(Duration::from_millis(10));
        feed_chunks(&mut busy, &make_reply_frame(0x5151, 1), 64, t1);
        let evs = drain_all_events(&mut busy);
        assert_eq!(evs.len(), 2);
        assert!(
            matches!(&evs[0], FramedDnsEvent::Reply { id, packet } if *id == q1 && packet[11] == 1)
        );
        assert_eq!(evs[1], FramedDnsEvent::Closed);
        assert!(busy.is_closed());
    }
}
