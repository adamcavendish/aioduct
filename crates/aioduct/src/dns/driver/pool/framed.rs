//! Async I/O driver shell over [`FramedDnsMachine`] for persistent RFC 7766
//! §6.2 / §7 and RFC 7858 §3.4 pipelined DNS-over-TCP and DNS-over-TLS
//! connections.
//!
//! All framing, RFC 7766 §6.2.1 Message ID collision deferral, RFC 7766 §7
//! out-of-order response demultiplexing, orphan accounting, idle timeout
//! deadlines, and RFC 7766 §6.2.4 / RFC 7858 §3.4 close/retry decisions live
//! in the pure Sans-IO [`crate::dns::proto::framed::FramedDnsMachine`]. This
//! module owns only the async `hyper::rt::Read + hyper::rt::Write` stream,
//! lock-guarded submission queue, synchronous caller-drop orphan flag,
//! [`ArmedMonoSleep`] timer, and [`ShutdownSubscription`].

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::future::poll_fn;
use std::io;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use parking_lot::Mutex;

use super::sync::{ReplySender, ShutdownSignal, ShutdownSubscription, next_pool_id, reply_channel};
use crate::dns::DnsError;
use crate::dns::driver::engine::ArmedMonoSleep;
use crate::dns::driver::transport::{DnsTransport, map_io_error, map_read_error};
use crate::dns::proto::framed::{FramedDnsEvent, FramedDnsMachine, FramedDnsQuery, FramedQueryId};
use crate::dns::proto::pool_conn::TimerDeadline;
use crate::dns::proto::{ConnReuse, RetryDisposition};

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
        error: DnsError,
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
    query: FramedDnsQuery,
    reuse: ConnReuse,
    wire_state: Arc<AtomicU8>,
    reply: ReplySender<FramedSendOutcome>,
}

struct DriverSlot {
    wire_state: Arc<AtomicU8>,
    reply: ReplySender<FramedSendOutcome>,
    notified_orphan: bool,
}

struct MuxShared {
    queued: VecDeque<PendingSend>,
    driver_waker: Option<Waker>,
    orphaned_in_flight: usize,
    retired: bool,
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

    /// Returns `true` while this connection is open, not retiring, and has no
    /// unacknowledged canceled/timed-out queries in flight on the wire.
    pub(super) fn is_usable(&self) -> bool {
        let shared = self.shared.lock();
        !shared.closed && !shared.retired && shared.orphaned_in_flight == 0
    }

    /// Request graceful retirement of this persistent TCP/DoT connection (for
    /// example after LRU eviction, pool replacement, or topology generation
    /// rotation): stops admitting new queries, wakes the driver to fail any
    /// unsent deferred queries as retryable, lets already-in-flight queries
    /// finish cleanly, and exits immediately once drained.
    #[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
    pub(super) fn retire(&self) {
        let waker = {
            let mut shared = self.shared.lock();
            if shared.closed || shared.retired {
                return;
            }
            shared.retired = true;
            shared.driver_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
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
        let wire_state = Arc::new(AtomicU8::new(QUERY_QUEUED));
        let cancel_shared = Arc::clone(&self.shared);
        let cancel_wire_state = Arc::clone(&wire_state);
        let (reply_tx, reply_rx) = reply_channel(move || {
            if cancel_wire_state.load(Ordering::Acquire) == QUERY_COMPLETED {
                return;
            }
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
            if shared.closed || shared.retired || shared.orphaned_in_flight > 0 {
                // Mark completed before dropping `reply_rx` so the cancel hook
                // skips re-locking `self.shared` and avoids spuriously waking
                // the driver.
                wire_state.store(QUERY_COMPLETED, Ordering::Release);
                return FramedSendOutcome::Failed {
                    error: DnsError::UnexpectedEof,
                    retry: RetryDisposition::Retryable,
                };
            }
            shared.queued.push_back(PendingSend {
                query,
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
                error: DnsError::UnexpectedEof,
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
        retired: false,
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
        machine: FramedDnsMachine::new(T::now(), idle_timeout, max_in_flight),
        slots: HashMap::new(),
        idle_sleep: ArmedMonoSleep::new(),
        shutdown: ShutdownSubscription::new(shutdown),
        on_evict: Some(on_evict),
        closed_and_evicted: false,
        _transport: PhantomData,
    };
    (handle, driver)
}

/// Background driver owning one persistent TCP or DoT stream and driving
/// [`FramedDnsMachine`] over it.
pub(super) struct FramedMuxDriver<S, T, E>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
    E: FnOnce(u64) + 'static,
{
    id: u64,
    stream: S,
    shared: Arc<Mutex<MuxShared>>,
    machine: FramedDnsMachine,
    slots: HashMap<FramedQueryId, DriverSlot>,
    idle_sleep: ArmedMonoSleep<T>,
    shutdown: ShutdownSubscription,
    on_evict: Option<E>,
    closed_and_evicted: bool,
    _transport: PhantomData<fn() -> T>,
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

    fn finish_if_closed(&mut self) -> bool {
        if self.machine.is_closed() {
            self.drain_machine_events();
            return true;
        }
        false
    }

    fn poll_drive(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if self.closed_and_evicted {
            return Poll::Ready(());
        }

        for pass in 0..MAX_DRIVER_PASSES {
            if self.shutdown.poll_triggered(cx) {
                self.machine.on_shutdown();
                self.drain_machine_events();
                return Poll::Ready(());
            }

            let mut progressed = false;

            if self.sync_cancellations() {
                progressed = true;
            }
            if self.finish_if_closed() {
                return Poll::Ready(());
            }

            if self.admit_queued_queries(cx) {
                progressed = true;
            }
            if self.finish_if_closed() {
                return Poll::Ready(());
            }

            if self.poll_write_and_flush(cx) {
                progressed = true;
            }
            if self.machine.is_closed() {
                return Poll::Ready(());
            }

            if self.poll_read_and_dispatch(cx) {
                progressed = true;
            }
            if self.machine.is_closed() {
                return Poll::Ready(());
            }

            if self.sync_cancellations() {
                progressed = true;
            }
            if self.finish_if_closed() {
                return Poll::Ready(());
            }

            // Completing an in-flight TXID may unblock deferred queries.
            if self.admit_eligible_deferred() {
                progressed = true;
            }

            // Arm, refresh, or clear idle timeout sleep per `machine.idle_deadline()`.
            if let Some(deadline) = self.machine.idle_deadline() {
                if self
                    .idle_sleep
                    .poll_deadline(TimerDeadline::At(deadline), cx)
                    .is_ready()
                {
                    let now = T::now().max(deadline);
                    if self.machine.on_timeout(now) {
                        self.drain_machine_events();
                        return Poll::Ready(());
                    }
                }
            } else {
                self.idle_sleep.clear();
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

    fn complete_in_flight_slot(&self, slot: &DriverSlot) {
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

    /// Forward synchronous caller cancellations observed on atomic `wire_state`
    /// slots into [`FramedDnsMachine::cancel`].
    fn sync_cancellations(&mut self) -> bool {
        if self.slots.is_empty() {
            return false;
        }
        let mut progressed = false;
        let mut canceled_pre_wire = Vec::new();
        let mut newly_orphaned = Vec::new();

        for (&id, slot) in &mut self.slots {
            match slot.wire_state.load(Ordering::Acquire) {
                QUERY_COMPLETED => canceled_pre_wire.push(id),
                QUERY_ORPHANED if !slot.notified_orphan => {
                    slot.notified_orphan = true;
                    newly_orphaned.push(id);
                }
                _ => {}
            }
        }

        for id in canceled_pre_wire {
            if self.machine.cancel(id) {
                progressed = true;
            }
            let _ = self.slots.remove(&id);
        }
        for id in newly_orphaned {
            if self.machine.cancel(id) {
                progressed = true;
            }
        }
        progressed
    }

    /// Drain newly submitted queries from `self.shared`, register
    /// `driver_waker`, enqueue valid live queries into [`FramedDnsMachine`],
    /// and admit eligible deferred queries onto the wire.
    fn admit_queued_queries(&mut self, cx: &mut Context<'_>) -> bool {
        let mut progressed = false;

        let (mut incoming, retired) = {
            let mut shared = self.shared.lock();
            shared.driver_waker = Some(cx.waker().clone());
            (std::mem::take(&mut shared.queued), shared.retired)
        };

        if retired {
            while let Some(pending) = incoming.pop_front() {
                pending.wire_state.store(QUERY_COMPLETED, Ordering::Release);
                if !pending.reply.is_canceled() {
                    pending.reply.send(FramedSendOutcome::Failed {
                        error: DnsError::UnexpectedEof,
                        retry: RetryDisposition::Retryable,
                    });
                }
                progressed = true;
            }
            self.machine.on_retire();
            self.drain_machine_events();
            return progressed || self.machine.is_closed();
        }

        while let Some(pending) = incoming.pop_front() {
            if pending.reply.is_canceled() {
                pending.wire_state.store(QUERY_COMPLETED, Ordering::Release);
                progressed = true;
                continue;
            }
            match self.machine.enqueue(pending.query, pending.reuse) {
                Some(id) => {
                    self.slots.insert(
                        id,
                        DriverSlot {
                            wire_state: pending.wire_state,
                            reply: pending.reply,
                            notified_orphan: false,
                        },
                    );
                }
                None => {
                    pending.wire_state.store(QUERY_COMPLETED, Ordering::Release);
                    pending.reply.send(FramedSendOutcome::Failed {
                        error: DnsError::UnexpectedEof,
                        retry: RetryDisposition::Retryable,
                    });
                    progressed = true;
                }
            }
        }

        if self.admit_eligible_deferred() {
            progressed = true;
        }
        progressed
    }

    /// Atomically promote eligible deferred queries from `QUERY_QUEUED` to
    /// `QUERY_IN_FLIGHT` right before committing them into `FramedDnsMachine`'s
    /// wire buffer so concurrent caller drops never race with wire admission.
    fn admit_eligible_deferred(&mut self) -> bool {
        let mut progressed = false;
        while let Some(id) = self.machine.next_admittable() {
            let can_admit = self.slots.get(&id).is_some_and(|slot| {
                !slot.reply.is_canceled()
                    && slot
                        .wire_state
                        .compare_exchange(
                            QUERY_QUEUED,
                            QUERY_IN_FLIGHT,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
            });
            if can_admit {
                let now = T::now();
                if self.machine.admit(id, now) {
                    progressed = true;
                }
            } else {
                // Caller canceled before bytes were committed to the wire;
                // mark `QUERY_COMPLETED` so a preempted drop hook skips
                // locking `self.shared`.
                if let Some(slot) = self.slots.remove(&id) {
                    slot.wire_state.store(QUERY_COMPLETED, Ordering::Release);
                }
                let _ = self.machine.cancel(id);
                progressed = true;
            }
        }
        progressed
    }

    fn poll_write_and_flush(&mut self, cx: &mut Context<'_>) -> bool {
        let mut progressed = false;

        while !self.machine.pending_write().is_empty() {
            match Pin::new(&mut self.stream).poll_write(cx, self.machine.pending_write()) {
                Poll::Ready(Ok(n)) => {
                    self.machine.on_bytes_written(n);
                    progressed = true;
                    if self.finish_if_closed() {
                        return true;
                    }
                }
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(Err(err)) => {
                    self.machine.on_write_error(map_io_error(err));
                    self.drain_machine_events();
                    return true;
                }
                Poll::Pending => return progressed,
            }
        }

        if self.machine.needs_flush() {
            loop {
                match Pin::new(&mut self.stream).poll_flush(cx) {
                    Poll::Ready(Ok(())) => {
                        self.machine.on_flushed();
                        progressed = true;
                        if self.finish_if_closed() {
                            return true;
                        }
                        break;
                    }
                    Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Poll::Ready(Err(err)) => {
                        self.machine.on_write_error(map_io_error(err));
                        self.drain_machine_events();
                        return true;
                    }
                    Poll::Pending => break,
                }
            }
        }

        progressed
    }

    fn poll_read_and_dispatch(&mut self, cx: &mut Context<'_>) -> bool {
        let read_res = {
            let dst = self.machine.read_buffer();
            loop {
                let mut rbuf = hyper::rt::ReadBuf::new(dst);
                match Pin::new(&mut self.stream).poll_read(cx, rbuf.unfilled()) {
                    Poll::Ready(Ok(())) => break Poll::Ready(Ok(rbuf.filled().len())),
                    Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Poll::Ready(Err(err)) => break Poll::Ready(Err(err)),
                    Poll::Pending => break Poll::Pending,
                }
            }
        };

        match read_res {
            Poll::Ready(Ok(n)) => {
                self.machine.on_bytes_read(n, T::now());
                self.drain_machine_events();
                true
            }
            Poll::Ready(Err(err)) => {
                self.machine.on_read_error(map_read_error(err));
                self.drain_machine_events();
                true
            }
            Poll::Pending => false,
        }
    }

    /// Mark `shared.closed = true`, invoke `on_evict` outside the lock, and
    /// return any queries left in `shared.queued` before any caller is woken.
    fn mark_closed_and_evict(&mut self) -> VecDeque<PendingSend> {
        if self.closed_and_evicted {
            return VecDeque::new();
        }
        self.closed_and_evicted = true;

        let queued = {
            let mut shared = self.shared.lock();
            shared.closed = true;
            shared.driver_waker = None;
            std::mem::take(&mut shared.queued)
        };

        // Evict from the pool bucket OUTSIDE `shared` lock so callers cannot
        // grab this closed handle again once woken.
        if let Some(evict) = self.on_evict.take() {
            evict(self.id);
        }
        queued
    }

    fn drain_machine_events(&mut self) {
        // Publish closed + pool eviction BEFORE waking any caller (including a
        // sole-waiter mismatched reply followed immediately by graceful close).
        let extra_queued = if self.machine.is_closed() {
            self.mark_closed_and_evict()
        } else {
            VecDeque::new()
        };

        while let Some(event) = self.machine.poll_event() {
            match event {
                FramedDnsEvent::Reply { id, packet } => {
                    if let Some(slot) = self.slots.remove(&id) {
                        self.complete_in_flight_slot(&slot);
                        slot.reply.send(FramedSendOutcome::Reply(packet));
                    }
                }
                FramedDnsEvent::OrphanReplyDrained { id } => {
                    if let Some(slot) = self.slots.remove(&id) {
                        self.complete_in_flight_slot(&slot);
                    }
                }
                FramedDnsEvent::Failed { id, error, retry } => {
                    if let Some(slot) = self.slots.remove(&id) {
                        slot.wire_state.store(QUERY_COMPLETED, Ordering::Release);
                        slot.reply.send(FramedSendOutcome::Failed { error, retry });
                    }
                }
                FramedDnsEvent::Closed => {
                    for (_, slot) in self.slots.drain() {
                        slot.wire_state.store(QUERY_COMPLETED, Ordering::Release);
                    }
                }
            }
        }

        if !extra_queued.is_empty() {
            let terminal_err = self
                .machine
                .terminal_error()
                .cloned()
                .unwrap_or(DnsError::UnexpectedEof);
            for pending in extra_queued {
                pending.wire_state.store(QUERY_COMPLETED, Ordering::Release);
                pending.reply.send(FramedSendOutcome::Failed {
                    error: terminal_err.clone(),
                    retry: RetryDisposition::Retryable,
                });
            }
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
        self.machine.on_shutdown();
        self.drain_machine_events();
    }
}
