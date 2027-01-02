//! Revocable bidirectional HTTP/3 `CONNECT` (RFC 9114 §4.4) and Extended
//! `CONNECT` (RFC 9220 §3) tunnel ownership and [`H3UpgradeIo`].

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use http::{Response as HttpResponse, Uri};
use http_body::{Body, Frame, SizeHint};

use crate::clock::MonoClock;
use crate::core::time::MonoTime;
use crate::error::{AioductError, HttpProtocolError};
use crate::h3_proto::error::H3ErrorCode;
use crate::h3_proto::frame::encode_data_header;
use crate::h3_proto::stream::ResponseEvent;
use crate::io::{PollRead, PollWrite, ReadStatus, empty_read_buf_error};
use crate::mode::ExecutionMode;
use crate::quic::{QuicConnectionStats, StoppedRejection};
use crate::response::{Response, ResponseBody};

#[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
use super::connection::ActiveStreamGuard;
use super::connection::{
    H3RequestRecvStream, H3RequestSendStream, StoppedWatcher, StreamWriteRejection, WriteProgress,
};
use super::error::{h3_error_to_io, map_h3_stream_reset};
use super::lifecycle::Lifecycle;
use super::request::{
    H3Operation, h3_protocol_error, prefer_driver_error, should_replace_with_driver_cause,
};
use super::response::{MAX_SNAPSHOT_BYTES, MAX_SNAPSHOT_FRAMES, register_post_headers_response};

type Cause = HttpProtocolError;
type ConnectResponseHead = (HttpResponse<()>, QuicConnectionStats);

/// Maximum payload bytes framed into a single outgoing HTTP/3 `DATA` frame
/// from [`H3UpgradeIo::poll_write`] so QUIC flow control and stream
/// multiplexing stay responsive.
const MAX_TUNNEL_WRITE_CHUNK: usize = 64 * 1024;

#[derive(Clone, Default)]
pub(super) struct UpgradeOwners(Arc<Mutex<UpgradeRegistry>>);

#[derive(Default)]
struct UpgradeRegistry {
    next_id: u64,
    cause: Option<Cause>,
    owners: HashMap<u64, Weak<UpgradeRecord>>,
}

impl UpgradeOwners {
    pub(super) fn register(&self, owner: UpgradeOwner) -> Arc<UpgradeRecord> {
        let record = Arc::new(UpgradeRecord(Mutex::new(UpgradeState {
            owner: Some(owner),
            read_chunks: VecDeque::new(),
            read_head: Bytes::new(),
            snapshotted_non_2xx_frames: VecDeque::new(),
            snapshotted_non_2xx_eof: false,
            pending_write: None,
            recv_eof: false,
            send_finished: false,
            snapshot_finished: false,
            read_error: None,
            write_error: None,
            cause: None,
            awaiting_headers: true,
            buffered_head: None,
            read_waker: None,
            write_waker: None,
        })));
        let cause = {
            let mut registry = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let id = loop {
                let id = registry.next_id;
                registry.next_id = id.wrapping_add(1);
                if !registry.owners.contains_key(&id) {
                    break id;
                }
            };
            if let Some(owner) = record
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .owner
                .as_mut()
            {
                owner.registration = Some(UpgradeRegistration {
                    registry: self.clone(),
                    id,
                });
            }
            registry.owners.insert(id, Arc::downgrade(&record));
            registry.cause.clone()
        };
        if let Some(cause) = cause {
            record.revoke(cause);
        }
        record
    }

    /// Revoke all active `CONNECT` pending waiters and open tunnels after QUIC
    /// has become terminal so exclusive UDP sockets dispose synchronously even
    /// if a caller stops polling [`H3UpgradeIo`].
    pub(super) fn close(&self, cause: Cause) {
        let (owners, cause) = {
            let mut registry = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let cause = registry.cause.get_or_insert(cause).clone();
            (
                registry
                    .owners
                    .values()
                    .filter_map(Weak::upgrade)
                    .collect::<Vec<_>>(),
                cause,
            )
        };
        for owner in owners {
            owner.revoke(cause.clone());
        }
    }

    #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
    pub(super) fn active(&self) -> usize {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .owners
            .len()
    }
}

struct UpgradeRegistration {
    registry: UpgradeOwners,
    id: u64,
}

impl Drop for UpgradeRegistration {
    fn drop(&mut self) {
        self.registry
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .owners
            .remove(&self.id);
    }
}

struct UpgradeOwnerParts {
    send: H3RequestSendStream,
    recv: H3RequestRecvStream,
    stopped: Option<StoppedWatcher>,
    #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
    _active: Option<ActiveStreamGuard>,
    connection_owner: super::ownership::Sender,
    lease: Option<Arc<crate::pool::H3Lease>>,
}

pub(super) struct UpgradeOwner {
    parts: Option<UpgradeOwnerParts>,
    registration: Option<UpgradeRegistration>,
}

impl Drop for UpgradeOwner {
    fn drop(&mut self) {
        // Drop stream, connection sender, and pool lease BEFORE releasing the
        // registry entry so `UpgradeOwners::active()` accounts for the owner
        // until QUIC handles finish dropping.
        drop(self.parts.take());
        drop(self.registration.take());
    }
}

struct PendingWriteFrame {
    buf: Vec<u8>,
    offset: usize,
}

#[derive(Clone, Copy)]
struct SnapshotContext {
    awaiting_headers: bool,
    already_recv_eof: bool,
    already_send_finished: bool,
}

struct UpgradeState {
    owner: Option<UpgradeOwner>,
    read_chunks: VecDeque<Bytes>,
    read_head: Bytes,
    snapshotted_non_2xx_frames: VecDeque<Frame<Bytes>>,
    snapshotted_non_2xx_eof: bool,
    pending_write: Option<PendingWriteFrame>,
    recv_eof: bool,
    send_finished: bool,
    snapshot_finished: bool,
    read_error: Option<AioductError>,
    write_error: Option<AioductError>,
    cause: Option<Cause>,
    awaiting_headers: bool,
    buffered_head: Option<ConnectResponseHead>,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

pub(super) struct UpgradeRecord(Mutex<UpgradeState>);

/// Ensures an unwinding poll never leaves retained readers/writers parked
/// forever without releasing locks or signalling failure.
struct UpgradePollGuard<'a> {
    record: &'a UpgradeRecord,
    armed: bool,
}

impl Drop for UpgradePollGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let (read_waker, write_waker, pending_write) = {
            let mut state = self.record.0.lock().unwrap_or_else(|e| e.into_inner());
            let err = match state.cause.clone() {
                Some(cause) => h3_protocol_error(H3Operation::ReceiveData, cause),
                None => AioductError::HttpProtocol(HttpProtocolError::Http3Stream {
                    code: None,
                    message: "HTTP/3 CONNECT tunnel polling was interrupted".to_owned(),
                }),
            };
            if !state.recv_eof && state.read_error.is_none() {
                state.read_error = Some(err.clone());
            }
            if !state.send_finished && state.write_error.is_none() {
                state.write_error = Some(err);
                state.send_finished = true;
            }
            state.snapshot_finished = true;
            (
                state.read_waker.take(),
                state.write_waker.take(),
                state.pending_write.take(),
            )
        };
        drop(pending_write);
        if let Some(waker) = read_waker {
            waker.wake();
        }
        if let Some(waker) = write_waker {
            waker.wake();
        }
    }
}

fn should_replace_error(error: &AioductError, cause: &Cause) -> bool {
    error.http_protocol().is_some_and(|proto| {
        proto.is_h3_connection_unusable() && should_replace_with_driver_cause(proto, cause)
    })
}

fn retire_stopped_watcher(parts: &mut UpgradeOwnerParts) -> Option<StoppedWatcher> {
    let stopped = parts.stopped.take();
    #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
    {
        if let Some(stopped) = stopped {
            parts._active = Some(stopped.into_active_guard());
        }
        None
    }
    #[cfg(not(all(test, any(feature = "tokio", feature = "smol", feature = "compio"))))]
    {
        stopped
    }
}

/// Opportunistically drain already-buffered HTTP/3 response headers when
/// `STOP_SENDING` or connection loss arrives so a complete server response is
/// never discarded (RFC 9114 §4.1).
fn drain_buffered_head_on_stop(
    parts: &mut UpgradeOwnerParts,
    write_progress: &WriteProgress,
) -> Option<Result<ConnectResponseHead, AioductError>> {
    loop {
        match parts.recv.try_poll_next_event() {
            Poll::Ready(Ok(Some(ResponseEvent::Interim(_)))) => {
                write_progress.mark_saw_interim();
            }
            Poll::Ready(Ok(Some(ResponseEvent::Head(head)))) => {
                let quic_stats = parts.recv.quic_stats();
                return Some(Ok((head, quic_stats)));
            }
            Poll::Ready(Err(err)) => {
                return Some(Err(err));
            }
            Poll::Ready(Ok(Some(_) | None)) | Poll::Pending => {
                return None;
            }
        }
    }
}

impl UpgradeRecord {
    fn revoke(&self, cause: Cause) {
        let (owner, ctx, wakers) = {
            let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
            state.cause.get_or_insert_with(|| cause.clone());
            let owner = state.owner.take();
            let ctx = SnapshotContext {
                awaiting_headers: state.awaiting_headers,
                already_recv_eof: state.recv_eof,
                already_send_finished: state.send_finished,
            };
            // If `owner` is absent and `snapshot_finished` is still `false`, an
            // active consumer poll owns it right now and will run
            // `snapshot_and_drop` on commit (waking both wakers once buffered
            // data is published). Only wake immediately when no snapshot is
            // pending.
            let wakers = if owner.is_none() && state.snapshot_finished {
                (state.read_waker.take(), state.write_waker.take())
            } else {
                (None, None)
            };
            (owner, ctx, wakers)
        };
        if let Some(owner) = owner {
            self.snapshot_and_drop(owner, cause, ctx);
        } else {
            if let Some(waker) = wakers.0 {
                waker.wake();
            }
            if let Some(waker) = wakers.1 {
                waker.wake();
            }
        }
    }

    fn snapshot_and_drop(&self, mut owner: UpgradeOwner, cause: Cause, ctx: SnapshotContext) {
        let mut guard = UpgradePollGuard {
            record: self,
            armed: true,
        };
        let mut buffered_head: Option<ConnectResponseHead> = None;
        let mut read_chunks = VecDeque::new();
        let mut non_2xx_frames = VecDeque::new();
        let mut non_2xx_eof = false;
        let mut read_error: Option<AioductError> = None;
        let mut recv_eof = ctx.already_recv_eof;

        if !ctx.already_recv_eof
            && let Some(parts) = owner.parts.as_mut()
        {
            let mut cx = Context::from_waker(Waker::noop());
            let mut snapshot_bytes = 0usize;
            let mut snapshot_frames = 0usize;
            let mut saw_head = !ctx.awaiting_headers;
            let mut is_tunnel = saw_head && parts.recv.is_tunnel_active();

            loop {
                match parts.recv.poll_next_event(&mut cx) {
                    Poll::Ready(Ok(Some(ResponseEvent::Interim(_)))) => {}
                    Poll::Ready(Ok(Some(ResponseEvent::Head(head)))) if !saw_head => {
                        saw_head = true;
                        is_tunnel = parts.recv.is_tunnel_active();
                        buffered_head = Some((head, parts.recv.quic_stats()));
                    }
                    Poll::Ready(Ok(Some(ResponseEvent::Data(bytes)))) if saw_head => {
                        let next_bytes = snapshot_bytes.saturating_add(bytes.len());
                        if snapshot_frames >= MAX_SNAPSHOT_FRAMES || next_bytes > MAX_SNAPSHOT_BYTES
                        {
                            read_error =
                                Some(h3_protocol_error(H3Operation::ReceiveData, cause.clone()));
                            break;
                        }
                        snapshot_frames += 1;
                        snapshot_bytes = next_bytes;
                        if is_tunnel {
                            read_chunks.push_back(bytes);
                        } else {
                            non_2xx_frames.push_back(Frame::data(bytes));
                        }
                    }
                    Poll::Ready(Ok(Some(ResponseEvent::Trailers(trailers))))
                        if saw_head && !is_tunnel =>
                    {
                        let len = trailers.iter().fold(0usize, |acc, (name, value)| {
                            acc.saturating_add(name.as_str().len())
                                .saturating_add(value.len())
                        });
                        let next_bytes = snapshot_bytes.saturating_add(len);
                        if snapshot_frames >= MAX_SNAPSHOT_FRAMES || next_bytes > MAX_SNAPSHOT_BYTES
                        {
                            read_error =
                                Some(h3_protocol_error(H3Operation::ReceiveData, cause.clone()));
                            break;
                        }
                        snapshot_frames += 1;
                        snapshot_bytes = next_bytes;
                        non_2xx_frames.push_back(Frame::trailers(trailers));
                    }
                    Poll::Ready(Ok(Some(_))) => {
                        read_error = Some(h3_protocol_error(
                            if saw_head {
                                H3Operation::ReceiveData
                            } else {
                                H3Operation::ReceiveResponse
                            },
                            cause.clone(),
                        ));
                        break;
                    }
                    Poll::Ready(Ok(None)) => {
                        if saw_head {
                            if is_tunnel {
                                recv_eof = true;
                            } else {
                                non_2xx_eof = true;
                            }
                            if let Some(lease) = &parts.lease {
                                lease.response_finished();
                            }
                        } else {
                            read_error = Some(h3_protocol_error(
                                H3Operation::ReceiveResponse,
                                cause.clone(),
                            ));
                        }
                        break;
                    }
                    Poll::Ready(Err(err)) => {
                        let op = if saw_head {
                            H3Operation::ReceiveData
                        } else {
                            H3Operation::ReceiveResponse
                        };
                        read_error = Some(if should_replace_error(&err, &cause) {
                            h3_protocol_error(op, cause.clone())
                        } else {
                            err
                        });
                        break;
                    }
                    Poll::Pending => {
                        let op = if saw_head {
                            H3Operation::ReceiveData
                        } else {
                            H3Operation::ReceiveResponse
                        };
                        read_error = Some(h3_protocol_error(op, cause.clone()));
                        break;
                    }
                }
            }
        }

        let (read_waker, write_waker, pending_write) = {
            let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(head) = buffered_head {
                state.awaiting_headers = false;
                state.buffered_head = Some(head);
            }
            state.read_chunks.extend(read_chunks);
            state.snapshotted_non_2xx_frames.extend(non_2xx_frames);
            if non_2xx_eof {
                state.snapshotted_non_2xx_eof = true;
            }
            if recv_eof {
                state.recv_eof = true;
            }
            if let Some(err) = read_error
                && state.read_error.is_none()
            {
                state.read_error = Some(err);
            }
            let pending_write = state.pending_write.take();
            if !ctx.already_send_finished && state.write_error.is_none() {
                state.write_error = Some(h3_protocol_error(H3Operation::SendData, cause));
            }
            state.snapshot_finished = true;
            (
                state.read_waker.take(),
                state.write_waker.take(),
                pending_write,
            )
        };

        guard.armed = false;
        // Release QUIC streams, connection sender, lease, buffered write tail,
        // and registry entry outside the record mutex.
        drop(owner);
        drop(pending_write);
        if let Some(waker) = read_waker {
            waker.wake();
        }
        if let Some(waker) = write_waker {
            waker.wake();
        }
    }

    /// Synchronously abort and release owned QUIC handles when the consumer
    /// drops `ConnectPending` or [`H3UpgradeIo`].
    fn close_consumer(&self) {
        let (owner, pending_write, read_chunks, read_head, frames, read_waker, write_waker, flags) = {
            let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let flags = (
                state.send_finished || state.write_error.is_some(),
                state.recv_eof || state.read_error.is_some(),
                state.read_head.is_empty() && state.read_chunks.is_empty(),
            );
            state.send_finished = true;
            state.recv_eof = true;
            state.snapshot_finished = true;
            (
                state.owner.take(),
                state.pending_write.take(),
                std::mem::take(&mut state.read_chunks),
                std::mem::take(&mut state.read_head),
                std::mem::take(&mut state.snapshotted_non_2xx_frames),
                state.read_waker.take(),
                state.write_waker.take(),
                flags,
            )
        };
        let (send_already_ended, recv_already_ended, no_buffered_read_bytes) = flags;
        if let Some(mut owner) = owner {
            if let Some(parts) = owner.parts.as_mut() {
                //= references/rfc/rfc9220.txt#section-3
                //# The HTTP/3 stream closure is also analogous to the TCP connection
                //# closure of [RFC6455].  Orderly TCP-level closures are represented as
                //# a FIN bit on the stream (Section 4.4 of [HTTP/3]).  RST exceptions
                //# are represented with a stream error (Section 8 of [HTTP/3]) of type
                //# H3_REQUEST_CANCELLED (Section 8.1 of [HTTP/3]).
                if !send_already_ended {
                    parts.send.reset(H3ErrorCode::H3_REQUEST_CANCELLED);
                }
                if !recv_already_ended {
                    // Opportunistically observe an already-buffered clean FIN
                    // when no unread tunnel bytes remain so dropping right
                    // after receiving the peer's final bytes does not falsely
                    // abandon the pooled QUIC connection.
                    if no_buffered_read_bytes
                        && matches!(parts.recv.try_poll_next_event(), Poll::Ready(Ok(None)))
                    {
                        if let Some(lease) = &parts.lease {
                            lease.response_finished();
                        }
                    } else {
                        parts.recv.stop_sending(H3ErrorCode::H3_REQUEST_CANCELLED);
                    }
                }
            }
            drop(owner);
        }
        drop((
            pending_write,
            read_chunks,
            read_head,
            frames,
            read_waker,
            write_waker,
        ));
    }
}

/// Revocable in-flight HTTP/3 `CONNECT` / Extended `CONNECT` exchange waiting
/// for final response headers while keeping the outgoing stream open for
/// tunnel `DATA` frames (RFC 9114 §4.4 / RFC 9220 §3).
pub(super) struct ConnectPending {
    record: Arc<UpgradeRecord>,
    consumed: bool,
    lifecycle: Arc<Lifecycle>,
    write_progress: WriteProgress,
}

impl ConnectPending {
    pub(super) fn new(
        send: H3RequestSendStream,
        stopped: StoppedWatcher,
        recv: H3RequestRecvStream,
        lifecycle: &Arc<Lifecycle>,
        connection_owner: super::ownership::Sender,
        lease: Option<Arc<crate::pool::H3Lease>>,
        write_progress: WriteProgress,
    ) -> Self {
        let record = lifecycle.upgrades.register(UpgradeOwner {
            parts: Some(UpgradeOwnerParts {
                send,
                recv,
                stopped: Some(stopped),
                #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
                _active: None,
                connection_owner,
                lease,
            }),
            registration: None,
        });
        Self {
            record,
            consumed: false,
            lifecycle: Arc::clone(lifecycle),
            write_progress,
        }
    }

    pub(super) async fn await_headers(&mut self) -> Result<ConnectResponseHead, AioductError> {
        std::future::poll_fn(|cx| self.poll_headers(cx)).await
    }

    fn poll_headers(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<ConnectResponseHead, AioductError>> {
        let waker = cx.waker().clone();
        let (owner, old_waker, immediate) = {
            let mut state = self.record.0.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(head) = state.buffered_head.take() {
                (None, state.read_waker.take(), Some(Poll::Ready(Ok(head))))
            } else if state.owner.is_none() {
                if !state.snapshot_finished {
                    // Snapshot is currently running on another thread; park
                    // with our waker so `snapshot_and_drop` wakes us once
                    // coalesced headers/frames are published.
                    (None, state.read_waker.replace(waker), Some(Poll::Pending))
                } else if let Some(err) = state.read_error.take() {
                    (None, state.read_waker.take(), Some(Poll::Ready(Err(err))))
                } else if let Some(cause) = state.cause.clone() {
                    (
                        None,
                        state.read_waker.take(),
                        Some(Poll::Ready(Err(h3_protocol_error(
                            H3Operation::ReceiveResponse,
                            cause,
                        )))),
                    )
                } else {
                    (None, state.read_waker.replace(waker), Some(Poll::Pending))
                }
            } else {
                (state.owner.take(), state.read_waker.replace(waker), None)
            }
        };
        drop(old_waker);
        if let Some(result) = immediate {
            return result;
        }
        let Some(mut owner) = owner else {
            return Poll::Pending;
        };

        let mut guard = UpgradePollGuard {
            record: &self.record,
            armed: true,
        };

        let mut stopped_write_error: Option<AioductError> = None;
        let mut dropped_stopped: Option<StoppedWatcher> = None;
        let outcome: Poll<Result<ConnectResponseHead, AioductError>> = if let Some(parts) =
            owner.parts.as_mut()
        {
            loop {
                match parts.recv.poll_next_event(cx) {
                    Poll::Ready(Ok(Some(ResponseEvent::Interim(_)))) => {
                        self.write_progress.mark_saw_interim();
                    }
                    Poll::Ready(Ok(Some(ResponseEvent::Head(head)))) => {
                        let quic_stats = parts.recv.quic_stats();
                        break Poll::Ready(Ok((head, quic_stats)));
                    }
                    Poll::Ready(Ok(Some(ResponseEvent::Data(_) | ResponseEvent::Trailers(_)))) => {
                        break Poll::Ready(Err(prefer_driver_error(
                            H3Operation::ReceiveResponse,
                            AioductError::HttpProtocol(HttpProtocolError::Http3Stream {
                                code: None,
                                message:
                                    "unexpected non-HEADERS event before HTTP/3 CONNECT response"
                                        .to_owned(),
                            }),
                            &self.lifecycle,
                        )));
                    }
                    Poll::Ready(Ok(None)) => {
                        break Poll::Ready(Err(prefer_driver_error(
                            H3Operation::ReceiveResponse,
                            AioductError::HttpProtocol(HttpProtocolError::Http3Stream {
                                code: None,
                                message: "HTTP/3 CONNECT stream closed before response headers"
                                    .to_owned(),
                            }),
                            &self.lifecycle,
                        )));
                    }
                    Poll::Ready(Err(err)) => {
                        break Poll::Ready(Err(prefer_driver_error(
                            H3Operation::ReceiveResponse,
                            err,
                            &self.lifecycle,
                        )));
                    }
                    Poll::Pending => {
                        let stop_poll = match parts.stopped.as_mut() {
                            Some(stopped) => Pin::new(&mut *stopped).poll(cx),
                            None => Poll::Pending,
                        };
                        match stop_poll {
                            Poll::Pending => break Poll::Pending,
                            Poll::Ready(Ok(None)) => {
                                dropped_stopped = retire_stopped_watcher(parts);
                                break Poll::Pending;
                            }
                            Poll::Ready(Ok(Some(code))) => {
                                let raw_code = code.into_inner();
                                let h3_code = H3ErrorCode(raw_code);
                                parts.send.reset(h3_code);
                                dropped_stopped = retire_stopped_watcher(parts);
                                if h3_code != H3ErrorCode::H3_REQUEST_REJECTED
                                    && h3_code != H3ErrorCode::H3_VERSION_FALLBACK
                                {
                                    if h3_code != H3ErrorCode::H3_NO_ERROR {
                                        stopped_write_error = Some(prefer_driver_error(
                                            H3Operation::SendData,
                                            AioductError::HttpProtocol(map_h3_stream_reset(
                                                raw_code,
                                            )),
                                            &self.lifecycle,
                                        ));
                                    }
                                    // Peer stopped reading our stream before
                                    // headers; keep waiting for any response
                                    // headers (RFC 9114 §4.1) and propagate
                                    // any non-H3_NO_ERROR stop into
                                    // `H3UpgradeIo`.
                                    break Poll::Pending;
                                }
                                if let Some(res) =
                                    drain_buffered_head_on_stop(parts, &self.write_progress)
                                {
                                    break Poll::Ready(res.map_err(|err| {
                                        prefer_driver_error(
                                            H3Operation::ReceiveResponse,
                                            err,
                                            &self.lifecycle,
                                        )
                                    }));
                                }
                                break Poll::Ready(Err(prefer_driver_error(
                                    H3Operation::ReceiveResponse,
                                    AioductError::HttpProtocol(map_h3_stream_reset(raw_code)),
                                    &self.lifecycle,
                                )));
                            }
                            Poll::Ready(Err(StoppedRejection::ZeroRttRejected)) => {
                                self.write_progress.mark_zero_rtt_rejected();
                                dropped_stopped = retire_stopped_watcher(parts);
                                break Poll::Ready(Err(AioductError::HttpProtocol(
                                    HttpProtocolError::Http3Stream {
                                        code: None,
                                        message: "HTTP/3 0-RTT early data rejected by peer"
                                            .to_owned(),
                                    },
                                )));
                            }
                            Poll::Ready(Err(StoppedRejection::ConnectionLost(cause))) => {
                                let resolved_err = parts
                                        .stopped
                                        .as_ref()
                                        .map(|s| s.resolve_error(cause))
                                        .unwrap_or_else(|| HttpProtocolError::Http3Stream {
                                            code: None,
                                            message: "HTTP/3 connection closed while awaiting CONNECT response"
                                                .to_owned(),
                                        });
                                dropped_stopped = retire_stopped_watcher(parts);
                                if let Some(res) =
                                    drain_buffered_head_on_stop(parts, &self.write_progress)
                                {
                                    break Poll::Ready(res.map_err(|err| {
                                        prefer_driver_error(
                                            H3Operation::ReceiveResponse,
                                            err,
                                            &self.lifecycle,
                                        )
                                    }));
                                }
                                break Poll::Ready(Err(prefer_driver_error(
                                    H3Operation::ReceiveResponse,
                                    AioductError::HttpProtocol(resolved_err),
                                    &self.lifecycle,
                                )));
                            }
                        }
                    }
                }
            }
        } else {
            Poll::Ready(Err(AioductError::HttpProtocol(
                HttpProtocolError::Http3Stream {
                    code: None,
                    message: "HTTP/3 CONNECT owner missing stream handles".to_owned(),
                },
            )))
        };

        drop(dropped_stopped);

        enum CommitAction {
            Return(Poll<Result<ConnectResponseHead, AioductError>>),
            Snapshot {
                owner: UpgradeOwner,
                cause: Cause,
                ctx: SnapshotContext,
                outcome: Poll<Result<ConnectResponseHead, AioductError>>,
            },
            DropOwnerAndReturn(
                UpgradeOwner,
                Option<Cause>,
                Poll<Result<ConnectResponseHead, AioductError>>,
            ),
        }

        let (action, cleared_waker) = {
            let mut state = self.record.0.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(err) = stopped_write_error
                && state.write_error.is_none()
            {
                state.write_error = Some(err);
            }
            match outcome {
                Poll::Ready(Ok(head)) => {
                    state.awaiting_headers = false;
                    let cleared = state.read_waker.take();
                    if let Some(cause) = state.cause.clone() {
                        // A terminal close raced this poll; preserve the head
                        // and snapshot any buffered DATA/non-2xx frames before
                        // releasing QUIC handles.
                        (
                            CommitAction::Snapshot {
                                owner,
                                cause,
                                ctx: SnapshotContext {
                                    awaiting_headers: false,
                                    already_recv_eof: state.recv_eof,
                                    already_send_finished: state.send_finished,
                                },
                                outcome: Poll::Ready(Ok(head)),
                            },
                            cleared,
                        )
                    } else {
                        state.owner = Some(owner);
                        guard.armed = false;
                        (CommitAction::Return(Poll::Ready(Ok(head))), cleared)
                    }
                }
                Poll::Ready(Err(error)) => {
                    let cause = state.cause.clone();
                    let cleared = state.read_waker.take();
                    state.snapshot_finished = true;
                    guard.armed = false;
                    (
                        CommitAction::DropOwnerAndReturn(owner, cause, Poll::Ready(Err(error))),
                        cleared,
                    )
                }
                Poll::Pending => {
                    if let Some(cause) = state.cause.clone() {
                        (
                            CommitAction::Snapshot {
                                owner,
                                cause,
                                ctx: SnapshotContext {
                                    awaiting_headers: state.awaiting_headers,
                                    already_recv_eof: state.recv_eof,
                                    already_send_finished: state.send_finished,
                                },
                                outcome: Poll::Pending,
                            },
                            None,
                        )
                    } else {
                        state.owner = Some(owner);
                        guard.armed = false;
                        (CommitAction::Return(Poll::Pending), None)
                    }
                }
            }
        };
        drop(cleared_waker);

        match action {
            CommitAction::Return(res) => res,
            CommitAction::DropOwnerAndReturn(owner, cause, outcome) => {
                drop(owner);
                if let (Poll::Ready(Err(error)), Some(cause)) = (&outcome, cause)
                    && should_replace_error(error, &cause)
                {
                    return Poll::Ready(Err(h3_protocol_error(
                        H3Operation::ReceiveResponse,
                        cause,
                    )));
                }
                outcome
            }
            CommitAction::Snapshot {
                owner,
                cause,
                ctx,
                outcome,
            } => {
                guard.armed = false;
                self.record.snapshot_and_drop(owner, cause.clone(), ctx);
                match outcome {
                    Poll::Ready(Ok(head)) => Poll::Ready(Ok(head)),
                    Poll::Pending => {
                        let mut state = self.record.0.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(head) = state.buffered_head.take() {
                            return Poll::Ready(Ok(head));
                        }
                        Poll::Ready(Err(state.read_error.take().unwrap_or_else(|| {
                            h3_protocol_error(H3Operation::ReceiveResponse, cause)
                        })))
                    }
                    Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                }
            }
        }
    }

    /// Promote a `2xx` `CONNECT` / Extended `CONNECT` exchange into a
    /// bidirectional [`H3UpgradeIo`] tunnel while retaining the same revocable
    /// ownership registration and any already-buffered incoming `DATA` bytes.
    pub(super) fn into_upgrade_io(mut self) -> H3UpgradeIo {
        self.consumed = true;
        let stopped_to_drop = {
            let mut state = self.record.0.lock().unwrap_or_else(|e| e.into_inner());
            state.awaiting_headers = false;
            state
                .owner
                .as_mut()
                .and_then(|o| o.parts.as_mut())
                .and_then(retire_stopped_watcher)
        };
        drop(stopped_to_drop);
        H3UpgradeIo {
            record: Arc::clone(&self.record),
            lifecycle: Arc::clone(&self.lifecycle),
        }
    }

    /// Convert a non-`2xx` `CONNECT` response into a normal HTTP [`Response`]
    /// carrying the server's error body, closing the outgoing stream cleanly.
    pub(super) fn into_non_2xx_response<M: ExecutionMode>(
        mut self,
        head: HttpResponse<()>,
        quic_stats: QuicConnectionStats,
        url: Uri,
        started: Option<MonoTime>,
        clock: MonoClock,
    ) -> Response<ResponseBody<M>> {
        self.consumed = true;
        let (owner, had_write_error) = {
            let mut state = self.record.0.lock().unwrap_or_else(|e| e.into_inner());
            state.awaiting_headers = false;
            let had_write_error = state.write_error.is_some();
            let owner = state.owner.take();
            if owner.is_some() {
                state.send_finished = true;
                state.recv_eof = true;
                state.snapshot_finished = true;
            }
            (owner, had_write_error)
        };
        if let Some(mut owner) = owner
            && let Some(parts) = owner.parts.take()
        {
            let UpgradeOwnerParts {
                mut send,
                recv,
                stopped,
                #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
                _active,
                connection_owner,
                lease,
            } = parts;
            // Finish the outgoing CONNECT request stream cleanly (no tunnel
            // was established) so the pooled QUIC connection remains reusable
            // once the response body finishes.
            let upload_clean = if had_write_error {
                false
            } else if send.is_closed() {
                true
            } else {
                match send.finish() {
                    Ok(()) => true,
                    Err(StreamWriteRejection::PeerStopped(H3ErrorCode::H3_NO_ERROR)) => {
                        send.reset(H3ErrorCode::H3_NO_ERROR);
                        true
                    }
                    Err(StreamWriteRejection::PeerStopped(code)) => {
                        send.reset(code);
                        false
                    }
                    Err(StreamWriteRejection::ZeroRttRejected) => {
                        if let Some(lease) = &lease {
                            lease.zero_rtt_rejected();
                        }
                        false
                    }
                    Err(StreamWriteRejection::Transport(_)) => false,
                }
            };
            if upload_clean && let Some(lease) = &lease {
                lease.upload_finished();
            }
            drop(send);
            drop(stopped);
            #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
            drop(_active);

            let response = register_post_headers_response::<M>(
                recv,
                head,
                quic_stats,
                url,
                &self.lifecycle,
                connection_owner,
                lease,
                self.write_progress.clone(),
                started,
                clock,
            );
            // Release the upgrade registry entry AFTER `lifecycle.responses`
            // has registered the receive stream so teardown coverage never has
            // a gap.
            drop(owner);
            return response;
        }

        // Connection closed coalesced with (or concurrently revoking) the
        // non-2xx response; serve snapshotted frames through the shared
        // `UpgradeRecord` so an in-flight `snapshot_and_drop` is awaited
        // cleanly without truncation.
        let (parts, ()) = head.into_parts();
        let body = SnapshottedNon2xxBody {
            record: Arc::clone(&self.record),
            terminal_delivered: false,
        };
        let mut response =
            Response::from_boxed(HttpResponse::from_parts(parts, M::box_send_body(body)), url);
        response.set_quic_stats(Some(quic_stats));
        crate::alt_svc::RequestTime::record(started, clock, &mut response);
        response
    }
}

impl Drop for ConnectPending {
    fn drop(&mut self) {
        if !self.consumed {
            self.record.close_consumer();
        }
    }
}

struct SnapshottedNon2xxBody {
    record: Arc<UpgradeRecord>,
    terminal_delivered: bool,
}

impl Body for SnapshottedNon2xxBody {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, AioductError>>> {
        let this = self.get_mut();
        if this.terminal_delivered {
            return Poll::Ready(None);
        }
        let waker = cx.waker().clone();
        let (result, old_waker) = {
            let mut state = this.record.0.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(frame) = state.snapshotted_non_2xx_frames.pop_front() {
                (Poll::Ready(Some(Ok(frame))), None)
            } else if !state.snapshot_finished {
                (Poll::Pending, state.read_waker.replace(waker))
            } else {
                let cleared = state.read_waker.take();
                this.terminal_delivered = true;
                if let Some(err) = state.read_error.take() {
                    (Poll::Ready(Some(Err(err))), cleared)
                } else if state.snapshotted_non_2xx_eof {
                    (Poll::Ready(None), cleared)
                } else if let Some(cause) = state.cause.clone() {
                    (
                        Poll::Ready(Some(Err(h3_protocol_error(
                            H3Operation::ReceiveData,
                            cause,
                        )))),
                        cleared,
                    )
                } else {
                    (Poll::Ready(None), cleared)
                }
            }
        };
        drop(old_waker);
        result
    }

    fn is_end_stream(&self) -> bool {
        if self.terminal_delivered {
            return true;
        }
        let state = self.record.0.lock().unwrap_or_else(|e| e.into_inner());
        state.snapshot_finished
            && state.snapshotted_non_2xx_frames.is_empty()
            && state.read_error.is_none()
            && state.snapshotted_non_2xx_eof
    }

    fn size_hint(&self) -> SizeHint {
        if self.terminal_delivered {
            return SizeHint::with_exact(0);
        }
        let state = self.record.0.lock().unwrap_or_else(|e| e.into_inner());
        let buffered = state
            .snapshotted_non_2xx_frames
            .iter()
            .filter_map(|frame| frame.data_ref().map(|bytes| bytes.len() as u64))
            .fold(0u64, u64::saturating_add);
        if state.snapshot_finished && state.read_error.is_none() && state.snapshotted_non_2xx_eof {
            SizeHint::with_exact(buffered)
        } else {
            let mut hint = SizeHint::new();
            hint.set_lower(buffered);
            hint
        }
    }
}

/// Bidirectional HTTP/3 `DATA`-framed tunnel stream for any `2xx` plain
/// `CONNECT` (RFC 9114 §4.4) or Extended `CONNECT` (RFC 9220 §3) exchange.
///
/// Unconditionally `Send + Sync + Unpin + 'static` across both `SendMode`
/// (`tokio`, `smol`) and `LocalMode` (`compio`).
pub(crate) struct H3UpgradeIo {
    record: Arc<UpgradeRecord>,
    lifecycle: Arc<Lifecycle>,
}

const _: () = {
    const fn assert_send_sync_unpin<T: Send + Sync + Unpin + 'static>() {}
    assert_send_sync_unpin::<H3UpgradeIo>();
};

impl H3UpgradeIo {
    fn map_write_rejection(
        &self,
        send: &mut H3RequestSendStream,
        rejection: StreamWriteRejection,
    ) -> AioductError {
        let raw = match rejection {
            StreamWriteRejection::PeerStopped(code) => {
                send.reset(code);
                AioductError::HttpProtocol(map_h3_stream_reset(code.value()))
            }
            StreamWriteRejection::Transport(proto) => AioductError::HttpProtocol(proto),
            StreamWriteRejection::ZeroRttRejected => {
                AioductError::HttpProtocol(HttpProtocolError::Http3Stream {
                    code: None,
                    message: "HTTP/3 0-RTT early data rejected by peer".to_owned(),
                })
            }
        };
        prefer_driver_error(H3Operation::SendData, raw, &self.lifecycle)
    }

    fn flush_pending_write(
        &self,
        send: &mut H3RequestSendStream,
        pending: &mut PendingWriteFrame,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), AioductError>> {
        while pending.offset < pending.buf.len() {
            match send.poll_write_raw(cx, &pending.buf[pending.offset..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(n)) => pending.offset += n,
                Poll::Ready(Err(rej)) => {
                    return Poll::Ready(Err(self.map_write_rejection(send, rej)));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn drain_pending_before_op(
        &self,
        send: &mut H3RequestSendStream,
        pending_write: &mut Option<PendingWriteFrame>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), AioductError>> {
        let Some(pending) = pending_write.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match self.flush_pending_write(send, pending, cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                *pending_write = None;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => {
                *pending_write = None;
                Poll::Ready(Err(err))
            }
        }
    }

    fn pop_buffered_read(state: &mut UpgradeState, buf: &mut [u8]) -> Option<usize> {
        while state.read_head.is_empty() {
            state.read_head = state.read_chunks.pop_front()?;
        }
        let n = state.read_head.len().min(buf.len());
        buf[..n].copy_from_slice(&state.read_head[..n]);
        if n == state.read_head.len() {
            state.read_head = Bytes::new();
        } else {
            let _ = state.read_head.split_to(n);
        }
        Some(n)
    }

    /// Shared lock, waker, panic-guard, and raced-revocation choreography for
    /// `poll_write`, `poll_flush`, and `poll_shutdown`.
    fn poll_write_op<T>(
        &mut self,
        cx: &mut Context<'_>,
        op: H3Operation,
        mark_finished_on_ok: bool,
        pre_check: impl FnOnce(&UpgradeState) -> Option<Poll<io::Result<T>>>,
        run: impl FnOnce(
            &Self,
            &mut UpgradeOwner,
            &mut Option<PendingWriteFrame>,
            &mut Context<'_>,
        ) -> Poll<Result<T, AioductError>>,
    ) -> Poll<io::Result<T>> {
        let waker = cx.waker().clone();
        let (owner, mut pending_write, old_waker, immediate) = {
            let mut state = self.record.0.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(early) = pre_check(&state) {
                (None, None, None, Some(early))
            } else if state.owner.is_none() {
                if !state.snapshot_finished {
                    (
                        None,
                        None,
                        state.write_waker.replace(waker),
                        Some(Poll::Pending),
                    )
                } else if let Some(io_err) = state.write_error.as_ref().map(h3_error_to_io) {
                    (
                        None,
                        None,
                        state.write_waker.take(),
                        Some(Poll::Ready(Err(io_err))),
                    )
                } else if let Some(cause) = state.cause.clone() {
                    (
                        None,
                        None,
                        state.write_waker.take(),
                        Some(Poll::Ready(Err(h3_error_to_io(&h3_protocol_error(
                            op, cause,
                        ))))),
                    )
                } else {
                    (
                        None,
                        None,
                        state.write_waker.replace(waker),
                        Some(Poll::Pending),
                    )
                }
            } else {
                (
                    state.owner.take(),
                    state.pending_write.take(),
                    state.write_waker.replace(waker),
                    None,
                )
            }
        };
        drop(old_waker);
        if let Some(early) = immediate {
            return early;
        }
        let Some(mut owner) = owner else {
            return Poll::Pending;
        };

        let mut guard = UpgradePollGuard {
            record: &self.record,
            armed: true,
        };

        let outcome = run(self, &mut owner, &mut pending_write, cx);

        let (raced, cleared_waker, dropped_pending) = {
            let mut state = self.record.0.lock().unwrap_or_else(|e| e.into_inner());
            match &outcome {
                Poll::Ready(Ok(_)) if mark_finished_on_ok => {
                    state.send_finished = true;
                }
                Poll::Ready(Err(err)) if state.write_error.is_none() => {
                    state.write_error = Some(err.clone());
                }
                _ => {}
            }
            let cleared = if outcome.is_ready() {
                state.write_waker.take()
            } else {
                None
            };
            if let Some(cause) = state.cause.clone() {
                (
                    Some((
                        owner,
                        cause,
                        SnapshotContext {
                            awaiting_headers: false,
                            already_recv_eof: state.recv_eof,
                            already_send_finished: state.send_finished,
                        },
                    )),
                    cleared,
                    pending_write,
                )
            } else {
                let prev_pending = state.pending_write.replace_opt(pending_write);
                state.owner = Some(owner);
                guard.armed = false;
                (None, cleared, prev_pending)
            }
        };
        drop(cleared_waker);
        drop(dropped_pending);

        if let Some((owner, cause, ctx)) = raced {
            guard.armed = false;
            self.record.snapshot_and_drop(owner, cause.clone(), ctx);
            return match outcome {
                Poll::Ready(Ok(val)) => Poll::Ready(Ok(val)),
                Poll::Ready(Err(err)) => {
                    let final_err = if should_replace_error(&err, &cause) {
                        h3_protocol_error(op, cause)
                    } else {
                        err
                    };
                    Poll::Ready(Err(h3_error_to_io(&final_err)))
                }
                Poll::Pending => Poll::Ready(Err(h3_error_to_io(&h3_protocol_error(op, cause)))),
            };
        }

        match outcome {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(val)) => Poll::Ready(Ok(val)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(h3_error_to_io(&err))),
        }
    }
}

trait OptionReplaceExt<T> {
    fn replace_opt(&mut self, next: Option<T>) -> Option<T>;
}

impl<T> OptionReplaceExt<T> for Option<T> {
    #[inline]
    fn replace_opt(&mut self, next: Option<T>) -> Option<T> {
        std::mem::replace(self, next)
    }
}

impl PollRead for H3UpgradeIo {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(empty_read_buf_error()));
        }

        let waker = cx.waker().clone();
        let (owner, old_waker, immediate) = {
            let mut state = self.record.0.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(n) = Self::pop_buffered_read(&mut state, buf) {
                (None, None, Some(Poll::Ready(Ok(ReadStatus::Bytes(n)))))
            } else if state.owner.is_none() && !state.snapshot_finished {
                // Wait for an in-flight `snapshot_and_drop` to finish
                // publishing any coalesced tunnel DATA / EOF before observing
                // errors or EOF.
                (None, state.read_waker.replace(waker), Some(Poll::Pending))
            } else if let Some(io_err) = state.read_error.as_ref().map(h3_error_to_io) {
                (
                    None,
                    state.read_waker.take(),
                    Some(Poll::Ready(Err(io_err))),
                )
            } else if state.recv_eof {
                (
                    None,
                    state.read_waker.take(),
                    Some(Poll::Ready(Ok(ReadStatus::Eof))),
                )
            } else if state.owner.is_none() {
                if let Some(cause) = state.cause.clone() {
                    (
                        None,
                        state.read_waker.take(),
                        Some(Poll::Ready(Err(h3_error_to_io(&h3_protocol_error(
                            H3Operation::ReceiveData,
                            cause,
                        ))))),
                    )
                } else {
                    (None, state.read_waker.replace(waker), Some(Poll::Pending))
                }
            } else {
                (state.owner.take(), state.read_waker.replace(waker), None)
            }
        };
        drop(old_waker);
        if let Some(early) = immediate {
            return early;
        }
        let Some(mut owner) = owner else {
            return Poll::Pending;
        };

        let mut guard = UpgradePollGuard {
            record: &self.record,
            armed: true,
        };

        enum ReadStep {
            Pending,
            Data { written: usize, rem: Bytes },
            Eof,
            Error(AioductError),
        }

        let step = if let Some(parts) = owner.parts.as_mut() {
            loop {
                match parts.recv.poll_next_event(cx) {
                    Poll::Pending => break ReadStep::Pending,
                    Poll::Ready(Ok(Some(ResponseEvent::Data(mut bytes)))) => {
                        if bytes.is_empty() {
                            continue;
                        }
                        let n = bytes.len().min(buf.len());
                        buf[..n].copy_from_slice(&bytes[..n]);
                        let rem = if n < bytes.len() {
                            bytes.split_off(n)
                        } else {
                            Bytes::new()
                        };
                        break ReadStep::Data { written: n, rem };
                    }
                    Poll::Ready(Ok(None)) => {
                        if let Some(lease) = &parts.lease {
                            lease.response_finished();
                        }
                        break ReadStep::Eof;
                    }
                    Poll::Ready(Ok(Some(
                        ResponseEvent::Interim(_)
                        | ResponseEvent::Head(_)
                        | ResponseEvent::Trailers(_),
                    ))) => {
                        break ReadStep::Error(prefer_driver_error(
                            H3Operation::ReceiveData,
                            AioductError::HttpProtocol(HttpProtocolError::Http3Stream {
                                code: None,
                                message:
                                    "unexpected non-DATA event on active HTTP/3 CONNECT tunnel"
                                        .to_owned(),
                            }),
                            &self.lifecycle,
                        ));
                    }
                    Poll::Ready(Err(err)) => {
                        break ReadStep::Error(prefer_driver_error(
                            H3Operation::ReceiveData,
                            err,
                            &self.lifecycle,
                        ));
                    }
                }
            }
        } else {
            ReadStep::Eof
        };

        let (raced, cleared_waker, step) = {
            let mut state = self.record.0.lock().unwrap_or_else(|e| e.into_inner());
            let (cleared, step) = match step {
                ReadStep::Data { written, rem } => {
                    if !rem.is_empty() {
                        state.read_head = rem;
                    }
                    (
                        state.read_waker.take(),
                        ReadStep::Data {
                            written,
                            rem: Bytes::new(),
                        },
                    )
                }
                ReadStep::Eof => {
                    state.recv_eof = true;
                    (state.read_waker.take(), ReadStep::Eof)
                }
                ReadStep::Error(err) => {
                    if state.read_error.is_none() {
                        state.read_error = Some(err.clone());
                    }
                    (state.read_waker.take(), ReadStep::Error(err))
                }
                ReadStep::Pending => (None, ReadStep::Pending),
            };
            if let Some(cause) = state.cause.clone() {
                let already_recv_eof = state.recv_eof || matches!(step, ReadStep::Error(_));
                (
                    Some((
                        owner,
                        cause,
                        SnapshotContext {
                            awaiting_headers: false,
                            already_recv_eof,
                            already_send_finished: state.send_finished,
                        },
                    )),
                    cleared,
                    step,
                )
            } else {
                state.owner = Some(owner);
                guard.armed = false;
                (None, cleared, step)
            }
        };
        drop(cleared_waker);

        if let Some((owner, cause, ctx)) = raced {
            guard.armed = false;
            self.record.snapshot_and_drop(owner, cause.clone(), ctx);
            return match step {
                ReadStep::Data { written, .. } => Poll::Ready(Ok(ReadStatus::Bytes(written))),
                ReadStep::Eof => Poll::Ready(Ok(ReadStatus::Eof)),
                ReadStep::Error(err) => {
                    let final_err = if should_replace_error(&err, &cause) {
                        let replaced = h3_protocol_error(H3Operation::ReceiveData, cause);
                        let mut state = self.record.0.lock().unwrap_or_else(|e| e.into_inner());
                        state.read_error = Some(replaced.clone());
                        replaced
                    } else {
                        err
                    };
                    Poll::Ready(Err(h3_error_to_io(&final_err)))
                }
                ReadStep::Pending => {
                    let mut state = self.record.0.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(n) = Self::pop_buffered_read(&mut state, buf) {
                        return Poll::Ready(Ok(ReadStatus::Bytes(n)));
                    }
                    if let Some(err) = state.read_error.as_ref() {
                        return Poll::Ready(Err(h3_error_to_io(err)));
                    }
                    if state.recv_eof {
                        return Poll::Ready(Ok(ReadStatus::Eof));
                    }
                    Poll::Ready(Err(h3_error_to_io(&h3_protocol_error(
                        H3Operation::ReceiveData,
                        cause,
                    ))))
                }
            };
        }

        match step {
            ReadStep::Data { written, .. } => Poll::Ready(Ok(ReadStatus::Bytes(written))),
            ReadStep::Eof => Poll::Ready(Ok(ReadStatus::Eof)),
            ReadStep::Error(err) => Poll::Ready(Err(h3_error_to_io(&err))),
            ReadStep::Pending => Poll::Pending,
        }
    }
}

impl PollWrite for H3UpgradeIo {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        self.poll_write_op(
            cx,
            H3Operation::SendData,
            false,
            |state| {
                if state.send_finished {
                    Some(Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "HTTP/3 CONNECT tunnel write half is shut down",
                    ))))
                } else {
                    state
                        .write_error
                        .as_ref()
                        .map(|err| Poll::Ready(Err(h3_error_to_io(err))))
                }
            },
            |io, owner, pending_write, cx| {
                let Some(parts) = owner.parts.as_mut() else {
                    return Poll::Ready(Err(AioductError::HttpProtocol(
                        HttpProtocolError::Http3Stream {
                            code: None,
                            message: "HTTP/3 CONNECT tunnel write stream closed".to_owned(),
                        },
                    )));
                };
                match io.drain_pending_before_op(&mut parts.send, pending_write, cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(())) => {}
                }

                let chunk_len = buf.len().min(MAX_TUNNEL_WRITE_CHUNK);
                let Some((header, header_len)) = encode_data_header(chunk_len as u64) else {
                    return Poll::Ready(Err(AioductError::HttpProtocol(
                        HttpProtocolError::Http3Stream {
                            code: None,
                            message: "HTTP/3 DATA frame length exceeds QUIC varint limit"
                                .to_owned(),
                        },
                    )));
                };
                match parts.send.poll_write_raw(cx, &header[..header_len]) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(rej)) => {
                        Poll::Ready(Err(io.map_write_rejection(&mut parts.send, rej)))
                    }
                    Poll::Ready(Ok(mut h_written)) => {
                        // Byte 0 of the DATA frame header was accepted by QUIC;
                        // finish writing header + payload inline or stash ONLY
                        // the remaining wire tail in `pending_write` so no
                        // frame is ever truncated on the wire.
                        while h_written < header_len {
                            match parts
                                .send
                                .poll_write_raw(cx, &header[h_written..header_len])
                            {
                                Poll::Ready(Ok(n)) => h_written += n,
                                Poll::Pending => {
                                    let mut tail =
                                        Vec::with_capacity((header_len - h_written) + chunk_len);
                                    tail.extend_from_slice(&header[h_written..header_len]);
                                    tail.extend_from_slice(&buf[..chunk_len]);
                                    *pending_write = Some(PendingWriteFrame {
                                        buf: tail,
                                        offset: 0,
                                    });
                                    return Poll::Ready(Ok(chunk_len));
                                }
                                Poll::Ready(Err(rej)) => {
                                    return Poll::Ready(Err(
                                        io.map_write_rejection(&mut parts.send, rej)
                                    ));
                                }
                            }
                        }

                        let mut payload_written = 0usize;
                        while payload_written < chunk_len {
                            match parts
                                .send
                                .poll_write_raw(cx, &buf[payload_written..chunk_len])
                            {
                                Poll::Ready(Ok(n)) => payload_written += n,
                                Poll::Pending => {
                                    *pending_write = Some(PendingWriteFrame {
                                        buf: buf[payload_written..chunk_len].to_vec(),
                                        offset: 0,
                                    });
                                    break;
                                }
                                Poll::Ready(Err(rej)) => {
                                    return Poll::Ready(Err(
                                        io.map_write_rejection(&mut parts.send, rej)
                                    ));
                                }
                            }
                        }
                        Poll::Ready(Ok(chunk_len))
                    }
                }
            },
        )
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_write_op(
            cx,
            H3Operation::SendData,
            false,
            |state| {
                if state.send_finished {
                    Some(Poll::Ready(Ok(())))
                } else if let Some(err) = state.write_error.as_ref() {
                    Some(Poll::Ready(Err(h3_error_to_io(err))))
                } else if state.pending_write.is_none() {
                    Some(Poll::Ready(Ok(())))
                } else {
                    None
                }
            },
            |io, owner, pending_write, cx| {
                if let Some(parts) = owner.parts.as_mut() {
                    io.drain_pending_before_op(&mut parts.send, pending_write, cx)
                } else {
                    *pending_write = None;
                    Poll::Ready(Ok(()))
                }
            },
        )
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_write_op(
            cx,
            H3Operation::FinishUpload,
            true,
            |state| {
                if state.send_finished {
                    Some(Poll::Ready(Ok(())))
                } else {
                    state
                        .write_error
                        .as_ref()
                        .map(|err| Poll::Ready(Err(h3_error_to_io(err))))
                }
            },
            |io, owner, pending_write, cx| {
                let Some(parts) = owner.parts.as_mut() else {
                    return Poll::Ready(Ok(()));
                };
                match io.drain_pending_before_op(&mut parts.send, pending_write, cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(())) => {}
                }
                //= references/rfc/rfc9220.txt#section-3
                //# The HTTP/3 stream closure is also analogous to the TCP connection
                //# closure of [RFC6455].  Orderly TCP-level closures are represented as
                //# a FIN bit on the stream (Section 4.4 of [HTTP/3]).  RST exceptions
                //# are represented with a stream error (Section 8 of [HTTP/3]) of type
                //# H3_REQUEST_CANCELLED (Section 8.1 of [HTTP/3]).
                match parts.send.finish() {
                    Ok(()) => {
                        if let Some(lease) = &parts.lease {
                            lease.upload_finished();
                        }
                        Poll::Ready(Ok(()))
                    }
                    Err(StreamWriteRejection::PeerStopped(H3ErrorCode::H3_NO_ERROR)) => {
                        parts.send.reset(H3ErrorCode::H3_NO_ERROR);
                        if let Some(lease) = &parts.lease {
                            lease.upload_finished();
                        }
                        Poll::Ready(Ok(()))
                    }
                    Err(rej) => Poll::Ready(Err(io.map_write_rejection(&mut parts.send, rej))),
                }
            },
        )
    }
}

impl Drop for H3UpgradeIo {
    fn drop(&mut self) {
        self.record.close_consumer();
    }
}
