//! Async QUIC send/receive streams and self-cleaning `stopped()` futures built
//! directly over `quinn-proto`.

#![forbid(unsafe_code)]

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::task::{Context, Poll};

use quinn_proto::{Chunk, ConnectionError, StreamId, VarInt};

use super::connection::ConnectionHandles;

/// Re-exported `quinn-proto` stream chunk returned by [`QuicRecvStream::poll_read_chunk`].
pub(crate) type QuicChunk = Chunk;

/// Internal stream write rejection carrier (non-`std::error::Error` per error
/// architecture rules).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum WriteRejection {
    /// The peer requested that we stop sending on this stream with `STOP_SENDING`.
    Stopped(VarInt),
    /// The underlying QUIC connection was lost.
    ConnectionLost(ConnectionError),
    /// The stream was already closed locally.
    ClosedStream,
    /// This stream was opened in 0-RTT early data and the server rejected 0-RTT;
    /// the connection remains open at 1-RTT and the stream ID has been recycled.
    ZeroRttRejected,
}

/// Internal stream finish rejection carrier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FinishRejection {
    /// The peer requested that we stop sending on this stream with `STOP_SENDING`.
    Stopped(VarInt),
    /// The stream was already finished or reset.
    ClosedStream,
    /// This stream was opened in 0-RTT early data and the server rejected 0-RTT.
    ZeroRttRejected,
}

/// Internal stream read rejection carrier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReadRejection {
    /// The peer reset the stream with `RESET_STREAM`.
    Reset(VarInt),
    /// The underlying QUIC connection was lost.
    ConnectionLost(ConnectionError),
    /// The stream was already closed or stopped.
    ClosedStream,
    /// This stream was opened in 0-RTT early data and the server rejected 0-RTT.
    ZeroRttRejected,
}

/// Internal stream `stopped()` rejection carrier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StoppedRejection {
    /// The underlying QUIC connection was lost before the stream finished.
    ConnectionLost(ConnectionError),
    /// This stream was opened in 0-RTT early data and the server rejected 0-RTT.
    ZeroRttRejected,
}

/// Outgoing half of a QUIC stream.
#[derive(Debug)]
pub(crate) struct QuicSendStream {
    id: StreamId,
    is_0rtt: bool,
    locally_reset: Arc<AtomicBool>,
    handles: Arc<ConnectionHandles>,
}

impl QuicSendStream {
    pub(super) fn new(id: StreamId, is_0rtt: bool, handles: Arc<ConnectionHandles>) -> Self {
        Self {
            id,
            is_0rtt,
            locally_reset: Arc::new(AtomicBool::new(false)),
            handles,
        }
    }

    /// Return the QUIC stream identifier.
    pub(crate) fn id(&self) -> StreamId {
        self.id
    }

    /// Return `true` if this stream was opened during QUIC 0-RTT early data.
    #[cfg_attr(not(all(feature = "http3", feature = "rustls")), allow(dead_code))]
    pub(crate) fn is_0rtt(&self) -> bool {
        self.is_0rtt
    }

    /// Poll to write bytes from `buf` into the QUIC stream send buffer.
    ///
    /// Always checks the connection close state and 0-RTT rejection before
    /// buffering into `quinn-proto` so a closed connection or recycled 1-RTT
    /// `StreamId` never accepts bytes from a stale stream handle.
    pub(crate) fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, WriteRejection>> {
        self.handles.poll_send_write(self.id, self.is_0rtt, cx, buf)
    }

    /// Signal clean end-of-stream (`FIN`).
    pub(crate) fn finish(&mut self) -> Result<(), FinishRejection> {
        self.handles.finish_send_stream(self.id, self.is_0rtt)
    }

    /// Immediately reset the outgoing stream with `RESET_STREAM(error_code)`.
    ///
    /// Also wakes any pending [`QuicStopped`] waiters so a locally reset stream
    /// never parks `stopped()` until connection close.
    pub(crate) fn reset(&mut self, error_code: VarInt) -> bool {
        self.handles
            .reset_send_stream(self.id, self.is_0rtt, &self.locally_reset, error_code)
    }

    /// Monitor for peer `STOP_SENDING`, full delivery acknowledgment of a
    /// finished stream (`Ok(None)`), 0-RTT rejection, or connection loss.
    ///
    /// Creating the returned [`QuicStopped`] allocates no waiter state; dropping
    /// a polled [`QuicStopped`] removes its waiter registration immediately.
    pub(crate) fn stopped(&self) -> QuicStopped {
        QuicStopped {
            id: self.id,
            is_0rtt: self.is_0rtt,
            locally_reset: Arc::clone(&self.locally_reset),
            handles: Arc::clone(&self.handles),
            waiter_id: None,
        }
    }

    /// Write all bytes in `buf` (test helper).
    #[cfg(all(test, feature = "http3", feature = "rustls"))]
    pub(crate) async fn write_all(&mut self, mut buf: &[u8]) -> Result<(), WriteRejection> {
        while !buf.is_empty() {
            let n = std::future::poll_fn(|cx| Pin::new(&mut *self).poll_write(cx, buf)).await?;
            buf = &buf[n..];
        }
        Ok(())
    }
}

impl Drop for QuicSendStream {
    fn drop(&mut self) {
        self.handles.drop_send_stream(self.id, self.is_0rtt);
    }
}

/// Self-cleaning future returned by [`QuicSendStream::stopped`].
#[derive(Debug)]
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub(crate) struct QuicStopped {
    id: StreamId,
    is_0rtt: bool,
    locally_reset: Arc<AtomicBool>,
    handles: Arc<ConnectionHandles>,
    waiter_id: Option<u64>,
}

impl Future for QuicStopped {
    type Output = Result<Option<VarInt>, StoppedRejection>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        this.handles.poll_send_stopped(
            this.id,
            this.is_0rtt,
            &this.locally_reset,
            &mut this.waiter_id,
            cx,
        )
    }
}

impl Drop for QuicStopped {
    fn drop(&mut self) {
        if let Some(wid) = self.waiter_id.take() {
            self.handles.cancel_send_stopped(self.id, self.is_0rtt, wid);
        }
    }
}

#[derive(Clone, Debug)]
pub(super) enum RecvState {
    Open,
    Eof,
    Reset(VarInt),
    ConnectionLost(ConnectionError),
    Stopped,
    ZeroRttRejected,
}

/// Incoming half of a QUIC stream.
#[derive(Debug)]
pub(crate) struct QuicRecvStream {
    id: StreamId,
    is_0rtt: bool,
    state: RecvState,
    handles: Arc<ConnectionHandles>,
}

impl QuicRecvStream {
    pub(super) fn new(id: StreamId, is_0rtt: bool, handles: Arc<ConnectionHandles>) -> Self {
        Self {
            id,
            is_0rtt,
            state: RecvState::Open,
            handles,
        }
    }

    /// Return `true` if this stream was opened during QUIC 0-RTT early data.
    #[cfg(test)]
    pub(crate) fn is_0rtt(&self) -> bool {
        self.is_0rtt
    }

    /// Poll for the next contiguous ordered received chunk (cancellation-safe).
    ///
    /// Always drains already-buffered bytes before reporting `ConnectionLost`
    /// so terminal HTTP/3 snapshots and coalesced peer `GOAWAY` frames survive
    /// connection closure, and always finalizes `quinn-proto` chunks so
    /// receive flow-control updates (`MAX_STREAM_DATA` / `MAX_DATA`) are sent.
    pub(crate) fn poll_read_chunk(
        &mut self,
        cx: &mut Context<'_>,
        max_length: usize,
    ) -> Poll<Result<Option<QuicChunk>, ReadRejection>> {
        match &self.state {
            RecvState::Open => {}
            RecvState::Eof => return Poll::Ready(Ok(None)),
            RecvState::Reset(code) => return Poll::Ready(Err(ReadRejection::Reset(*code))),
            RecvState::ConnectionLost(cause) => {
                return Poll::Ready(Err(ReadRejection::ConnectionLost(cause.clone())));
            }
            RecvState::Stopped => return Poll::Ready(Err(ReadRejection::ClosedStream)),
            RecvState::ZeroRttRejected => return Poll::Ready(Err(ReadRejection::ZeroRttRejected)),
        }

        self.handles
            .poll_recv_chunk(self.id, self.is_0rtt, &mut self.state, cx, max_length)
    }

    /// Tell the peer to stop sending on this stream (`STOP_SENDING(error_code)`).
    pub(crate) fn stop(&mut self, error_code: VarInt) -> bool {
        self.handles
            .stop_recv_stream(self.id, self.is_0rtt, &mut self.state, error_code)
    }

    /// Read exact bytes into `buf` (test helper).
    #[cfg(all(test, any(feature = "tokio", feature = "smol")))]
    pub(crate) async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), ReadRejection> {
        let mut offset = 0usize;
        while offset < buf.len() {
            let remaining = buf.len() - offset;
            let chunk = std::future::poll_fn(|cx| self.poll_read_chunk(cx, remaining)).await?;
            match chunk {
                Some(chunk) => {
                    let len = chunk.bytes.len();
                    buf[offset..offset + len].copy_from_slice(&chunk.bytes);
                    offset += len;
                }
                None => return Err(ReadRejection::ClosedStream),
            }
        }
        Ok(())
    }

    /// Read all remaining stream bytes up to `size_limit` until clean FIN (test helper).
    #[cfg(all(test, any(feature = "tokio", feature = "smol")))]
    pub(crate) async fn read_to_end(
        &mut self,
        size_limit: usize,
    ) -> Result<Vec<u8>, ReadRejection> {
        let mut out = Vec::new();
        loop {
            let chunk = std::future::poll_fn(|cx| self.poll_read_chunk(cx, usize::MAX)).await?;
            match chunk {
                Some(chunk) => {
                    if out.len().saturating_add(chunk.bytes.len()) > size_limit {
                        return Err(ReadRejection::ClosedStream);
                    }
                    out.extend_from_slice(&chunk.bytes);
                }
                None => return Ok(out),
            }
        }
    }
}

impl Drop for QuicRecvStream {
    fn drop(&mut self) {
        self.handles
            .drop_recv_stream(self.id, self.is_0rtt, &self.state);
    }
}
