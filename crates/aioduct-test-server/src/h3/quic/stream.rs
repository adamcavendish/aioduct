//! Async QUIC send/receive streams for the `quinn-proto` test/probe server.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::task::{Context, Poll};

use quinn_proto::{Chunk, ConnectionError, StreamId, VarInt};

use super::connection::{ConnectionHandles, ConnectionShared};

/// The stream was already closed or reset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClosedStream;

impl fmt::Display for ClosedStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("stream closed")
    }
}

impl std::error::Error for ClosedStream {}

/// Error returned while writing to a [`SendStream`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteError {
    Stopped(VarInt),
    ConnectionLost(ConnectionError),
    ClosedStream,
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stopped(code) => write!(f, "stream stopped by peer: {code}"),
            Self::ConnectionLost(err) => write!(f, "connection lost: {err}"),
            Self::ClosedStream => f.write_str("stream closed"),
        }
    }
}

impl std::error::Error for WriteError {}

/// Error returned while reading from a [`RecvStream`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadError {
    Reset(VarInt),
    ConnectionLost(ConnectionError),
    ClosedStream,
    IllegalOrderedRead,
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reset(code) => write!(f, "stream reset by peer: {code}"),
            Self::ConnectionLost(err) => write!(f, "connection lost: {err}"),
            Self::ClosedStream => f.write_str("stream closed"),
            Self::IllegalOrderedRead => f.write_str("illegal ordered read"),
        }
    }
}

impl std::error::Error for ReadError {}

/// Error returned by [`RecvStream::read_exact`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadExactError {
    FinishedEarly(usize),
    ReadError(ReadError),
}

impl fmt::Display for ReadExactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FinishedEarly(n) => write!(f, "stream finished early after {n} bytes"),
            Self::ReadError(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for ReadExactError {}

/// Error returned by [`RecvStream::read_to_end`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadToEndError {
    Read(ReadError),
    TooLong,
}

impl fmt::Display for ReadToEndError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(err) => write!(f, "{err}"),
            Self::TooLong => f.write_str("stream exceeded size limit"),
        }
    }
}

impl std::error::Error for ReadToEndError {}

/// Outgoing half of a QUIC stream.
#[derive(Debug)]
pub struct SendStream {
    id: StreamId,
    locally_reset: Arc<AtomicBool>,
    shared: Arc<ConnectionShared>,
    handles: Arc<ConnectionHandles>,
}

impl SendStream {
    pub(super) fn new(
        id: StreamId,
        shared: Arc<ConnectionShared>,
        handles: Arc<ConnectionHandles>,
    ) -> Self {
        Self {
            id,
            locally_reset: Arc::new(AtomicBool::new(false)),
            shared,
            handles,
        }
    }

    pub fn id(&self) -> StreamId {
        self.id
    }

    pub fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, WriteError>> {
        self.shared.poll_send_write(self.id, cx, buf)
    }

    pub async fn write(&mut self, buf: &[u8]) -> Result<usize, WriteError> {
        std::future::poll_fn(|cx| Pin::new(&mut *self).poll_write(cx, buf)).await
    }

    pub async fn write_all(&mut self, mut buf: &[u8]) -> Result<(), WriteError> {
        while !buf.is_empty() {
            let n = self.write(buf).await?;
            buf = &buf[n..];
        }
        Ok(())
    }

    pub fn finish(&mut self) -> Result<(), ClosedStream> {
        self.shared.finish_send_stream(self.id)
    }

    pub fn reset(&mut self, error_code: VarInt) -> Result<(), ClosedStream> {
        self.shared
            .reset_send_stream(self.id, &self.locally_reset, error_code)
    }

    pub fn stopped(&self) -> Stopped {
        Stopped {
            id: self.id,
            locally_reset: Arc::clone(&self.locally_reset),
            shared: Arc::clone(&self.shared),
            _handles: Arc::clone(&self.handles),
            waiter_id: None,
        }
    }
}

impl Drop for SendStream {
    fn drop(&mut self) {
        self.shared.drop_send_stream(self.id);
    }
}

/// Future returned by [`SendStream::stopped`].
#[derive(Debug)]
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct Stopped {
    id: StreamId,
    locally_reset: Arc<AtomicBool>,
    shared: Arc<ConnectionShared>,
    _handles: Arc<ConnectionHandles>,
    waiter_id: Option<u64>,
}

impl Future for Stopped {
    type Output = Result<Option<VarInt>, ConnectionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        this.shared
            .poll_send_stopped(this.id, &this.locally_reset, &mut this.waiter_id, cx)
    }
}

impl Drop for Stopped {
    fn drop(&mut self) {
        if let Some(wid) = self.waiter_id.take() {
            self.shared.cancel_send_stopped(self.id, wid);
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
}

/// Incoming half of a QUIC stream.
#[derive(Debug)]
pub struct RecvStream {
    id: StreamId,
    state: RecvState,
    shared: Arc<ConnectionShared>,
    _handles: Arc<ConnectionHandles>,
}

impl RecvStream {
    pub(super) fn new(
        id: StreamId,
        shared: Arc<ConnectionShared>,
        handles: Arc<ConnectionHandles>,
    ) -> Self {
        Self {
            id,
            state: RecvState::Open,
            shared,
            _handles: handles,
        }
    }

    pub fn id(&self) -> StreamId {
        self.id
    }

    pub fn poll_read_chunk(
        &mut self,
        cx: &mut Context<'_>,
        max_length: usize,
        ordered: bool,
    ) -> Poll<Result<Option<Chunk>, ReadError>> {
        match &self.state {
            RecvState::Open => {}
            RecvState::Eof => return Poll::Ready(Ok(None)),
            RecvState::Reset(code) => return Poll::Ready(Err(ReadError::Reset(*code))),
            RecvState::ConnectionLost(cause) => {
                return Poll::Ready(Err(ReadError::ConnectionLost(cause.clone())));
            }
            RecvState::Stopped => return Poll::Ready(Err(ReadError::ClosedStream)),
        }
        self.shared
            .poll_recv_chunk(self.id, &mut self.state, cx, max_length, ordered)
    }

    pub async fn read_chunk(
        &mut self,
        max_length: usize,
        ordered: bool,
    ) -> Result<Option<Chunk>, ReadError> {
        std::future::poll_fn(|cx| self.poll_read_chunk(cx, max_length, ordered)).await
    }

    pub async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), ReadExactError> {
        let mut offset = 0usize;
        while offset < buf.len() {
            let remaining = buf.len() - offset;
            match self
                .read_chunk(remaining, true)
                .await
                .map_err(ReadExactError::ReadError)?
            {
                Some(chunk) => {
                    let len = chunk.bytes.len();
                    buf[offset..offset + len].copy_from_slice(&chunk.bytes);
                    offset += len;
                }
                None => return Err(ReadExactError::FinishedEarly(offset)),
            }
        }
        Ok(())
    }

    pub async fn read_to_end(&mut self, size_limit: usize) -> Result<Vec<u8>, ReadToEndError> {
        let mut out = Vec::new();
        loop {
            match self
                .read_chunk(usize::MAX, true)
                .await
                .map_err(ReadToEndError::Read)?
            {
                Some(chunk) => {
                    if out.len().saturating_add(chunk.bytes.len()) > size_limit {
                        return Err(ReadToEndError::TooLong);
                    }
                    out.extend_from_slice(&chunk.bytes);
                }
                None => return Ok(out),
            }
        }
    }

    pub fn stop(&mut self, error_code: VarInt) -> Result<(), ClosedStream> {
        self.shared
            .stop_recv_stream(self.id, &mut self.state, error_code)
    }
}

impl Drop for RecvStream {
    fn drop(&mut self) {
        self.shared.drop_recv_stream(self.id, &self.state);
    }
}
