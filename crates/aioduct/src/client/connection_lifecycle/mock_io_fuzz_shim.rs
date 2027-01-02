//! Thin internal fuzz facade for mock I/O, drivers, and connection handles.
//!
//! Keeps [`PooledConnection`], [`TaskGroup`], and mock transport state
//! crate-private behind opaque wrappers.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use http_body::Frame;

use crate::error::AioductError;
use crate::observer::{ConnectionAssociation, EndpointIdentity};

struct MockIoState {
    read_buf: VecDeque<u8>,
    read_eof: bool,
    closed: bool,
    read_waker: Option<Waker>,
}

/// In-memory duplex stream implementing Hyper's `Read`/`Write` traits.
#[derive(Clone)]
pub struct FuzzMockIo(Arc<Mutex<MockIoState>>);

impl FuzzMockIo {
    pub(super) fn new(initial_read: &[u8]) -> Self {
        Self(Arc::new(Mutex::new(MockIoState {
            read_buf: initial_read.iter().copied().collect(),
            read_eof: false,
            closed: false,
            read_waker: None,
        })))
    }

    /// Append bytes to the peer read buffer and wake any waiting reader.
    pub fn push_read(&self, bytes: &[u8]) {
        let waker = {
            let mut s = self.0.lock().unwrap_or_else(|e| e.into_inner());
            s.read_buf.extend(bytes);
            s.read_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    /// Signal EOF on the peer read side.
    pub fn finish_read(&self) {
        let waker = {
            let mut s = self.0.lock().unwrap_or_else(|e| e.into_inner());
            s.read_eof = true;
            s.read_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    /// Close both sides of the mock transport.
    pub fn close(&self) {
        let waker = {
            let mut s = self.0.lock().unwrap_or_else(|e| e.into_inner());
            s.closed = true;
            s.read_eof = true;
            s.read_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
}

impl hyper::rt::Read for FuzzMockIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let mut s = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if s.closed || (s.read_buf.is_empty() && s.read_eof) {
            return Poll::Ready(Ok(()));
        }
        if s.read_buf.is_empty() {
            s.read_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let limit = buf.remaining();
        for _ in 0..limit {
            let Some(b) = s.read_buf.pop_front() else {
                break;
            };
            buf.put_slice(&[b]);
        }
        Poll::Ready(Ok(()))
    }
}

impl hyper::rt::Write for FuzzMockIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.0.lock().unwrap_or_else(|e| e.into_inner()).closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mock transport closed",
            )));
        }
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Unified driver handle for mock H1 (send/local) and H2 connections.
pub struct FuzzMockDriver {
    io: FuzzMockIo,
    conn: Option<Pin<Box<dyn Future<Output = ()>>>>,
}

impl FuzzMockDriver {
    pub(super) fn new(io: FuzzMockIo, conn: Pin<Box<dyn Future<Output = ()>>>) -> Self {
        Self {
            io,
            conn: Some(conn),
        }
    }

    /// Poll the underlying connection task once with a no-op waker.
    pub fn poll_step(&mut self) {
        if let Some(conn) = self.conn.as_mut()
            && conn
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
        {
            self.conn = None;
        }
    }

    /// Close the mock transport, poll once, and drop the driver task.
    pub fn close(&mut self) {
        self.io.close();
        self.poll_step();
        self.conn = None;
    }
}

struct UploadControlState {
    finished: bool,
    waker: Option<Waker>,
}

/// Handle releasing a gated streaming upload body.
#[derive(Clone)]
pub struct FuzzUploadControl(Arc<Mutex<UploadControlState>>);

impl FuzzUploadControl {
    pub(super) fn new() -> Self {
        Self(Arc::new(Mutex::new(UploadControlState {
            finished: false,
            waker: None,
        })))
    }

    pub(super) fn poll_finished(
        &self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, AioductError>>> {
        let mut s = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if s.finished {
            Poll::Ready(None)
        } else {
            s.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    /// Mark the gated upload complete and wake its waiter.
    pub fn finish(&self) {
        let waker = {
            let mut s = self.0.lock().unwrap_or_else(|e| e.into_inner());
            s.finished = true;
            s.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
}

/// Opaque wrapper around a `SendMode` `PooledConnection`.
pub struct FuzzSendConn(pub(super) crate::pool::PooledConnection<crate::body::BoxBodySend>);

impl FuzzSendConn {
    /// Mark `h1_request_close` on the connection.
    pub fn set_h1_request_close(&mut self, value: bool) {
        self.0.h1_request_close = value;
    }

    /// Return the connection association handle.
    pub fn association(&self) -> ConnectionAssociation {
        self.0.metrics.association()
    }

    /// Return the observed endpoint identity, if any.
    pub fn endpoint(&self) -> Option<EndpointIdentity> {
        self.0.endpoint()
    }

    /// Return whether this handle is a multiplex clone.
    pub fn is_multiplex_clone(&self) -> bool {
        self.0.is_multiplex_clone
    }

    /// Return the count of requests served on this connection.
    pub fn requests_served(&self) -> u32 {
        self.0.metrics.requests_served.load(Ordering::Relaxed)
    }
}
