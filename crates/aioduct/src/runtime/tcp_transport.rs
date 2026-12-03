//! Built-in readiness transports have one synchronous socket owner.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::rt::{Read, ReadBufCursor, Write};

use super::{SocketConfig, TransportLifetime};

/// A connected native socket with its disposal authority.
pub struct TcpTransport<S> {
    // Rust drops fields in declaration order. The socket is destroyed before
    // the guard runs, and cannot be extracted from a live transport.
    pub(super) stream: S,
    _disposal: SyncDisposal,
}

struct SyncDisposal(Option<TransportLifetime>);

impl Drop for SyncDisposal {
    fn drop(&mut self) {
        if !std::thread::panicking()
            && let Some(lifetime) = self.0.take()
        {
            lifetime.finish(Ok(()));
        }
    }
}

impl<S> TcpTransport<S> {
    pub(crate) fn connected(
        result: io::Result<S>,
        lifetime: TransportLifetime,
    ) -> io::Result<Self> {
        match result {
            Ok(stream) => Ok(Self {
                stream,
                _disposal: SyncDisposal(Some(lifetime)),
            }),
            Err(error) => {
                lifetime.finish(Ok(()));
                Err(error)
            }
        }
    }
}

impl<S: Read + Unpin> Read for TcpTransport<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: Write + Unpin> Write for TcpTransport<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

impl<S: SocketConfig> SocketConfig for TcpTransport<S> {
    fn set_keepalive(
        &self,
        time: Duration,
        interval: Option<Duration>,
        retries: Option<u32>,
    ) -> io::Result<()> {
        self.stream.set_keepalive(time, interval, retries)
    }
    fn set_fast_open(&self) -> io::Result<()> {
        self.stream.set_fast_open()
    }
    #[cfg(target_os = "linux")]
    fn bind_device(&self, interface: &str) -> io::Result<()> {
        self.stream.bind_device(interface)
    }
}
