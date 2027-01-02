#![forbid(unsafe_code)]

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use aioduct::io::{PollRead, PollWrite, ReadStatus};

const SCRATCH_LEN: usize = 8 * 1024;

/// Safe example-only bridge adapting any [`PollRead`] + [`PollWrite`] stream to
/// `hyper::rt::{Read, Write}` for local Hyper demo servers.
pub struct HyperIo<T> {
    inner: T,
    scratch: Vec<u8>,
}

impl<T> HyperIo<T> {
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            scratch: vec![0_u8; SCRATCH_LEN],
        }
    }
}

impl<T: PollRead + Unpin> hyper::rt::Read for HyperIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let cap = buf.remaining().min(self.scratch.len());
        if cap == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        match PollRead::poll_read(&mut this.inner, cx, &mut this.scratch[..cap]) {
            Poll::Ready(Ok(ReadStatus::Bytes(n))) => {
                if n == 0 || n > cap {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "PollRead::poll_read returned an out-of-range byte count",
                    )));
                }
                buf.put_slice(&this.scratch[..n]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(ReadStatus::Eof)) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }
}

fn validate_write_len(written: usize, offered: usize) -> io::Result<usize> {
    if written == 0 {
        Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "PollWrite accepted zero bytes for a non-empty buffer",
        ))
    } else if written > offered {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PollWrite reported more bytes written than offered",
        ))
    } else {
        Ok(written)
    }
}

impl<T: PollWrite + Unpin> hyper::rt::Write for HyperIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match PollWrite::poll_write(&mut self.get_mut().inner, cx, buf) {
            Poll::Ready(Ok(n)) => Poll::Ready(validate_write_len(n, buf.len())),
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        PollWrite::poll_flush(&mut self.get_mut().inner, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        PollWrite::poll_shutdown(&mut self.get_mut().inner, cx)
    }

    fn is_write_vectored(&self) -> bool {
        PollWrite::is_write_vectored(&self.inner)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let offered = bufs
            .iter()
            .fold(0usize, |acc, s| acc.saturating_add(s.len()));
        if offered == 0 {
            return Poll::Ready(Ok(0));
        }
        match PollWrite::poll_write_vectored(&mut self.get_mut().inner, cx, bufs) {
            Poll::Ready(Ok(n)) => Poll::Ready(validate_write_len(n, offered)),
            other => other,
        }
    }
}
