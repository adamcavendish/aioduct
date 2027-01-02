//! Temporary quarantined bridge between `aioduct::io::{PollRead, PollWrite}`
//! and `hyper::rt::{Read, Write}` for the remaining Hyper HTTP/1.1 client and
//! upgrade entry points.
//!
//! TODO(#810): Delete this entire module once `h1_transport` replaces
//! `hyper::client::conn::http1` and `hyper::upgrade` in both the main client
//! and DNS DoH drivers, and `hyper` is removed from production dependencies.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use crate::io::{
    PollRead, PollWrite, ReadStatus, empty_read_buf_error, poll_retry_interrupted,
    read_status_from_len, total_io_slice_len, validate_read_status, validate_write_len,
};

/// Temporary private adapter exposing any [`PollRead`] + [`PollWrite`] stream
/// as `hyper::rt::{Read, Write}` at Hyper HTTP/1.1 entry points.
///
/// TODO(#810): Delete when `hyper::client::conn::http1` is replaced by
/// `h1_transport`.
#[derive(Debug)]
pub struct HyperIo<T> {
    inner: T,
}

impl<T> HyperIo<T> {
    /// Wrap a `PollRead` / `PollWrite` stream for Hyper HTTP/1.1 framing.
    pub(crate) fn new(inner: T) -> Self {
        Self { inner }
    }

    /// Consume the adapter and return the underlying stream (for example when
    /// handing off `http1::Parts` on an upgraded `LocalMode` connection).
    pub(crate) fn into_inner(self) -> T {
        self.inner
    }
}

impl<T: PollRead + Unpin> hyper::rt::Read for HyperIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        // Zero-copy read into Hyper's cursor: `initialize_unfilled` safely
        // initializes only the uninitialized suffix once per buffer, avoiding
        // an extra `memcpy` during the transition off Hyper HTTP/1.1.
        // TODO(#810): Delete this `unsafe` block along with `HyperIo` when
        // `h1_transport` replaces `hyper::client::conn::http1`.
        let unfilled = buf.initialize_unfilled();
        let cap = unfilled.len();
        match this.inner.poll_read(cx, unfilled) {
            Poll::Ready(Ok(status)) => match validate_read_status(status, cap) {
                Ok(ReadStatus::Eof) => Poll::Ready(Ok(())),
                Ok(ReadStatus::Bytes(n)) => {
                    // SAFETY: `unfilled` was initialized by `buf.initialize_unfilled()`
                    // and `validate_read_status` proved `1 <= n <= cap == buf.remaining()`.
                    unsafe {
                        buf.advance(n);
                    }
                    Poll::Ready(Ok(()))
                }
                Err(err) => Poll::Ready(Err(err)),
            },
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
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
        match self.get_mut().inner.poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => Poll::Ready(validate_write_len(n, buf.len())),
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().inner.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().inner.poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let offered = total_io_slice_len(bufs);
        if offered == 0 {
            return Poll::Ready(Ok(0));
        }
        match self.get_mut().inner.poll_write_vectored(cx, bufs) {
            Poll::Ready(Ok(n)) => Poll::Ready(validate_write_len(n, offered)),
            other => other,
        }
    }
}

/// Temporary zero-`unsafe` adapter exposing `hyper::upgrade::Upgraded` as
/// [`PollRead`] + [`PollWrite`].
///
/// TODO(#810): Delete when `hyper::upgrade` and
/// `From<hyper::upgrade::Upgraded> for Upgraded<SendMode>` are removed.
#[derive(Debug)]
pub(crate) struct HyperUpgradedIo {
    inner: hyper::upgrade::Upgraded,
}

impl HyperUpgradedIo {
    /// Wrap a `hyper::upgrade::Upgraded` handle.
    pub(crate) fn new(inner: hyper::upgrade::Upgraded) -> Self {
        Self { inner }
    }
}

impl PollRead for HyperUpgradedIo {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(empty_read_buf_error()));
        }
        let cap = buf.len();
        match poll_retry_interrupted(|| {
            let mut hbuf = hyper::rt::ReadBuf::new(buf);
            match hyper::rt::Read::poll_read(Pin::new(&mut self.inner), cx, hbuf.unfilled()) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(hbuf.filled().len())),
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Pending => Poll::Pending,
            }
        }) {
            Poll::Ready(Ok(n)) => Poll::Ready(read_status_from_len(n, cap)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl PollWrite for HyperUpgradedIo {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match poll_retry_interrupted(|| {
            hyper::rt::Write::poll_write(Pin::new(&mut self.inner), cx, buf)
        }) {
            Poll::Ready(Ok(n)) => Poll::Ready(validate_write_len(n, buf.len())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_retry_interrupted(|| hyper::rt::Write::poll_flush(Pin::new(&mut self.inner), cx))
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_retry_interrupted(|| hyper::rt::Write::poll_shutdown(Pin::new(&mut self.inner), cx))
    }

    fn is_write_vectored(&self) -> bool {
        hyper::rt::Write::is_write_vectored(&self.inner)
    }

    fn poll_write_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let offered = total_io_slice_len(bufs);
        if offered == 0 {
            return Poll::Ready(Ok(0));
        }
        match poll_retry_interrupted(|| {
            hyper::rt::Write::poll_write_vectored(Pin::new(&mut self.inner), cx, bufs)
        }) {
            Poll::Ready(Ok(n)) => Poll::Ready(validate_write_len(n, offered)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, IoSlice};
    use std::mem::MaybeUninit;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    use hyper::rt::{Read as HyperRead, ReadBuf as HyperReadBuf, Write as HyperWrite};

    use super::HyperIo;
    use crate::io::{PollRead, PollWrite, ReadStatus};

    fn noop_cx() -> Context<'static> {
        Context::from_waker(Waker::noop())
    }

    struct BadReader(ReadStatus);

    impl PollRead for BadReader {
        fn poll_read(
            &mut self,
            _cx: &mut Context<'_>,
            _buf: &mut [u8],
        ) -> Poll<io::Result<ReadStatus>> {
            Poll::Ready(Ok(self.0))
        }
    }

    #[test]
    fn hyper_io_reads_into_uninit_cursor_handles_empty_and_eof() {
        let mut cx = noop_cx();
        let mut io = HyperIo::new(io::Cursor::new(b"abc".to_vec()));

        // Empty cursor returns Ok(()) immediately without touching inner reader.
        let mut empty: [MaybeUninit<u8>; 0] = [];
        let mut empty_buf = HyperReadBuf::uninit(&mut empty);
        assert!(matches!(
            Pin::new(&mut io).poll_read(&mut cx, empty_buf.unfilled()),
            Poll::Ready(Ok(()))
        ));

        let mut raw = [MaybeUninit::uninit(); 2];
        let mut hbuf = HyperReadBuf::uninit(&mut raw);
        assert!(matches!(
            Pin::new(&mut io).poll_read(&mut cx, hbuf.unfilled()),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(hbuf.filled(), b"ab");

        let mut raw2 = [MaybeUninit::uninit(); 4];
        let mut hbuf2 = HyperReadBuf::uninit(&mut raw2);
        assert!(matches!(
            Pin::new(&mut io).poll_read(&mut cx, hbuf2.unfilled()),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(hbuf2.filled(), b"c");

        let mut raw3 = [MaybeUninit::uninit(); 4];
        let mut hbuf3 = HyperReadBuf::uninit(&mut raw3);
        assert!(matches!(
            Pin::new(&mut io).poll_read(&mut cx, hbuf3.unfilled()),
            Poll::Ready(Ok(()))
        ));
        assert!(hbuf3.filled().is_empty());
    }

    #[test]
    fn hyper_io_rejects_invalid_read_lengths_without_ub() {
        let mut cx = noop_cx();
        for bad in [ReadStatus::Bytes(0), ReadStatus::Bytes(5)] {
            let mut io = HyperIo::new(BadReader(bad));
            let mut raw = [MaybeUninit::uninit(); 4];
            let mut hbuf = HyperReadBuf::uninit(&mut raw);
            let err = match Pin::new(&mut io).poll_read(&mut cx, hbuf.unfilled()) {
                Poll::Ready(Err(err)) => err,
                other => panic!("expected InvalidData for {bad:?}, got {other:?}"),
            };
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(hbuf.filled().is_empty());
        }
    }

    #[test]
    fn hyper_io_forwards_writes_vectored_flush_shutdown_and_into_inner() {
        let mut cx = noop_cx();
        let mut io = HyperIo::new(Vec::<u8>::new());
        assert!(io.is_write_vectored());
        assert_eq!(
            Pin::new(&mut io)
                .poll_write(&mut cx, &[])
                .map(Result::unwrap),
            Poll::Ready(0)
        );
        assert_eq!(
            Pin::new(&mut io)
                .poll_write_vectored(&mut cx, &[IoSlice::new(b"hi"), IoSlice::new(b"!")])
                .map(Result::unwrap),
            Poll::Ready(3)
        );
        assert!(matches!(
            Pin::new(&mut io).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            Pin::new(&mut io).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(io.into_inner(), b"hi!");
    }

    struct BadWriter(usize);

    impl PollWrite for BadWriter {
        fn poll_write(&mut self, _cx: &mut Context<'_>, _buf: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(self.0))
        }

        fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_write_vectored(
            &mut self,
            _cx: &mut Context<'_>,
            _bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(self.0))
        }
    }

    #[test]
    fn hyper_io_rejects_invalid_write_lengths() {
        let mut cx = noop_cx();
        for (bad, expected) in [
            (0, io::ErrorKind::WriteZero),
            (5, io::ErrorKind::InvalidData),
        ] {
            let mut io = HyperIo::new(BadWriter(bad));
            let err = match Pin::new(&mut io).poll_write(&mut cx, b"abcd") {
                Poll::Ready(Err(err)) => err,
                other => panic!("expected {expected:?} for poll_write({bad}), got {other:?}"),
            };
            assert_eq!(err.kind(), expected);

            let slices = [IoSlice::new(b"ab"), IoSlice::new(b"cd")];
            let err = match Pin::new(&mut io).poll_write_vectored(&mut cx, &slices) {
                Poll::Ready(Err(err)) => err,
                other => {
                    panic!("expected {expected:?} for poll_write_vectored({bad}), got {other:?}")
                }
            };
            assert_eq!(err.kind(), expected);
        }
    }
}
