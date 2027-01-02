//! Runtime-agnostic, zero-`unsafe` poll-based byte-stream I/O traits.
//!
//! [`PollRead`] and [`PollWrite`] define `aioduct`'s own poll-based transport
//! contract for readiness-driven runtimes (`tokio`, `smol`), user-space stacks
//! (`aioduct-dpdk`), TLS streams, proxy tunnels, and upgraded channels,
//! independent of `hyper::rt` and without exposing uninitialized-memory buffer
//! wrappers or `Pin<&mut Self>` boilerplate.
//!
//! # Contract Summary
//!
//! - **Unambiguous EOF ([`ReadStatus`])**: [`PollRead::poll_read`] never
//!   conflates EOF with a zero-length destination buffer. Passing an empty
//!   `buf` returns [`io::ErrorKind::InvalidInput`]; a non-empty `buf` returns
//!   either [`ReadStatus::Bytes`] with `1..=buf.len()` bytes written to
//!   `buf[..n]`, or [`ReadStatus::Eof`] when the peer cleanly closed its write
//!   half.
//! - **Unambiguous write progress**: [`PollWrite::poll_write`] returns `Ok(0)`
//!   *only* when `buf` is empty. When `buf` is non-empty and no further bytes
//!   can be accepted, implementations return an error (such as
//!   [`io::ErrorKind::WriteZero`] or [`io::ErrorKind::BrokenPipe`]) instead of
//!   `Ok(0)`.
//! - **Readiness & signal hygiene**: Implementations never return
//!   `Poll::Ready(Err(WouldBlock))` (register the waker and return
//!   [`Poll::Pending`]) and handle transient [`io::ErrorKind::Interrupted`]
//!   internally. Unix transports must suppress `SIGPIPE`.
//! - **Half-close semantics**: [`PollWrite::poll_shutdown`] flushes buffered
//!   writes and closes only the write half (TCP `SHUT_WR`, TLS `close_notify`,
//!   HTTP/2 `END_STREAM`, HTTP/3 `FIN`), leaving reads usable and remaining
//!   idempotent once complete.
//! - **Object safety & thread locality**: Neither trait requires `Send` or
//!   `Sync`, and both are `dyn`-compatible.

#![forbid(unsafe_code)]

use std::io;
use std::ops::DerefMut;
use std::pin::Pin;
use std::task::{Context, Poll};

/// Maximum consecutive [`io::ErrorKind::Interrupted`] retries inside built-in
/// transport adapters before propagating the error.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub(crate) const MAX_EINTR_RETRIES: usize = 16;

/// Outcome of a single non-blocking read on [`PollRead`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadStatus {
    /// Read `n` bytes (`1..=buf.len()`) into the prefix `buf[..n]`.
    Bytes(usize),
    /// The peer cleanly closed the write half of the stream (EOF).
    Eof,
}

/// Non-blocking poll-based byte-stream reader.
///
/// Implementors operate on `&mut self` and an initialized `&mut [u8]` slice,
/// avoiding `Pin` projection boilerplate and uninitialized-memory soundness
/// pitfalls. Protocol drivers reuse per-connection scratch buffers so steady-state
/// reads do not repeatedly zero memory.
pub trait PollRead {
    /// Attempt to read bytes into `buf`.
    ///
    /// # Contract
    ///
    /// - Passing an empty `buf` (`buf.is_empty()`) must return
    ///   `Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidInput, ...)))`
    ///   without issuing a syscall.
    /// - On success with a non-empty `buf`, returns either
    ///   `Poll::Ready(Ok(ReadStatus::Bytes(n)))` with `1 <= n <= buf.len()`
    ///   written to `buf[..n]`, or `Poll::Ready(Ok(ReadStatus::Eof))` when the
    ///   peer cleanly closed its write half.
    /// - Never returns `Poll::Ready(Err(WouldBlock))`; instead registers
    ///   `cx.waker()` and returns `Poll::Pending`, always refreshing any stored
    ///   waker on subsequent `Poll::Pending` returns and clearing it on EOF or
    ///   terminal errors.
    /// - Built-in transport adapters retry transient
    ///   [`io::ErrorKind::Interrupted`] internally.
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>>;
}

/// Non-blocking poll-based byte-stream writer.
pub trait PollWrite {
    /// Attempt to write bytes from `buf`.
    ///
    /// # Contract
    ///
    /// - Passing an empty `buf` returns `Poll::Ready(Ok(0))` immediately.
    /// - For a non-empty `buf`, `Poll::Ready(Ok(n))` must satisfy
    ///   `1 <= n <= buf.len()`. If the writer can no longer accept bytes, it
    ///   must return `Poll::Ready(Err(...))` (e.g. [`io::ErrorKind::WriteZero`]
    ///   or [`io::ErrorKind::BrokenPipe`]) rather than `Ok(0)`.
    /// - Never returns `Poll::Ready(Err(WouldBlock))`; instead registers
    ///   `cx.waker()` and returns `Poll::Pending`.
    /// - Unix transports must suppress `SIGPIPE`.
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>>;

    /// Flush all userspace or protocol-buffered writes to the underlying
    /// transport.
    ///
    /// Must not return `Poll::Ready(Ok(()))` while buffered bytes remain
    /// unsent. Unbuffered transports return `Poll::Ready(Ok(()))` immediately.
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;

    /// Initiate write-half shutdown (TCP `SHUT_WR`, TLS `close_notify`, HTTP/2
    /// `END_STREAM`, HTTP/3 `FIN`).
    ///
    /// Implementations must flush buffered writes before completing shutdown
    /// and keep the read half usable for peer responses. Protocol streams
    /// remain idempotent once shutdown has finished; raw OS socket adapters
    /// (such as `TokioIo` or `SmolIo`) may still report
    /// [`io::ErrorKind::NotConnected`] if the peer disconnected before
    /// shutdown.
    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;

    /// Returns `true` only when [`Self::poll_write_vectored`] genuinely avoids
    /// copying across multiple slices (for example via OS `writev` or a
    /// single-lock ring scatter). Defaults to `false`.
    fn is_write_vectored(&self) -> bool {
        false
    }

    /// Attempt a vectored write across `bufs`.
    ///
    /// If all slices are empty, returns `Poll::Ready(Ok(0))`. For non-empty
    /// input, returns `Poll::Ready(Ok(n))` with `n >= 1` or an error (never
    /// `Ok(0)`). The default implementation finds the first non-empty slice and
    /// delegates to [`Self::poll_write`].
    fn poll_write_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match bufs.iter().find(|slice| !slice.is_empty()) {
            Some(slice) => self.poll_write(cx, slice),
            None => Poll::Ready(Ok(0)),
        }
    }
}

// Compile-time assertions enforcing `dyn` object safety from day 1.
const _: [&dyn PollRead; 0] = [];
const _: [&dyn PollWrite; 0] = [];

/// Return the canonical [`io::ErrorKind::InvalidInput`] error for empty read
/// buffers.
#[inline]
pub(crate) fn empty_read_buf_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "PollRead::poll_read requires a non-empty buffer",
    )
}

/// Validate a [`ReadStatus`] returned by a (possibly custom) [`PollRead`]
/// implementation against `buf_len` (`buf_len > 0`).
#[inline]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub(crate) fn validate_read_status(status: ReadStatus, buf_len: usize) -> io::Result<ReadStatus> {
    match status {
        ReadStatus::Eof => Ok(ReadStatus::Eof),
        ReadStatus::Bytes(0) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PollRead::poll_read returned ReadStatus::Bytes(0) for a non-empty buffer",
        )),
        ReadStatus::Bytes(n) if n > buf_len => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PollRead::poll_read reported more bytes than buffer capacity",
        )),
        ReadStatus::Bytes(n) => Ok(ReadStatus::Bytes(n)),
    }
}

/// Convert a raw byte count (`0` = EOF, `1..=buf_len` = data) returned by an
/// underlying OS/runtime read into a validated [`ReadStatus`].
#[inline]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub(crate) fn read_status_from_len(n: usize, buf_len: usize) -> io::Result<ReadStatus> {
    if n == 0 {
        Ok(ReadStatus::Eof)
    } else if n > buf_len {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "underlying reader reported more bytes than buffer capacity",
        ))
    } else {
        Ok(ReadStatus::Bytes(n))
    }
}

/// Validate a byte count returned by an underlying write for an offered length
/// (`offered > 0`), converting `Ok(0)` into [`io::ErrorKind::WriteZero`] and
/// rejecting impossible `written > offered` counts.
#[inline]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub(crate) fn validate_write_len(written: usize, offered: usize) -> io::Result<usize> {
    if offered == 0 {
        return if written == 0 {
            Ok(0)
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "writer reported bytes written for an empty buffer",
            ))
        };
    }
    if written == 0 {
        Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "write returned 0 bytes for a non-empty buffer",
        ))
    } else if written > offered {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "writer reported more bytes written than offered",
        ))
    } else {
        Ok(written)
    }
}

/// Total byte length across `bufs` (saturating on overflow).
#[inline]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub(crate) fn total_io_slice_len(bufs: &[io::IoSlice<'_>]) -> usize {
    bufs.iter()
        .fold(0usize, |acc, s| acc.saturating_add(s.len()))
}

/// Poll an underlying closure, retrying [`io::ErrorKind::Interrupted`] up to
/// [`MAX_EINTR_RETRIES`] times.
#[inline]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub(crate) fn poll_retry_interrupted<T>(
    mut op: impl FnMut() -> Poll<io::Result<T>>,
) -> Poll<io::Result<T>> {
    let mut retries = 0usize;
    loop {
        match op() {
            Poll::Ready(Err(err))
                if err.kind() == io::ErrorKind::Interrupted && retries + 1 < MAX_EINTR_RETRIES =>
            {
                retries += 1;
            }
            other => return other,
        }
    }
}

// ── Blanket & standard-type implementations ──────────────────────────────────

impl<T: PollRead + ?Sized> PollRead for &mut T {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        (**self).poll_read(cx, buf)
    }
}

impl<T: PollWrite + ?Sized> PollWrite for &mut T {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        (**self).poll_write(cx, buf)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        (**self).poll_flush(cx)
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        (**self).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        (**self).is_write_vectored()
    }

    fn poll_write_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        (**self).poll_write_vectored(cx, bufs)
    }
}

impl<T: PollRead + ?Sized> PollRead for Box<T> {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        (**self).poll_read(cx, buf)
    }
}

impl<T: PollWrite + ?Sized> PollWrite for Box<T> {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        (**self).poll_write(cx, buf)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        (**self).poll_flush(cx)
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        (**self).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        (**self).is_write_vectored()
    }

    fn poll_write_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        (**self).poll_write_vectored(cx, bufs)
    }
}

impl<P> PollRead for Pin<P>
where
    P: DerefMut,
    P::Target: PollRead + Unpin,
{
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        self.as_mut().get_mut().poll_read(cx, buf)
    }
}

impl<P> PollWrite for Pin<P>
where
    P: DerefMut,
    P::Target: PollWrite + Unpin,
{
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.as_mut().get_mut().poll_write(cx, buf)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.as_mut().get_mut().poll_flush(cx)
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.as_mut().get_mut().poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.as_ref().get_ref().is_write_vectored()
    }

    fn poll_write_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.as_mut().get_mut().poll_write_vectored(cx, bufs)
    }
}

impl PollRead for &[u8] {
    fn poll_read(&mut self, _cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(empty_read_buf_error()));
        }
        if self.is_empty() {
            return Poll::Ready(Ok(ReadStatus::Eof));
        }
        let n = self.len().min(buf.len());
        buf[..n].copy_from_slice(&self[..n]);
        *self = &self[n..];
        Poll::Ready(Ok(ReadStatus::Bytes(n)))
    }
}

impl PollWrite for Vec<u8> {
    fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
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
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let total = total_io_slice_len(bufs);
        self.reserve(total);
        for slice in bufs {
            self.extend_from_slice(slice);
        }
        Poll::Ready(Ok(total))
    }
}

impl<T: AsRef<[u8]>> PollRead for io::Cursor<T> {
    fn poll_read(&mut self, _cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(empty_read_buf_error()));
        }
        let n = io::Read::read(self, buf)?;
        Poll::Ready(read_status_from_len(n, buf.len()))
    }
}

impl PollWrite for io::Cursor<&mut [u8]> {
    fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = io::Write::write(self, buf)?;
        Poll::Ready(validate_write_len(n, buf.len()))
    }

    fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(io::Write::flush(self))
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

impl PollWrite for io::Cursor<Vec<u8>> {
    fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = io::Write::write(self, buf)?;
        Poll::Ready(validate_write_len(n, buf.len()))
    }

    fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(io::Write::flush(self))
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

impl PollWrite for io::Cursor<Box<[u8]>> {
    fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = io::Write::write(self, buf)?;
        Poll::Ready(validate_write_len(n, buf.len()))
    }

    fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(io::Write::flush(self))
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, IoSlice};
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    use super::*;

    fn noop_cx() -> Context<'static> {
        Context::from_waker(Waker::noop())
    }

    #[test]
    fn slice_reader_distinguishes_empty_buffer_data_and_eof() {
        let mut cx = noop_cx();
        let mut src: &[u8] = b"hello";

        // Empty buffer is rejected as InvalidInput and does NOT consume or report EOF.
        let err = match src.poll_read(&mut cx, &mut []) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected InvalidInput for empty buf, got {other:?}"),
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(src, b"hello");

        let mut buf = [0u8; 3];
        assert_eq!(
            src.poll_read(&mut cx, &mut buf).map(Result::unwrap),
            Poll::Ready(ReadStatus::Bytes(3))
        );
        assert_eq!(&buf, b"hel");

        assert_eq!(
            src.poll_read(&mut cx, &mut buf).map(Result::unwrap),
            Poll::Ready(ReadStatus::Bytes(2))
        );
        assert_eq!(&buf[..2], b"lo");

        assert_eq!(
            src.poll_read(&mut cx, &mut buf).map(Result::unwrap),
            Poll::Ready(ReadStatus::Eof)
        );
    }

    #[test]
    fn vec_and_cursor_writers_enforce_unambiguous_write_zero() {
        let mut cx = noop_cx();

        let mut vec = Vec::new();
        assert!(vec.is_write_vectored());
        assert_eq!(
            vec.poll_write(&mut cx, &[]).map(Result::unwrap),
            Poll::Ready(0)
        );
        let slices = [IoSlice::new(&[]), IoSlice::new(b"ab"), IoSlice::new(b"cd")];
        assert_eq!(
            vec.poll_write_vectored(&mut cx, &slices)
                .map(Result::unwrap),
            Poll::Ready(4)
        );
        assert_eq!(vec, b"abcd");
        assert!(matches!(vec.poll_flush(&mut cx), Poll::Ready(Ok(()))));
        assert!(matches!(vec.poll_shutdown(&mut cx), Poll::Ready(Ok(()))));

        // Fixed-capacity cursor reports WriteZero on non-empty write once full.
        let mut backing = [0u8; 2];
        let mut cursor = io::Cursor::new(&mut backing[..]);
        assert!(!cursor.is_write_vectored());
        assert_eq!(
            cursor.poll_write(&mut cx, b"ok").map(Result::unwrap),
            Poll::Ready(2)
        );
        // Empty write is still a clean Ok(0).
        assert_eq!(
            cursor.poll_write(&mut cx, &[]).map(Result::unwrap),
            Poll::Ready(0)
        );
        // Non-empty write when full returns WriteZero (never Ok(0)).
        let err = match cursor.poll_write(&mut cx, b"!") {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected WriteZero when cursor full, got {other:?}"),
        };
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
    }

    #[test]
    fn default_poll_write_vectored_skips_empty_slices() {
        struct NonVectored(Vec<u8>);
        impl PollWrite for NonVectored {
            fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
                assert!(
                    !buf.is_empty(),
                    "default poll_write_vectored must not call poll_write with empty slice"
                );
                self.0.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let mut cx = noop_cx();
        let mut sink = NonVectored(Vec::new());
        assert!(!sink.is_write_vectored());
        assert_eq!(
            sink.poll_write_vectored(&mut cx, &[IoSlice::new(&[]), IoSlice::new(&[])])
                .map(Result::unwrap),
            Poll::Ready(0)
        );
        assert_eq!(
            sink.poll_write_vectored(
                &mut cx,
                &[
                    IoSlice::new(&[]),
                    IoSlice::new(b"first"),
                    IoSlice::new(b"second")
                ]
            )
            .map(Result::unwrap),
            Poll::Ready(5)
        );
        assert_eq!(sink.0, b"first");
    }

    #[test]
    fn dyn_box_ref_and_pin_blanket_impls_work() {
        fn read_via_trait(
            r: &mut impl PollRead,
            cx: &mut Context<'_>,
            out: &mut [u8],
        ) -> Poll<io::Result<ReadStatus>> {
            r.poll_read(cx, out)
        }

        let mut cx = noop_cx();
        let mut reader: Box<dyn PollRead> = Box::new(io::Cursor::new(b"hi".to_vec()));
        let mut out = [0u8; 4];
        let mut reader_ref: &mut dyn PollRead = &mut *reader;
        assert_eq!(
            read_via_trait(&mut reader_ref, &mut cx, &mut out).map(Result::unwrap),
            Poll::Ready(ReadStatus::Bytes(2))
        );
        assert_eq!(&out[..2], b"hi");

        let mut pinned = Pin::new(&mut reader);
        assert_eq!(
            read_via_trait(&mut pinned, &mut cx, &mut out).map(Result::unwrap),
            Poll::Ready(ReadStatus::Eof)
        );
        let mut pinned_box = Box::pin(io::Cursor::new(b"x".to_vec()));
        assert_eq!(
            read_via_trait(&mut pinned_box, &mut cx, &mut out).map(Result::unwrap),
            Poll::Ready(ReadStatus::Bytes(1))
        );

        let mut writer: Box<dyn PollWrite> = Box::new(Vec::<u8>::new());
        assert!(writer.is_write_vectored());
        let mut pinned_w = Pin::new(&mut writer);
        assert_eq!(
            pinned_w.poll_write(&mut cx, b"ok").map(Result::unwrap),
            Poll::Ready(2)
        );
    }

    #[test]
    fn validation_and_eintr_retry_helpers_enforce_bounds() {
        assert_eq!(
            validate_read_status(ReadStatus::Bytes(0), 4)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            validate_read_status(ReadStatus::Bytes(5), 4)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            validate_read_status(ReadStatus::Bytes(4), 4).unwrap(),
            ReadStatus::Bytes(4)
        );
        assert_eq!(
            validate_read_status(ReadStatus::Eof, 4).unwrap(),
            ReadStatus::Eof
        );

        assert_eq!(validate_write_len(0, 0).unwrap(), 0);
        assert_eq!(
            validate_write_len(1, 0).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            validate_write_len(0, 3).unwrap_err().kind(),
            io::ErrorKind::WriteZero
        );
        assert_eq!(
            validate_write_len(4, 3).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(validate_write_len(3, 3).unwrap(), 3);

        let mut attempts = 0usize;
        let res = poll_retry_interrupted(|| {
            attempts += 1;
            if attempts < 3 {
                Poll::Ready(Err(io::Error::from(io::ErrorKind::Interrupted)))
            } else {
                Poll::Ready(Ok(42usize))
            }
        });
        assert_eq!(attempts, 3);
        assert_eq!(res.map(Result::unwrap), Poll::Ready(42));

        let mut endless = 0usize;
        let res = poll_retry_interrupted(|| {
            endless += 1;
            Poll::Ready(Err::<usize, _>(io::Error::from(io::ErrorKind::Interrupted)))
        });
        assert_eq!(endless, MAX_EINTR_RETRIES);
        assert_eq!(
            match res {
                Poll::Ready(Err(err)) => err.kind(),
                other => panic!("expected Interrupted after retry cap, got {other:?}"),
            },
            io::ErrorKind::Interrupted
        );
    }
}
