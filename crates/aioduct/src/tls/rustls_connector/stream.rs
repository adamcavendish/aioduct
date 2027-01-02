use std::io;
use std::io::{BufRead as _, Read as StdRead, Write as StdWrite};
use std::task::{Context, Poll};

use crate::io::{
    PollRead, PollWrite, ReadStatus, empty_read_buf_error, poll_retry_interrupted,
    validate_read_status, validate_write_len,
};

pub(super) fn poll_flush_retry<S: PollWrite>(
    stream: &mut S,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    poll_retry_interrupted(|| stream.poll_flush(cx))
}

fn poll_shutdown_retry<S: PollWrite>(stream: &mut S, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    poll_retry_interrupted(|| stream.poll_shutdown(cx))
}

/// A TLS-wrapped stream implementing [`PollRead`] and [`PollWrite`].
pub struct TlsStream<S> {
    pub(super) inner: S,
    pub(super) tls: rustls::ClientConnection,
    pending_read_error: Option<io::Error>,
    pending_write_error: Option<io::Error>,
    write_shutdown: bool,
}

impl<S> TlsStream<S> {
    /// Create a TLS stream wrapping the given transport and connection.
    pub fn new(inner: S, tls: rustls::ClientConnection) -> Self {
        Self {
            inner,
            tls,
            pending_read_error: None,
            pending_write_error: None,
            write_shutdown: false,
        }
    }

    fn finish_read_ok(total: usize) -> Poll<io::Result<ReadStatus>> {
        if total > 0 {
            Poll::Ready(Ok(ReadStatus::Bytes(total)))
        } else {
            Poll::Ready(Ok(ReadStatus::Eof))
        }
    }

    fn finish_read_error(&mut self, total: usize, err: io::Error) -> Poll<io::Result<ReadStatus>> {
        if total > 0 {
            self.pending_read_error = Some(err);
            Poll::Ready(Ok(ReadStatus::Bytes(total)))
        } else {
            self.pending_read_error = None;
            Poll::Ready(Err(err))
        }
    }

    /// Get a reference to the underlying rustls connection.
    pub fn tls_connection(&self) -> &rustls::ClientConnection {
        &self.tls
    }

    /// Extract TLS handshake info (peer certificate, etc.).
    pub fn tls_info(&self) -> crate::tls::TlsInfo {
        crate::tls::TlsInfo::from_rustls(&self.tls)
    }
}

impl<S: Unpin> Unpin for TlsStream<S> {}

enum PlaintextDrain {
    Filled,
    Eof,
    NeedCiphertext,
}

fn drain_plaintext(
    tls: &mut rustls::ClientConnection,
    buf: &mut [u8],
    total: &mut usize,
) -> io::Result<PlaintextDrain> {
    let mut reader = tls.reader();
    while *total < buf.len() {
        match reader.fill_buf() {
            Ok([]) => return Ok(PlaintextDrain::Eof),
            Ok(chunk) => {
                let remaining = buf.len() - *total;
                let n = chunk.len().min(remaining);
                buf[*total..*total + n].copy_from_slice(&chunk[..n]);
                reader.consume(n);
                *total += n;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                return Ok(PlaintextDrain::NeedCiphertext);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(PlaintextDrain::Filled)
}

impl<S> PollRead for TlsStream<S>
where
    S: PollRead + PollWrite,
{
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(empty_read_buf_error()));
        }

        let mut total = 0usize;
        let mut write_pending = false;

        // Drain already-decrypted plaintext and keep pulling ready ciphertext
        // until the caller's slice is full, EOF/error is reached, or the
        // underlying transport returns Pending. Returning after a single 16 KiB
        // TLS record caps adaptive HTTP read buffers and forces extra
        // body-channel handoffs.
        loop {
            match drain_plaintext(&mut self.tls, buf, &mut total) {
                Ok(PlaintextDrain::Filled | PlaintextDrain::Eof) => {
                    return Self::finish_read_ok(total);
                }
                Ok(PlaintextDrain::NeedCiphertext) => {}
                Err(e) => return self.finish_read_error(total, e),
            }

            if let Some(e) = self.pending_read_error.take() {
                return self.finish_read_error(total, e);
            }

            match read_tls(&mut self.tls, &mut self.inner, cx) {
                Poll::Ready(Ok(0)) => {
                    return match drain_plaintext(&mut self.tls, buf, &mut total) {
                        Ok(
                            PlaintextDrain::Filled
                            | PlaintextDrain::Eof
                            | PlaintextDrain::NeedCiphertext,
                        ) => Self::finish_read_ok(total),
                        Err(e) => self.finish_read_error(total, e),
                    };
                }
                Poll::Ready(Ok(_n)) => {
                    if let Err(e) = self.tls.process_new_packets() {
                        return self.finish_read_error(
                            total,
                            io::Error::new(io::ErrorKind::InvalidData, e),
                        );
                    }
                    if self.tls.wants_write() && !write_pending {
                        match write_tls(&mut self.tls, &mut self.inner, cx) {
                            Poll::Ready(Ok(_)) => {}
                            Poll::Pending => write_pending = true,
                            Poll::Ready(Err(e)) => return self.finish_read_error(total, e),
                        }
                    }
                }
                Poll::Ready(Err(e)) => return self.finish_read_error(total, e),
                Poll::Pending => {
                    return if total > 0 {
                        Poll::Ready(Ok(ReadStatus::Bytes(total)))
                    } else {
                        Poll::Pending
                    };
                }
            }
        }
    }
}

impl<S> PollWrite for TlsStream<S>
where
    S: PollRead + PollWrite,
{
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if self.write_shutdown {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS write side is shut down",
            )));
        }
        if let Some(e) = self.pending_write_error.take() {
            return Poll::Ready(Err(e));
        }

        loop {
            while self.tls.wants_write() {
                match write_tls(&mut self.tls, &mut self.inner, cx) {
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            // Writing can queue a TLS control record without accepting
            // application data. Drain it before retrying the plaintext.
            let n = self.tls.writer().write(buf)?;
            if n == 0 {
                if self.tls.wants_write() {
                    continue;
                }
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }

            // Plaintext is accepted at this point, so any transport failure
            // must be reported by a later operation rather than replacing n.
            while self.tls.wants_write() {
                match write_tls(&mut self.tls, &mut self.inner, cx) {
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(e)) => {
                        self.pending_write_error = Some(e);
                        return Poll::Ready(Ok(n));
                    }
                    Poll::Pending => return Poll::Ready(Ok(n)),
                }
            }
            return Poll::Ready(Ok(n));
        }
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(e) = self.pending_write_error.take() {
            return Poll::Ready(Err(e));
        }

        // Drain all remaining ciphertext from rustls to the underlying stream
        while self.tls.wants_write() {
            match write_tls(&mut self.tls, &mut self.inner, cx) {
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        // Also flush the underlying stream.
        poll_flush_retry(&mut self.inner, cx)
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write_shutdown = true;
        if let Some(e) = self.pending_write_error.take() {
            return Poll::Ready(Err(e));
        }
        self.tls.send_close_notify();

        // Drain the close_notify
        while self.tls.wants_write() {
            match write_tls(&mut self.tls, &mut self.inner, cx) {
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        poll_shutdown_retry(&mut self.inner, cx)
    }
}

/// Read ciphertext from the async stream into rustls.
pub(super) fn read_tls<S: PollRead>(
    tls: &mut rustls::ClientConnection,
    stream: &mut S,
    cx: &mut Context<'_>,
) -> Poll<io::Result<usize>> {
    struct AsyncReader<'a, 'b, S> {
        stream: &'a mut S,
        cx: &'a mut Context<'b>,
        pending: bool,
    }

    impl<S: PollRead> StdRead for AsyncReader<'_, '_, S> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let cap = buf.len();
            match poll_retry_interrupted(|| self.stream.poll_read(self.cx, buf)) {
                Poll::Ready(Ok(status)) => match validate_read_status(status, cap)? {
                    ReadStatus::Bytes(n) => Ok(n),
                    ReadStatus::Eof => Ok(0),
                },
                Poll::Ready(Err(e)) => Err(e),
                Poll::Pending => {
                    self.pending = true;
                    Err(io::ErrorKind::WouldBlock.into())
                }
            }
        }
    }

    let mut reader = AsyncReader {
        stream,
        cx,
        pending: false,
    };
    match tls.read_tls(&mut reader) {
        Ok(n) => Poll::Ready(Ok(n)),
        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock && reader.pending => Poll::Pending,
        Err(e) => Poll::Ready(Err(e)),
    }
}

pub(super) struct AsyncWriter<'a, 'b, S> {
    stream: &'a mut S,
    cx: &'a mut Context<'b>,
    pending: bool,
}

impl<'a, 'b, S> AsyncWriter<'a, 'b, S> {
    pub(super) fn new(stream: &'a mut S, cx: &'a mut Context<'b>) -> Self {
        Self {
            stream,
            cx,
            pending: false,
        }
    }

    pub(super) fn is_pending(&self) -> bool {
        self.pending
    }
}

impl<S: PollWrite> StdWrite for AsyncWriter<'_, '_, S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match poll_retry_interrupted(|| self.stream.poll_write(self.cx, buf)) {
            Poll::Ready(Ok(n)) => validate_write_len(n, buf.len()),
            Poll::Ready(Err(e)) => Err(e),
            Poll::Pending => {
                self.pending = true;
                Err(io::ErrorKind::WouldBlock.into())
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match poll_flush_retry(self.stream, self.cx) {
            Poll::Ready(result) => result,
            Poll::Pending => {
                self.pending = true;
                Err(io::ErrorKind::WouldBlock.into())
            }
        }
    }
}

/// Write ciphertext from rustls to the async stream.
pub(super) fn write_tls<S: PollWrite>(
    tls: &mut rustls::ClientConnection,
    stream: &mut S,
    cx: &mut Context<'_>,
) -> Poll<io::Result<usize>> {
    let had_pending_ciphertext = tls.wants_write();

    let mut writer = AsyncWriter::new(stream, cx);
    match tls.write_tls(&mut writer) {
        Ok(0) if had_pending_ciphertext => Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
        Ok(n) => Poll::Ready(Ok(n)),
        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock && writer.is_pending() => Poll::Pending,
        Err(e) => Poll::Ready(Err(e)),
    }
}
