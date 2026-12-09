use std::io;
use std::io::{BufRead as _, Read as StdRead, Write as StdWrite};
use std::pin::Pin;
use std::task::{Context, Poll};

use hyper::rt::{self, Read, Write};

const INTERRUPTED_RETRY_LIMIT: usize = 16;

fn should_retry_interrupted(retries: &mut usize) -> bool {
    *retries += 1;
    *retries < INTERRUPTED_RETRY_LIMIT
}

pub(super) fn poll_flush_retry<S: Write + Unpin>(
    stream: &mut S,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    let mut interrupted_retries = 0;
    loop {
        match Pin::new(&mut *stream).poll_flush(cx) {
            Poll::Ready(Err(e))
                if e.kind() == io::ErrorKind::Interrupted
                    && should_retry_interrupted(&mut interrupted_retries) => {}
            result => return result,
        }
    }
}

fn poll_shutdown_retry<S: Write + Unpin>(
    stream: &mut S,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    let mut interrupted_retries = 0;
    loop {
        match Pin::new(&mut *stream).poll_shutdown(cx) {
            Poll::Ready(Err(e))
                if e.kind() == io::ErrorKind::Interrupted
                    && should_retry_interrupted(&mut interrupted_retries) => {}
            result => return result,
        }
    }
}

/// A TLS-wrapped stream implementing hyper's `Read` and `Write`.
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

    fn finish_read_error(&mut self, total: usize, err: io::Error) -> Poll<io::Result<()>> {
        if total > 0 {
            self.pending_read_error = Some(err);
            Poll::Ready(Ok(()))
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
    buf: &mut rt::ReadBufCursor<'_>,
    total: &mut usize,
) -> io::Result<PlaintextDrain> {
    let mut reader = tls.reader();
    while buf.remaining() > 0 {
        match reader.fill_buf() {
            Ok([]) => return Ok(PlaintextDrain::Eof),
            Ok(chunk) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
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

impl<S> Read for TlsStream<S>
where
    S: Read + Write + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let this = self.get_mut();
        let mut total = 0usize;
        let mut write_pending = false;

        // Drain already-decrypted plaintext and keep pulling ready ciphertext
        // until the caller's cursor is full, EOF/error is reached, or the
        // underlying transport returns Pending. Returning after a single 16 KiB
        // TLS record caps Hyper's adaptive HTTP/1 read buffer and forces extra
        // body-channel handoffs.
        loop {
            match drain_plaintext(&mut this.tls, &mut buf, &mut total) {
                Ok(PlaintextDrain::Filled | PlaintextDrain::Eof) => {
                    return Poll::Ready(Ok(()));
                }
                Ok(PlaintextDrain::NeedCiphertext) => {}
                Err(e) => return this.finish_read_error(total, e),
            }

            if let Some(e) = this.pending_read_error.take() {
                return this.finish_read_error(total, e);
            }

            match read_tls(&mut this.tls, &mut this.inner, cx) {
                Poll::Ready(Ok(0)) => {
                    return match drain_plaintext(&mut this.tls, &mut buf, &mut total) {
                        Ok(
                            PlaintextDrain::Filled
                            | PlaintextDrain::Eof
                            | PlaintextDrain::NeedCiphertext,
                        ) => Poll::Ready(Ok(())),
                        Err(e) => this.finish_read_error(total, e),
                    };
                }
                Poll::Ready(Ok(_n)) => {
                    if let Err(e) = this.tls.process_new_packets() {
                        return this.finish_read_error(
                            total,
                            io::Error::new(io::ErrorKind::InvalidData, e),
                        );
                    }
                    if this.tls.wants_write() && !write_pending {
                        match write_tls(&mut this.tls, &mut this.inner, cx) {
                            Poll::Ready(Ok(_)) => {}
                            Poll::Pending => write_pending = true,
                            Poll::Ready(Err(e)) => return this.finish_read_error(total, e),
                        }
                    }
                }
                Poll::Ready(Err(e)) => return this.finish_read_error(total, e),
                Poll::Pending => {
                    return if total > 0 {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
            }
        }
    }
}

impl<S> Write for TlsStream<S>
where
    S: Read + Write + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let this = self.get_mut();
        if this.write_shutdown {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS write side is shut down",
            )));
        }
        if let Some(e) = this.pending_write_error.take() {
            return Poll::Ready(Err(e));
        }

        loop {
            while this.tls.wants_write() {
                match write_tls(&mut this.tls, &mut this.inner, cx) {
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            // Writing can queue a TLS control record without accepting
            // application data. Drain it before retrying the plaintext.
            let n = this.tls.writer().write(buf)?;
            if n == 0 {
                if this.tls.wants_write() {
                    continue;
                }
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }

            // Plaintext is accepted at this point, so any transport failure
            // must be reported by a later operation rather than replacing n.
            while this.tls.wants_write() {
                match write_tls(&mut this.tls, &mut this.inner, cx) {
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(e)) => {
                        this.pending_write_error = Some(e);
                        return Poll::Ready(Ok(n));
                    }
                    Poll::Pending => return Poll::Ready(Ok(n)),
                }
            }
            return Poll::Ready(Ok(n));
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(e) = this.pending_write_error.take() {
            return Poll::Ready(Err(e));
        }

        // Drain all remaining ciphertext from rustls to the underlying stream
        while this.tls.wants_write() {
            match write_tls(&mut this.tls, &mut this.inner, cx) {
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        // Also flush the underlying stream.
        poll_flush_retry(&mut this.inner, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write_shutdown = true;
        if let Some(e) = this.pending_write_error.take() {
            return Poll::Ready(Err(e));
        }
        this.tls.send_close_notify();

        // Drain the close_notify
        while this.tls.wants_write() {
            match write_tls(&mut this.tls, &mut this.inner, cx) {
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        poll_shutdown_retry(&mut this.inner, cx)
    }
}

/// Read ciphertext from the async stream into rustls.
pub(super) fn read_tls<S: Read + Unpin>(
    tls: &mut rustls::ClientConnection,
    stream: &mut S,
    cx: &mut Context<'_>,
) -> Poll<io::Result<usize>> {
    struct AsyncReader<'a, 'b, S> {
        stream: &'a mut S,
        cx: &'a mut Context<'b>,
        pending: bool,
    }

    impl<S: Read + Unpin> StdRead for AsyncReader<'_, '_, S> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let mut interrupted_retries = 0;
            loop {
                let mut read_buf = rt::ReadBuf::new(buf);
                match Pin::new(&mut *self.stream).poll_read(self.cx, read_buf.unfilled()) {
                    Poll::Ready(Ok(())) => return Ok(read_buf.filled().len()),
                    Poll::Ready(Err(e))
                        if e.kind() == io::ErrorKind::Interrupted
                            && should_retry_interrupted(&mut interrupted_retries) => {}
                    Poll::Ready(Err(e)) => return Err(e),
                    Poll::Pending => {
                        self.pending = true;
                        return Err(io::ErrorKind::WouldBlock.into());
                    }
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

impl<S: Write + Unpin> StdWrite for AsyncWriter<'_, '_, S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut interrupted_retries = 0;
        loop {
            match Pin::new(&mut *self.stream).poll_write(self.cx, buf) {
                Poll::Ready(Err(e))
                    if e.kind() == io::ErrorKind::Interrupted
                        && should_retry_interrupted(&mut interrupted_retries) => {}
                Poll::Ready(r) => return r,
                Poll::Pending => {
                    self.pending = true;
                    return Err(io::ErrorKind::WouldBlock.into());
                }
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
pub(super) fn write_tls<S: Write + Unpin>(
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
