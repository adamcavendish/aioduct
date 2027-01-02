//! Thin async transport driver bridging pure Sans-IO proxy handshake state
//! machines (`proxy::{connect_proto, socks4_proto, socks5_proto}`) to any
//! `crate::io::{PollRead, PollWrite} + Unpin` stream (`SendMode` and
//! `LocalMode`).

#![forbid(unsafe_code)]

use std::future::poll_fn;
use std::io::{self, IoSlice};
use std::net::{IpAddr, Ipv4Addr};
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};

use crate::error::{AioductError, classify_proxy_handshake_io_error};
use crate::io::{
    PollRead, PollWrite, ReadStatus, empty_read_buf_error, poll_retry_interrupted,
    validate_read_status,
};
use crate::proxy::{
    ConnectAction, ConnectHandshake, ProxyAuth, ProxyConfig, ProxyError, ProxyProtocol,
    Socks4Action, Socks4Handshake, Socks5Action, Socks5Dns, Socks5Handshake,
};

const CONNECT_READ_BUF_LEN: usize = 512;
const SOCKS4_READ_BUF_LEN: usize = 8;
const SOCKS5_READ_BUF_LEN: usize = 257;

/// Stream wrapper that replays leftover tunnel bytes read ahead during an HTTP
/// `CONNECT` handshake before delegating reads to the underlying stream `S`.
///
/// Clears `prefix` immediately once drained so the buffered allocation is
/// released and never held for the lifetime of the tunneled connection.
pub(in crate::client) struct PrefixedIo<S> {
    prefix: Bytes,
    inner: S,
}

impl<S> PrefixedIo<S> {
    /// Wrap `inner` with buffered `prefix` bytes to be yielded first on read.
    pub(in crate::client) fn new(prefix: Bytes, inner: S) -> Self {
        Self {
            prefix: if prefix.is_empty() {
                Bytes::new()
            } else {
                prefix
            },
            inner,
        }
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(in crate::client) fn buffered_len(&self) -> usize {
        self.prefix.len()
    }

    #[cfg(test)]
    pub(in crate::client) fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: PollRead> PollRead for PrefixedIo<S> {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(empty_read_buf_error()));
        }
        if !self.prefix.is_empty() {
            let to_copy = self.prefix.len().min(buf.len());
            buf[..to_copy].copy_from_slice(&self.prefix[..to_copy]);
            if to_copy == self.prefix.len() {
                // Release the backing allocation immediately once drained.
                self.prefix = Bytes::new();
            } else {
                self.prefix.advance(to_copy);
            }
            return Poll::Ready(Ok(ReadStatus::Bytes(to_copy)));
        }
        self.inner.poll_read(cx, buf)
    }
}

impl<S: PollWrite> PollWrite for PrefixedIo<S> {
    #[inline]
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.inner.poll_write(cx, buf)
    }

    #[inline]
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_shutdown(cx)
    }

    #[inline]
    fn poll_write_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_write_vectored(cx, bufs)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

async fn write_slice_once<S: PollWrite>(
    stream: &mut S,
    protocol: ProxyProtocol,
    buf: &[u8],
) -> Result<usize, AioductError> {
    poll_fn(|cx| poll_retry_interrupted(|| stream.poll_write(cx, buf)))
        .await
        .map_err(|error| classify_proxy_handshake_io_error(protocol, error))
}

async fn flush_stream<S: PollWrite>(
    stream: &mut S,
    protocol: ProxyProtocol,
) -> Result<(), AioductError> {
    poll_fn(|cx| poll_retry_interrupted(|| stream.poll_flush(cx)))
        .await
        .map_err(|error| classify_proxy_handshake_io_error(protocol, error))
}

async fn read_into_slice<S: PollRead>(
    stream: &mut S,
    protocol: ProxyProtocol,
    buf: &mut [u8],
) -> Result<ReadStatus, AioductError> {
    let status = poll_fn(|cx| poll_retry_interrupted(|| stream.poll_read(cx, buf)))
        .await
        .map_err(|error| classify_proxy_handshake_io_error(protocol, error))?;
    validate_read_status(status, buf.len())
        .map_err(|error| classify_proxy_handshake_io_error(protocol, error))
}

/// Perform an HTTP `CONNECT` handshake through `stream` to `target`.
///
/// Uses bulk stack-buffered reads into [`ConnectHandshake`] and returns
/// `(stream, leftover)` where `leftover` contains any pipelined tunnel bytes
/// that arrived immediately after the final `2xx` header terminator (empty in
/// the common non-pipelined case so callers avoid wrapping in [`PrefixedIo`]).
///
/// Works for both `SendMode` and `LocalMode` — requires only
/// `PollRead + PollWrite + Unpin`.
pub(in crate::client) async fn do_connect_handshake<S>(
    mut stream: S,
    proxy: &ProxyConfig,
    target: &str,
) -> Result<(S, Bytes), AioductError>
where
    S: PollRead + PollWrite + Unpin,
{
    let mut machine = ConnectHandshake::new(proxy, target)?;
    let protocol = machine.protocol();
    let mut read_buf = [0u8; CONNECT_READ_BUF_LEN];

    loop {
        match machine.action()? {
            ConnectAction::Write(pending) => {
                let n = write_slice_once(&mut stream, protocol, pending).await?;
                if n == 0 {
                    return Err(machine.on_write_zero().into());
                }
                machine.advance_tx(n)?;
            }
            ConnectAction::Flush => {
                flush_stream(&mut stream, protocol).await?;
                machine.on_flushed()?;
            }
            ConnectAction::Read => {
                let ReadStatus::Bytes(n) =
                    read_into_slice(&mut stream, protocol, &mut read_buf).await?
                else {
                    return Err(machine.on_eof().into());
                };
                let consumed = machine.feed(&read_buf[..n])?;
                if matches!(machine.action()?, ConnectAction::Complete(_)) {
                    let leftover = if consumed < n {
                        Bytes::copy_from_slice(&read_buf[consumed..n])
                    } else {
                        Bytes::new()
                    };
                    return Ok((stream, leftover));
                }
            }
            ConnectAction::Complete(_) => {
                return Ok((stream, Bytes::new()));
            }
        }
    }
}

async fn drive_socks4_handshake<S>(
    stream: &mut S,
    mut machine: Socks4Handshake,
) -> Result<(), AioductError>
where
    S: PollRead + PollWrite + Unpin,
{
    let protocol = machine.protocol();
    let mut read_buf = [0u8; SOCKS4_READ_BUF_LEN];

    loop {
        match machine.action()? {
            Socks4Action::Write(pending) => {
                let n = write_slice_once(stream, protocol, pending).await?;
                if n == 0 {
                    return Err(machine.on_write_zero().into());
                }
                machine.advance_tx(n)?;
            }
            Socks4Action::Flush => {
                flush_stream(stream, protocol).await?;
                machine.on_flushed()?;
            }
            Socks4Action::Read { max_bytes } => {
                let cap = max_bytes.min(read_buf.len());
                if cap == 0 {
                    return Err(ProxyError::Internal {
                        message: "SOCKS4 handshake requested zero-byte read",
                    }
                    .into());
                }
                let ReadStatus::Bytes(n) =
                    read_into_slice(stream, protocol, &mut read_buf[..cap]).await?
                else {
                    return Err(machine.on_eof().into());
                };
                let consumed = machine.feed(&read_buf[..n])?;
                if consumed != n {
                    return Err(ProxyError::Internal {
                        message: "SOCKS4 handshake left unconsumed bytes within read_hint cap",
                    }
                    .into());
                }
            }
            Socks4Action::Complete(_) => return Ok(()),
        }
    }
}

/// Async SOCKS4 handshake using a locally resolved IPv4 destination.
///
/// Caps every `poll_read` to the exact remaining reply length (`read_hint`) so
/// zero tunnel bytes are ever over-read.
pub(in crate::client) async fn socks4_handshake_async<S>(
    stream: &mut S,
    addr: Ipv4Addr,
    port: u16,
    auth: Option<&ProxyAuth>,
) -> Result<(), AioductError>
where
    S: PollRead + PollWrite + Unpin,
{
    let machine = Socks4Handshake::new_v4(addr, port, auth)?;
    drive_socks4_handshake(stream, machine).await
}

/// Async SOCKS4a handshake using proxy-side hostname resolution.
///
/// Caps every `poll_read` to the exact remaining reply length (`read_hint`) so
/// zero tunnel bytes are ever over-read.
pub(in crate::client) async fn socks4a_handshake_async<S>(
    stream: &mut S,
    host: &str,
    port: u16,
    auth: Option<&ProxyAuth>,
) -> Result<(), AioductError>
where
    S: PollRead + PollWrite + Unpin,
{
    let machine = Socks4Handshake::new_v4a(host, port, auth)?;
    drive_socks4_handshake(stream, machine).await
}

/// Async SOCKS5 / SOCKS5h handshake directly over any [`PollRead`] +
/// [`PollWrite`] stream.
///
/// Caps every `poll_read` to the stage-exact remaining byte count so zero
/// tunnel bytes are ever over-read. For [`Socks5Dns::Local`], callers must
/// pre-resolve and pass `Some(addr)`.
pub(in crate::client) async fn socks5_handshake_async<S>(
    stream: &mut S,
    host: &str,
    port: u16,
    auth: Option<&ProxyAuth>,
    dns: Socks5Dns,
    resolved_addr: Option<IpAddr>,
) -> Result<(), AioductError>
where
    S: PollRead + PollWrite + Unpin,
{
    let mut machine = Socks5Handshake::new(host, port, auth, dns, resolved_addr);
    let protocol = machine.protocol();
    let mut read_buf = [0u8; SOCKS5_READ_BUF_LEN];

    loop {
        match machine.action()? {
            Socks5Action::Write(pending) => {
                let n = write_slice_once(stream, protocol, pending).await?;
                if n == 0 {
                    return Err(machine.on_write_zero().into());
                }
                machine.advance_tx(n)?;
            }
            Socks5Action::Flush => {
                flush_stream(stream, protocol).await?;
                machine.on_flushed()?;
            }
            Socks5Action::Read { max_bytes } => {
                let cap = max_bytes.min(read_buf.len());
                if cap == 0 {
                    return Err(ProxyError::Internal {
                        message: "SOCKS5 handshake requested zero-byte read",
                    }
                    .into());
                }
                let ReadStatus::Bytes(n) =
                    read_into_slice(stream, protocol, &mut read_buf[..cap]).await?
                else {
                    return Err(machine.on_eof().into());
                };
                let consumed = machine.feed(&read_buf[..n])?;
                if consumed != n {
                    return Err(ProxyError::Internal {
                        message: "SOCKS5 handshake left unconsumed bytes within read_hint cap",
                    }
                    .into());
                }
            }
            Socks5Action::Complete(_) => return Ok(()),
        }
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
#[allow(missing_docs)]
pub(crate) mod fuzz_harness {
    use std::cell::RefCell;
    use std::future::Future;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr};
    use std::pin::{Pin, pin};
    use std::rc::Rc;
    use std::task::{Context, Poll, Waker};

    use http::{HeaderName, HeaderValue};

    use crate::AioductError;
    use crate::io::{PollRead, PollWrite, ReadStatus, empty_read_buf_error};
    use crate::proxy::connect_proto::{
        ConnectAction, ConnectHandshake, MAX_CONNECT_RESPONSE_HEAD, ParsedConnectResponse,
    };
    use crate::proxy::socks4_proto::{
        encode_socks4_request, encode_socks4a_request, parse_socks4_reply,
    };
    use crate::proxy::socks5_proto::fuzz_harness::{
        FuzzSocks5AuthMethod, FuzzSocks5Dns, parse_full_handshake_replies,
    };
    use crate::proxy::socks5_proto::{
        encode_connect_request, encode_username_password_request, method_greeting,
    };
    use crate::proxy::{ProxyAuth, ProxyConfig, ProxyError, ProxyProtocol};
    use crate::proxy_credential::validate_basic_credentials_message;

    use super::{
        PrefixedIo, do_connect_handshake, socks4_handshake_async, socks4a_handshake_async,
        socks5_handshake_async,
    };

    const TUNNEL_SENTINEL: &[u8] = b"TUNNEL";
    const SOCKS4_REPLY_LEN: usize = 8;

    struct FuzzAsyncStream {
        read_bytes: Vec<u8>,
        read_pos: usize,
        read_chunk_cap: usize,
        read_polls: usize,
        pending_read_mask: u16,
        read_err_at: Option<(usize, io::ErrorKind)>,
        write_chunk_cap: usize,
        write_polls: usize,
        pending_write_mask: u16,
        pending_flush: bool,
        write_zero_at: Option<usize>,
        write_err_at: Option<(usize, io::ErrorKind)>,
        flush_err: Option<io::ErrorKind>,
        written: Rc<RefCell<Vec<u8>>>,
    }

    impl FuzzAsyncStream {
        fn remaining_read(&self) -> &[u8] {
            &self.read_bytes[self.read_pos..]
        }
    }

    impl PollRead for FuzzAsyncStream {
        fn poll_read(
            &mut self,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<ReadStatus>> {
            if buf.is_empty() {
                return Poll::Ready(Err(empty_read_buf_error()));
            }
            let step = self.read_polls;
            self.read_polls += 1;
            if step < 16 && (self.pending_read_mask & (1u16 << step)) != 0 {
                self.pending_read_mask &= !(1u16 << step);
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if let Some((at, kind)) = self.read_err_at
                && self.read_pos >= at
            {
                return Poll::Ready(Err(io::Error::new(kind, "fuzz read fault")));
            }
            let rem = &self.read_bytes[self.read_pos..];
            if rem.is_empty() {
                return Poll::Ready(Ok(ReadStatus::Eof));
            }
            let cap = match self.read_chunk_cap {
                0 => rem.len(),
                c => c,
            };
            let n = rem.len().min(buf.len()).min(cap);
            buf[..n].copy_from_slice(&rem[..n]);
            self.read_pos += n;
            Poll::Ready(Ok(ReadStatus::Bytes(n)))
        }
    }

    impl PollWrite for FuzzAsyncStream {
        fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let step = self.write_polls;
            self.write_polls += 1;
            if step < 16 && (self.pending_write_mask & (1u16 << step)) != 0 {
                self.pending_write_mask &= !(1u16 << step);
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let written_len = self.written.borrow().len();
            if let Some((at, kind)) = self.write_err_at
                && written_len >= at
            {
                return Poll::Ready(Err(io::Error::new(kind, "fuzz write fault")));
            }
            if let Some(at) = self.write_zero_at
                && written_len >= at
            {
                return Poll::Ready(Ok(0));
            }
            let cap = match self.write_chunk_cap {
                0 => buf.len(),
                c => c,
            };
            let n = buf.len().min(cap);
            self.written.borrow_mut().extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.pending_flush {
                self.pending_flush = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if let Some(kind) = self.flush_err {
                return Poll::Ready(Err(io::Error::new(kind, "fuzz flush fault")));
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn poll_bounded<F: Future>(
        mut fut: Pin<&mut F>,
        cx: &mut Context<'_>,
        max_polls: usize,
    ) -> Option<F::Output> {
        for _ in 0..max_polls {
            if let Poll::Ready(out) = fut.as_mut().poll(cx) {
                return Some(out);
            }
        }
        None
    }

    fn drive_connect_oracle(
        mut machine: ConnectHandshake,
        server_bytes: &[u8],
    ) -> (Vec<u8>, Result<(ParsedConnectResponse, usize), ProxyError>) {
        let mut expected_tx = Vec::new();
        let mut pos = 0usize;
        loop {
            match machine.action() {
                Ok(ConnectAction::Write(pending)) => {
                    let n = pending.len();
                    expected_tx.extend_from_slice(pending);
                    if let Err(err) = machine.advance_tx(n) {
                        return (expected_tx, Err(err));
                    }
                }
                Ok(ConnectAction::Flush) => {
                    if let Err(err) = machine.on_flushed() {
                        return (expected_tx, Err(err));
                    }
                }
                Ok(ConnectAction::Read) => {
                    if pos >= server_bytes.len() {
                        let err = machine.on_eof();
                        return (expected_tx, Err(err));
                    }
                    match machine.feed(&server_bytes[pos..]) {
                        Ok(consumed) => pos += consumed,
                        Err(err) => return (expected_tx, Err(err)),
                    }
                }
                Ok(ConnectAction::Complete(parsed)) => {
                    return (expected_tx, Ok((parsed.clone(), pos)));
                }
                Err(err) => return (expected_tx, Err(err)),
            }
        }
    }

    /// Spec driving `do_connect_handshake` over an adversarial chunked,
    /// pending, and fault-injecting in-memory stream.
    #[derive(Clone, Debug)]
    pub struct FuzzConnectAsyncSpec {
        pub target: String,
        pub auth: Option<(String, String)>,
        pub extra_headers: Vec<(String, Vec<u8>)>,
        pub server_bytes: Vec<u8>,
        pub expected_tunnel_tail: Vec<u8>,
        pub read_chunk_cap: usize,
        pub write_chunk_cap: usize,
        pub pending_read_mask: u16,
        pub pending_write_mask: u16,
        pub pending_flush: bool,
        pub write_zero_at: Option<usize>,
        pub write_err_at: Option<(usize, io::ErrorKind)>,
        pub flush_err: Option<io::ErrorKind>,
        pub read_err_at: Option<(usize, io::ErrorKind)>,
    }

    /// Execute `do_connect_handshake` over an in-memory stream and verify
    /// exact oracle parity against [`ConnectHandshake`], outbound framing,
    /// error classification, and lossless `PrefixedIo` tunnel-tail round-trip.
    pub fn run_connect_async_handshake(spec: FuzzConnectAsyncSpec) {
        let Ok(mut proxy) = ProxyConfig::http("http://proxy.example:8080") else {
            return;
        };
        if let Some((username, password)) = spec.auth {
            proxy.auth = Some(ProxyAuth { username, password });
        }
        let mut has_non_textual_header = false;
        for (name, raw_val) in spec.extra_headers {
            if let (Ok(hname), Ok(hval)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_bytes(&raw_val),
            ) {
                if hval.to_str().is_err() {
                    has_non_textual_header = true;
                }
                proxy.connect_headers.push((hname, hval));
            }
        }

        let has_write_fault =
            spec.write_zero_at.is_some() || spec.write_err_at.is_some() || spec.flush_err.is_some();
        let has_io_fault = has_write_fault || spec.read_err_at.is_some();
        let target_invalid =
            spec.target.is_empty() || spec.target.bytes().any(|b| b <= 0x20 || b >= 0x7f);
        let auth_invalid = proxy
            .auth
            .as_ref()
            .is_some_and(|a| validate_basic_credentials_message(&a.username, &a.password).is_err());
        let server_bytes = spec.server_bytes;
        let oracle = ConnectHandshake::new(&proxy, &spec.target)
            .map(|machine| drive_connect_oracle(machine, &server_bytes));

        let written_log = Rc::new(RefCell::new(Vec::new()));
        let stream = FuzzAsyncStream {
            read_bytes: server_bytes.clone(),
            read_pos: 0,
            read_chunk_cap: spec.read_chunk_cap,
            read_polls: 0,
            pending_read_mask: spec.pending_read_mask,
            read_err_at: spec.read_err_at,
            write_chunk_cap: spec.write_chunk_cap,
            write_polls: 0,
            pending_write_mask: spec.pending_write_mask,
            pending_flush: spec.pending_flush,
            write_zero_at: spec.write_zero_at,
            write_err_at: spec.write_err_at,
            flush_err: spec.flush_err,
            written: Rc::clone(&written_log),
        };

        let max_polls = MAX_CONNECT_RESPONSE_HEAD * 4 + 4096;
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let outcome = {
            let fut = pin!(do_connect_handshake(stream, &proxy, &spec.target));
            let ready = poll_bounded(fut, &mut cx, max_polls);
            assert!(
                ready.is_some(),
                "do_connect_handshake exceeded poll bound without completing"
            );
            let Some(out) = ready else {
                return;
            };
            out
        };

        if let Err(AioductError::Proxy(err)) = &outcome {
            assert!(
                !matches!(err, ProxyError::Internal { .. }),
                "CONNECT async handshake produced internal error: {err:?}"
            );
        }

        let (expected_tx, expected_res) = match oracle {
            Err(expected_err) => {
                if target_invalid {
                    assert!(
                        matches!(expected_err, ProxyError::InvalidUrl { .. }),
                        "invalid target must fail with InvalidUrl, got {expected_err:?}"
                    );
                } else if auth_invalid {
                    assert!(
                        matches!(expected_err, ProxyError::InvalidBasicCredentials { .. }),
                        "invalid Basic auth must fail with InvalidBasicCredentials, got {expected_err:?}"
                    );
                } else if has_non_textual_header {
                    assert!(
                        matches!(expected_err, ProxyError::NonTextualConnectHeader { .. }),
                        "non-textual connect header must fail with NonTextualConnectHeader, got {expected_err:?}"
                    );
                } else {
                    assert!(
                        target_invalid || auth_invalid || has_non_textual_header,
                        "ConnectHandshake::new failed on valid inputs: {expected_err:?}"
                    );
                }
                assert!(
                    written_log.borrow().is_empty(),
                    "failed CONNECT construction must write zero bytes"
                );
                assert!(
                    matches!(outcome, Err(AioductError::Proxy(ref got)) if got == &expected_err),
                    "async CONNECT error disagreed with ConnectHandshake::new oracle"
                );
                return;
            }
            Ok(pair) => {
                assert!(
                    !target_invalid && !auth_invalid && !has_non_textual_header,
                    "ConnectHandshake::new succeeded on invalid request inputs"
                );
                pair
            }
        };

        if !has_write_fault {
            assert_eq!(
                *written_log.borrow(),
                expected_tx,
                "async CONNECT outbound wire bytes diverged from oracle"
            );
        } else {
            assert!(
                expected_tx.starts_with(&written_log.borrow()),
                "partial CONNECT write diverged from expected request prefix"
            );
        }

        if !has_io_fault {
            match (&outcome, &expected_res) {
                (Ok(_), Ok(_)) => {}
                (Err(AioductError::Proxy(got)), Err(exp)) => {
                    assert_eq!(
                        got, exp,
                        "async CONNECT error disagreed with pure ConnectHandshake oracle"
                    );
                }
                (Ok(_), Err(exp)) => {
                    assert!(
                        expected_res.is_ok(),
                        "async CONNECT succeeded where pure oracle failed: {exp:?}"
                    );
                }
                (Err(err), Ok(_)) => {
                    assert!(
                        outcome.is_ok(),
                        "async CONNECT failed where pure oracle succeeded: {err:?}"
                    );
                }
                (Err(err), Err(exp)) => {
                    assert!(
                        matches!(err, AioductError::Proxy(_)),
                        "async CONNECT returned non-Proxy error {err:?} where oracle returned {exp:?}"
                    );
                }
            }
        }

        if let Ok((mut returned, leftover)) = outcome {
            assert_eq!(
                *written_log.borrow(),
                expected_tx,
                "successful CONNECT handshake did not write full request"
            );
            assert!(
                expected_res.is_ok(),
                "async CONNECT succeeded where pure oracle returned {:?}",
                expected_res.err()
            );
            let Ok((_, expected_consumed)) = expected_res else {
                return;
            };
            assert_eq!(
                leftover.len() + returned.remaining_read().len(),
                server_bytes.len().saturating_sub(expected_consumed),
                "CONNECT leftover + remaining stream length disagreed with oracle consumed"
            );

            // Clear read fault/chunk cap before verifying lossless PrefixedIo tail drain.
            returned.read_err_at = None;
            returned.read_chunk_cap = 0;

            let mut wrapped = PrefixedIo::new(leftover, returned);
            let mut drained = Vec::new();
            let mut chunk = [0u8; 5];
            let drain_bound = server_bytes.len().saturating_add(64);
            let mut saw_eof = false;
            for _ in 0..drain_bound {
                match wrapped.poll_read(&mut cx, &mut chunk) {
                    Poll::Pending => continue,
                    Poll::Ready(res) => {
                        assert!(
                            res.is_ok(),
                            "unexpected I/O error draining PrefixedIo: {res:?}"
                        );
                        let Ok(status) = res else {
                            return;
                        };
                        match status {
                            ReadStatus::Eof => {
                                saw_eof = true;
                                break;
                            }
                            ReadStatus::Bytes(n) => {
                                drained.extend_from_slice(&chunk[..n]);
                            }
                        }
                    }
                }
            }
            assert!(saw_eof, "PrefixedIo drain exceeded proportional poll bound");
            assert_eq!(
                drained.as_slice(),
                &server_bytes[expected_consumed..],
                "PrefixedIo + do_connect_handshake lost or corrupted trailing bytes"
            );
            if !spec.expected_tunnel_tail.is_empty() {
                assert_eq!(
                    drained, spec.expected_tunnel_tail,
                    "PrefixedIo drained tail diverged from expected_tunnel_tail"
                );
            }
            assert_eq!(
                wrapped.buffered_len(),
                0,
                "PrefixedIo must drop prefix allocation once drained"
            );
        }
    }

    /// Spec driving `socks4_handshake_async` / `socks4a_handshake_async` over
    /// an adversarial chunked, pending, and fault-injecting in-memory stream.
    #[derive(Clone, Debug)]
    pub struct FuzzSocks4AsyncSpec {
        pub is_socks4a: bool,
        pub addr: Ipv4Addr,
        pub host: String,
        pub port: u16,
        pub auth: Option<(String, String)>,
        pub server_reply: Vec<u8>,
        pub append_tunnel_sentinel: bool,
        pub read_chunk_cap: usize,
        pub write_chunk_cap: usize,
        pub pending_read_mask: u16,
        pub pending_write_mask: u16,
        pub pending_flush: bool,
        pub write_zero_at: Option<usize>,
        pub write_err_at: Option<(usize, io::ErrorKind)>,
        pub flush_err: Option<io::ErrorKind>,
        pub read_err_at: Option<(usize, io::ErrorKind)>,
    }

    /// Execute `socks4_handshake_async` or `socks4a_handshake_async` under
    /// adversarial framing and verify request encoding, exact error parity,
    /// and zero over-read invariants.
    pub fn run_socks4_async_handshake(spec: FuzzSocks4AsyncSpec) {
        let mut read_bytes = spec.server_reply.clone();
        if spec.append_tunnel_sentinel {
            read_bytes.extend_from_slice(TUNNEL_SENTINEL);
        }
        let expected_reply = read_bytes.clone();
        let has_write_fault =
            spec.write_zero_at.is_some() || spec.write_err_at.is_some() || spec.flush_err.is_some();
        let has_io_fault = has_write_fault || spec.read_err_at.is_some();

        let protocol = if spec.is_socks4a {
            ProxyProtocol::Socks4a
        } else {
            ProxyProtocol::Socks4
        };
        let auth = spec
            .auth
            .map(|(username, password)| ProxyAuth { username, password });
        let userid = auth.as_ref().map_or(&b""[..], |a| a.username.as_bytes());
        let expected_req = if spec.is_socks4a {
            encode_socks4a_request(&spec.host, spec.port, userid)
        } else {
            encode_socks4_request(spec.addr, spec.port, userid)
        };

        let written_log = Rc::new(RefCell::new(Vec::new()));
        let mut stream = FuzzAsyncStream {
            read_bytes,
            read_pos: 0,
            read_chunk_cap: spec.read_chunk_cap,
            read_polls: 0,
            pending_read_mask: spec.pending_read_mask,
            read_err_at: spec.read_err_at,
            write_chunk_cap: spec.write_chunk_cap,
            write_polls: 0,
            pending_write_mask: spec.pending_write_mask,
            pending_flush: spec.pending_flush,
            write_zero_at: spec.write_zero_at,
            write_err_at: spec.write_err_at,
            flush_err: spec.flush_err,
            written: Rc::clone(&written_log),
        };

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let outcome = if spec.is_socks4a {
            let fut = pin!(socks4a_handshake_async(
                &mut stream,
                &spec.host,
                spec.port,
                auth.as_ref(),
            ));
            let ready = poll_bounded(fut, &mut cx, 4096);
            assert!(
                ready.is_some(),
                "SOCKS4a async handshake exceeded 4096 polls"
            );
            let Some(out) = ready else {
                return;
            };
            out
        } else {
            let fut = pin!(socks4_handshake_async(
                &mut stream,
                spec.addr,
                spec.port,
                auth.as_ref(),
            ));
            let ready = poll_bounded(fut, &mut cx, 4096);
            assert!(
                ready.is_some(),
                "SOCKS4 async handshake exceeded 4096 polls"
            );
            let Some(out) = ready else {
                return;
            };
            out
        };

        if let Err(AioductError::Proxy(err)) = &outcome {
            assert!(
                !matches!(err, ProxyError::Internal { .. }),
                "SOCKS4 async handshake produced internal error: {err:?}"
            );
        }

        let written = written_log.borrow();
        match &expected_req {
            Err(expected_err) => {
                assert!(
                    matches!(outcome, Err(AioductError::Proxy(ref got)) if got == expected_err),
                    "invalid SOCKS4 request error mismatch: got {outcome:?}, expected {expected_err:?}"
                );
                assert!(
                    written.is_empty(),
                    "invalid SOCKS4 request must write zero bytes"
                );
            }
            Ok(req_bytes) => {
                if !has_write_fault {
                    assert_eq!(*written, *req_bytes, "async SOCKS4 wire request mismatch");
                } else {
                    assert!(
                        req_bytes.starts_with(&written),
                        "partial SOCKS4 write diverged from expected request"
                    );
                }
                if let Ok(()) = outcome {
                    assert_eq!(
                        *written, *req_bytes,
                        "successful SOCKS4 handshake did not write full request"
                    );
                    assert_eq!(
                        stream.read_pos, SOCKS4_REPLY_LEN,
                        "SOCKS4 handshake must consume exactly 8 reply bytes"
                    );
                    assert_eq!(
                        stream.remaining_read(),
                        &expected_reply[SOCKS4_REPLY_LEN..],
                        "SOCKS4 handshake over-read trailing tunnel bytes"
                    );
                }
                if !has_io_fault {
                    let sync_res = parse_socks4_reply(protocol, &expected_reply);
                    match (&outcome, &sync_res) {
                        (Ok(()), Ok(_)) => {}
                        (Err(AioductError::Proxy(got)), Err(exp)) => {
                            assert_eq!(
                                got, exp,
                                "async SOCKS4 error disagreed with parse_socks4_reply"
                            );
                        }
                        _ => {
                            assert_eq!(
                                outcome.is_ok(),
                                sync_res.is_ok(),
                                "async SOCKS4 outcome disagreed with parse_socks4_reply: outcome={outcome:?}, sync={sync_res:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    /// Spec driving `socks5_handshake_async` over an adversarial chunked,
    /// pending, and fault-injecting in-memory stream.
    #[derive(Clone, Debug)]
    pub struct FuzzSocks5AsyncSpec {
        pub host: String,
        pub port: u16,
        pub dns: FuzzSocks5Dns,
        pub resolved_addr: Option<IpAddr>,
        pub auth: Option<(String, String)>,
        pub server_replies: Vec<u8>,
        pub append_tunnel_sentinel: bool,
        pub read_chunk_cap: usize,
        pub write_chunk_cap: usize,
        pub pending_read_mask: u16,
        pub pending_write_mask: u16,
        pub pending_flush: bool,
        pub write_zero_at: Option<usize>,
        pub write_err_at: Option<(usize, io::ErrorKind)>,
        pub flush_err: Option<io::ErrorKind>,
        pub read_err_at: Option<(usize, io::ErrorKind)>,
    }

    /// Execute `socks5_handshake_async` under adversarial framing and verify
    /// outbound stage bytes, error classification parity, and zero over-read.
    pub fn run_socks5_async_handshake(spec: FuzzSocks5AsyncSpec) {
        let mut read_bytes = spec.server_replies.clone();
        if spec.append_tunnel_sentinel {
            read_bytes.extend_from_slice(TUNNEL_SENTINEL);
        }
        let expected_replies = read_bytes.clone();
        let has_io_fault = spec.write_zero_at.is_some()
            || spec.write_err_at.is_some()
            || spec.flush_err.is_some()
            || spec.read_err_at.is_some();
        let local_missing_addr = spec.dns == FuzzSocks5Dns::Local && spec.resolved_addr.is_none();

        let auth = spec
            .auth
            .map(|(username, password)| ProxyAuth { username, password });
        let expected_greeting = method_greeting(auth.is_some());
        let expected_auth = auth
            .as_ref()
            .and_then(|a| encode_username_password_request(&a.username, &a.password).ok());
        let expected_connect =
            encode_connect_request(&spec.host, spec.port, spec.dns.into(), spec.resolved_addr).ok();

        let written_log = Rc::new(RefCell::new(Vec::new()));
        let mut stream = FuzzAsyncStream {
            read_bytes,
            read_pos: 0,
            read_chunk_cap: spec.read_chunk_cap,
            read_polls: 0,
            pending_read_mask: spec.pending_read_mask,
            read_err_at: spec.read_err_at,
            write_chunk_cap: spec.write_chunk_cap,
            write_polls: 0,
            pending_write_mask: spec.pending_write_mask,
            pending_flush: spec.pending_flush,
            write_zero_at: spec.write_zero_at,
            write_err_at: spec.write_err_at,
            flush_err: spec.flush_err,
            written: Rc::clone(&written_log),
        };

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let outcome = {
            let fut = pin!(socks5_handshake_async(
                &mut stream,
                &spec.host,
                spec.port,
                auth.as_ref(),
                spec.dns.into(),
                spec.resolved_addr,
            ));
            let ready = poll_bounded(fut, &mut cx, 8192);
            assert!(
                ready.is_some(),
                "SOCKS5 async handshake exceeded 8192 polls without completing"
            );
            let Some(out) = ready else {
                return;
            };
            out
        };

        if let Err(AioductError::Proxy(err)) = &outcome
            && !local_missing_addr
        {
            assert!(
                !matches!(err, ProxyError::Internal { .. }),
                "SOCKS5 async handshake produced internal error: {err:?}"
            );
        }

        let written = written_log.borrow();
        let mut expected_wire = expected_greeting.to_vec();
        let sync_full = parse_full_handshake_replies(&expected_replies, auth.is_some());
        if let Ok((method, _, _, consumed)) = &sync_full {
            if *method == FuzzSocks5AuthMethod::UsernamePassword
                && let Some(auth_bytes) = &expected_auth
            {
                expected_wire.extend_from_slice(auth_bytes);
            }
            if let Some(connect_bytes) = &expected_connect {
                expected_wire.extend_from_slice(connect_bytes);
            }
            if !has_io_fault
                && (*method != FuzzSocks5AuthMethod::UsernamePassword || expected_auth.is_some())
                && expected_connect.is_some()
            {
                assert!(
                    outcome.is_ok(),
                    "valid SOCKS5 async handshake unexpectedly failed: {outcome:?}"
                );
                assert_eq!(
                    *written, expected_wire,
                    "SOCKS5 async handshake wrote unexpected bytes"
                );
                assert_eq!(
                    stream.read_pos, *consumed,
                    "SOCKS5 async handshake consumed wrong number of bytes"
                );
                assert_eq!(
                    stream.remaining_read(),
                    &expected_replies[*consumed..],
                    "SOCKS5 async handshake over-read trailing tunnel bytes"
                );
            }
        } else if !has_io_fault {
            assert!(
                outcome.is_err(),
                "invalid SOCKS5 server replies unexpectedly succeeded"
            );
        }

        if outcome.is_ok() {
            assert!(
                written.starts_with(expected_greeting),
                "SOCKS5 async handshake did not start with method greeting"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::future::Future;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use super::*;

    struct MockStream {
        read_bytes: Vec<u8>,
        read_pos: usize,
        read_chunk_cap: usize,
        written: Vec<u8>,
        flushes: usize,
        flushed_since_last_write: Cell<bool>,
        require_flush_before_read: bool,
        vectored_calls: usize,
        vectored: bool,
        shutdown_calls: usize,
        read_err: Option<io::Error>,
        write_err: Option<io::Error>,
        write_zero: bool,
        flush_err: Option<io::Error>,
    }

    impl MockStream {
        fn new(reply: impl Into<Vec<u8>>) -> Self {
            Self {
                read_bytes: reply.into(),
                read_pos: 0,
                read_chunk_cap: 0,
                written: Vec::new(),
                flushes: 0,
                flushed_since_last_write: Cell::new(true),
                require_flush_before_read: true,
                vectored_calls: 0,
                vectored: true,
                shutdown_calls: 0,
                read_err: None,
                write_err: None,
                write_zero: false,
                flush_err: None,
            }
        }

        fn remaining(&self) -> &[u8] {
            &self.read_bytes[self.read_pos..]
        }
    }

    impl PollRead for MockStream {
        fn poll_read(
            &mut self,
            _cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<ReadStatus>> {
            if buf.is_empty() {
                return Poll::Ready(Err(empty_read_buf_error()));
            }
            if self.require_flush_before_read {
                assert!(
                    self.flushed_since_last_write.get(),
                    "poll_flush must be called before poll_read"
                );
            }
            if let Some(err) = self.read_err.take() {
                return Poll::Ready(Err(err));
            }
            let rem = &self.read_bytes[self.read_pos..];
            if rem.is_empty() {
                return Poll::Ready(Ok(ReadStatus::Eof));
            }
            let cap = match self.read_chunk_cap {
                0 => rem.len(),
                c => c,
            };
            let n = rem.len().min(buf.len()).min(cap);
            buf[..n].copy_from_slice(&rem[..n]);
            self.read_pos += n;
            Poll::Ready(Ok(ReadStatus::Bytes(n)))
        }
    }

    impl PollWrite for MockStream {
        fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            if let Some(err) = self.write_err.take() {
                return Poll::Ready(Err(err));
            }
            if self.write_zero {
                return Poll::Ready(Ok(0));
            }
            self.flushed_since_last_write.set(false);
            self.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if let Some(err) = self.flush_err.take() {
                return Poll::Ready(Err(err));
            }
            self.flushes += 1;
            self.flushed_since_last_write.set(true);
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.shutdown_calls += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_write_vectored(
            &mut self,
            _cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            self.vectored_calls += 1;
            let mut total = 0;
            for slice in bufs {
                self.written.extend_from_slice(slice);
                total += slice.len();
            }
            Poll::Ready(Ok(total))
        }

        fn is_write_vectored(&self) -> bool {
            self.vectored
        }
    }

    fn poll_immediate<F: Future>(future: F) -> F::Output {
        let mut future = pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("MockStream future must not pend"),
        }
    }

    #[test]
    fn prefixed_io_drains_drops_prefix_and_forwards_all_write_ops() {
        let inner = MockStream::new(b"-TAIL".to_vec());
        let mut io = PrefixedIo::new(Bytes::from_static(b"HEAD"), inner);
        assert_eq!(io.buffered_len(), 4);
        assert!(io.is_write_vectored());

        let mut cx = Context::from_waker(Waker::noop());

        // Zero-capacity read must reject with InvalidInput without losing prefix bytes.
        let mut empty = [];
        assert!(matches!(
            io.poll_read(&mut cx, &mut empty),
            Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::InvalidInput
        ));
        assert_eq!(io.buffered_len(), 4);

        // Partial read consumes only prefix slice.
        let mut two = [0u8; 2];
        assert!(matches!(
            io.poll_read(&mut cx, &mut two),
            Poll::Ready(Ok(ReadStatus::Bytes(2)))
        ));
        assert_eq!(&two, b"HE");
        assert_eq!(io.buffered_len(), 2);

        // Reading remaining prefix clears it immediately.
        let mut four = [0u8; 4];
        assert!(matches!(
            io.poll_read(&mut cx, &mut four),
            Poll::Ready(Ok(ReadStatus::Bytes(2)))
        ));
        assert_eq!(&four[..2], b"AD");
        assert_eq!(io.buffered_len(), 0);

        // Next read delegates to inner stream, followed by EOF.
        let mut rest = [0u8; 8];
        assert!(matches!(
            io.poll_read(&mut cx, &mut rest),
            Poll::Ready(Ok(ReadStatus::Bytes(5)))
        ));
        assert_eq!(&rest[..5], b"-TAIL");
        assert!(matches!(
            io.poll_read(&mut cx, &mut rest),
            Poll::Ready(Ok(ReadStatus::Eof))
        ));

        // Write, vectored write, flush, and shutdown all forward cleanly.
        assert!(matches!(io.poll_write(&mut cx, b"A"), Poll::Ready(Ok(1))));
        let slices = [IoSlice::new(b"BC"), IoSlice::new(b"D")];
        assert!(matches!(
            io.poll_write_vectored(&mut cx, &slices),
            Poll::Ready(Ok(3))
        ));
        assert!(matches!(io.poll_flush(&mut cx), Poll::Ready(Ok(()))));
        assert!(matches!(io.poll_shutdown(&mut cx), Poll::Ready(Ok(()))));

        let inner = io.into_inner();
        assert_eq!(inner.written, b"ABCD");
        assert_eq!(inner.vectored_calls, 1);
        assert_eq!(inner.flushes, 1);
        assert_eq!(inner.shutdown_calls, 1);
    }

    #[test]
    fn async_socks4_and_socks5_flush_before_read_and_never_overread_tunnel() {
        // SOCKS4a exact read with trailing tunnel bytes.
        let mut v4_reply = vec![0x00, 0x5A, 0x00, 0x50, 127, 0, 0, 1];
        v4_reply.extend_from_slice(b"TUNNEL-V4");
        let mut stream = MockStream::new(v4_reply);
        poll_immediate(socks4a_handshake_async(
            &mut stream,
            "example.com",
            443,
            None,
        ))
        .unwrap();
        assert_eq!(stream.flushes, 1);
        assert_eq!(stream.remaining(), b"TUNNEL-V4");

        // SOCKS5 with auth exact read across all 3 stages with trailing tunnel bytes.
        let auth = ProxyAuth {
            username: "u".into(),
            password: "p".into(),
        };
        let mut v5_reply = vec![
            0x05, 0x02, 0x01, 0x00, 0x05, 0x00, 0x00, 0x03, 0x04, b'h', b'o', b's', b't', 0x01,
            0xBB,
        ];
        v5_reply.extend_from_slice(b"TUNNEL-V5");
        let mut stream = MockStream::new(v5_reply);
        poll_immediate(socks5_handshake_async(
            &mut stream,
            "example.com",
            443,
            Some(&auth),
            Socks5Dns::Remote,
            None,
        ))
        .unwrap();
        assert_eq!(stream.flushes, 3);
        assert_eq!(stream.remaining(), b"TUNNEL-V5");
    }

    #[test]
    fn async_drivers_classify_io_faults_with_exact_protocol_and_kind() {
        fn assert_proxy_io(err: AioductError, protocol: ProxyProtocol, kind: io::ErrorKind) {
            let proxy_err = err.proxy().expect("expected ProxyError::Io");
            assert_eq!(proxy_err.protocol(), Some(protocol));
            assert_eq!(proxy_err.io_kind(), Some(kind));
        }

        let http_proxy = ProxyConfig::http("http://proxy.example:8080").unwrap();
        let https_proxy = ProxyConfig::https("https://proxy.example:8443").unwrap();

        for (proxy, expected_proto) in [
            (&http_proxy, ProxyProtocol::Http),
            (&https_proxy, ProxyProtocol::Https),
        ] {
            for kind in [io::ErrorKind::TimedOut, io::ErrorKind::ConnectionReset] {
                let mut s = MockStream::new(Vec::new());
                s.read_err = Some(io::Error::new(kind, "read fault"));
                let err = match poll_immediate(do_connect_handshake(s, proxy, "origin.test:443")) {
                    Ok(_) => panic!("expected read fault"),
                    Err(e) => e,
                };
                assert_proxy_io(err, expected_proto, kind);

                let mut s = MockStream::new(Vec::new());
                s.write_err = Some(io::Error::new(kind, "write fault"));
                let err = match poll_immediate(do_connect_handshake(s, proxy, "origin.test:443")) {
                    Ok(_) => panic!("expected write fault"),
                    Err(e) => e,
                };
                assert_proxy_io(err, expected_proto, kind);

                let mut s = MockStream::new(Vec::new());
                s.flush_err = Some(io::Error::new(kind, "flush fault"));
                let err = match poll_immediate(do_connect_handshake(s, proxy, "origin.test:443")) {
                    Ok(_) => panic!("expected flush fault"),
                    Err(e) => e,
                };
                assert_proxy_io(err, expected_proto, kind);
            }
            let mut s = MockStream::new(Vec::new());
            s.write_zero = true;
            let err = match poll_immediate(do_connect_handshake(s, proxy, "origin.test:443")) {
                Ok(_) => panic!("expected WriteZero"),
                Err(e) => e,
            };
            assert_proxy_io(err, expected_proto, io::ErrorKind::WriteZero);
        }

        // SOCKS4
        for kind in [io::ErrorKind::TimedOut, io::ErrorKind::ConnectionReset] {
            let mut s = MockStream::new(Vec::new());
            s.read_err = Some(io::Error::new(kind, "read fault"));
            let err = poll_immediate(socks4_handshake_async(
                &mut s,
                Ipv4Addr::LOCALHOST,
                80,
                None,
            ))
            .unwrap_err();
            assert_proxy_io(err, ProxyProtocol::Socks4, kind);

            let mut s = MockStream::new(Vec::new());
            s.write_err = Some(io::Error::new(kind, "write fault"));
            let err = poll_immediate(socks4_handshake_async(
                &mut s,
                Ipv4Addr::LOCALHOST,
                80,
                None,
            ))
            .unwrap_err();
            assert_proxy_io(err, ProxyProtocol::Socks4, kind);

            let mut s = MockStream::new(Vec::new());
            s.flush_err = Some(io::Error::new(kind, "flush fault"));
            let err = poll_immediate(socks4_handshake_async(
                &mut s,
                Ipv4Addr::LOCALHOST,
                80,
                None,
            ))
            .unwrap_err();
            assert_proxy_io(err, ProxyProtocol::Socks4, kind);
        }
        let mut s = MockStream::new(Vec::new());
        s.write_zero = true;
        let err = poll_immediate(socks4_handshake_async(
            &mut s,
            Ipv4Addr::LOCALHOST,
            80,
            None,
        ))
        .unwrap_err();
        assert_proxy_io(err, ProxyProtocol::Socks4, io::ErrorKind::WriteZero);

        // SOCKS4a
        for kind in [io::ErrorKind::TimedOut, io::ErrorKind::ConnectionReset] {
            let mut s = MockStream::new(Vec::new());
            s.read_err = Some(io::Error::new(kind, "read fault"));
            let err = poll_immediate(socks4a_handshake_async(&mut s, "example.test", 80, None))
                .unwrap_err();
            assert_proxy_io(err, ProxyProtocol::Socks4a, kind);

            let mut s = MockStream::new(Vec::new());
            s.write_err = Some(io::Error::new(kind, "write fault"));
            let err = poll_immediate(socks4a_handshake_async(&mut s, "example.test", 80, None))
                .unwrap_err();
            assert_proxy_io(err, ProxyProtocol::Socks4a, kind);

            let mut s = MockStream::new(Vec::new());
            s.flush_err = Some(io::Error::new(kind, "flush fault"));
            let err = poll_immediate(socks4a_handshake_async(&mut s, "example.test", 80, None))
                .unwrap_err();
            assert_proxy_io(err, ProxyProtocol::Socks4a, kind);
        }
        let mut s = MockStream::new(Vec::new());
        s.write_zero = true;
        let err =
            poll_immediate(socks4a_handshake_async(&mut s, "example.test", 80, None)).unwrap_err();
        assert_proxy_io(err, ProxyProtocol::Socks4a, io::ErrorKind::WriteZero);

        // SOCKS5 (Local) & SOCKS5h (Remote)
        for (dns, resolved, expected_proto) in [
            (
                Socks5Dns::Local,
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                ProxyProtocol::Socks5,
            ),
            (Socks5Dns::Remote, None, ProxyProtocol::Socks5h),
        ] {
            for kind in [io::ErrorKind::TimedOut, io::ErrorKind::ConnectionReset] {
                let mut s = MockStream::new(Vec::new());
                s.read_err = Some(io::Error::new(kind, "read fault"));
                let err = poll_immediate(socks5_handshake_async(
                    &mut s,
                    "example.test",
                    80,
                    None,
                    dns,
                    resolved,
                ))
                .unwrap_err();
                assert_proxy_io(err, expected_proto, kind);

                let mut s = MockStream::new(Vec::new());
                s.write_err = Some(io::Error::new(kind, "write fault"));
                let err = poll_immediate(socks5_handshake_async(
                    &mut s,
                    "example.test",
                    80,
                    None,
                    dns,
                    resolved,
                ))
                .unwrap_err();
                assert_proxy_io(err, expected_proto, kind);

                let mut s = MockStream::new(Vec::new());
                s.flush_err = Some(io::Error::new(kind, "flush fault"));
                let err = poll_immediate(socks5_handshake_async(
                    &mut s,
                    "example.test",
                    80,
                    None,
                    dns,
                    resolved,
                ))
                .unwrap_err();
                assert_proxy_io(err, expected_proto, kind);
            }
            let mut s = MockStream::new(Vec::new());
            s.write_zero = true;
            let err = poll_immediate(socks5_handshake_async(
                &mut s,
                "example.test",
                80,
                None,
                dns,
                resolved,
            ))
            .unwrap_err();
            assert_proxy_io(err, expected_proto, io::ErrorKind::WriteZero);
        }
    }

    #[test]
    fn async_connect_bulk_read_preserves_leftover_and_avoids_alloc_when_none() {
        let proxy = ProxyConfig::http("http://proxy.example:8080").unwrap();

        // Common non-pipelined case: leftover is empty.
        let stream = MockStream::new(b"HTTP/1.1 200 OK\r\n\r\n".to_vec());
        let (returned, leftover) =
            poll_immediate(do_connect_handshake(stream, &proxy, "origin.test:443")).unwrap();
        assert_eq!(returned.flushes, 1);
        assert!(leftover.is_empty());

        // Coalesced 1xx + 2xx + pipelined binary tunnel bytes in one bulk read.
        let resp =
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n\x16\x03\x03TUNNEL".to_vec();
        let stream = MockStream::new(resp);
        let (returned, leftover) =
            poll_immediate(do_connect_handshake(stream, &proxy, "origin.test:443")).unwrap();
        assert_eq!(returned.flushes, 1);
        assert_eq!(&leftover[..], b"\x16\x03\x03TUNNEL");
        assert!(returned.remaining().is_empty());
    }

    #[cfg(feature = "rustls")]
    #[test]
    fn handshake_driver_preserves_embedded_rustls_errors() {
        fn bad_cert_io_error() -> io::Error {
            io::Error::other(rustls::Error::AlertReceived(
                rustls::AlertDescription::BadCertificate,
            ))
        }

        fn assert_bad_cert_tls_error(err: AioductError) {
            assert!(
                !err.is_proxy(),
                "embedded rustls error must not surface as ProxyError: {err:?}"
            );
            assert!(
                matches!(
                    err.tls(),
                    Some(crate::tls::TlsError::PeerAlert {
                        alert_id: Some(42),
                        ..
                    })
                ),
                "expected TlsError::PeerAlert(42), got: {err:?}"
            );
        }

        // HTTP CONNECT over HTTPS proxy: read_err, write_err, flush_err.
        let proxy = ProxyConfig::https("https://proxy.example:8443").unwrap();
        for fault in ["read", "write", "flush"] {
            let mut stream = MockStream::new(Vec::new());
            match fault {
                "read" => stream.read_err = Some(bad_cert_io_error()),
                "write" => stream.write_err = Some(bad_cert_io_error()),
                _ => stream.flush_err = Some(bad_cert_io_error()),
            }
            let err = match poll_immediate(do_connect_handshake(stream, &proxy, "origin.test:443"))
            {
                Ok(_) => panic!("expected embedded rustls error on CONNECT {fault}"),
                Err(err) => err,
            };
            assert_bad_cert_tls_error(err);
        }

        // SOCKS4 / SOCKS4a inside an HTTPS tunnel (2-hop https -> socks4/4a): read, write, flush.
        for fault in ["read", "write", "flush"] {
            let mut stream = MockStream::new(Vec::new());
            match fault {
                "read" => stream.read_err = Some(bad_cert_io_error()),
                "write" => stream.write_err = Some(bad_cert_io_error()),
                _ => stream.flush_err = Some(bad_cert_io_error()),
            }
            let err = poll_immediate(socks4_handshake_async(
                &mut stream,
                Ipv4Addr::LOCALHOST,
                443,
                None,
            ))
            .unwrap_err();
            assert_bad_cert_tls_error(err);
        }
        let mut s4a = MockStream::new(Vec::new());
        s4a.read_err = Some(bad_cert_io_error());
        assert_bad_cert_tls_error(
            poll_immediate(socks4a_handshake_async(&mut s4a, "origin.test", 443, None))
                .unwrap_err(),
        );

        // SOCKS5 inside an HTTPS tunnel (2-hop https -> socks5): read, write, flush.
        for fault in ["read", "write", "flush"] {
            let mut stream = MockStream::new(Vec::new());
            match fault {
                "read" => stream.read_err = Some(bad_cert_io_error()),
                "write" => stream.write_err = Some(bad_cert_io_error()),
                _ => stream.flush_err = Some(bad_cert_io_error()),
            }
            let err = poll_immediate(socks5_handshake_async(
                &mut stream,
                "origin.test",
                443,
                None,
                Socks5Dns::Remote,
                None,
            ))
            .unwrap_err();
            assert_bad_cert_tls_error(err);
        }
    }

    #[cfg(feature = "__fuzz")]
    #[test]
    fn async_fuzz_harness_edge_cases_across_all_proxy_protocols() {
        use super::fuzz_harness::{
            FuzzConnectAsyncSpec, FuzzSocks4AsyncSpec, FuzzSocks5AsyncSpec,
            run_connect_async_handshake, run_socks4_async_handshake, run_socks5_async_handshake,
        };
        use crate::proxy::connect_proto::MAX_CONNECT_INFORMATIONAL_RESPONSES;
        use crate::proxy::socks5_proto::fuzz_harness::FuzzSocks5Dns;

        // CONNECT: 16x 1xx + 200 + tunnel tail across both 1-byte and bulk reads.
        let mut resp = Vec::new();
        for _ in 0..MAX_CONNECT_INFORMATIONAL_RESPONSES {
            resp.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        resp.extend_from_slice(
            b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        let tail = b"TLS-CLIENT-HELLO".to_vec();
        resp.extend_from_slice(&tail);
        for read_chunk_cap in [0usize, 1, 7] {
            run_connect_async_handshake(FuzzConnectAsyncSpec {
                target: "origin.example:443".to_owned(),
                auth: Some(("user".to_owned(), "pass".to_owned())),
                extra_headers: vec![("x-trace".to_owned(), b"abc".to_vec())],
                server_bytes: resp.clone(),
                expected_tunnel_tail: tail.clone(),
                read_chunk_cap,
                write_chunk_cap: 3,
                pending_read_mask: 0b10101,
                pending_write_mask: 0b01011,
                pending_flush: true,
                write_zero_at: None,
                write_err_at: None,
                flush_err: None,
                read_err_at: None,
            });
        }

        // CONNECT: 17x 1xx (TooManyInformationalResponses).
        let mut too_many = Vec::new();
        for _ in 0..=MAX_CONNECT_INFORMATIONAL_RESPONSES {
            too_many.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\n\r\n");
        }
        too_many.extend_from_slice(b"HTTP/1.1 200 OK\r\n\r\n");
        run_connect_async_handshake(FuzzConnectAsyncSpec {
            target: "origin.example:443".to_owned(),
            auth: None,
            extra_headers: Vec::new(),
            server_bytes: too_many,
            expected_tunnel_tail: Vec::new(),
            read_chunk_cap: 0,
            write_chunk_cap: 0,
            pending_read_mask: 0,
            pending_write_mask: 0,
            pending_flush: false,
            write_zero_at: None,
            write_err_at: None,
            flush_err: None,
            read_err_at: None,
        });

        // CONNECT: 101 Switching Protocols, 407 Proxy-Authenticate, and non-textual header.
        run_connect_async_handshake(FuzzConnectAsyncSpec {
            target: "origin.example:443".to_owned(),
            auth: None,
            extra_headers: Vec::new(),
            server_bytes: b"HTTP/1.1 101 Switching Protocols\r\n\r\n".to_vec(),
            expected_tunnel_tail: Vec::new(),
            read_chunk_cap: 0,
            write_chunk_cap: 0,
            pending_read_mask: 0,
            pending_write_mask: 0,
            pending_flush: false,
            write_zero_at: None,
            write_err_at: None,
            flush_err: None,
            read_err_at: None,
        });
        run_connect_async_handshake(FuzzConnectAsyncSpec {
            target: "origin.example:443".to_owned(),
            auth: None,
            extra_headers: Vec::new(),
            server_bytes:
                b"HTTP/1.1 407 Proxy Auth\r\nProxy-Authenticate: Basic realm=\"p\"\r\n\r\n".to_vec(),
            expected_tunnel_tail: Vec::new(),
            read_chunk_cap: 0,
            write_chunk_cap: 0,
            pending_read_mask: 0,
            pending_write_mask: 0,
            pending_flush: false,
            write_zero_at: None,
            write_err_at: None,
            flush_err: None,
            read_err_at: None,
        });
        run_connect_async_handshake(FuzzConnectAsyncSpec {
            target: "origin.example:443".to_owned(),
            auth: None,
            extra_headers: vec![("x-bin".to_owned(), vec![0xff, 0xfe])],
            server_bytes: b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
            expected_tunnel_tail: Vec::new(),
            read_chunk_cap: 0,
            write_chunk_cap: 0,
            pending_read_mask: 0,
            pending_write_mask: 0,
            pending_flush: false,
            write_zero_at: None,
            write_err_at: None,
            flush_err: None,
            read_err_at: None,
        });

        // SOCKS4 and SOCKS4a: success, write_zero_at, and read_err_at.
        for is_socks4a in [false, true] {
            run_socks4_async_handshake(FuzzSocks4AsyncSpec {
                is_socks4a,
                addr: Ipv4Addr::new(192, 0, 2, 1),
                host: "example.test".to_owned(),
                port: 443,
                auth: Some(("user".to_owned(), "pw".to_owned())),
                server_reply: vec![0x00, 0x5A, 0x04, 0xD2, 10, 0, 0, 1],
                append_tunnel_sentinel: true,
                read_chunk_cap: 1,
                write_chunk_cap: 1,
                pending_read_mask: 0b10101,
                pending_write_mask: 0b01011,
                pending_flush: true,
                write_zero_at: None,
                write_err_at: None,
                flush_err: None,
                read_err_at: None,
            });
            run_socks4_async_handshake(FuzzSocks4AsyncSpec {
                is_socks4a,
                addr: Ipv4Addr::LOCALHOST,
                host: "example.test".to_owned(),
                port: 80,
                auth: None,
                server_reply: vec![0x00, 0x5A, 0, 0, 0, 0, 0, 0],
                append_tunnel_sentinel: false,
                read_chunk_cap: 2,
                write_chunk_cap: 2,
                pending_read_mask: 0,
                pending_write_mask: 0,
                pending_flush: false,
                write_zero_at: Some(3),
                write_err_at: None,
                flush_err: None,
                read_err_at: None,
            });
            run_socks4_async_handshake(FuzzSocks4AsyncSpec {
                is_socks4a,
                addr: Ipv4Addr::LOCALHOST,
                host: "example.test".to_owned(),
                port: 80,
                auth: None,
                server_reply: vec![0x00, 0x5A, 0, 0, 0, 0, 0, 0],
                append_tunnel_sentinel: false,
                read_chunk_cap: 1,
                write_chunk_cap: 0,
                pending_read_mask: 0,
                pending_write_mask: 0,
                pending_flush: false,
                write_zero_at: None,
                write_err_at: None,
                flush_err: None,
                read_err_at: Some((2, io::ErrorKind::ConnectionReset)),
            });
        }

        // SOCKS5: auth + domain reply, deferred oversized auth rejection, and write_zero_at.
        run_socks5_async_handshake(FuzzSocks5AsyncSpec {
            host: "example.test".to_owned(),
            port: 443,
            dns: FuzzSocks5Dns::Remote,
            resolved_addr: None,
            auth: Some(("user".to_owned(), "secret".to_owned())),
            server_replies: vec![
                0x05, 0x02, 0x01, 0x00, 0x05, 0x00, 0x00, 0x03, 0x04, b'a', b'b', b'c', b'd', 0x01,
                0xBB,
            ],
            append_tunnel_sentinel: true,
            read_chunk_cap: 1,
            write_chunk_cap: 1,
            pending_read_mask: 0b1010_1010,
            pending_write_mask: 0b0101_0101,
            pending_flush: true,
            write_zero_at: None,
            write_err_at: None,
            flush_err: None,
            read_err_at: None,
        });
        run_socks5_async_handshake(FuzzSocks5AsyncSpec {
            host: "example.test".to_owned(),
            port: 80,
            dns: FuzzSocks5Dns::Local,
            resolved_addr: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            auth: Some(("u".repeat(256), "p".to_owned())),
            server_replies: vec![0x05, 0x02],
            append_tunnel_sentinel: false,
            read_chunk_cap: 0,
            write_chunk_cap: 0,
            pending_read_mask: 0,
            pending_write_mask: 0,
            pending_flush: false,
            write_zero_at: None,
            write_err_at: None,
            flush_err: None,
            read_err_at: None,
        });
        run_socks5_async_handshake(FuzzSocks5AsyncSpec {
            host: "example.test".to_owned(),
            port: 80,
            dns: FuzzSocks5Dns::Remote,
            resolved_addr: None,
            auth: None,
            server_replies: vec![0x05, 0x00, 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80],
            append_tunnel_sentinel: false,
            read_chunk_cap: 1,
            write_chunk_cap: 1,
            pending_read_mask: 0,
            pending_write_mask: 0,
            pending_flush: false,
            write_zero_at: Some(2),
            write_err_at: None,
            flush_err: None,
            read_err_at: None,
        });
    }
}
