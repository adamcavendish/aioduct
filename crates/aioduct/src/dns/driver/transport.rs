//! Thin runtime-specific UDP, TCP, and timer adapters implementing
//! [`DnsTransport`] without requiring `+ Send`.

#![forbid(unsafe_code)]

#[cfg(all(feature = "doh", any(feature = "compio", test)))]
use std::cell::RefCell;
use std::future::{Future, poll_fn};
use std::io;
use std::marker::PhantomData;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
#[cfg(all(feature = "doh", any(feature = "compio", test)))]
use std::rc::Rc;
#[cfg(any(feature = "doh", all(feature = "dns", feature = "__fuzz")))]
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use super::pool::DnsConnPool;
#[cfg(any(feature = "dot", feature = "doh"))]
use super::tls::DnsTlsConfig;
use crate::dns::DnsError;
#[cfg(feature = "doh")]
use crate::dns::config::ValidatedDohEndpoint;
#[cfg(feature = "dot")]
use crate::dns::config::ValidatedTlsServerName;
#[cfg(feature = "doh")]
use crate::dns::doh_response::DohExchangeReply;
use crate::dns::wire::{TCP_LENGTH_PREFIX_LEN, TcpFrameDecode, decode_tcp_frame, encode_tcp_frame};

/// Maximum UDP datagram receive buffer capacity in octets (covers EDNS0 replies
/// up to 4096 bytes while keeping per-exchange allocations bounded).
pub(super) const UDP_RECV_BUF_LEN: usize = 4096;

/// Inline single-exchange HTTP/2 task queue driven directly inside a DoH
/// exchange future with zero detached background tasks.
#[cfg(any(feature = "doh", all(feature = "dns", feature = "__fuzz")))]
pub(super) trait InlineH2Executor<S>:
    hyper::rt::bounds::Http2ClientConnExec<http_body_util::Full<bytes::Bytes>, S>
    + Clone
    + Unpin
    + 'static
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    /// Construct an empty inline task queue for one DoH exchange.
    fn new() -> Self;

    /// Poll all queued tasks once, returning `true` if any newly spawned task
    /// ran or any task completed.
    fn poll_tasks(&self, cx: &mut Context<'_>) -> bool;

    /// Returns `true` when no inline tasks remain pending.
    fn is_empty(&self) -> bool;

    /// Close the queue and drop all queued tasks outside any internal lock or
    /// borrow so self-referential `hyper` HTTP/2 tasks (which retain a clone of
    /// this executor alongside the TLS/TCP stream) are broken and released
    /// immediately on exchange completion, timeout, or cancellation.
    fn clear(&self);
}

#[cfg(any(feature = "doh", all(feature = "dns", feature = "__fuzz")))]
const MAX_INLINE_H2_SPAWN_PASSES: usize = 8;

#[cfg(any(feature = "doh", all(feature = "dns", feature = "__fuzz")))]
struct InlineTaskQueue<T> {
    pending: Vec<T>,
    incoming: Vec<T>,
    closed: bool,
}

#[cfg(any(feature = "doh", all(feature = "dns", feature = "__fuzz")))]
impl<T> InlineTaskQueue<T> {
    fn new() -> Self {
        Self {
            pending: Vec::new(),
            incoming: Vec::new(),
            closed: false,
        }
    }

    fn take_batches(&mut self) -> (Vec<T>, Vec<T>) {
        (
            std::mem::take(&mut self.pending),
            std::mem::take(&mut self.incoming),
        )
    }

    fn is_empty(&self) -> bool {
        self.pending.is_empty() && self.incoming.is_empty()
    }
}

#[cfg(any(feature = "doh", all(feature = "dns", feature = "__fuzz")))]
fn poll_inline_queue<F>(
    take_batches: impl Fn() -> (Vec<F>, Vec<F>),
    has_incoming: impl Fn() -> bool,
    requeue: impl Fn(Vec<F>) -> bool,
    cx: &mut Context<'_>,
) -> bool
where
    F: Future<Output = ()> + Unpin,
{
    let mut made_progress = false;
    let mut still_pending = Vec::new();
    for _ in 0..MAX_INLINE_H2_SPAWN_PASSES {
        let (pending_batch, incoming_batch) = take_batches();
        if pending_batch.is_empty() && incoming_batch.is_empty() {
            break;
        }
        if !incoming_batch.is_empty() {
            made_progress = true;
        }
        for mut task in pending_batch.into_iter().chain(incoming_batch) {
            if Pin::new(&mut task).poll(cx).is_ready() {
                made_progress = true;
            } else {
                still_pending.push(task);
            }
        }
        if !has_incoming() {
            break;
        }
    }
    if !still_pending.is_empty() && requeue(still_pending) {
        made_progress = true;
    }
    made_progress
}

#[cfg(any(feature = "doh", all(feature = "dns", feature = "__fuzz")))]
fn clear_inline_queue<T>(close_and_take: impl Fn() -> (Vec<T>, Vec<T>)) {
    loop {
        let (pending, incoming) = close_and_take();
        if pending.is_empty() && incoming.is_empty() {
            break;
        }
        // Drop taken tasks OUTSIDE the queue lock/borrow so any task `Drop`
        // that re-entrantly calls `execute()` cannot deadlock or trigger a
        // `RefCell` borrow error.
        drop(pending);
        drop(incoming);
    }
}

#[cfg(any(feature = "doh", all(feature = "dns", feature = "__fuzz")))]
type SendInlineTask = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// `Send + Sync` inline HTTP/2 executor for `TokioTransport`, `SmolTransport`,
/// and `AsyncIoTransport`.
#[cfg(any(feature = "doh", all(feature = "dns", feature = "__fuzz")))]
#[derive(Clone)]
pub(super) struct SendInlineExecutor {
    queue: Arc<parking_lot::Mutex<InlineTaskQueue<SendInlineTask>>>,
}

#[cfg(any(feature = "doh", all(feature = "dns", feature = "__fuzz")))]
impl<F> hyper::rt::Executor<F> for SendInlineExecutor
where
    F: Future<Output = ()> + Send + 'static,
{
    fn execute(&self, fut: F) {
        let rejected = {
            let mut guard = self.queue.lock();
            if guard.closed {
                Some(fut)
            } else {
                guard.incoming.push(Box::pin(fut));
                None
            }
        };
        drop(rejected);
    }
}

#[cfg(any(feature = "doh", all(feature = "dns", feature = "__fuzz")))]
impl<S> InlineH2Executor<S> for SendInlineExecutor
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    fn new() -> Self {
        Self {
            queue: Arc::new(parking_lot::Mutex::new(InlineTaskQueue::new())),
        }
    }

    fn poll_tasks(&self, cx: &mut Context<'_>) -> bool {
        poll_inline_queue(
            || self.queue.lock().take_batches(),
            || !self.queue.lock().incoming.is_empty(),
            |mut still_pending| {
                let mut guard = self.queue.lock();
                if guard.closed {
                    drop(guard);
                    drop(still_pending);
                    return false;
                }
                still_pending.append(&mut guard.pending);
                guard.pending = still_pending;
                !guard.incoming.is_empty()
            },
            cx,
        )
    }

    fn is_empty(&self) -> bool {
        self.queue.lock().is_empty()
    }

    fn clear(&self) {
        clear_inline_queue(|| {
            let mut guard = self.queue.lock();
            guard.closed = true;
            guard.take_batches()
        });
    }
}

#[cfg(all(feature = "doh", any(feature = "compio", test)))]
type LocalInlineTask = Pin<Box<dyn Future<Output = ()> + 'static>>;

/// `!Send` inline HTTP/2 executor for `CompioTransport`.
#[cfg(all(feature = "doh", any(feature = "compio", test)))]
#[derive(Clone)]
pub(super) struct LocalInlineExecutor {
    queue: Rc<RefCell<InlineTaskQueue<LocalInlineTask>>>,
}

#[cfg(all(feature = "doh", any(feature = "compio", test)))]
impl<F> hyper::rt::Executor<F> for LocalInlineExecutor
where
    F: Future<Output = ()> + 'static,
{
    fn execute(&self, fut: F) {
        let rejected = {
            let mut guard = self.queue.borrow_mut();
            if guard.closed {
                Some(fut)
            } else {
                guard.incoming.push(Box::pin(fut));
                None
            }
        };
        drop(rejected);
    }
}

#[cfg(all(feature = "doh", any(feature = "compio", test)))]
impl<S> InlineH2Executor<S> for LocalInlineExecutor
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    fn new() -> Self {
        Self {
            queue: Rc::new(RefCell::new(InlineTaskQueue::new())),
        }
    }

    fn poll_tasks(&self, cx: &mut Context<'_>) -> bool {
        poll_inline_queue(
            || self.queue.borrow_mut().take_batches(),
            || !self.queue.borrow().incoming.is_empty(),
            |mut still_pending| {
                let mut guard = self.queue.borrow_mut();
                if guard.closed {
                    drop(guard);
                    drop(still_pending);
                    return false;
                }
                still_pending.append(&mut guard.pending);
                guard.pending = still_pending;
                !guard.incoming.is_empty()
            },
            cx,
        )
    }

    fn is_empty(&self) -> bool {
        self.queue.borrow().is_empty()
    }

    fn clear(&self) {
        clear_inline_queue(|| {
            let mut guard = self.queue.borrow_mut();
            guard.closed = true;
            guard.take_batches()
        });
    }
}

/// Safe `hyper::rt::Read` + `hyper::rt::Write` TCP stream wrapper over
/// `async_io::Async<std::net::TcpStream>` for custom `RuntimeCompletion`
/// runtimes.
pub(super) struct AsyncIoTcpStream(async_io::Async<std::net::TcpStream>);

impl hyper::rt::Read for AsyncIoTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        crate::runtime::read_buf::poll_initialized(buf, |dst| {
            if dst.is_empty() {
                return Poll::Ready(Ok(0));
            }
            loop {
                match io::Read::read(&mut self.0.get_ref(), dst) {
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                    res => return Poll::Ready(res),
                }
                match self.0.poll_readable(cx) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }
        })
    }
}

impl AsyncIoTcpStream {
    fn poll_write_op(
        &self,
        cx: &mut Context<'_>,
        mut write_once: impl FnMut(&mut &std::net::TcpStream) -> io::Result<usize>,
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut stream = self.0.get_ref();
            match write_once(&mut stream) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                res => return Poll::Ready(res),
            }
            match self.0.poll_writable(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl hyper::rt::Write for AsyncIoTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_op(cx, |stream| io::Write::write(stream, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(io::Write::flush(&mut self.0.get_ref()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.0.get_ref().shutdown(std::net::Shutdown::Write) {
            Ok(()) => Poll::Ready(Ok(())),
            Err(err) if err.kind() == io::ErrorKind::NotConnected => Poll::Ready(Ok(())),
            Err(err) => Poll::Ready(Err(err)),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_op(cx, |stream| io::Write::write_vectored(stream, bufs))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }
}

/// Internal transport adapter driving UDP/TCP/TLS DNS exchanges and timers for
/// one async runtime.
///
/// Intentionally carries no `+ Send` bound so both `Send` poll-based runtimes
/// (`tokio`, `smol`, `async-io`) and `!Send` completion-based runtimes
/// (`compio`) share one unified generic driver loop.
pub(super) trait DnsTransport: 'static {
    /// Runtime-native connected UDP socket handle.
    type UdpSocket: 'static;
    /// Runtime-native sleep future.
    type Sleep: Future<Output = ()>;
    /// Runtime-native TCP stream adapter for stream DNS transports (TCP, DoT,
    /// DoH).
    type TcpStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static;
    /// Inline single-exchange HTTP/2 executor (zero detached background tasks).
    #[cfg(feature = "doh")]
    type H2Exec: InlineH2Executor<crate::tls::TlsStream<Self::TcpStream>>;

    /// Return the current monotonic instant on this transport's clock.
    ///
    /// Must share the exact same monotonic clock as [`Self::sleep_until`].
    fn now() -> Instant;

    /// Sleep until an absolute monotonic `deadline` on this transport's clock.
    fn sleep_until(deadline: Instant) -> Self::Sleep;

    /// Bind a fresh ephemeral local UDP socket and `connect()` it to `server`
    /// so the OS selects a concrete local egress IP and enforces full 4-tuple
    /// matching (`(local_ip, local_port, server_ip, server_port)`) for incoming
    /// responses (RFC 5452 §9.1).
    fn udp_connect(server: SocketAddr) -> impl Future<Output = io::Result<Self::UdpSocket>>;

    /// Send an owned DNS wire packet on a connected UDP socket, returning the
    /// buffer alongside the write result.
    fn udp_send(
        sock: &Self::UdpSocket,
        packet: Vec<u8>,
    ) -> impl Future<Output = (io::Result<usize>, Vec<u8>)>;

    /// Receive a single UDP datagram from a connected UDP socket into an owned
    /// buffer, returning the buffer (truncated to `n` on success) alongside `n`.
    fn udp_recv(
        sock: &Self::UdpSocket,
        buf: Vec<u8>,
    ) -> impl Future<Output = (io::Result<usize>, Vec<u8>)>;

    /// Connect over TCP to `server`, transmit a pre-framed 2-byte length-prefixed
    /// DNS query, and read one complete 2-byte length-prefixed DNS response
    /// payload (RFC 1035 §4.2.2, RFC 7766).
    fn tcp_exchange(
        server: SocketAddr,
        query: FramedDnsQuery,
    ) -> impl Future<Output = Result<Vec<u8>, DnsError>>;

    /// Establish a TCP connection to `server` with `TCP_NODELAY` enabled for
    /// TCP, DoT, or DoH exchanges.
    fn tcp_connect(server: SocketAddr) -> impl Future<Output = io::Result<Self::TcpStream>>;

    /// Execute one DNS-over-TCP exchange using `pool` when supported by this
    /// transport, falling back to an unpooled single-shot TCP exchange by
    /// default.
    fn pooled_tcp_exchange(
        _pool: &DnsConnPool,
        server: SocketAddr,
        query: FramedDnsQuery,
    ) -> impl Future<Output = Result<Vec<u8>, DnsError>>
    where
        Self: Sized,
    {
        Self::tcp_exchange(server, query)
    }

    /// Execute one DNS-over-TLS exchange using `pool` when supported by this
    /// transport, falling back to an unpooled single-shot DoT exchange by
    /// default.
    #[cfg(feature = "dot")]
    fn pooled_dot_exchange(
        _pool: &DnsConnPool,
        server: SocketAddr,
        tls_server_name: &ValidatedTlsServerName,
        packet: &[u8],
        tls_config: &DnsTlsConfig,
    ) -> impl Future<Output = Result<Vec<u8>, DnsError>>
    where
        Self: Sized,
    {
        super::dot::exchange_dot::<Self>(server, tls_server_name, packet, tls_config)
    }

    /// Execute one DNS-over-HTTPS exchange using `pool` when supported by this
    /// transport, falling back to an unpooled single-shot DoH exchange by
    /// default.
    #[cfg(feature = "doh")]
    fn pooled_doh_exchange(
        _pool: &DnsConnPool,
        server: SocketAddr,
        endpoint: &ValidatedDohEndpoint,
        packet: &[u8],
        tls_config: &DnsTlsConfig,
    ) -> impl Future<Output = Result<DohExchangeReply, DnsError>>
    where
        Self: Sized,
    {
        super::doh::exchange_doh::<Self>(server, endpoint, packet, tls_config)
    }
}

/// Bind address requesting an ephemeral local port on the appropriate IP family
/// before calling `connect(server)`.
///
/// Connecting the freshly bound UDP socket to `server` performs route lookup so
/// the OS fixes a concrete egress source IP (`!local_addr.ip().is_unspecified()`)
/// and enforces full 4-tuple matching (`(local_ip, local_port, server_ip,
/// server_port)`) in the kernel on Linux, macOS/BSD, and Windows; paired with
/// `ExchangeMachine` wire validation (Query ID, QNAME with 0x20 case, QTYPE,
/// QCLASS), all six RFC 5452 §9.1 query attributes are strictly enforced.
fn udp_ephemeral_bind_addr(server: SocketAddr) -> SocketAddr {
    //= references/rfc/rfc5452.txt#section-9.1
    //# A resolver implementation MUST match responses to all of the
    //# following attributes of the query:
    //#
    //# o  Source address against query destination address
    //#
    //# o  Destination address against query source address
    //#
    //# o  Destination port against query source port
    //#
    //# o  Query ID
    //#
    //# o  Query name
    //#
    //# o  Query class and type
    //#
    //# before applying DNS trustworthiness rules (see Section 5.4.1 of
    //# [RFC2181]).
    //#
    //# A mismatch and the response MUST be considered invalid.
    if server.is_ipv6() {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    }
}

pub(super) fn map_connect_error(err: io::Error) -> DnsError {
    DnsError::connect_io(&err)
}

pub(super) fn map_io_error(err: io::Error) -> DnsError {
    #[cfg(any(feature = "dot", feature = "doh"))]
    if let Some(kind) = super::tls::classify_rustls_in_io(&err) {
        return DnsError::Tls {
            kind,
            message: err.to_string(),
        };
    }
    DnsError::from_io(&err)
}

pub(super) fn map_read_error(err: io::Error) -> DnsError {
    #[cfg(any(feature = "dot", feature = "doh"))]
    if let Some(kind) = super::tls::classify_rustls_in_io(&err) {
        return DnsError::Tls {
            kind,
            message: err.to_string(),
        };
    }
    if err.kind() == io::ErrorKind::UnexpectedEof {
        DnsError::UnexpectedEof
    } else {
        DnsError::from_io(&err)
    }
}

fn zero_length_frame_error() -> DnsError {
    DnsError::Framing(crate::dns::DnsFramingKind::ZeroLengthFrame)
}

/// Pre-encoded 2-byte length-prefixed DNS-over-TCP/DoT query frame backed by
/// [`encode_tcp_frame`] (RFC 1035 §4.2.2, RFC 7766 §8, RFC 7858 §3.3).
#[derive(Clone)]
pub(super) struct FramedDnsQuery(Vec<u8>);

impl FramedDnsQuery {
    /// Validate and encode a raw DNS wire query with its 2-byte big-endian
    /// length prefix before opening any socket.
    pub(super) fn encode(packet: &[u8]) -> Result<Self, DnsError> {
        encode_tcp_frame(packet).map(Self)
    }

    pub(super) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    #[cfg(any(
        feature = "tokio",
        feature = "smol",
        feature = "compio",
        test,
        feature = "__fuzz"
    ))]
    pub(super) fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// Execute one 2-byte length-prefixed DNS exchange over any poll-based
/// `hyper::rt::Read + hyper::rt::Write` stream (`TokioIo`, `SmolIo`,
/// `AsyncIoTcpStream`, or `TlsStream` for DoT).
///
/// Writes the 2-byte length prefix and DNS query payload in a single contiguous
/// write + `flush()`, then reads exact bytes guided by [`decode_tcp_frame`] so
/// split headers, short reads, zero-length frames, and trailing pipelined bytes
/// are handled uniformly across all poll-based transports.
pub(super) async fn framed_dns_exchange<S>(
    stream: &mut S,
    query: &FramedDnsQuery,
) -> Result<Vec<u8>, DnsError>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin,
{
    write_all_hyper(stream, query.as_bytes())
        .await
        .map_err(map_io_error)?;
    flush_hyper(stream).await.map_err(map_io_error)?;

    let mut wire = Vec::new();
    let mut filled = 0usize;
    loop {
        match decode_tcp_frame(&wire[..filled]) {
            TcpFrameDecode::Ready { consumed, .. } => {
                wire.truncate(consumed);
                wire.drain(..TCP_LENGTH_PREFIX_LEN);
                return Ok(wire);
            }
            TcpFrameDecode::InvalidLength => return Err(zero_length_frame_error()),
            TcpFrameDecode::Incomplete { needed } => {
                let target = filled + needed;
                if wire.len() < target {
                    wire.resize(target, 0);
                }
                let n = read_some_hyper(stream, &mut wire[filled..target])
                    .await
                    .map_err(map_read_error)?;
                if n == 0 {
                    return Err(DnsError::UnexpectedEof);
                }
                filled += n;
            }
        }
    }
}

async fn write_all_hyper<S>(stream: &mut S, buf: &[u8]) -> io::Result<()>
where
    S: hyper::rt::Write + Unpin,
{
    let mut written = 0usize;
    while let Some(remaining) = buf.get(written..) {
        if remaining.is_empty() {
            break;
        }
        match poll_fn(|cx| Pin::new(&mut *stream).poll_write(cx, remaining)).await {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write complete DNS stream frame",
                ));
            }
            Ok(n) => written += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

async fn flush_hyper<S>(stream: &mut S) -> io::Result<()>
where
    S: hyper::rt::Write + Unpin,
{
    loop {
        match poll_fn(|cx| Pin::new(&mut *stream).poll_flush(cx)).await {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

async fn read_some_hyper<S>(stream: &mut S, buf: &mut [u8]) -> io::Result<usize>
where
    S: hyper::rt::Read + Unpin,
{
    loop {
        let res = poll_fn(|cx| {
            let mut rbuf = hyper::rt::ReadBuf::new(buf);
            match Pin::new(&mut *stream).poll_read(cx, rbuf.unfilled()) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(rbuf.filled().len())),
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await;
        match res {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

// ── Tokio adapter ────────────────────────────────────────────────────────────

#[cfg(feature = "tokio")]
pub(super) struct TokioTransport;

#[cfg(feature = "tokio")]
impl DnsTransport for TokioTransport {
    type UdpSocket = tokio::net::UdpSocket;
    type Sleep = crate::runtime::tokio_rt::TokioSleep;
    type TcpStream = crate::runtime::tokio_rt::TokioIo<tokio::net::TcpStream>;
    #[cfg(feature = "doh")]
    type H2Exec = SendInlineExecutor;

    fn now() -> Instant {
        <crate::runtime::TokioRuntime as crate::runtime::RuntimeCompletion>::now()
    }

    fn sleep_until(deadline: Instant) -> Self::Sleep {
        <crate::runtime::TokioRuntime as crate::runtime::RuntimeCompletion>::sleep_until(deadline)
    }

    async fn udp_connect(server: SocketAddr) -> io::Result<Self::UdpSocket> {
        let sock = tokio::net::UdpSocket::bind(udp_ephemeral_bind_addr(server)).await?;
        sock.connect(server).await?;
        Ok(sock)
    }

    async fn udp_send(sock: &Self::UdpSocket, packet: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
        let res = sock.send(&packet).await;
        (res, packet)
    }

    async fn udp_recv(sock: &Self::UdpSocket, mut buf: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
        buf.resize(UDP_RECV_BUF_LEN, 0);
        let res = sock.recv(&mut buf).await;
        if let Ok(n) = res {
            buf.truncate(n);
        }
        (res, buf)
    }

    async fn tcp_exchange(server: SocketAddr, query: FramedDnsQuery) -> Result<Vec<u8>, DnsError> {
        let stream = tokio::net::TcpStream::connect(server)
            .await
            .map_err(map_connect_error)?;
        let _ = stream.set_nodelay(true);
        let mut io = crate::runtime::tokio_rt::TokioIo::new(stream);
        framed_dns_exchange(&mut io, &query).await
    }

    async fn tcp_connect(server: SocketAddr) -> io::Result<Self::TcpStream> {
        let stream = tokio::net::TcpStream::connect(server).await?;
        let _ = stream.set_nodelay(true);
        Ok(crate::runtime::tokio_rt::TokioIo::new(stream))
    }

    fn pooled_tcp_exchange(
        pool: &DnsConnPool,
        server: SocketAddr,
        query: FramedDnsQuery,
    ) -> impl Future<Output = Result<Vec<u8>, DnsError>> {
        super::pool::tokio_tcp_exchange(pool, server, query)
    }

    #[cfg(feature = "dot")]
    fn pooled_dot_exchange(
        pool: &DnsConnPool,
        server: SocketAddr,
        tls_server_name: &ValidatedTlsServerName,
        packet: &[u8],
        tls_config: &DnsTlsConfig,
    ) -> impl Future<Output = Result<Vec<u8>, DnsError>> {
        super::pool::tokio_dot_exchange(pool, server, tls_server_name, packet, tls_config)
    }

    #[cfg(feature = "doh")]
    fn pooled_doh_exchange(
        pool: &DnsConnPool,
        server: SocketAddr,
        endpoint: &ValidatedDohEndpoint,
        packet: &[u8],
        tls_config: &DnsTlsConfig,
    ) -> impl Future<Output = Result<DohExchangeReply, DnsError>> {
        super::pool::tokio_doh_exchange(pool, server, endpoint, packet, tls_config)
    }
}

// ── Smol adapter ─────────────────────────────────────────────────────────────

#[cfg(feature = "smol")]
pub(super) struct SmolTransport;

#[cfg(feature = "smol")]
impl DnsTransport for SmolTransport {
    type UdpSocket = smol::net::UdpSocket;
    type Sleep = crate::runtime::smol_rt::SmolSleep;
    type TcpStream = crate::runtime::smol_rt::SmolIo<smol::net::TcpStream>;
    #[cfg(feature = "doh")]
    type H2Exec = SendInlineExecutor;

    fn now() -> Instant {
        <crate::runtime::SmolRuntime as crate::runtime::RuntimeCompletion>::now()
    }

    fn sleep_until(deadline: Instant) -> Self::Sleep {
        <crate::runtime::SmolRuntime as crate::runtime::RuntimeCompletion>::sleep_until(deadline)
    }

    async fn udp_connect(server: SocketAddr) -> io::Result<Self::UdpSocket> {
        let sock = smol::net::UdpSocket::bind(udp_ephemeral_bind_addr(server)).await?;
        sock.connect(server).await?;
        Ok(sock)
    }

    async fn udp_send(sock: &Self::UdpSocket, packet: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
        let res = sock.send(&packet).await;
        (res, packet)
    }

    async fn udp_recv(sock: &Self::UdpSocket, mut buf: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
        buf.resize(UDP_RECV_BUF_LEN, 0);
        let res = sock.recv(&mut buf).await;
        if let Ok(n) = res {
            buf.truncate(n);
        }
        (res, buf)
    }

    async fn tcp_exchange(server: SocketAddr, query: FramedDnsQuery) -> Result<Vec<u8>, DnsError> {
        let stream = smol::net::TcpStream::connect(server)
            .await
            .map_err(map_connect_error)?;
        let _ = stream.set_nodelay(true);
        let mut io = crate::runtime::smol_rt::SmolIo::new(stream);
        framed_dns_exchange(&mut io, &query).await
    }

    async fn tcp_connect(server: SocketAddr) -> io::Result<Self::TcpStream> {
        let stream = smol::net::TcpStream::connect(server).await?;
        let _ = stream.set_nodelay(true);
        Ok(crate::runtime::smol_rt::SmolIo::new(stream))
    }

    fn pooled_tcp_exchange(
        pool: &DnsConnPool,
        server: SocketAddr,
        query: FramedDnsQuery,
    ) -> impl Future<Output = Result<Vec<u8>, DnsError>> {
        super::pool::smol_tcp_exchange(pool, server, query)
    }

    #[cfg(feature = "dot")]
    fn pooled_dot_exchange(
        pool: &DnsConnPool,
        server: SocketAddr,
        tls_server_name: &ValidatedTlsServerName,
        packet: &[u8],
        tls_config: &DnsTlsConfig,
    ) -> impl Future<Output = Result<Vec<u8>, DnsError>> {
        super::pool::smol_dot_exchange(pool, server, tls_server_name, packet, tls_config)
    }

    #[cfg(feature = "doh")]
    fn pooled_doh_exchange(
        pool: &DnsConnPool,
        server: SocketAddr,
        endpoint: &ValidatedDohEndpoint,
        packet: &[u8],
        tls_config: &DnsTlsConfig,
    ) -> impl Future<Output = Result<DohExchangeReply, DnsError>> {
        super::pool::smol_doh_exchange(pool, server, endpoint, packet, tls_config)
    }
}

// ── Compio adapter (native completion-based io_uring / IOCP, owned buffers) ──

#[cfg(feature = "compio")]
pub(super) struct CompioTransport;

#[cfg(feature = "compio")]
impl DnsTransport for CompioTransport {
    type UdpSocket = compio_net::UdpSocket;
    type Sleep = crate::runtime::compio_rt::CompioSleep;
    type TcpStream = crate::runtime::compio_rt::CompioIo<
        compio_runtime::fd::PollFd<compio_net::SocketWithState>,
    >;
    #[cfg(feature = "doh")]
    type H2Exec = LocalInlineExecutor;

    fn now() -> Instant {
        <crate::runtime::CompioRuntime as crate::runtime::RuntimeCompletion>::now()
    }

    fn sleep_until(deadline: Instant) -> Self::Sleep {
        <crate::runtime::CompioRuntime as crate::runtime::RuntimeCompletion>::sleep_until(deadline)
    }

    async fn udp_connect(server: SocketAddr) -> io::Result<Self::UdpSocket> {
        let sock = compio_net::UdpSocket::bind(udp_ephemeral_bind_addr(server)).await?;
        sock.connect(server).await?;
        Ok(sock)
    }

    async fn udp_send(sock: &Self::UdpSocket, packet: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
        let res = sock.send(packet).await;
        (res.0, res.1)
    }

    async fn udp_recv(sock: &Self::UdpSocket, mut buf: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
        buf.clear();
        if buf.capacity() < UDP_RECV_BUF_LEN {
            buf.reserve_exact(UDP_RECV_BUF_LEN);
        }
        let res = sock.recv(buf).await;
        (res.0, res.1)
    }

    async fn tcp_exchange(server: SocketAddr, query: FramedDnsQuery) -> Result<Vec<u8>, DnsError> {
        let mut stream = compio_net::TcpStream::connect(server)
            .await
            .map_err(map_connect_error)?;
        let _ = stream.set_nodelay(true);
        compio_io::AsyncWriteExt::write_all(&mut stream, query.into_bytes())
            .await
            .0
            .map_err(map_io_error)?;
        compio_io::AsyncWrite::flush(&mut stream)
            .await
            .map_err(map_io_error)?;
        let len_res =
            compio_io::AsyncReadExt::read_exact(&mut stream, [0u8; TCP_LENGTH_PREFIX_LEN]).await;
        len_res.0.map_err(map_read_error)?;
        let frame_len = match decode_tcp_frame(&len_res.1) {
            TcpFrameDecode::Incomplete { needed } => needed,
            TcpFrameDecode::InvalidLength => return Err(zero_length_frame_error()),
            TcpFrameDecode::Ready { frame, .. } => return Ok(frame.to_vec()),
        };
        // `Box<[u8]>` has exact `buf_capacity() == frame_len` so `read_exact`
        // reads the exact DNS frame length without over-reading spare capacity.
        let payload_buf = vec![0u8; frame_len].into_boxed_slice();
        let payload_res = compio_io::AsyncReadExt::read_exact(&mut stream, payload_buf).await;
        payload_res.0.map_err(map_read_error)?;
        Ok(payload_res.1.into_vec())
    }

    async fn tcp_connect(server: SocketAddr) -> io::Result<Self::TcpStream> {
        let stream = compio_net::TcpStream::connect(server).await?;
        let _ = stream.set_nodelay(true);
        let poll_fd = stream.into_poll_fd()?;
        Ok(crate::runtime::compio_rt::CompioIo::new(poll_fd))
    }

    fn pooled_tcp_exchange(
        pool: &DnsConnPool,
        server: SocketAddr,
        query: FramedDnsQuery,
    ) -> impl Future<Output = Result<Vec<u8>, DnsError>> {
        super::pool::compio_tcp_exchange(pool, server, query)
    }

    #[cfg(feature = "dot")]
    fn pooled_dot_exchange(
        pool: &DnsConnPool,
        server: SocketAddr,
        tls_server_name: &ValidatedTlsServerName,
        packet: &[u8],
        tls_config: &DnsTlsConfig,
    ) -> impl Future<Output = Result<Vec<u8>, DnsError>> {
        super::pool::compio_dot_exchange(pool, server, tls_server_name, packet, tls_config)
    }

    #[cfg(feature = "doh")]
    fn pooled_doh_exchange(
        pool: &DnsConnPool,
        server: SocketAddr,
        endpoint: &ValidatedDohEndpoint,
        packet: &[u8],
        tls_config: &DnsTlsConfig,
    ) -> impl Future<Output = Result<DohExchangeReply, DnsError>> {
        super::pool::compio_doh_exchange(pool, server, endpoint, packet, tls_config)
    }
}

// ── Generic async-io fallback adapter (custom RuntimeCompletion runtimes) ────

pub(super) struct AsyncIoTransport<R>(PhantomData<fn() -> R>);

impl<R: crate::runtime::RuntimeCompletion> DnsTransport for AsyncIoTransport<R> {
    type UdpSocket = async_io::Async<std::net::UdpSocket>;
    type Sleep = R::Sleep;
    type TcpStream = AsyncIoTcpStream;
    #[cfg(feature = "doh")]
    type H2Exec = SendInlineExecutor;

    fn now() -> Instant {
        R::now()
    }

    fn sleep_until(deadline: Instant) -> Self::Sleep {
        R::sleep_until(deadline)
    }

    async fn udp_connect(server: SocketAddr) -> io::Result<Self::UdpSocket> {
        let std_sock = std::net::UdpSocket::bind(udp_ephemeral_bind_addr(server))?;
        std_sock.connect(server)?;
        async_io::Async::new(std_sock)
    }

    async fn udp_send(sock: &Self::UdpSocket, packet: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
        let res = sock.write_with(|inner| inner.send(&packet)).await;
        (res, packet)
    }

    async fn udp_recv(sock: &Self::UdpSocket, mut buf: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
        buf.resize(UDP_RECV_BUF_LEN, 0);
        let res = sock.read_with(|inner| inner.recv(&mut buf)).await;
        if let Ok(n) = res {
            buf.truncate(n);
        }
        (res, buf)
    }

    async fn tcp_exchange(server: SocketAddr, query: FramedDnsQuery) -> Result<Vec<u8>, DnsError> {
        let stream = async_io::Async::<std::net::TcpStream>::connect(server)
            .await
            .map_err(map_connect_error)?;
        let _ = stream.get_ref().set_nodelay(true);
        let mut io = AsyncIoTcpStream(stream);
        framed_dns_exchange(&mut io, &query).await
    }

    async fn tcp_connect(server: SocketAddr) -> io::Result<Self::TcpStream> {
        let stream = async_io::Async::<std::net::TcpStream>::connect(server).await?;
        let _ = stream.get_ref().set_nodelay(true);
        Ok(AsyncIoTcpStream(stream))
    }

    fn pooled_tcp_exchange(
        pool: &DnsConnPool,
        server: SocketAddr,
        query: FramedDnsQuery,
    ) -> impl Future<Output = Result<Vec<u8>, DnsError>> {
        super::pool::async_io_tcp_exchange::<R>(pool, server, query)
    }

    #[cfg(feature = "dot")]
    fn pooled_dot_exchange(
        pool: &DnsConnPool,
        server: SocketAddr,
        tls_server_name: &ValidatedTlsServerName,
        packet: &[u8],
        tls_config: &DnsTlsConfig,
    ) -> impl Future<Output = Result<Vec<u8>, DnsError>> {
        super::pool::async_io_dot_exchange::<R>(pool, server, tls_server_name, packet, tls_config)
    }

    #[cfg(feature = "doh")]
    fn pooled_doh_exchange(
        pool: &DnsConnPool,
        server: SocketAddr,
        endpoint: &ValidatedDohEndpoint,
        packet: &[u8],
        tls_config: &DnsTlsConfig,
    ) -> impl Future<Output = Result<DohExchangeReply, DnsError>> {
        super::pool::async_io_doh_exchange::<R>(pool, server, endpoint, packet, tls_config)
    }
}

#[cfg(test)]
pub(super) type TestAsyncIoTransport = AsyncIoTransport<crate::runtime::resolve_plan::TestRuntime>;

#[cfg(test)]
mod tests {
    use std::pin::pin;
    use std::task::{Context, Waker};
    use std::time::Duration;

    use futures_util::{Stream, StreamExt};

    use super::*;
    use crate::dns::{DnsConfig, DnsResolver, LookupSource, NameServer};
    use crate::endpoint_discovery::types::{EndpointOutcome, EndpointQuery, EndpointSelection};
    use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};
    use crate::runtime::{Resolve, ResolveRequest, RuntimeCompletion};

    async fn verify_connected_udp_enforces_four_tuple<T: DnsTransport>(
        local_addr_of: impl Fn(&T::UdpSocket) -> io::Result<SocketAddr>,
    ) {
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let rogue = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();

        let client = T::udp_connect(peer_addr).await.unwrap();
        let client_local = local_addr_of(&client).unwrap();
        assert!(
            !client_local.ip().is_unspecified(),
            "connected UDP socket must bind a concrete egress local IP, got {client_local}"
        );
        assert_ne!(client_local.port(), 0);
        assert_eq!(client_local.ip(), Ipv4Addr::LOCALHOST);

        let (send_res, _) = T::udp_send(&client, b"ping".to_vec()).await;
        assert_eq!(send_res.unwrap(), 4);

        let mut peer_buf = [0u8; 32];
        let (n, observed_client) = peer.recv_from(&mut peer_buf).unwrap();
        assert_eq!(&peer_buf[..n], b"ping");
        assert_eq!(observed_client, client_local);

        // Spoofed packet from an unrelated source port is dropped by the kernel.
        let _ = rogue.send_to(b"rogue", client_local);

        // On Linux loopback, sending from the real peer port to a different
        // local IP (`127.0.0.2:<client_port>`) must also be dropped by the
        // connected `127.0.0.1:<client_port>` socket.
        #[cfg(target_os = "linux")]
        {
            let other_local = SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), client_local.port()));
            let _ = peer.send_to(b"wrong-dst-ip", other_local);
        }

        // Genuine packet matching full 4-tuple arrives cleanly.
        peer.send_to(b"pong", client_local).unwrap();
        let (recv_res, buf) = T::udp_recv(&client, Vec::with_capacity(64)).await;
        let recv_len = recv_res.unwrap();
        assert_eq!(&buf[..recv_len], b"pong");
    }

    #[test]
    fn async_io_connected_udp_enforces_concrete_local_ip_and_four_tuple() {
        smol::block_on(verify_connected_udp_enforces_four_tuple::<
            TestAsyncIoTransport,
        >(|sock| sock.get_ref().local_addr()));
    }

    #[test]
    fn async_io_connected_udp_ipv6_enforces_concrete_local_ip_and_four_tuple() {
        let Ok(peer) = std::net::UdpSocket::bind("[::1]:0") else {
            return;
        };
        let Ok(rogue) = std::net::UdpSocket::bind("[::1]:0") else {
            return;
        };
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let peer_addr = peer.local_addr().unwrap();

        smol::block_on(async {
            let client = TestAsyncIoTransport::udp_connect(peer_addr).await.unwrap();
            let client_local = client.get_ref().local_addr().unwrap();
            assert!(client_local.is_ipv6());
            assert!(!client_local.ip().is_unspecified());
            assert_eq!(client_local.ip(), Ipv6Addr::LOCALHOST);
            assert_ne!(client_local.port(), 0);

            let (send_res, _) = TestAsyncIoTransport::udp_send(&client, b"v6ping".to_vec()).await;
            assert_eq!(send_res.unwrap(), 6);

            let mut peer_buf = [0u8; 32];
            let (n, observed_client) = peer.recv_from(&mut peer_buf).unwrap();
            assert_eq!(&peer_buf[..n], b"v6ping");
            assert_eq!(observed_client, client_local);

            let _ = rogue.send_to(b"rogue", client_local);
            peer.send_to(b"v6pong", client_local).unwrap();
            let (recv_res, buf) =
                TestAsyncIoTransport::udp_recv(&client, Vec::with_capacity(64)).await;
            let recv_len = recv_res.unwrap();
            assert_eq!(&buf[..recv_len], b"v6pong");
        });
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn tokio_connected_udp_enforces_concrete_local_ip_and_four_tuple() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(verify_connected_udp_enforces_four_tuple::<TokioTransport>(
            |sock| sock.local_addr(),
        ));
    }

    #[cfg(feature = "smol")]
    #[test]
    fn smol_connected_udp_enforces_concrete_local_ip_and_four_tuple() {
        smol::block_on(verify_connected_udp_enforces_four_tuple::<SmolTransport>(
            |sock| sock.local_addr(),
        ));
    }

    #[cfg(feature = "compio")]
    #[test]
    fn compio_connected_udp_enforces_concrete_local_ip_and_four_tuple() {
        let rt = compio_runtime::Runtime::new().unwrap();
        rt.block_on(verify_connected_udp_enforces_four_tuple::<CompioTransport>(
            |sock| sock.local_addr(),
        ));
    }

    #[test]
    fn async_io_transport_delegates_clock_and_timer_to_custom_runtime() {
        FakeRuntime::enter(|rt| {
            let start = FakeRuntime::now();
            assert_eq!(AsyncIoTransport::<FakeRuntime>::now(), start);

            let deadline = start + Duration::from_secs(30);
            let mut sleep = pin!(AsyncIoTransport::<FakeRuntime>::sleep_until(deadline));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(sleep.as_mut().poll(&mut cx).is_pending());
            assert_eq!(rt.pending_timers(), 1);

            rt.advance(Duration::from_secs(29));
            assert_eq!(
                AsyncIoTransport::<FakeRuntime>::now(),
                start + Duration::from_secs(29)
            );
            assert!(sleep.as_mut().poll(&mut cx).is_pending());

            rt.advance(Duration::from_secs(1));
            assert!(sleep.as_mut().poll(&mut cx).is_ready());
            assert_eq!(rt.pending_timers(), 0);
        });

        FakeLocalRuntime::enter(|rt| {
            let start = FakeLocalRuntime::now();
            assert_eq!(AsyncIoTransport::<FakeLocalRuntime>::now(), start);
            let deadline = start + Duration::from_secs(12);
            rt.block_on(AsyncIoTransport::<FakeLocalRuntime>::sleep_until(deadline));
            assert_eq!(FakeLocalRuntime::now(), deadline);
        });
    }

    #[test]
    fn dns_resolver_driven_on_fake_runtime_uses_fake_clock_and_timer() {
        // Bind a silent local UDP socket so the resolver sends a query and waits
        // solely on its internal per-exchange timer (`DnsConfig::with_timeout`).
        let silent_server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = silent_server.local_addr().unwrap();

        FakeRuntime::enter(|rt| {
            // Diverge virtual clock far ahead of wall clock so any wall-clock
            // fallback in `AsyncIoTransport<FakeRuntime>` would fail immediately.
            rt.advance(Duration::from_secs(60));

            let config = DnsConfig::from_name_servers([NameServer::udp(server_addr).unwrap()])
                .with_lookup_order([LookupSource::Dns])
                .with_timeout(Duration::from_secs(5))
                .with_attempts(1)
                .with_cache_max_entries(0);
            let resolver = DnsResolver::from_config(config);

            // 1. Ordinary `resolve` with `deadline: None` installs zero outer
            //    `ResolvePlan` timers; the only registered timer must come from
            //    `AsyncIoTransport<FakeRuntime>`'s 5-second exchange timeout.
            let resolve_start = FakeRuntime::now();
            let mut fut = pin!(
                resolver
                    .resolve(
                        ResolveRequest::new("fake-clock.example.test", 443)
                            .with_address_family(crate::AddressFamily::Ipv4Only),
                    )
                    .drive::<FakeRuntime>()
            );

            let mut cx = Context::from_waker(Waker::noop());
            assert!(fut.as_mut().poll(&mut cx).is_pending());
            assert_eq!(
                rt.pending_timers(),
                1,
                "DnsResolver on FakeRuntime must arm its exchange timer on FakeRuntime"
            );

            rt.advance(Duration::from_secs(4));
            assert!(fut.as_mut().poll(&mut cx).is_pending());
            assert_eq!(rt.pending_timers(), 1);

            let err = rt.block_on(fut).unwrap_err();
            assert!(
                matches!(err, crate::AioductError::Dns(DnsError::TimedOut)),
                "expected DnsError::TimedOut from internal 5s DNS timer, got {err:?}"
            );
            assert!(err.is_timeout());
            assert!(err.is_dns());
            assert_eq!(FakeRuntime::now(), resolve_start + Duration::from_secs(5));
            assert_eq!(rt.pending_timers(), 0);

            // 2. Streaming `resolve_endpoints` with `deadline: None` likewise arms
            //    only the internal DNS exchange timer on `FakeRuntime`.
            let endpoints_start = FakeRuntime::now();
            let mut stream = pin!(
                resolver
                    .resolve_endpoints(EndpointQuery {
                        host: "fake-clock-endpoints.example.test".to_owned(),
                        port: 443,
                        address_family: crate::AddressFamily::Ipv4Only,
                        selection: EndpointSelection::Initial,
                        deadline: None,
                    })
                    .drive::<FakeRuntime>()
            );

            assert!(stream.as_mut().poll_next(&mut cx).is_pending());
            assert_eq!(rt.pending_timers(), 1);

            rt.advance(Duration::from_secs(4));
            assert!(stream.as_mut().poll_next(&mut cx).is_pending());
            assert_eq!(rt.pending_timers(), 1);

            let next_item = rt.block_on(stream.as_mut().next());
            assert!(
                matches!(
                    next_item,
                    Some(Ok(ref answer))
                        if matches!(
                            answer.outcome,
                            EndpointOutcome::Failed(crate::AioductError::Dns(DnsError::TimedOut))
                        )
                ),
                "expected Failed(DnsError::TimedOut) answer from internal 5s endpoint discovery DNS timer, got {next_item:?}"
            );
            assert!(rt.block_on(stream.as_mut().next()).is_none());
            assert_eq!(FakeRuntime::now(), endpoints_start + Duration::from_secs(5));
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn error_mappers_classify_transport_errors() {
        let connect_err =
            map_connect_error(io::Error::new(io::ErrorKind::ConnectionRefused, "refused"));
        assert!(matches!(connect_err, DnsError::Connect { .. }));

        let io_err = map_io_error(io::Error::new(io::ErrorKind::BrokenPipe, "broken"));
        assert!(matches!(io_err, DnsError::Io { .. }));

        assert_eq!(
            map_read_error(io::Error::new(io::ErrorKind::UnexpectedEof, "eof")),
            DnsError::UnexpectedEof
        );
        let reset_err = map_read_error(io::Error::new(io::ErrorKind::ConnectionReset, "reset"));
        assert!(matches!(reset_err, DnsError::Io { .. }));

        #[cfg(any(feature = "dot", feature = "doh"))]
        {
            use crate::dns::DnsTlsKind;
            let tls_write_err = map_io_error(io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::AlertReceived(rustls::AlertDescription::CloseNotify),
            ));
            assert!(matches!(
                tls_write_err,
                DnsError::Tls {
                    kind: DnsTlsKind::PeerAlert(0),
                    ..
                }
            ));
            let tls_read_err = map_read_error(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                rustls::Error::InvalidCertificate(rustls::CertificateError::Expired),
            ));
            assert!(matches!(
                tls_read_err,
                DnsError::Tls {
                    kind: DnsTlsKind::Certificate,
                    ..
                }
            ));
        }
    }

    async fn verify_tcp_connect_refused_and_early_eof<T: DnsTransport>() {
        // Closed TCP port yields `DnsError::Connect`.
        let closed_addr = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap()
        };
        let connect_err =
            T::tcp_exchange(closed_addr, FramedDnsQuery::encode(&[1, 2, 3, 4]).unwrap())
                .await
                .unwrap_err();
        assert!(
            matches!(connect_err, DnsError::Connect { .. }),
            "expected Connect error on closed port, got {connect_err:?}"
        );

        // Peer that accepts, reads the request, and immediately closes before
        // sending the 2-byte frame length yields `DnsError::UnexpectedEof`.
        let eof_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let eof_addr = eof_listener.local_addr().unwrap();
        let eof_peer = std::thread::spawn(move || {
            let (mut stream, _) = eof_listener.accept().unwrap();
            let mut req = [0u8; 6];
            let _ = io::Read::read_exact(&mut stream, &mut req);
            drop(stream);
        });
        let eof_err = T::tcp_exchange(eof_addr, FramedDnsQuery::encode(&[1, 2, 3, 4]).unwrap())
            .await
            .unwrap_err();
        eof_peer.join().unwrap();
        assert!(
            matches!(eof_err, DnsError::UnexpectedEof | DnsError::Io { .. }),
            "expected UnexpectedEof/Io on early close, got {eof_err:?}"
        );
    }

    #[test]
    fn async_io_tcp_connect_refused_early_eof_and_rst() {
        smol::block_on(async {
            verify_tcp_connect_refused_and_early_eof::<TestAsyncIoTransport>().await;

            // Peer reads the query frame, then sets SO_LINGER(0) and closes to
            // force TCP RST (`ConnectionReset`) during `framed_dns_exchange`.
            let rst_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let rst_addr = rst_listener.local_addr().unwrap();
            let rst_peer = std::thread::spawn(move || {
                let (mut stream, _) = rst_listener.accept().unwrap();
                let mut req = [0u8; 6];
                let _ = io::Read::read_exact(&mut stream, &mut req);
                let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
                drop(stream);
            });
            let rst_err = TestAsyncIoTransport::tcp_exchange(
                rst_addr,
                FramedDnsQuery::encode(&[1, 2, 3, 4]).unwrap(),
            )
            .await
            .unwrap_err();
            rst_peer.join().unwrap();
            assert!(
                matches!(rst_err, DnsError::Io { .. } | DnsError::UnexpectedEof),
                "expected Io/UnexpectedEof on RST peer, got {rst_err:?}"
            );
        });
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn tokio_tcp_errors_and_udp_recv_error() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            verify_tcp_connect_refused_and_early_eof::<TokioTransport>().await;
            let closed_udp = {
                let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                s.local_addr().unwrap()
            };
            let sock = TokioTransport::udp_connect(closed_udp).await.unwrap();
            let (send_res, _) = TokioTransport::udp_send(&sock, b"probe".to_vec()).await;
            send_res.unwrap();
            let _ = tokio::time::timeout(
                Duration::from_millis(100),
                TokioTransport::udp_recv(&sock, Vec::with_capacity(64)),
            )
            .await;
        });
    }

    #[cfg(feature = "smol")]
    #[test]
    fn smol_tcp_errors_and_udp_recv_error() {
        smol::block_on(async {
            verify_tcp_connect_refused_and_early_eof::<SmolTransport>().await;
            let closed_udp = {
                let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                s.local_addr().unwrap()
            };
            let sock = SmolTransport::udp_connect(closed_udp).await.unwrap();
            let (send_res, _) = SmolTransport::udp_send(&sock, b"probe".to_vec()).await;
            send_res.unwrap();
            let _ = futures_util::future::select(
                std::pin::pin!(SmolTransport::udp_recv(&sock, Vec::with_capacity(64))),
                std::pin::pin!(SmolTransport::sleep_until(
                    SmolTransport::now() + Duration::from_millis(100)
                )),
            )
            .await;
        });
    }

    #[cfg(feature = "compio")]
    #[test]
    fn compio_tcp_connect_refused_and_early_eof() {
        let rt = compio_runtime::Runtime::new().unwrap();
        rt.block_on(verify_tcp_connect_refused_and_early_eof::<CompioTransport>());
    }

    #[cfg(any(feature = "dot", feature = "doh"))]
    fn accept_with_timeout(
        listener: &std::net::TcpListener,
        timeout: Duration,
    ) -> Option<std::net::TcpStream> {
        listener.set_nonblocking(true).ok()?;
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match listener.accept() {
                Ok((sock, _)) => {
                    let _ = sock.set_nonblocking(false);
                    return Some(sock);
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= deadline {
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(_) => return None,
            }
        }
    }

    #[cfg(any(feature = "dot", feature = "doh"))]
    #[test]
    fn async_io_tcp_stream_supports_hyper_read_write_vectored_flush_and_shutdown() {
        use std::future::poll_fn;
        use std::io::{IoSlice, Read as _, Write as _};

        use hyper::rt::{Read as HyperRead, ReadBuf, Write as HyperWrite};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = std::thread::spawn(move || {
            let Some(mut sock) = accept_with_timeout(&listener, Duration::from_secs(5)) else {
                return;
            };
            let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
            let mut buf = Vec::new();
            sock.read_to_end(&mut buf).unwrap();
            assert_eq!(buf, b"hello-vectored!");
            sock.write_all(b"world-reply").unwrap();
            sock.flush().unwrap();
        });

        smol::block_on(async {
            let mut stream = TestAsyncIoTransport::tcp_connect(addr).await.unwrap();
            assert!(stream.is_write_vectored());

            // Zero-byte poll_read returns Ready(Ok(())) without touching the OS socket.
            let mut empty = [];
            let mut empty_rbuf = ReadBuf::new(&mut empty);
            poll_fn(|cx| Pin::new(&mut stream).poll_read(cx, empty_rbuf.unfilled()))
                .await
                .unwrap();
            assert!(empty_rbuf.filled().is_empty());

            // Single write
            let n1 = poll_fn(|cx| Pin::new(&mut stream).poll_write(cx, b"hello-"))
                .await
                .unwrap();
            assert_eq!(n1, 6);

            // Vectored write
            let slices = [IoSlice::new(b"vectored"), IoSlice::new(b"!")];
            let mut written = 0usize;
            while written < 9 {
                let n = if written == 0 {
                    poll_fn(|cx| Pin::new(&mut stream).poll_write_vectored(cx, &slices))
                        .await
                        .unwrap()
                } else {
                    poll_fn(|cx| Pin::new(&mut stream).poll_write(cx, &b"vectored!"[written..]))
                        .await
                        .unwrap()
                };
                written += n;
            }
            poll_fn(|cx| Pin::new(&mut stream).poll_flush(cx))
                .await
                .unwrap();
            poll_fn(|cx| Pin::new(&mut stream).poll_shutdown(cx))
                .await
                .unwrap();

            // Read peer reply until EOF
            let mut received = Vec::new();
            loop {
                let mut storage = [0u8; 32];
                let mut rbuf = ReadBuf::new(&mut storage);
                poll_fn(|cx| Pin::new(&mut stream).poll_read(cx, rbuf.unfilled()))
                    .await
                    .unwrap();
                let filled = rbuf.filled();
                if filled.is_empty() {
                    break;
                }
                received.extend_from_slice(filled);
            }
            assert_eq!(received, b"world-reply");

            // Second shutdown after peer closed exercises already-closed/NotConnected handling.
            let _ = poll_fn(|cx| Pin::new(&mut stream).poll_shutdown(cx)).await;
        });
        peer.join().unwrap();
    }

    #[cfg(any(feature = "dot", feature = "doh"))]
    #[test]
    fn async_io_tcp_stream_waits_for_writability_under_backpressure() {
        use std::future::poll_fn;
        use std::io::{IoSlice, Read as _};
        use std::sync::mpsc;

        use hyper::rt::Write as HyperWrite;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        // Set SO_RCVBUF on the listening socket before SYN/SYN-ACK so TCP
        // window scaling advertises a small receive window on Linux, macOS,
        // and Windows.
        let _ = socket2::SockRef::from(&listener).set_recv_buffer_size(16 * 1024);
        let addr = listener.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = mpsc::channel::<()>();
        let (drain_tx, drain_rx) = mpsc::channel::<()>();
        let peer = std::thread::spawn(move || {
            let Some(mut sock) = accept_with_timeout(&listener, Duration::from_secs(5)) else {
                return 0usize;
            };
            let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = socket2::SockRef::from(&sock).set_recv_buffer_size(16 * 1024);
            let _ = accepted_tx.send(());
            let _ = drain_rx.recv_timeout(Duration::from_secs(5));
            let mut total = 0usize;
            let mut buf = [0u8; 16 * 1024];
            loop {
                match sock.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => total += n,
                    Err(_) => break,
                }
            }
            total
        });

        let payload = vec![0x5Au8; 64 * 1024];
        let mut total_written = 0usize;
        let mut signaled = false;
        smol::block_on(async {
            let mut stream = TestAsyncIoTransport::tcp_connect(addr).await.unwrap();
            let _ = socket2::SockRef::from(stream.0.get_ref()).set_send_buffer_size(16 * 1024);
            accepted_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("peer should accept loopback connection");

            // Fill kernel send buffer with poll_write until WouldBlock triggers Pending once,
            // then signal the peer to drain and complete a vectored write under backpressure too.
            for round in 0..128 {
                let mut offset = 0usize;
                while offset < payload.len() {
                    let res = poll_fn(|cx| {
                        let poll = if round % 2 == 0 {
                            Pin::new(&mut stream).poll_write(cx, &payload[offset..])
                        } else {
                            let mid = offset + ((payload.len() - offset) / 2).max(1);
                            let slices = [
                                IoSlice::new(&payload[offset..mid]),
                                IoSlice::new(&payload[mid..]),
                            ];
                            Pin::new(&mut stream).poll_write_vectored(cx, &slices)
                        };
                        if poll.is_pending() && !signaled {
                            signaled = true;
                            let _ = drain_tx.send(());
                        }
                        poll
                    })
                    .await
                    .unwrap();
                    offset += res;
                    total_written += res;
                }
                if signaled && round >= 2 {
                    break;
                }
            }
            if !signaled {
                let _ = drain_tx.send(());
            }
            poll_fn(|cx| Pin::new(&mut stream).poll_shutdown(cx))
                .await
                .unwrap();
        });
        let received = peer.join().unwrap();
        assert!(
            signaled,
            "expected WouldBlock backpressure on reduced loopback socket buffers"
        );
        assert_eq!(received, total_written);
    }

    #[cfg(feature = "doh")]
    #[test]
    fn inline_h2_executors_drive_nested_spawns_and_clean_up_on_drop() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::Waker;

        use hyper::rt::Executor;

        fn spawn_chain_send(exec: SendInlineExecutor, remaining: usize, hits: Arc<AtomicUsize>) {
            exec.clone().execute(async move {
                hits.fetch_add(1, Ordering::SeqCst);
                if remaining > 1 {
                    spawn_chain_send(exec, remaining - 1, hits);
                }
            });
        }

        fn spawn_chain_local(
            exec: LocalInlineExecutor,
            remaining: usize,
            hits: Rc<RefCell<usize>>,
        ) {
            exec.clone().execute(async move {
                *hits.borrow_mut() += 1;
                if remaining > 1 {
                    spawn_chain_local(exec, remaining - 1, hits);
                }
            });
        }

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        // 1. SendInlineExecutor: empty poll, deep nested spawns (> pass cap), and pending drop.
        let send_exec = <SendInlineExecutor as InlineH2Executor<
            crate::tls::TlsStream<AsyncIoTcpStream>,
        >>::new();
        assert!(<SendInlineExecutor as InlineH2Executor<
            crate::tls::TlsStream<AsyncIoTcpStream>,
        >>::is_empty(&send_exec));
        assert!(!<SendInlineExecutor as InlineH2Executor<
            crate::tls::TlsStream<AsyncIoTcpStream>,
        >>::poll_tasks(&send_exec, &mut cx));

        let hits = Arc::new(AtomicUsize::new(0));
        send_exec.execute(std::future::pending::<()>());
        spawn_chain_send(
            send_exec.clone(),
            MAX_INLINE_H2_SPAWN_PASSES + 2,
            Arc::clone(&hits),
        );
        assert!(<SendInlineExecutor as InlineH2Executor<
            crate::tls::TlsStream<AsyncIoTcpStream>,
        >>::poll_tasks(&send_exec, &mut cx));
        assert!(<SendInlineExecutor as InlineH2Executor<
            crate::tls::TlsStream<AsyncIoTcpStream>,
        >>::poll_tasks(&send_exec, &mut cx));
        assert_eq!(hits.load(Ordering::SeqCst), MAX_INLINE_H2_SPAWN_PASSES + 2);
        assert!(!<SendInlineExecutor as InlineH2Executor<
            crate::tls::TlsStream<AsyncIoTcpStream>,
        >>::is_empty(&send_exec));
        drop(send_exec);

        // 2. LocalInlineExecutor: empty poll, deep nested spawns (> pass cap), and pending drop.
        let local_exec = <LocalInlineExecutor as InlineH2Executor<
            crate::tls::TlsStream<AsyncIoTcpStream>,
        >>::new();
        assert!(<LocalInlineExecutor as InlineH2Executor<
            crate::tls::TlsStream<AsyncIoTcpStream>,
        >>::is_empty(&local_exec));
        assert!(!<LocalInlineExecutor as InlineH2Executor<
            crate::tls::TlsStream<AsyncIoTcpStream>,
        >>::poll_tasks(&local_exec, &mut cx));

        let local_hits = Rc::new(RefCell::new(0usize));
        local_exec.execute(std::future::pending::<()>());
        spawn_chain_local(
            local_exec.clone(),
            MAX_INLINE_H2_SPAWN_PASSES + 2,
            Rc::clone(&local_hits),
        );
        assert!(<LocalInlineExecutor as InlineH2Executor<
            crate::tls::TlsStream<AsyncIoTcpStream>,
        >>::poll_tasks(&local_exec, &mut cx));
        assert!(<LocalInlineExecutor as InlineH2Executor<
            crate::tls::TlsStream<AsyncIoTcpStream>,
        >>::poll_tasks(&local_exec, &mut cx));
        assert_eq!(*local_hits.borrow(), MAX_INLINE_H2_SPAWN_PASSES + 2);
        assert!(!<LocalInlineExecutor as InlineH2Executor<
            crate::tls::TlsStream<AsyncIoTcpStream>,
        >>::is_empty(&local_exec));
        drop(local_exec);
    }

    #[cfg(feature = "doh")]
    #[test]
    fn inline_h2_executors_clear_breaks_self_referential_cycles_and_handles_reentrant_drop() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::task::Waker;

        use hyper::rt::Executor;

        struct SetTrueOnDrop(Arc<AtomicBool>);

        impl Drop for SetTrueOnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        struct ReentrantDropGuard<F: FnMut()> {
            dropped: Arc<AtomicBool>,
            on_drop: F,
        }

        impl<F: FnMut()> Drop for ReentrantDropGuard<F> {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::SeqCst);
                (self.on_drop)();
            }
        }

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        // 1. SendInlineExecutor: pending task captures a clone of `send_exec` (cycle!)
        //    and re-entrantly calls `execute()` inside its `Drop`, proving the rejected
        //    future is dropped immediately rather than queued.
        let send_exec = <SendInlineExecutor as InlineH2Executor<
            crate::tls::TlsStream<AsyncIoTcpStream>,
        >>::new();
        let send_weak = Arc::downgrade(&send_exec.queue);
        let send_dropped = Arc::new(AtomicBool::new(false));
        let send_reentrant_dropped = Arc::new(AtomicBool::new(false));
        {
            let exec_in_task = send_exec.clone();
            let dropped = Arc::clone(&send_dropped);
            let reentrant_dropped = Arc::clone(&send_reentrant_dropped);
            send_exec.execute(async move {
                let _guard = ReentrantDropGuard {
                    dropped,
                    on_drop: move || {
                        let rejected_guard = SetTrueOnDrop(Arc::clone(&reentrant_dropped));
                        exec_in_task.execute(async move {
                            let _keep = rejected_guard;
                            std::future::pending::<()>().await;
                        });
                    },
                };
                std::future::pending::<()>().await;
            });
        }
        assert!(<SendInlineExecutor as InlineH2Executor<
            crate::tls::TlsStream<AsyncIoTcpStream>,
        >>::poll_tasks(&send_exec, &mut cx));
        assert!(!send_dropped.load(Ordering::SeqCst));
        assert!(!send_reentrant_dropped.load(Ordering::SeqCst));
        assert_eq!(send_weak.strong_count(), 2);

        <SendInlineExecutor as InlineH2Executor<crate::tls::TlsStream<AsyncIoTcpStream>>>::clear(
            &send_exec,
        );
        assert!(send_dropped.load(Ordering::SeqCst));
        assert!(send_reentrant_dropped.load(Ordering::SeqCst));
        assert!(<SendInlineExecutor as InlineH2Executor<
            crate::tls::TlsStream<AsyncIoTcpStream>,
        >>::is_empty(&send_exec));
        drop(send_exec);
        assert_eq!(send_weak.strong_count(), 0);

        // 2. LocalInlineExecutor: identical cycle-breaking + re-entrant Drop -> execute() check.
        let local_exec = <LocalInlineExecutor as InlineH2Executor<
            crate::tls::TlsStream<AsyncIoTcpStream>,
        >>::new();
        let local_weak = Rc::downgrade(&local_exec.queue);
        let local_dropped = Arc::new(AtomicBool::new(false));
        let local_reentrant_dropped = Arc::new(AtomicBool::new(false));
        {
            let exec_in_task = local_exec.clone();
            let dropped = Arc::clone(&local_dropped);
            let reentrant_dropped = Arc::clone(&local_reentrant_dropped);
            local_exec.execute(async move {
                let _guard = ReentrantDropGuard {
                    dropped,
                    on_drop: move || {
                        let rejected_guard = SetTrueOnDrop(Arc::clone(&reentrant_dropped));
                        exec_in_task.execute(async move {
                            let _keep = rejected_guard;
                            std::future::pending::<()>().await;
                        });
                    },
                };
                std::future::pending::<()>().await;
            });
        }
        assert!(<LocalInlineExecutor as InlineH2Executor<
            crate::tls::TlsStream<AsyncIoTcpStream>,
        >>::poll_tasks(&local_exec, &mut cx));
        assert!(!local_dropped.load(Ordering::SeqCst));
        assert!(!local_reentrant_dropped.load(Ordering::SeqCst));
        assert_eq!(local_weak.strong_count(), 2);

        <LocalInlineExecutor as InlineH2Executor<crate::tls::TlsStream<AsyncIoTcpStream>>>::clear(
            &local_exec,
        );
        assert!(local_dropped.load(Ordering::SeqCst));
        assert!(local_reentrant_dropped.load(Ordering::SeqCst));
        assert!(<LocalInlineExecutor as InlineH2Executor<
            crate::tls::TlsStream<AsyncIoTcpStream>,
        >>::is_empty(&local_exec));
        drop(local_exec);
        assert_eq!(local_weak.strong_count(), 0);
    }

    struct ScriptedHyperStream {
        read_chunks: std::collections::VecDeque<io::Result<Vec<u8>>>,
        write_results: std::collections::VecDeque<io::Result<usize>>,
        flush_results: std::collections::VecDeque<io::Result<()>>,
        written: Vec<u8>,
        write_calls: usize,
        flush_calls: usize,
    }

    impl ScriptedHyperStream {
        fn new(read_chunks: impl IntoIterator<Item = io::Result<Vec<u8>>>) -> Self {
            Self {
                read_chunks: read_chunks.into_iter().collect(),
                write_results: std::collections::VecDeque::new(),
                flush_results: std::collections::VecDeque::new(),
                written: Vec::new(),
                write_calls: 0,
                flush_calls: 0,
            }
        }

        fn remaining_unread_bytes(&self) -> Vec<u8> {
            let mut out = Vec::new();
            for bytes in self.read_chunks.iter().flatten() {
                out.extend_from_slice(bytes);
            }
            out
        }
    }

    impl hyper::rt::Read for ScriptedHyperStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            mut buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<io::Result<()>> {
            match self.read_chunks.pop_front() {
                Some(Ok(chunk)) => {
                    let n = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..n]);
                    if n < chunk.len() {
                        self.read_chunks.push_front(Ok(chunk[n..].to_vec()));
                    }
                    Poll::Ready(Ok(()))
                }
                Some(Err(err)) => Poll::Ready(Err(err)),
                None => Poll::Ready(Ok(())),
            }
        }
    }

    impl hyper::rt::Write for ScriptedHyperStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.write_calls += 1;
            match self.write_results.pop_front() {
                Some(Ok(n)) => {
                    let actual = n.min(buf.len());
                    self.written.extend_from_slice(&buf[..actual]);
                    Poll::Ready(Ok(actual))
                }
                Some(Err(err)) => Poll::Ready(Err(err)),
                None => {
                    self.written.extend_from_slice(buf);
                    Poll::Ready(Ok(buf.len()))
                }
            }
        }

        fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flush_calls += 1;
            match self.flush_results.pop_front() {
                Some(res) => Poll::Ready(res),
                None => Poll::Ready(Ok(())),
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn framed_dns_exchange_writes_single_frame_flushes_and_handles_split_header_short_reads() {
        // Empty and >65535-byte queries are rejected before touching any stream;
        // exact 1-byte and 65535-byte boundary frames encode cleanly.
        assert_eq!(
            FramedDnsQuery::encode(&[]).err(),
            Some(DnsError::Wire(
                crate::dns::DnsWireKind::InvalidTcpFrameLength
            ))
        );
        assert_eq!(
            FramedDnsQuery::encode(&vec![0u8; usize::from(u16::MAX) + 1]).err(),
            Some(DnsError::Wire(crate::dns::DnsWireKind::MessageTooLarge {
                len: usize::from(u16::MAX) + 1,
                max: usize::from(u16::MAX),
            }))
        );
        assert_eq!(
            FramedDnsQuery::encode(&[0x42]).unwrap().as_bytes(),
            &[0x00, 0x01, 0x42]
        );
        let max_query = FramedDnsQuery::encode(&vec![0x5A; usize::from(u16::MAX)]).unwrap();
        assert_eq!(max_query.as_bytes().len(), usize::from(u16::MAX) + 2);
        assert_eq!(&max_query.as_bytes()[..2], &[0xFF, 0xFF]);

        let query = FramedDnsQuery::encode(&[0x12, 0x34, 0xAB, 0xCD]).unwrap();
        assert_eq!(query.as_bytes(), &[0x00, 0x04, 0x12, 0x34, 0xAB, 0xCD]);

        smol::block_on(async {
            // 1. Single write + flush + split 2-byte header (1 + 1) + short reads + EINTR retries.
            let mut split_stream = ScriptedHyperStream::new([
                Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")),
                Ok(vec![0x00]),
                Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")),
                Ok(vec![0x05]),
                Ok(vec![0xDE, 0xAD]),
                Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")),
                Ok(vec![0xBE]),
                Ok(vec![0xEF, 0x42]),
            ]);
            split_stream.write_results = std::collections::VecDeque::from([
                Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")),
                Ok(2),
                Ok(4),
            ]);
            split_stream.flush_results = std::collections::VecDeque::from([
                Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")),
                Ok(()),
            ]);
            let reply = framed_dns_exchange(&mut split_stream, &query)
                .await
                .unwrap();
            assert_eq!(reply, vec![0xDE, 0xAD, 0xBE, 0xEF, 0x42]);
            assert_eq!(split_stream.written, &[0x00, 0x04, 0x12, 0x34, 0xAB, 0xCD]);
            assert_eq!(split_stream.flush_calls, 2);

            // 2. Single contiguous write on unfragmented stream + exact frame read leaving
            //    trailing pipelined bytes untouched in the stream.
            let mut trailing_stream = ScriptedHyperStream::new([Ok(vec![
                0x00, 0x03, 0xAA, 0xBB, 0xCC, // first frame
                0x00, 0x02, 0x99, 0x88, // trailing second frame
            ])]);
            let exact = framed_dns_exchange(&mut trailing_stream, &query)
                .await
                .unwrap();
            assert_eq!(exact, vec![0xAA, 0xBB, 0xCC]);
            assert_eq!(trailing_stream.write_calls, 1);
            assert_eq!(trailing_stream.flush_calls, 1);
            assert_eq!(
                trailing_stream.remaining_unread_bytes(),
                vec![0x00, 0x02, 0x99, 0x88],
                "framed_dns_exchange must not over-read past the exact frame boundary"
            );
        });
    }

    #[test]
    fn framed_dns_exchange_maps_zero_length_eof_and_io_errors() {
        let query = FramedDnsQuery::encode(&[0x01, 0x02]).unwrap();

        smol::block_on(async {
            // 1. Zero-length frame rejected as Framing without reading trailing bytes.
            let mut zero_len = ScriptedHyperStream::new([Ok(vec![0x00, 0x00, 0xFF, 0xEE])]);
            let err_zero = framed_dns_exchange(&mut zero_len, &query)
                .await
                .unwrap_err();
            assert_eq!(
                err_zero,
                DnsError::Framing(crate::dns::DnsFramingKind::ZeroLengthFrame)
            );
            assert_eq!(zero_len.remaining_unread_bytes(), vec![0xFF, 0xEE]);

            // 2. Truncated header (0 bytes and 1 byte) and truncated body -> UnexpectedEof.
            for chunks in [
                vec![],
                vec![Ok(vec![0x00])],
                vec![Ok(vec![0x00, 0x04]), Ok(vec![0xAA, 0xBB])],
            ] {
                let mut eof_stream = ScriptedHyperStream::new(chunks);
                assert_eq!(
                    framed_dns_exchange(&mut eof_stream, &query)
                        .await
                        .unwrap_err(),
                    DnsError::UnexpectedEof
                );
            }

            // 3. WriteZero, write error, flush error, and read error all map to Io.
            let mut write_zero = ScriptedHyperStream::new([]);
            write_zero.write_results.push_back(Ok(0));
            assert!(matches!(
                framed_dns_exchange(&mut write_zero, &query)
                    .await
                    .unwrap_err(),
                DnsError::Io { .. }
            ));

            let mut write_err = ScriptedHyperStream::new([]);
            write_err
                .write_results
                .push_back(Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe")));
            assert!(matches!(
                framed_dns_exchange(&mut write_err, &query)
                    .await
                    .unwrap_err(),
                DnsError::Io { .. }
            ));

            let mut flush_err = ScriptedHyperStream::new([]);
            flush_err
                .flush_results
                .push_back(Err(io::Error::new(io::ErrorKind::BrokenPipe, "flush")));
            assert!(matches!(
                framed_dns_exchange(&mut flush_err, &query)
                    .await
                    .unwrap_err(),
                DnsError::Io { .. }
            ));

            let mut read_err = ScriptedHyperStream::new([Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "rst",
            ))]);
            assert!(matches!(
                framed_dns_exchange(&mut read_err, &query)
                    .await
                    .unwrap_err(),
                DnsError::Io { .. }
            ));
        });
    }
}
