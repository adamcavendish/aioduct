//! Thin runtime-specific UDP, TCP, and timer adapters implementing
//! [`DnsTransport`] without requiring `+ Send`.

#![forbid(unsafe_code)]

use std::future::{Future, poll_fn};
use std::io;
use std::marker::PhantomData;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::SystemTime;

use super::pool::DnsConnPool;
#[cfg(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3"))]
use super::tls::DnsTlsConfig;
use crate::core::time::MonoTime;
use crate::dns::DnsError;
use crate::dns::addr_select::{
    SourceAddressInfo, normalize_probe_target, source_info_from_probed_local,
};
#[cfg(any(feature = "doh", feature = "doh3"))]
use crate::dns::config::ValidatedDohEndpoint;
#[cfg(any(feature = "dot", feature = "doq"))]
use crate::dns::config::ValidatedTlsServerName;
use crate::dns::mdns::{
    DEFAULT_MDNS_PORT, MDNS_IP_TTL, MDNS_MAX_RECV_BUF_LEN, MdnsInterfaceSnapshot,
};
#[cfg(any(feature = "doh", feature = "doh3"))]
use crate::dns::proto::doh::DohExchangeReply;
pub(super) use crate::dns::proto::framed::FramedDnsQuery;
use crate::dns::wire::{TCP_LENGTH_PREFIX_LEN, TcpFrameDecode, decode_tcp_frame};

/// Maximum UDP datagram receive buffer capacity in octets (covers EDNS0 replies
/// up to 4096 bytes while keeping per-exchange allocations bounded).
pub(super) const UDP_RECV_BUF_LEN: usize = 4096;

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

/// IP address family selector for mDNS socket binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IpFamily {
    V4,
    V6,
}

impl IpFamily {
    pub(super) const fn from_addr(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(_) => Self::V4,
            SocketAddr::V6(_) => Self::V6,
        }
    }
}

/// Socket blocking configuration requested by a transport adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SocketBlockingMode {
    #[cfg(feature = "compio")]
    Blocking,
    NonBlocking,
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

    /// Return the current monotonic timestamp on this transport's clock.
    ///
    /// Must share the exact same monotonic clock as [`Self::sleep_until`].
    fn now() -> MonoTime;

    /// Return the current UTC wall-clock time on this transport's clock
    /// (used for RFC 1982 DNSSEC RRSIG validity checks).
    fn system_time() -> SystemTime;

    /// Sleep until an absolute monotonic `deadline` on this transport's clock.
    fn sleep_until(deadline: MonoTime) -> Self::Sleep;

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

    /// Best-effort synchronous non-blocking UDP send used strictly during
    /// synchronous `Drop` teardown immediately before closing `sock` (for
    /// example flushing a QUIC `CONNECTION_CLOSE` packet when a runtime shuts
    /// down and cancels background driver tasks).
    #[cfg(any(feature = "doq", feature = "doh3"))]
    fn udp_try_send(_sock: &Self::UdpSocket, _packet: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "synchronous UDP send unsupported",
        ))
    }

    /// Receive a single UDP datagram from a connected UDP socket into an owned
    /// buffer, returning the buffer (truncated to `n` on success) alongside `n`.
    fn udp_recv(
        sock: &Self::UdpSocket,
        buf: Vec<u8>,
    ) -> impl Future<Output = (io::Result<usize>, Vec<u8>)>;

    /// Bind an unconnected ephemeral UDP socket (guaranteed local port != 5353,
    /// IP TTL/hop limit = 255, multicast loopback enabled) for RFC 6762 §5.1
    /// one-shot Multicast DNS queries.
    fn mdns_bind(_family: IpFamily) -> impl Future<Output = io::Result<Self::UdpSocket>> {
        std::future::ready(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "mDNS transport unsupported",
        )))
    }

    /// Select the outbound IPv4 multicast egress interface (`IP_MULTICAST_IF`)
    /// on an unconnected mDNS UDP socket (RFC 6762 §14).
    fn mdns_set_multicast_if_v4(_sock: &Self::UdpSocket, _iface: Ipv4Addr) -> io::Result<()> {
        Ok(())
    }

    /// Select the outbound IPv6 multicast egress interface (`IPV6_MULTICAST_IF`)
    /// on an unconnected mDNS UDP socket (RFC 6762 §14).
    fn mdns_set_multicast_if_v6(_sock: &Self::UdpSocket, _if_index: u32) -> io::Result<()> {
        Ok(())
    }

    /// Transmit an owned DNS wire packet to `target` on an unconnected mDNS
    /// UDP socket, returning the buffer alongside the write result.
    fn mdns_send_to(
        _sock: &Self::UdpSocket,
        packet: Vec<u8>,
        _target: SocketAddr,
    ) -> impl Future<Output = (io::Result<usize>, Vec<u8>)> {
        std::future::ready((
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "mDNS transport unsupported",
            )),
            packet,
        ))
    }

    /// Receive a single UDP datagram (up to [`MDNS_MAX_RECV_BUF_LEN`] = 9000
    /// octets per RFC 6762 §17) and its sender address from an unconnected
    /// mDNS UDP socket into an owned buffer.
    fn mdns_recv_from(
        _sock: &Self::UdpSocket,
        buf: Vec<u8>,
    ) -> impl Future<Output = (io::Result<(usize, SocketAddr)>, Vec<u8>)> {
        std::future::ready((
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "mDNS transport unsupported",
            )),
            buf,
        ))
    }

    /// Optional synchronous interface-snapshot override used by deterministic
    /// unit-test transports. Production transports return `None` and obtain
    /// OS interface snapshots off-executor via [`super::engine::MdnsInterfaceCache`].
    fn mdns_interfaces_override() -> Option<MdnsInterfaceSnapshot> {
        None
    }

    /// Probe the kernel-selected local source address (`Source(D)`) for
    /// `destination` without transmitting any network packets (RFC 6724 §6).
    ///
    /// Returns `None` if no route or valid candidate source address exists for
    /// `destination`.
    fn probe_route(_destination: SocketAddr) -> impl Future<Output = Option<SourceAddressInfo>> {
        std::future::ready(None)
    }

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

    /// Execute one DNS-over-QUIC (RFC 9250) exchange using `pool` when
    /// supported by this transport, falling back to an inline single-shot DoQ
    /// exchange by default.
    #[cfg(feature = "doq")]
    fn pooled_doq_exchange(
        _pool: &DnsConnPool,
        server: SocketAddr,
        tls_server_name: &ValidatedTlsServerName,
        packet: &[u8],
        tls_config: &DnsTlsConfig,
    ) -> impl Future<Output = Result<Vec<u8>, DnsError>>
    where
        Self: Sized,
    {
        super::doq::exchange_doq::<Self>(server, tls_server_name, packet, tls_config)
    }

    /// Execute one DNS-over-HTTP/3 (RFC 8484 over RFC 9114) exchange using
    /// `pool` when supported by this transport, falling back to an inline
    /// single-shot DoH3 exchange by default.
    #[cfg(feature = "doh3")]
    fn pooled_doh3_exchange(
        _pool: &DnsConnPool,
        server: SocketAddr,
        endpoint: &std::sync::Arc<ValidatedDohEndpoint>,
        packet: &[u8],
        tls_config: &DnsTlsConfig,
    ) -> impl Future<Output = Result<DohExchangeReply, DnsError>>
    where
        Self: Sized,
    {
        super::doh3::exchange_doh3::<Self>(server, endpoint, packet, tls_config)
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

/// Bind an unconnected ephemeral UDP socket configured for RFC 6762 §5.1
/// one-shot Multicast DNS queries:
/// - Explicitly avoids UDP source port `5353` (RFC 6762 §5.1).
/// - Sets `IPV6_V6ONLY = true` for IPv6 sockets.
/// - Sets IPv4 TTL / multicast TTL or IPv6 unicast / multicast hop limit to
///   `255` (RFC 6762 §11) and enables multicast loopback so local-host mDNS
///   responders receive queries.
/// - Configures non-blocking mode when requested by poll-based runtimes.
fn bind_mdns_std_socket(
    family: IpFamily,
    blocking_mode: SocketBlockingMode,
) -> io::Result<std::net::UdpSocket> {
    //= references/rfc/rfc6762.txt#section-5.1
    //# These queries are typically
    //# done using a high-numbered ephemeral UDP source port, but regardless
    //# of whether they are sent from a dynamic port or from a fixed port,
    //# these queries MUST NOT be sent using UDP source port 5353, since
    //# using UDP source port 5353 signals the presence of a fully compliant
    //# Multicast DNS querier, as described below.
    let mut rejected = Vec::new();
    for _ in 0..8 {
        let domain = match family {
            IpFamily::V4 => socket2::Domain::IPV4,
            IpFamily::V6 => socket2::Domain::IPV6,
        };
        let sock =
            socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
        match family {
            IpFamily::V6 => {
                sock.set_only_v6(true)?;
                sock.bind(&socket2::SockAddr::from(SocketAddr::from((
                    Ipv6Addr::UNSPECIFIED,
                    0,
                ))))?;
            }
            IpFamily::V4 => {
                sock.bind(&socket2::SockAddr::from(SocketAddr::from((
                    Ipv4Addr::UNSPECIFIED,
                    0,
                ))))?;
            }
        }
        let local_port = sock
            .local_addr()?
            .as_socket()
            .map(|addr| addr.port())
            .unwrap_or(0);
        if local_port == DEFAULT_MDNS_PORT {
            rejected.push(sock);
            continue;
        }
        match family {
            IpFamily::V6 => {
                let _ = sock.set_unicast_hops_v6(MDNS_IP_TTL);
                let _ = sock.set_multicast_hops_v6(MDNS_IP_TTL);
                let _ = sock.set_multicast_loop_v6(true);
            }
            IpFamily::V4 => {
                let _ = sock.set_ttl_v4(MDNS_IP_TTL);
                let _ = sock.set_multicast_ttl_v4(MDNS_IP_TTL);
                let _ = sock.set_multicast_loop_v4(true);
            }
        }
        match blocking_mode {
            SocketBlockingMode::NonBlocking => sock.set_nonblocking(true)?,
            #[cfg(feature = "compio")]
            SocketBlockingMode::Blocking => {}
        }
        return Ok(std::net::UdpSocket::from(sock));
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "OS repeatedly assigned reserved mDNS source port 5353",
    ))
}

/// Probe the OS routing table for `destination`'s kernel-selected source
/// address using a short-lived non-reactor UDP socket without sending any
/// packets (RFC 6724 §6 `Source(D)`).
///
/// Using `std::net::UdpSocket` directly avoids epoll/kqueue/io_uring/IOCP
/// reactor registration churn and works even on Tokio runtimes constructed
/// without `.enable_io()`. `bind` + `connect` on a `SOCK_DGRAM` socket is a
/// purely local kernel routing-table lookup and never transmits on the wire.
fn probe_route_std_udp(destination: SocketAddr) -> Option<SourceAddressInfo> {
    let probe_addr = normalize_probe_target(destination)?;
    let sock = std::net::UdpSocket::bind(udp_ephemeral_bind_addr(probe_addr)).ok()?;
    sock.connect(probe_addr).ok()?;
    let local = sock.local_addr().ok()?;
    source_info_from_probed_local(destination.ip(), local.ip())
}

// ── Tokio adapter ────────────────────────────────────────────────────────────

#[cfg(feature = "tokio")]
pub(super) struct TokioTransport;

#[cfg(feature = "tokio")]
impl DnsTransport for TokioTransport {
    type UdpSocket = tokio::net::UdpSocket;
    type Sleep = crate::runtime::tokio_rt::TokioSleep;
    type TcpStream = crate::runtime::tokio_rt::TokioIo<tokio::net::TcpStream>;

    fn now() -> MonoTime {
        <crate::runtime::TokioRuntime as crate::runtime::RuntimeCompletion>::now()
    }

    fn system_time() -> SystemTime {
        <crate::runtime::TokioRuntime as crate::runtime::RuntimeCompletion>::system_time()
    }

    fn sleep_until(deadline: MonoTime) -> Self::Sleep {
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

    #[cfg(any(feature = "doq", feature = "doh3"))]
    fn udp_try_send(sock: &Self::UdpSocket, packet: &[u8]) -> io::Result<usize> {
        sock.try_send(packet)
    }

    async fn udp_recv(sock: &Self::UdpSocket, mut buf: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
        buf.resize(UDP_RECV_BUF_LEN, 0);
        let res = sock.recv(&mut buf).await;
        if let Ok(n) = res {
            buf.truncate(n);
        }
        (res, buf)
    }

    async fn mdns_bind(family: IpFamily) -> io::Result<Self::UdpSocket> {
        let std_sock = bind_mdns_std_socket(family, SocketBlockingMode::NonBlocking)?;
        tokio::net::UdpSocket::from_std(std_sock)
    }

    fn mdns_set_multicast_if_v4(sock: &Self::UdpSocket, iface: Ipv4Addr) -> io::Result<()> {
        socket2::SockRef::from(sock).set_multicast_if_v4(&iface)
    }

    fn mdns_set_multicast_if_v6(sock: &Self::UdpSocket, if_index: u32) -> io::Result<()> {
        socket2::SockRef::from(sock).set_multicast_if_v6(if_index)
    }

    async fn mdns_send_to(
        sock: &Self::UdpSocket,
        packet: Vec<u8>,
        target: SocketAddr,
    ) -> (io::Result<usize>, Vec<u8>) {
        let res = sock.send_to(&packet, target).await;
        (res, packet)
    }

    async fn mdns_recv_from(
        sock: &Self::UdpSocket,
        mut buf: Vec<u8>,
    ) -> (io::Result<(usize, SocketAddr)>, Vec<u8>) {
        buf.resize(MDNS_MAX_RECV_BUF_LEN, 0);
        let res = sock.recv_from(&mut buf).await;
        if let Ok((n, _)) = res {
            buf.truncate(n);
        }
        (res, buf)
    }

    fn probe_route(destination: SocketAddr) -> impl Future<Output = Option<SourceAddressInfo>> {
        std::future::ready(probe_route_std_udp(destination))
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

    #[cfg(feature = "doq")]
    fn pooled_doq_exchange(
        pool: &DnsConnPool,
        server: SocketAddr,
        tls_server_name: &ValidatedTlsServerName,
        packet: &[u8],
        tls_config: &DnsTlsConfig,
    ) -> impl Future<Output = Result<Vec<u8>, DnsError>> {
        super::pool::tokio_doq_exchange(pool, server, tls_server_name, packet, tls_config)
    }

    #[cfg(feature = "doh3")]
    fn pooled_doh3_exchange(
        pool: &DnsConnPool,
        server: SocketAddr,
        endpoint: &std::sync::Arc<ValidatedDohEndpoint>,
        packet: &[u8],
        tls_config: &DnsTlsConfig,
    ) -> impl Future<Output = Result<DohExchangeReply, DnsError>> {
        super::pool::tokio_doh3_exchange(pool, server, endpoint, packet, tls_config)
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

    fn now() -> MonoTime {
        <crate::runtime::SmolRuntime as crate::runtime::RuntimeCompletion>::now()
    }

    fn system_time() -> SystemTime {
        <crate::runtime::SmolRuntime as crate::runtime::RuntimeCompletion>::system_time()
    }

    fn sleep_until(deadline: MonoTime) -> Self::Sleep {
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

    #[cfg(any(feature = "doq", feature = "doh3"))]
    fn udp_try_send(sock: &Self::UdpSocket, packet: &[u8]) -> io::Result<usize> {
        socket2::SockRef::from(sock).send(packet)
    }

    async fn udp_recv(sock: &Self::UdpSocket, mut buf: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
        buf.resize(UDP_RECV_BUF_LEN, 0);
        let res = sock.recv(&mut buf).await;
        if let Ok(n) = res {
            buf.truncate(n);
        }
        (res, buf)
    }

    async fn mdns_bind(family: IpFamily) -> io::Result<Self::UdpSocket> {
        let std_sock = bind_mdns_std_socket(family, SocketBlockingMode::NonBlocking)?;
        smol::net::UdpSocket::try_from(std_sock)
    }

    fn mdns_set_multicast_if_v4(sock: &Self::UdpSocket, iface: Ipv4Addr) -> io::Result<()> {
        socket2::SockRef::from(sock).set_multicast_if_v4(&iface)
    }

    fn mdns_set_multicast_if_v6(sock: &Self::UdpSocket, if_index: u32) -> io::Result<()> {
        socket2::SockRef::from(sock).set_multicast_if_v6(if_index)
    }

    async fn mdns_send_to(
        sock: &Self::UdpSocket,
        packet: Vec<u8>,
        target: SocketAddr,
    ) -> (io::Result<usize>, Vec<u8>) {
        let res = sock.send_to(&packet, target).await;
        (res, packet)
    }

    async fn mdns_recv_from(
        sock: &Self::UdpSocket,
        mut buf: Vec<u8>,
    ) -> (io::Result<(usize, SocketAddr)>, Vec<u8>) {
        buf.resize(MDNS_MAX_RECV_BUF_LEN, 0);
        let res = sock.recv_from(&mut buf).await;
        if let Ok((n, _)) = res {
            buf.truncate(n);
        }
        (res, buf)
    }

    fn probe_route(destination: SocketAddr) -> impl Future<Output = Option<SourceAddressInfo>> {
        std::future::ready(probe_route_std_udp(destination))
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

    #[cfg(feature = "doq")]
    fn pooled_doq_exchange(
        pool: &DnsConnPool,
        server: SocketAddr,
        tls_server_name: &ValidatedTlsServerName,
        packet: &[u8],
        tls_config: &DnsTlsConfig,
    ) -> impl Future<Output = Result<Vec<u8>, DnsError>> {
        super::pool::smol_doq_exchange(pool, server, tls_server_name, packet, tls_config)
    }

    #[cfg(feature = "doh3")]
    fn pooled_doh3_exchange(
        pool: &DnsConnPool,
        server: SocketAddr,
        endpoint: &std::sync::Arc<ValidatedDohEndpoint>,
        packet: &[u8],
        tls_config: &DnsTlsConfig,
    ) -> impl Future<Output = Result<DohExchangeReply, DnsError>> {
        super::pool::smol_doh3_exchange(pool, server, endpoint, packet, tls_config)
    }
}

// ── Compio adapter (native completion-based io_uring / IOCP, owned buffers) ──

#[cfg(feature = "compio")]
pub(super) struct CompioTransport;

#[cfg(feature = "compio")]
fn ensure_compio_runtime_active(op: &'static str) -> io::Result<()> {
    compio_runtime::Runtime::try_with_current(|_| ()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!("CompioTransport::{op} requires an active Compio runtime"),
        )
    })
}

#[cfg(feature = "compio")]
impl DnsTransport for CompioTransport {
    type UdpSocket = compio_net::UdpSocket;
    type Sleep = crate::runtime::compio_rt::CompioSleep;
    type TcpStream = crate::runtime::compio_rt::CompioIo<
        compio_runtime::fd::PollFd<compio_net::SocketWithState>,
    >;

    fn now() -> MonoTime {
        <crate::runtime::CompioRuntime as crate::runtime::RuntimeCompletion>::now()
    }

    fn system_time() -> SystemTime {
        <crate::runtime::CompioRuntime as crate::runtime::RuntimeCompletion>::system_time()
    }

    fn sleep_until(deadline: MonoTime) -> Self::Sleep {
        <crate::runtime::CompioRuntime as crate::runtime::RuntimeCompletion>::sleep_until(deadline)
    }

    async fn udp_connect(server: SocketAddr) -> io::Result<Self::UdpSocket> {
        ensure_compio_runtime_active("udp_connect")?;
        let sock = compio_net::UdpSocket::bind(udp_ephemeral_bind_addr(server)).await?;
        sock.connect(server).await?;
        Ok(sock)
    }

    async fn udp_send(sock: &Self::UdpSocket, packet: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
        let res = sock.send(packet).await;
        (res.0, res.1)
    }

    #[cfg(any(feature = "doq", feature = "doh3"))]
    fn udp_try_send(sock: &Self::UdpSocket, packet: &[u8]) -> io::Result<usize> {
        #[cfg(unix)]
        {
            socket2::SockRef::from(sock).send_with_flags(packet, libc::MSG_DONTWAIT)
        }
        #[cfg(windows)]
        {
            // Called strictly during `Drop` immediately before closing `sock`.
            // Flipping `FIONBIO` guarantees Winsock `send` returns
            // `WSAEWOULDBLOCK` immediately instead of blocking inside `Drop`,
            // while still flushing `CONNECTION_CLOSE(DOQ_NO_ERROR)` cleanly.
            let sock_ref = socket2::SockRef::from(sock);
            sock_ref.set_nonblocking(true)?;
            sock_ref.send(packet)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (sock, packet);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "non-blocking synchronous UDP send is unavailable on this platform",
            ))
        }
    }

    async fn udp_recv(sock: &Self::UdpSocket, mut buf: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
        buf.clear();
        if buf.capacity() < UDP_RECV_BUF_LEN {
            buf.reserve_exact(UDP_RECV_BUF_LEN);
        }
        let res = sock.recv(buf).await;
        (res.0, res.1)
    }

    async fn mdns_bind(family: IpFamily) -> io::Result<Self::UdpSocket> {
        ensure_compio_runtime_active("mdns_bind")?;
        let std_sock = bind_mdns_std_socket(family, SocketBlockingMode::Blocking)?;
        compio_net::UdpSocket::from_std(std_sock)
    }

    fn mdns_set_multicast_if_v4(sock: &Self::UdpSocket, iface: Ipv4Addr) -> io::Result<()> {
        socket2::SockRef::from(sock).set_multicast_if_v4(&iface)
    }

    fn mdns_set_multicast_if_v6(sock: &Self::UdpSocket, if_index: u32) -> io::Result<()> {
        socket2::SockRef::from(sock).set_multicast_if_v6(if_index)
    }

    async fn mdns_send_to(
        sock: &Self::UdpSocket,
        packet: Vec<u8>,
        target: SocketAddr,
    ) -> (io::Result<usize>, Vec<u8>) {
        let res = sock.send_to(packet, target).await;
        (res.0, res.1)
    }

    async fn mdns_recv_from(
        sock: &Self::UdpSocket,
        mut buf: Vec<u8>,
    ) -> (io::Result<(usize, SocketAddr)>, Vec<u8>) {
        buf.clear();
        if buf.capacity() < MDNS_MAX_RECV_BUF_LEN {
            buf.reserve_exact(MDNS_MAX_RECV_BUF_LEN);
        }
        let res = sock.recv_from(buf).await;
        (res.0, res.1)
    }

    fn probe_route(destination: SocketAddr) -> impl Future<Output = Option<SourceAddressInfo>> {
        std::future::ready(probe_route_std_udp(destination))
    }

    async fn tcp_exchange(server: SocketAddr, query: FramedDnsQuery) -> Result<Vec<u8>, DnsError> {
        ensure_compio_runtime_active("tcp_exchange").map_err(map_connect_error)?;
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
        ensure_compio_runtime_active("tcp_connect")?;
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

    #[cfg(feature = "doq")]
    fn pooled_doq_exchange(
        pool: &DnsConnPool,
        server: SocketAddr,
        tls_server_name: &ValidatedTlsServerName,
        packet: &[u8],
        tls_config: &DnsTlsConfig,
    ) -> impl Future<Output = Result<Vec<u8>, DnsError>> {
        super::pool::compio_doq_exchange(pool, server, tls_server_name, packet, tls_config)
    }

    #[cfg(feature = "doh3")]
    fn pooled_doh3_exchange(
        pool: &DnsConnPool,
        server: SocketAddr,
        endpoint: &std::sync::Arc<ValidatedDohEndpoint>,
        packet: &[u8],
        tls_config: &DnsTlsConfig,
    ) -> impl Future<Output = Result<DohExchangeReply, DnsError>> {
        super::pool::compio_doh3_exchange(pool, server, endpoint, packet, tls_config)
    }
}

// ── Generic async-io fallback adapter (custom RuntimeCompletion runtimes) ────

pub(super) struct AsyncIoTransport<R>(PhantomData<fn() -> R>);

impl<R: crate::runtime::RuntimeCompletion> DnsTransport for AsyncIoTransport<R> {
    type UdpSocket = async_io::Async<std::net::UdpSocket>;
    type Sleep = R::Sleep;
    type TcpStream = AsyncIoTcpStream;

    fn now() -> MonoTime {
        R::now()
    }

    fn system_time() -> SystemTime {
        R::system_time()
    }

    fn sleep_until(deadline: MonoTime) -> Self::Sleep {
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

    #[cfg(any(feature = "doq", feature = "doh3"))]
    fn udp_try_send(sock: &Self::UdpSocket, packet: &[u8]) -> io::Result<usize> {
        sock.get_ref().send(packet)
    }

    async fn udp_recv(sock: &Self::UdpSocket, mut buf: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
        buf.resize(UDP_RECV_BUF_LEN, 0);
        let res = sock.read_with(|inner| inner.recv(&mut buf)).await;
        if let Ok(n) = res {
            buf.truncate(n);
        }
        (res, buf)
    }

    async fn mdns_bind(family: IpFamily) -> io::Result<Self::UdpSocket> {
        let std_sock = bind_mdns_std_socket(family, SocketBlockingMode::NonBlocking)?;
        async_io::Async::new(std_sock)
    }

    fn mdns_set_multicast_if_v4(sock: &Self::UdpSocket, iface: Ipv4Addr) -> io::Result<()> {
        socket2::SockRef::from(sock.get_ref()).set_multicast_if_v4(&iface)
    }

    fn mdns_set_multicast_if_v6(sock: &Self::UdpSocket, if_index: u32) -> io::Result<()> {
        socket2::SockRef::from(sock.get_ref()).set_multicast_if_v6(if_index)
    }

    async fn mdns_send_to(
        sock: &Self::UdpSocket,
        packet: Vec<u8>,
        target: SocketAddr,
    ) -> (io::Result<usize>, Vec<u8>) {
        let res = sock
            .write_with(|inner| inner.send_to(&packet, target))
            .await;
        (res, packet)
    }

    async fn mdns_recv_from(
        sock: &Self::UdpSocket,
        mut buf: Vec<u8>,
    ) -> (io::Result<(usize, SocketAddr)>, Vec<u8>) {
        buf.resize(MDNS_MAX_RECV_BUF_LEN, 0);
        let res = sock.read_with(|inner| inner.recv_from(&mut buf)).await;
        if let Ok((n, _)) = res {
            buf.truncate(n);
        }
        (res, buf)
    }

    fn probe_route(destination: SocketAddr) -> impl Future<Output = Option<SourceAddressInfo>> {
        std::future::ready(probe_route_std_udp(destination))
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
pub(crate) struct LoopbackDnsServer {
    addr: SocketAddr,
    queries: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

#[cfg(test)]
impl LoopbackDnsServer {
    pub(crate) fn start(ttl_secs: u32, answer_ip: Ipv4Addr) -> Self {
        Self::start_with_handler(move |qname, qtype| {
            use crate::dns::wire::{DnsClass, Rcode, Rdata, Record, RecordType};

            if qtype == RecordType::A {
                (
                    Rcode::NoError,
                    vec![Record::new(
                        qname,
                        DnsClass::In,
                        ttl_secs,
                        Rdata::A(answer_ip),
                    )],
                )
            } else {
                (Rcode::NoError, Vec::new())
            }
        })
    }

    pub(crate) fn start_with_handler<F>(handler: F) -> Self
    where
        F: Fn(
                crate::dns::wire::Name,
                crate::dns::wire::RecordType,
            ) -> (crate::dns::wire::Rcode, Vec<crate::dns::wire::Record>)
            + Send
            + 'static,
    {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        use crate::dns::wire::{Message, WireMode, decode_message, encode_message};

        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(std::time::Duration::from_millis(20)))
            .unwrap();
        let addr = sock.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let queries_bg = Arc::clone(&queries);
        let stop_bg = Arc::clone(&stop);

        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while !stop_bg.load(Ordering::Acquire) {
                let Ok((len, peer)) = sock.recv_from(&mut buf) else {
                    continue;
                };
                let Ok(query) = decode_message(&buf[..len], WireMode::Unicast) else {
                    continue;
                };
                let Some(question) = query.questions.first() else {
                    continue;
                };
                queries_bg.fetch_add(1, Ordering::SeqCst);
                let (rcode, answers) = handler(question.qname.clone(), question.qtype);
                let mut header = query.header;
                header.qr = true;
                header.ra = true;
                header.rcode = rcode;
                let response = Message {
                    header,
                    questions: query.questions,
                    answers,
                    authorities: Vec::new(),
                    additionals: Vec::new(),
                    edns: None,
                };
                if let Ok(wire) = encode_message(&response, WireMode::Unicast) {
                    let _ = sock.send_to(&wire, peer);
                }
            }
        });

        Self {
            addr,
            queries,
            stop,
            handle: Some(handle),
        }
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub(crate) fn query_count(&self) -> usize {
        self.queries.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[cfg(test)]
impl Drop for LoopbackDnsServer {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::pin::pin;
    use std::sync::Arc;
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

            let deadline = start.plus(Duration::from_secs(30));
            let mut sleep = pin!(AsyncIoTransport::<FakeRuntime>::sleep_until(deadline));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(sleep.as_mut().poll(&mut cx).is_pending());
            assert_eq!(rt.pending_timers(), 1);

            rt.advance(Duration::from_secs(29));
            assert_eq!(
                AsyncIoTransport::<FakeRuntime>::now(),
                start.plus(Duration::from_secs(29))
            );
            assert!(sleep.as_mut().poll(&mut cx).is_pending());

            rt.advance(Duration::from_secs(1));
            assert!(sleep.as_mut().poll(&mut cx).is_ready());
            assert_eq!(rt.pending_timers(), 0);
        });

        FakeLocalRuntime::enter(|rt| {
            let start = FakeLocalRuntime::now();
            assert_eq!(AsyncIoTransport::<FakeLocalRuntime>::now(), start);
            let deadline = start.plus(Duration::from_secs(12));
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
            assert_eq!(
                FakeRuntime::now(),
                resolve_start.plus(Duration::from_secs(5))
            );
            assert_eq!(rt.pending_timers(), 0);

            // 2. Streaming `resolve_endpoints` with `timeout: None` likewise arms
            //    only the internal DNS exchange timer on `FakeRuntime`.
            let endpoints_start = FakeRuntime::now();
            let mut stream = pin!(
                resolver
                    .resolve_endpoints(EndpointQuery {
                        host: "fake-clock-endpoints.example.test".to_owned(),
                        port: 443,
                        address_family: crate::AddressFamily::Ipv4Only,
                        selection: EndpointSelection::Initial,
                        timeout: None,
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
            assert_eq!(
                FakeRuntime::now(),
                endpoints_start.plus(Duration::from_secs(5))
            );
            assert_eq!(rt.pending_timers(), 0);

            // 3. Explicit per-request timeouts on `SansIo` plans (`resolve`,
            //    `resolve_endpoints`, and `resolve_service_binding`) arm only
            //    the driver's own timers (1 overall deadline + 1 in-flight
            //    exchange timer = 2), never a duplicate outer `ResolvePlan`
            //    timer (which would add a 3rd timer, as an explicit outer
            //    `.with_timeout(...)` does).
            use crate::endpoint_discovery::service_binding::ServiceBindingQuery;

            {
                let mut bounded_resolve = pin!(
                    resolver
                        .resolve(
                            ResolveRequest::new("single-timer.example.test", 443)
                                .with_address_family(crate::AddressFamily::Ipv4Only)
                                .with_timeout(Some(Duration::from_secs(2))),
                        )
                        .drive::<FakeRuntime>()
                );
                assert!(bounded_resolve.as_mut().poll(&mut cx).is_pending());
                assert_eq!(
                    rt.pending_timers(),
                    2,
                    "ResolvePlan::sans_io must arm only driver timers (no duplicate outer timer)"
                );
            }
            assert_eq!(rt.pending_timers(), 0);

            {
                let mut bounded_ep = pin!(
                    resolver
                        .resolve_endpoints(EndpointQuery {
                            host: "single-timer.example.test".to_owned(),
                            port: 443,
                            address_family: crate::AddressFamily::Ipv4Only,
                            selection: EndpointSelection::Initial,
                            timeout: Some(Duration::from_secs(2)),
                        })
                        .drive::<FakeRuntime>()
                );
                assert!(bounded_ep.as_mut().poll_next(&mut cx).is_pending());
                assert_eq!(
                    rt.pending_timers(),
                    2,
                    "EndpointPlan::sans_io must arm only driver timers"
                );
            }
            assert_eq!(rt.pending_timers(), 0);

            {
                let mut bounded_sb = pin!(
                    resolver
                        .resolve_service_binding(
                            ServiceBindingQuery::https("single-timer.example.test", 443)
                                .with_timeout(Some(Duration::from_secs(2))),
                        )
                        .drive::<FakeRuntime>()
                );
                assert!(bounded_sb.as_mut().poll(&mut cx).is_pending());
                assert_eq!(
                    rt.pending_timers(),
                    2,
                    "ServiceBindingPlan::sans_io must arm only driver timers (no duplicate outer timer)"
                );
            }
            assert_eq!(rt.pending_timers(), 0);

            #[cfg(feature = "rustls")]
            {
                let wrapped = crate::StaticResolver::with_fallback(resolver.clone());
                let mut client_sb = pin!(
                    wrapped
                        .resolve_service_binding(
                            ServiceBindingQuery::https("single-timer.example.test", 443)
                                .with_timeout(Some(Duration::from_secs(2))),
                        )
                        .into_client_plan()
                        .expect("delegated DnsResolver supports service bindings")
                        .drive::<FakeRuntime>()
                );
                assert!(client_sb.as_mut().poll(&mut cx).is_pending());
                assert_eq!(
                    rt.pending_timers(),
                    2,
                    "ServiceBindingPlan::into_client_plan must fold non-zero timeout into SansIo"
                );
            }
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn runtime_bound_vs_system_clock_dns_resolver_cache_and_direct_methods() {
        use crate::endpoint_discovery::service_binding::ServiceBindingQuery;
        use crate::runtime::fake::poll_external_io;

        let server = LoopbackDnsServer::start(10, Ipv4Addr::new(192, 0, 2, 77));
        let cfg = DnsConfig::from_name_servers([NameServer::udp(server.addr()).unwrap()])
            .with_lookup_order([LookupSource::Dns])
            .with_timeout(Duration::from_secs(5))
            .with_attempts(1)
            .with_cache_max_entries(16);

        // Part A: `DnsResolver<FakeRuntime>` built OUTSIDE `FakeRuntime::enter`
        // anchors lazily and advances its cache TTL coherently with FakeRuntime.
        let rt_resolver: DnsResolver<FakeRuntime> = DnsResolver::builder()
            .config(cfg.clone())
            .build_for_runtime()
            .unwrap();

        FakeRuntime::enter(|rt| {
            // `Some(Duration::ZERO)` times out immediately with ZERO `R::now()`
            // reads across all three entry points.
            let reads_before = rt.mono_reads();
            let zero_err = rt
                .block_on(
                    rt_resolver.resolve(
                        ResolveRequest::new("rt-cache.example.test", 443)
                            .with_address_family(crate::AddressFamily::Ipv4Only)
                            .with_timeout(Some(Duration::ZERO)),
                    ),
                )
                .unwrap_err();
            assert!(matches!(zero_err, crate::AioductError::Timeout));
            assert_eq!(
                rt.mono_reads(),
                reads_before,
                "zero-timeout resolve must perform zero R::now() reads"
            );

            let mut zero_ep = pin!(rt_resolver.resolve_endpoints(EndpointQuery {
                host: "rt-cache.example.test".to_owned(),
                port: 443,
                address_family: crate::AddressFamily::Ipv4Only,
                selection: EndpointSelection::Initial,
                timeout: Some(Duration::ZERO),
            }));
            assert!(matches!(
                rt.block_on(zero_ep.as_mut().next()),
                Some(Err(crate::AioductError::Timeout))
            ));
            assert!(rt.block_on(zero_ep.as_mut().next()).is_none());
            assert_eq!(
                rt.mono_reads(),
                reads_before,
                "zero-timeout resolve_endpoints must perform zero R::now() reads"
            );

            let zero_sb_err = rt
                .block_on(
                    rt_resolver.resolve_service_binding(
                        ServiceBindingQuery::https("rt-cache.example.test", 443)
                            .with_timeout(Some(Duration::ZERO)),
                    ),
                )
                .unwrap_err();
            assert!(matches!(zero_sb_err, crate::AioductError::Timeout));
            assert_eq!(
                rt.mono_reads(),
                reads_before,
                "zero-timeout resolve_service_binding must perform zero R::now() reads"
            );
            assert_eq!(server.query_count(), 0);

            rt.advance(Duration::from_secs(60));

            // 1. Cold resolve populates cache for 10s on FakeRuntime's timeline.
            let addrs1 = poll_external_io(
                rt_resolver.resolve(
                    ResolveRequest::new("rt-cache.example.test", 443)
                        .with_address_family(crate::AddressFamily::Ipv4Only),
                ),
            )
            .unwrap();
            assert_eq!(addrs1, vec!["192.0.2.77:443".parse().unwrap()]);
            assert_eq!(server.query_count(), 1);

            // 2. After +5s virtual time, direct `.resolve()` and `.resolve_endpoints()`
            //    both hit the cache with remaining TTL == 5s and zero extra wire traffic.
            rt.advance(Duration::from_secs(5));
            let addrs2 = rt
                .block_on(
                    rt_resolver.resolve(
                        ResolveRequest::new("rt-cache.example.test", 443)
                            .with_address_family(crate::AddressFamily::Ipv4Only),
                    ),
                )
                .unwrap();
            assert_eq!(addrs2, vec!["192.0.2.77:443".parse().unwrap()]);
            assert_eq!(server.query_count(), 1);

            let mut ep_stream = pin!(rt_resolver.resolve_endpoints(EndpointQuery {
                host: "rt-cache.example.test".to_owned(),
                port: 443,
                address_family: crate::AddressFamily::Ipv4Only,
                selection: EndpointSelection::Initial,
                timeout: None,
            }));
            let ep = rt
                .block_on(ep_stream.as_mut().next())
                .expect("endpoint answer")
                .unwrap();
            assert_eq!(ep.ttl, Some(Duration::from_secs(5)));
            assert!(rt.block_on(ep_stream.as_mut().next()).is_none());
            assert_eq!(server.query_count(), 1);

            // 3. Past 10s TTL (+6s more = +11s total), cache expires on FakeRuntime
            //    and hits the upstream responder again.
            rt.advance(Duration::from_secs(6));
            let addrs3 = poll_external_io(
                rt_resolver.resolve(
                    ResolveRequest::new("rt-cache.example.test", 443)
                        .with_address_family(crate::AddressFamily::Ipv4Only),
                ),
            )
            .unwrap();
            assert_eq!(addrs3, vec!["192.0.2.77:443".parse().unwrap()]);
            assert_eq!(server.query_count(), 2);

            // 4. Direct `.resolve_service_binding()` works on `DnsResolver<R>`.
            let sb = poll_external_io(
                rt_resolver.resolve_service_binding(ServiceBindingQuery::https(
                    "rt-cache.example.test",
                    443,
                )),
            )
            .unwrap();
            assert!(sb.is_empty());
            assert_eq!(server.query_count(), 3);
        });

        // Part B: `DnsResolver<SystemClock>` keeps persistent cache on OS monotonic
        // time so FakeRuntime virtual jumps never prematurely expire shared state.
        let long_server = LoopbackDnsServer::start(60, Ipv4Addr::new(192, 0, 2, 88));
        let sys_cfg = DnsConfig::from_name_servers([NameServer::udp(long_server.addr()).unwrap()])
            .with_lookup_order([LookupSource::Dns])
            .with_timeout(Duration::from_secs(5))
            .with_attempts(1)
            .with_cache_max_entries(16);
        let sys_resolver = DnsResolver::from_config(sys_cfg);

        FakeRuntime::enter(|rt| {
            let addrs1 = poll_external_io(
                sys_resolver
                    .resolve(
                        ResolveRequest::new("sys-cache.example.test", 443)
                            .with_address_family(crate::AddressFamily::Ipv4Only),
                    )
                    .drive::<FakeRuntime>(),
            )
            .unwrap();
            assert_eq!(addrs1, vec!["192.0.2.88:443".parse().unwrap()]);
            assert_eq!(long_server.query_count(), 1);

            // Jump FakeRuntime +120s (2x the 60s TTL); SystemClock cache must remain fresh!
            rt.advance(Duration::from_secs(120));
            let addrs2 = rt
                .block_on(
                    sys_resolver
                        .resolve(
                            ResolveRequest::new("sys-cache.example.test", 443)
                                .with_address_family(crate::AddressFamily::Ipv4Only),
                        )
                        .drive::<FakeRuntime>(),
                )
                .unwrap();
            assert_eq!(addrs2, vec!["192.0.2.88:443".parse().unwrap()]);
            assert_eq!(
                long_server.query_count(),
                1,
                "FakeRuntime clock advance must not expire DnsResolver<SystemClock> cache"
            );
        });
    }

    #[test]
    fn runtime_bound_vs_system_clock_dynamic_system_config_reload() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::dns::config::SystemConfigSnapshot;
        use crate::dns::system_conf::reloader::SystemConfig;
        use crate::dns::system_conf::{ReloadOutcome, ReloadStamp};
        use crate::runtime::fake::poll_external_io;

        let server_a = LoopbackDnsServer::start(60, Ipv4Addr::new(192, 0, 2, 10));
        let server_b = LoopbackDnsServer::start(60, Ipv4Addr::new(192, 0, 2, 20));
        let addr_a = server_a.addr();
        let addr_b = server_b.addr();

        let make_dynamic_config = |loads: Arc<AtomicUsize>| {
            SystemConfig::from_fn_loader_for_test(move |_prev| {
                let n = loads.fetch_add(1, Ordering::SeqCst) + 1;
                let server = if n == 1 { addr_a } else { addr_b };
                let config = DnsConfig::from_name_servers([NameServer::udp(server).unwrap()])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(5))
                    .with_attempts(1)
                    .with_cache_max_entries(16);
                Ok(ReloadOutcome::Updated {
                    snapshot: Box::new(SystemConfigSnapshot {
                        config,
                        hosts: Default::default(),
                    }),
                    stamp: ReloadStamp::AlwaysRefresh,
                })
            })
            .unwrap()
        };

        // 1. Runtime-bound `DnsResolver<FakeRuntime>`: reloads after +5s virtual
        //    advance and rotates `EndpointView` on topology switch.
        let rt_loads = Arc::new(AtomicUsize::new(0));
        let rt_resolver: DnsResolver<FakeRuntime> =
            DnsResolver::from_system_config_for_runtime_internal(make_dynamic_config(Arc::clone(
                &rt_loads,
            )));
        assert_eq!(rt_loads.load(Ordering::SeqCst), 1);

        FakeRuntime::enter(|rt| {
            let mut ep1 = pin!(rt_resolver.resolve_endpoints(EndpointQuery {
                host: "reload.example.test".to_owned(),
                port: 443,
                address_family: crate::AddressFamily::Ipv4Only,
                selection: EndpointSelection::Initial,
                timeout: None,
            }));
            let a1 = poll_external_io(ep1.as_mut().next()).unwrap().unwrap();
            let view1 = a1.scope.view.clone();
            assert_eq!(
                a1.outcome,
                EndpointOutcome::Addresses(vec!["192.0.2.10:443".parse().unwrap()])
            );
            assert_eq!(rt_loads.load(Ordering::SeqCst), 1);

            // +4s (< 5s interval): throttled, still serves server A with `view1`.
            rt.advance(Duration::from_secs(4));
            let mut ep2 = pin!(rt_resolver.resolve_endpoints(EndpointQuery {
                host: "reload.example.test".to_owned(),
                port: 443,
                address_family: crate::AddressFamily::Ipv4Only,
                selection: EndpointSelection::Initial,
                timeout: None,
            }));
            let a2 = rt.block_on(ep2.as_mut().next()).unwrap().unwrap();
            assert_eq!(a2.scope.view, view1);
            assert_eq!(rt_loads.load(Ordering::SeqCst), 1);

            // +2s more (+6s total >= 5s): triggers off-executor reload, rotates
            // `EndpointView`, clears stale cache, and switches to server B.
            rt.advance(Duration::from_secs(2));
            let mut ep3 = pin!(rt_resolver.resolve_endpoints(EndpointQuery {
                host: "reload.example.test".to_owned(),
                port: 443,
                address_family: crate::AddressFamily::Ipv4Only,
                selection: EndpointSelection::Initial,
                timeout: None,
            }));
            let a3 = poll_external_io(ep3.as_mut().next()).unwrap().unwrap();
            assert_eq!(rt_loads.load(Ordering::SeqCst), 2);
            assert_ne!(a3.scope.view, view1);
            assert_eq!(
                a3.outcome,
                EndpointOutcome::Addresses(vec!["192.0.2.20:443".parse().unwrap()])
            );
        });

        // 2. Cross-runtime `DnsResolver<SystemClock>`: +60s virtual FakeRuntime
        //    advance does NOT trigger a reload.
        let sys_loads = Arc::new(AtomicUsize::new(0));
        let sys_resolver =
            DnsResolver::from_system_config_for_test(make_dynamic_config(Arc::clone(&sys_loads)));
        assert_eq!(sys_loads.load(Ordering::SeqCst), 1);

        FakeRuntime::enter(|rt| {
            let mut ep1 = pin!(
                sys_resolver
                    .resolve_endpoints(EndpointQuery {
                        host: "reload-sys.example.test".to_owned(),
                        port: 443,
                        address_family: crate::AddressFamily::Ipv4Only,
                        selection: EndpointSelection::Initial,
                        timeout: None,
                    })
                    .drive::<FakeRuntime>()
            );
            let a1 = poll_external_io(ep1.as_mut().next()).unwrap().unwrap();
            let view1 = a1.scope.view.clone();
            assert_eq!(
                a1.outcome,
                EndpointOutcome::Addresses(vec!["192.0.2.10:443".parse().unwrap()])
            );

            rt.advance(Duration::from_secs(60));
            let mut ep2 = pin!(
                sys_resolver
                    .resolve_endpoints(EndpointQuery {
                        host: "reload-sys.example.test".to_owned(),
                        port: 443,
                        address_family: crate::AddressFamily::Ipv4Only,
                        selection: EndpointSelection::Initial,
                        timeout: None,
                    })
                    .drive::<FakeRuntime>()
            );
            let a2 = rt.block_on(ep2.as_mut().next()).unwrap().unwrap();
            assert_eq!(sys_loads.load(Ordering::SeqCst), 1);
            assert_eq!(a2.scope.view, view1);
            assert_eq!(
                a2.outcome,
                EndpointOutcome::Addresses(vec!["192.0.2.10:443".parse().unwrap()])
            );
        });
    }

    #[test]
    fn runtime_bound_vs_system_clock_server_tracker_backoff() {
        use std::sync::atomic::{AtomicBool, Ordering};

        use crate::dns::wire::{DnsClass, Rcode, Rdata, Record, RecordType};
        use crate::runtime::fake::poll_external_io;

        fn run_backoff_scenario(runtime_bound: bool) {
            let primary_healthy = Arc::new(AtomicBool::new(false));
            let backup_healthy = Arc::new(AtomicBool::new(false));

            let p_flag = Arc::clone(&primary_healthy);
            let primary = LoopbackDnsServer::start_with_handler(move |qname, qtype| {
                if !p_flag.load(Ordering::Acquire) {
                    (Rcode::ServFail, Vec::new())
                } else if qtype == RecordType::A {
                    (
                        Rcode::NoError,
                        vec![Record::new(
                            qname,
                            DnsClass::In,
                            0,
                            Rdata::A(Ipv4Addr::new(192, 0, 2, 11)),
                        )],
                    )
                } else {
                    (Rcode::NoError, Vec::new())
                }
            });

            let b_flag = Arc::clone(&backup_healthy);
            let backup = LoopbackDnsServer::start_with_handler(move |qname, qtype| {
                if !b_flag.load(Ordering::Acquire) {
                    (Rcode::ServFail, Vec::new())
                } else if qtype == RecordType::A {
                    (
                        Rcode::NoError,
                        vec![Record::new(
                            qname,
                            DnsClass::In,
                            0,
                            Rdata::A(Ipv4Addr::new(192, 0, 2, 22)),
                        )],
                    )
                } else {
                    (Rcode::NoError, Vec::new())
                }
            });

            let cfg = DnsConfig::from_name_servers([
                NameServer::udp(primary.addr()).unwrap(),
                NameServer::udp(backup.addr()).unwrap(),
            ])
            .with_lookup_order([LookupSource::Dns])
            .with_rotate(true)
            .with_timeout(Duration::from_secs(5))
            .with_attempts(1)
            .with_cache_max_entries(0);

            let rt_resolver = runtime_bound.then(|| {
                DnsResolver::builder()
                    .config(cfg.clone())
                    .build_for_runtime::<FakeRuntime>()
                    .unwrap()
            });
            let sys_resolver = (!runtime_bound).then(|| DnsResolver::from_config(cfg));

            let resolve_once = |host: &str| {
                let req = ResolveRequest::new(host, 443)
                    .with_address_family(crate::AddressFamily::Ipv4Only);
                if let Some(r) = &rt_resolver {
                    poll_external_io(r.resolve(req))
                } else {
                    poll_external_io(
                        sys_resolver
                            .as_ref()
                            .unwrap()
                            .resolve(req)
                            .drive::<FakeRuntime>(),
                    )
                }
            };

            FakeRuntime::enter(|rt| {
                // 5 failing lookups against both servers put `primary` into a
                // 16-second exponential backoff window (1s, 2s, 4s, 8s, 16s).
                for i in 0..5 {
                    let err = resolve_once(&format!("fail-{i}.example.test")).unwrap_err();
                    assert!(err.is_dns(), "expected ServFail DNS error, got {err:?}");
                }
                assert_eq!(primary.query_count(), 5);

                // Bring `backup` online: one lookup heals `backup` while
                // `primary` stays in its 16s backoff window.
                backup_healthy.store(true, Ordering::Release);
                let recovered = resolve_once("backup-heal.example.test").unwrap();
                assert_eq!(recovered, vec!["192.0.2.22:443".parse().unwrap()]);
                let primary_after_heal = primary.query_count();

                // While `primary` is backed off, two rotated lookups must skip
                // `primary` completely and use only `backup`.
                for i in 0..2 {
                    let addrs = resolve_once(&format!("skip-{i}.example.test")).unwrap();
                    assert_eq!(addrs, vec!["192.0.2.22:443".parse().unwrap()]);
                }
                assert_eq!(
                    primary.query_count(),
                    primary_after_heal,
                    "backed-off primary must be skipped in favor of healthy backup"
                );

                // Bring `primary` online and jump virtual time past the 16s backoff.
                primary_healthy.store(true, Ordering::Release);
                rt.advance(Duration::from_secs(35));

                let mut saw_primary = false;
                for i in 0..2 {
                    let addrs = resolve_once(&format!("after-jump-{i}.example.test")).unwrap();
                    if addrs == vec!["192.0.2.11:443".parse().unwrap()] {
                        saw_primary = true;
                    }
                }

                if runtime_bound {
                    assert!(
                        saw_primary && primary.query_count() > primary_after_heal,
                        "DnsResolver<FakeRuntime> must expire server backoff on virtual advance"
                    );
                } else {
                    assert!(
                        !saw_primary && primary.query_count() == primary_after_heal,
                        "DnsResolver<SystemClock> must NOT expire server backoff on FakeRuntime advance"
                    );
                }
            });
        }

        run_backoff_scenario(true);
        run_backoff_scenario(false);
    }

    #[test]
    fn local_runtime_dns_resolver_direct_methods_and_virtual_cache() {
        use crate::endpoint_discovery::service_binding::ServiceBindingQuery;
        use crate::runtime::fake::poll_external_io;

        let server = LoopbackDnsServer::start(10, Ipv4Addr::new(192, 0, 2, 44));
        let cfg = DnsConfig::from_name_servers([NameServer::udp(server.addr()).unwrap()])
            .with_lookup_order([LookupSource::Dns])
            .with_timeout(Duration::from_secs(5))
            .with_attempts(1)
            .with_cache_max_entries(16);

        let local_resolver: DnsResolver<FakeLocalRuntime> = DnsResolver::builder()
            .config(cfg)
            .build_for_runtime()
            .unwrap();

        FakeLocalRuntime::enter(|rt| {
            let addrs1 = poll_external_io(
                local_resolver.resolve(
                    ResolveRequest::new("local-rt.example.test", 443)
                        .with_address_family(crate::AddressFamily::Ipv4Only),
                ),
            )
            .unwrap();
            assert_eq!(addrs1, vec!["192.0.2.44:443".parse().unwrap()]);
            assert_eq!(server.query_count(), 1);

            rt.advance(Duration::from_secs(4));
            let mut ep_stream = pin!(local_resolver.resolve_endpoints(EndpointQuery {
                host: "local-rt.example.test".to_owned(),
                port: 443,
                address_family: crate::AddressFamily::Ipv4Only,
                selection: EndpointSelection::Initial,
                timeout: None,
            }));
            let ep = rt.block_on(ep_stream.as_mut().next()).unwrap().unwrap();
            assert_eq!(ep.ttl, Some(Duration::from_secs(6)));
            assert_eq!(server.query_count(), 1);

            rt.advance(Duration::from_secs(7));
            let addrs2 = poll_external_io(
                local_resolver.resolve(
                    ResolveRequest::new("local-rt.example.test", 443)
                        .with_address_family(crate::AddressFamily::Ipv4Only),
                ),
            )
            .unwrap();
            assert_eq!(addrs2, vec!["192.0.2.44:443".parse().unwrap()]);
            assert_eq!(server.query_count(), 2);

            let sb =
                poll_external_io(local_resolver.resolve_service_binding(
                    ServiceBindingQuery::https("local-rt.example.test", 443),
                ))
                .unwrap();
            assert!(sb.is_empty());
            assert_eq!(server.query_count(), 3);
        });
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(start_paused = true)]
    async fn runtime_bound_dns_resolver_advances_cache_under_tokio_time_pause() {
        use crate::dns::cache::{CacheEntryMeta, CacheKey, CacheScope, PositiveEntryInput};
        use crate::dns::wire::{DnsClass, Name, Rdata, Record, RecordType};
        use crate::runtime::TokioRuntime;

        let silent_server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = silent_server.local_addr().unwrap();
        let cfg = DnsConfig::from_name_servers([NameServer::udp(server_addr).unwrap()])
            .with_lookup_order([LookupSource::Dns])
            .with_timeout(Duration::from_secs(2))
            .with_attempts(1)
            .with_cache_max_entries(16);

        let resolver: DnsResolver<TokioRuntime> = DnsResolver::builder()
            .config(cfg)
            .build_for_runtime()
            .unwrap();

        // Anchor the resolver clock on Tokio's paused timeline via an instant
        // IP-literal lookup (zero network I/O), then seed a 10s cache entry.
        let ip_addrs = resolver
            .resolve(ResolveRequest::new("192.0.2.1", 443))
            .await
            .unwrap();
        assert_eq!(ip_addrs, vec!["192.0.2.1:443".parse().unwrap()]);

        let qname = Name::from_ascii("paused-tokio.example.test.").unwrap();
        resolver.seed_positive_cache_for_test(
            CacheKey::new(qname.clone(), RecordType::A, CacheScope::Global),
            PositiveEntryInput {
                records: vec![Record::new(
                    qname,
                    DnsClass::In,
                    10,
                    Rdata::A(Ipv4Addr::new(192, 0, 2, 91)),
                )],
                chain_min_ttl: None,
                meta: CacheEntryMeta {
                    responder: server_addr,
                    trust_negative_responses: true,
                    authenticated_data: false,
                },
            },
        );

        // At +5s paused Tokio time, cache hit returns immediately with TTL == 5s.
        tokio::time::advance(Duration::from_secs(5)).await;
        let mut ep_stream = pin!(resolver.resolve_endpoints(EndpointQuery {
            host: "paused-tokio.example.test".to_owned(),
            port: 443,
            address_family: crate::AddressFamily::Ipv4Only,
            selection: EndpointSelection::Initial,
            timeout: None,
        }));
        let ep = ep_stream.as_mut().next().await.unwrap().unwrap();
        assert_eq!(ep.ttl, Some(Duration::from_secs(5)));
        assert!(ep_stream.as_mut().next().await.is_none());

        // At +11s total paused Tokio time, cache entry expires and the lookup
        // hits the silent UDP server, timing out cleanly after exact 2s of
        // paused Tokio time.
        tokio::time::advance(Duration::from_secs(6)).await;
        let before = tokio::time::Instant::now();
        let err = resolver
            .resolve(
                ResolveRequest::new("paused-tokio.example.test", 443)
                    .with_address_family(crate::AddressFamily::Ipv4Only),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, crate::AioductError::Dns(DnsError::TimedOut)));
        assert_eq!(tokio::time::Instant::now(), before + Duration::from_secs(2));
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(start_paused = true)]
    async fn system_clock_dns_resolver_keeps_cache_and_uses_paused_execution_deadlines() {
        use crate::dns::cache::{CacheEntryMeta, CacheKey, CacheScope, PositiveEntryInput};
        use crate::dns::wire::{DnsClass, Name, Rdata, Record, RecordType};
        use crate::runtime::TokioRuntime;

        let silent_server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = silent_server.local_addr().unwrap();
        let cfg = DnsConfig::from_name_servers([NameServer::udp(server_addr).unwrap()])
            .with_lookup_order([LookupSource::Dns])
            .with_timeout(Duration::from_secs(2))
            .with_attempts(1)
            .with_cache_max_entries(16);

        let resolver = DnsResolver::from_config(cfg);
        let qname = Name::from_ascii("sys-paused-tokio.example.test.").unwrap();
        resolver.seed_positive_cache_for_test(
            CacheKey::new(qname.clone(), RecordType::A, CacheScope::Global),
            PositiveEntryInput {
                records: vec![Record::new(
                    qname,
                    DnsClass::In,
                    60,
                    Rdata::A(Ipv4Addr::new(192, 0, 2, 92)),
                )],
                chain_min_ttl: None,
                meta: CacheEntryMeta {
                    responder: server_addr,
                    trust_negative_responses: true,
                    authenticated_data: false,
                },
            },
        );

        // Advancing paused Tokio time by +120s must NOT expire the OS-clock cache.
        tokio::time::advance(Duration::from_secs(120)).await;
        let cached = resolver
            .resolve(
                ResolveRequest::new("sys-paused-tokio.example.test", 443)
                    .with_address_family(crate::AddressFamily::Ipv4Only),
            )
            .drive::<TokioRuntime>()
            .await
            .unwrap();
        assert_eq!(cached, vec!["192.0.2.92:443".parse().unwrap()]);

        // Uncached lookups still drive execution deadlines on Tokio's paused clock.
        let before = tokio::time::Instant::now();
        let err = resolver
            .resolve(
                ResolveRequest::new("sys-paused-miss.example.test", 443)
                    .with_address_family(crate::AddressFamily::Ipv4Only),
            )
            .drive::<TokioRuntime>()
            .await
            .unwrap_err();
        assert!(matches!(err, crate::AioductError::Dns(DnsError::TimedOut)));
        assert_eq!(tokio::time::Instant::now(), before + Duration::from_secs(2));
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
                    SmolTransport::now().plus(Duration::from_millis(100))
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
        // Empty, 1-byte (< 2-octet TXID), and >65535-byte queries are rejected
        // before touching any stream; exact 2-byte and 65535-byte boundary
        // frames encode cleanly.
        assert_eq!(
            FramedDnsQuery::encode(&[]).err(),
            Some(DnsError::Wire(
                crate::dns::DnsWireKind::InvalidTcpFrameLength
            ))
        );
        assert_eq!(
            FramedDnsQuery::encode(&[0x42]).err(),
            Some(DnsError::Framing(
                crate::dns::DnsFramingKind::QueryFrameTooShort { actual: 1 }
            ))
        );
        assert_eq!(
            FramedDnsQuery::encode(&vec![0u8; usize::from(u16::MAX) + 1]).err(),
            Some(DnsError::Wire(crate::dns::DnsWireKind::MessageTooLarge {
                len: usize::from(u16::MAX) + 1,
                max: usize::from(u16::MAX),
            }))
        );
        let min_query = FramedDnsQuery::encode(&[0x42, 0x24]).unwrap();
        assert_eq!(min_query.as_bytes(), &[0x00, 0x02, 0x42, 0x24]);
        assert_eq!(min_query.txid(), 0x4224);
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

    #[test]
    fn probe_route_handles_loopback_port_zero_unspecified_and_mapped_ipv4() {
        async fn verify_transport<T: DnsTransport>() {
            // Loopback IPv4 (including port 0 normalization) resolves to loopback source.
            let lo = T::probe_route("127.0.0.1:443".parse().unwrap())
                .await
                .expect("loopback IPv4 must be routable");
            assert!(lo.addr.is_loopback());
            let lo_port0 = T::probe_route("127.0.0.1:0".parse().unwrap())
                .await
                .expect("port 0 must normalize to non-zero port for probing");
            assert!(lo_port0.addr.is_loopback());

            // IPv4-mapped loopback probes over IPv4 and projects back to IPv4-mapped IPv6.
            let mapped = T::probe_route("[::ffff:127.0.0.1]:443".parse().unwrap())
                .await
                .expect("IPv4-mapped loopback must probe via IPv4");
            assert_eq!(
                mapped.addr,
                std::net::IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped())
            );

            // Unspecified targets (including IPv4-mapped) always return None.
            assert_eq!(T::probe_route("0.0.0.0:443".parse().unwrap()).await, None);
            assert_eq!(T::probe_route("[::]:443".parse().unwrap()).await, None);
            assert_eq!(
                T::probe_route("[::ffff:0.0.0.0]:443".parse().unwrap()).await,
                None
            );
        }

        // Verify AsyncIoTransport on FakeRuntime (no reactor threads required).
        FakeRuntime::enter(|rt| {
            rt.block_on(verify_transport::<TestAsyncIoTransport>());
        });

        // Verify TokioTransport works even on a time-only Tokio runtime (no enable_io).
        #[cfg(feature = "tokio")]
        {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap();
            rt.block_on(verify_transport::<TokioTransport>());
        }

        #[cfg(feature = "smol")]
        smol::block_on(verify_transport::<SmolTransport>());

        #[cfg(feature = "compio")]
        compio_runtime::Runtime::new()
            .unwrap()
            .block_on(verify_transport::<CompioTransport>());
    }

    #[test]
    fn bind_mdns_std_socket_avoids_port_5353_and_sets_ttl_255() {
        //= references/rfc/rfc6762.txt#section-5.1
        //= type=test
        //# These queries are typically
        //# done using a high-numbered ephemeral UDP source port, but regardless
        //# of whether they are sent from a dynamic port or from a fixed port,
        //# these queries MUST NOT be sent using UDP source port 5353, since
        //# using UDP source port 5353 signals the presence of a fully compliant
        //# Multicast DNS querier, as described below.
        let v4 = bind_mdns_std_socket(IpFamily::V4, SocketBlockingMode::NonBlocking)
            .expect("binding ephemeral IPv4 mDNS UDP socket must succeed");
        let v4_port = v4.local_addr().unwrap().port();
        assert_ne!(v4_port, 0);
        assert_ne!(v4_port, DEFAULT_MDNS_PORT);
        let v4_ref = socket2::SockRef::from(&v4);
        assert_eq!(v4_ref.ttl_v4().unwrap(), MDNS_IP_TTL);
        assert_eq!(v4_ref.multicast_ttl_v4().unwrap(), MDNS_IP_TTL);
        assert!(v4_ref.multicast_loop_v4().unwrap());

        if let Ok(v6) = bind_mdns_std_socket(IpFamily::V6, SocketBlockingMode::NonBlocking) {
            let v6_port = v6.local_addr().unwrap().port();
            assert_ne!(v6_port, 0);
            assert_ne!(v6_port, DEFAULT_MDNS_PORT);
            let v6_ref = socket2::SockRef::from(&v6);
            assert!(v6_ref.only_v6().unwrap());
            assert_eq!(v6_ref.unicast_hops_v6().unwrap(), MDNS_IP_TTL);
            assert_eq!(v6_ref.multicast_hops_v6().unwrap(), MDNS_IP_TTL);
            assert!(v6_ref.multicast_loop_v6().unwrap());
        }
    }

    #[test]
    fn mdns_transport_adapters_roundtrip_and_configure_multicast_if() {
        async fn verify_mdns<T: DnsTransport>() {
            let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let peer_addr = peer.local_addr().unwrap();
            let sock = T::mdns_bind(IpFamily::V4).await.unwrap();
            let _ = T::mdns_set_multicast_if_v4(&sock, Ipv4Addr::LOCALHOST);
            let (sent, mut buf) = T::mdns_send_to(&sock, b"mdns-ping".to_vec(), peer_addr).await;
            assert_eq!(sent.unwrap(), 9);
            assert_eq!(buf, b"mdns-ping");

            let mut recv_buf = [0u8; 32];
            let (n, from) = peer.recv_from(&mut recv_buf).unwrap();
            assert_eq!(&recv_buf[..n], b"mdns-ping");
            assert_ne!(from.port(), DEFAULT_MDNS_PORT);
            peer.send_to(b"mdns-pong", from).unwrap();

            buf.clear();
            let (recv_res, returned) = T::mdns_recv_from(&sock, buf).await;
            let (len, reply_from) = recv_res.unwrap();
            assert_eq!(&returned[..len], b"mdns-pong");
            assert_eq!(reply_from, peer_addr);
            assert!(returned.capacity() >= MDNS_MAX_RECV_BUF_LEN);

            if let Ok(v6_sock) = T::mdns_bind(IpFamily::V6).await {
                // Exercise `IPV6_MULTICAST_IF` wiring (index 0 resets to OS default).
                let _ = T::mdns_set_multicast_if_v6(&v6_sock, 0);
            }
        }

        FakeRuntime::enter(|rt| {
            rt.block_on(verify_mdns::<TestAsyncIoTransport>());
        });

        #[cfg(feature = "tokio")]
        {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(verify_mdns::<TokioTransport>());
        }

        #[cfg(feature = "smol")]
        smol::block_on(verify_mdns::<SmolTransport>());

        #[cfg(feature = "compio")]
        compio_runtime::Runtime::new()
            .unwrap()
            .block_on(verify_mdns::<CompioTransport>());
    }

    #[cfg(feature = "compio")]
    #[test]
    fn compio_transport_entry_points_return_unsupported_outside_compio_runtime() {
        FakeRuntime::enter(|rt| {
            rt.block_on(async {
                let target: SocketAddr = "127.0.0.1:53".parse().unwrap();
                assert_eq!(
                    CompioTransport::mdns_bind(IpFamily::V4)
                        .await
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::Unsupported
                );
                assert_eq!(
                    CompioTransport::udp_connect(target)
                        .await
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::Unsupported
                );
                assert_eq!(
                    CompioTransport::tcp_connect(target)
                        .await
                        .err()
                        .expect("tcp_connect outside Compio runtime must fail")
                        .kind(),
                    io::ErrorKind::Unsupported
                );
                let query = FramedDnsQuery::encode(&[0u8; 12]).unwrap();
                let err = CompioTransport::tcp_exchange(target, query)
                    .await
                    .unwrap_err();
                assert!(
                    matches!(
                        err,
                        DnsError::Connect {
                            kind: io::ErrorKind::Unsupported,
                            ..
                        }
                    ),
                    "expected Connect(Unsupported) outside Compio runtime, got {err:?}"
                );
            });
        });
    }
}
