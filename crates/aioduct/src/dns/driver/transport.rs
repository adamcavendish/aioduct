//! Thin runtime-specific UDP, TCP, and timer adapters implementing
//! [`DnsTransport`] without requiring `+ Send`.

#![forbid(unsafe_code)]

use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use crate::dns::machine::exchange::ExchangeTransportError;
use crate::dns::wire::TCP_LENGTH_PREFIX_LEN;

/// Maximum UDP datagram receive buffer capacity in octets (covers EDNS0 replies
/// up to 4096 bytes while keeping per-exchange allocations bounded).
pub(super) const UDP_RECV_BUF_LEN: usize = 4096;

/// Internal transport adapter driving UDP/TCP DNS exchanges and timers for one
/// async runtime.
///
/// Intentionally carries no `+ Send` bound so both `Send` poll-based runtimes
/// (`tokio`, `smol`, `async-io`) and `!Send` completion-based runtimes
/// (`compio`) share one unified generic driver loop.
pub(super) trait DnsTransport: 'static {
    /// Runtime-native connected UDP socket handle.
    type UdpSocket: 'static;
    /// Runtime-native sleep future.
    type Sleep: Future<Output = ()>;

    /// Sleep for `duration`.
    fn sleep(duration: Duration) -> Self::Sleep;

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

    /// Connect over TCP to `server`, transmit a 2-byte length-prefixed DNS
    /// query frame, and read one complete 2-byte length-prefixed DNS response
    /// payload (RFC 1035 §4.2.2, RFC 7766).
    fn tcp_exchange(
        server: SocketAddr,
        framed_packet: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, ExchangeTransportError>>;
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

fn map_connect_error(err: io::Error) -> ExchangeTransportError {
    ExchangeTransportError::Connect {
        message: err.to_string(),
    }
}

fn map_io_error(err: io::Error) -> ExchangeTransportError {
    ExchangeTransportError::Io {
        message: err.to_string(),
    }
}

fn map_read_error(err: io::Error) -> ExchangeTransportError {
    if err.kind() == io::ErrorKind::UnexpectedEof {
        ExchangeTransportError::UnexpectedEof
    } else {
        ExchangeTransportError::Io {
            message: err.to_string(),
        }
    }
}

fn zero_length_frame_error() -> ExchangeTransportError {
    ExchangeTransportError::Framing {
        message: "DNS TCP response carried zero-length frame".to_owned(),
    }
}

/// Runtime-independent sleep future backed by `async_io::Timer`.
pub(super) struct TimerSleep(async_io::Timer);

impl TimerSleep {
    pub(super) fn after(duration: Duration) -> Self {
        Self(async_io::Timer::after(duration))
    }
}

impl Future for TimerSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match Pin::new(&mut self.0).poll(cx) {
            Poll::Ready(_) => Poll::Ready(()),
            Poll::Pending => Poll::Pending,
        }
    }
}

// ── Tokio adapter ────────────────────────────────────────────────────────────

#[cfg(feature = "tokio")]
pub(super) struct TokioTransport;

#[cfg(feature = "tokio")]
impl DnsTransport for TokioTransport {
    type UdpSocket = tokio::net::UdpSocket;
    type Sleep = tokio::time::Sleep;

    fn sleep(duration: Duration) -> Self::Sleep {
        tokio::time::sleep(duration)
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

    async fn tcp_exchange(
        server: SocketAddr,
        framed_packet: Vec<u8>,
    ) -> Result<Vec<u8>, ExchangeTransportError> {
        let mut stream = tokio::net::TcpStream::connect(server)
            .await
            .map_err(map_connect_error)?;
        let _ = stream.set_nodelay(true);
        tokio::io::AsyncWriteExt::write_all(&mut stream, &framed_packet)
            .await
            .map_err(map_io_error)?;
        let mut len_buf = [0u8; TCP_LENGTH_PREFIX_LEN];
        tokio::io::AsyncReadExt::read_exact(&mut stream, &mut len_buf)
            .await
            .map_err(map_read_error)?;
        let frame_len = usize::from(u16::from_be_bytes(len_buf));
        if frame_len == 0 {
            return Err(zero_length_frame_error());
        }
        let mut payload = vec![0u8; frame_len];
        tokio::io::AsyncReadExt::read_exact(&mut stream, &mut payload)
            .await
            .map_err(map_read_error)?;
        Ok(payload)
    }
}

// ── Smol adapter ─────────────────────────────────────────────────────────────

#[cfg(feature = "smol")]
pub(super) struct SmolTransport;

#[cfg(feature = "smol")]
impl DnsTransport for SmolTransport {
    type UdpSocket = smol::net::UdpSocket;
    type Sleep = TimerSleep;

    fn sleep(duration: Duration) -> Self::Sleep {
        TimerSleep::after(duration)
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

    async fn tcp_exchange(
        server: SocketAddr,
        framed_packet: Vec<u8>,
    ) -> Result<Vec<u8>, ExchangeTransportError> {
        let mut stream = smol::net::TcpStream::connect(server)
            .await
            .map_err(map_connect_error)?;
        let _ = stream.set_nodelay(true);
        smol::io::AsyncWriteExt::write_all(&mut stream, &framed_packet)
            .await
            .map_err(map_io_error)?;
        smol::io::AsyncWriteExt::flush(&mut stream)
            .await
            .map_err(map_io_error)?;
        let mut len_buf = [0u8; TCP_LENGTH_PREFIX_LEN];
        smol::io::AsyncReadExt::read_exact(&mut stream, &mut len_buf)
            .await
            .map_err(map_read_error)?;
        let frame_len = usize::from(u16::from_be_bytes(len_buf));
        if frame_len == 0 {
            return Err(zero_length_frame_error());
        }
        let mut payload = vec![0u8; frame_len];
        smol::io::AsyncReadExt::read_exact(&mut stream, &mut payload)
            .await
            .map_err(map_read_error)?;
        Ok(payload)
    }
}

// ── Compio adapter (native completion-based io_uring / IOCP, owned buffers) ──

#[cfg(feature = "compio")]
pub(super) struct CompioTransport;

#[cfg(feature = "compio")]
impl DnsTransport for CompioTransport {
    type UdpSocket = compio_net::UdpSocket;
    type Sleep = TimerSleep;

    fn sleep(duration: Duration) -> Self::Sleep {
        TimerSleep::after(duration)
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

    async fn tcp_exchange(
        server: SocketAddr,
        framed_packet: Vec<u8>,
    ) -> Result<Vec<u8>, ExchangeTransportError> {
        let mut stream = compio_net::TcpStream::connect(server)
            .await
            .map_err(map_connect_error)?;
        let _ = stream.set_nodelay(true);
        compio_io::AsyncWriteExt::write_all(&mut stream, framed_packet)
            .await
            .0
            .map_err(map_io_error)?;
        let len_res =
            compio_io::AsyncReadExt::read_exact(&mut stream, [0u8; TCP_LENGTH_PREFIX_LEN]).await;
        len_res.0.map_err(map_read_error)?;
        let frame_len = usize::from(u16::from_be_bytes(len_res.1));
        if frame_len == 0 {
            return Err(zero_length_frame_error());
        }
        // `Box<[u8]>` has exact `buf_capacity() == frame_len` so `read_exact`
        // reads the exact DNS frame length without over-reading spare capacity.
        let payload_buf = vec![0u8; frame_len].into_boxed_slice();
        let payload_res = compio_io::AsyncReadExt::read_exact(&mut stream, payload_buf).await;
        payload_res.0.map_err(map_read_error)?;
        Ok(payload_res.1.into_vec())
    }
}

// ── Generic async-io fallback adapter (custom RuntimeCompletion runtimes) ────

pub(super) struct AsyncIoTransport;

impl DnsTransport for AsyncIoTransport {
    type UdpSocket = async_io::Async<std::net::UdpSocket>;
    type Sleep = TimerSleep;

    fn sleep(duration: Duration) -> Self::Sleep {
        TimerSleep::after(duration)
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

    async fn tcp_exchange(
        server: SocketAddr,
        framed_packet: Vec<u8>,
    ) -> Result<Vec<u8>, ExchangeTransportError> {
        let stream = async_io::Async::<std::net::TcpStream>::connect(server)
            .await
            .map_err(map_connect_error)?;
        let _ = stream.get_ref().set_nodelay(true);

        async_io_write_all(&stream, &framed_packet)
            .await
            .map_err(map_io_error)?;

        let mut len_buf = [0u8; TCP_LENGTH_PREFIX_LEN];
        async_io_read_exact(&stream, &mut len_buf)
            .await
            .map_err(map_read_error)?;
        let frame_len = usize::from(u16::from_be_bytes(len_buf));
        if frame_len == 0 {
            return Err(zero_length_frame_error());
        }

        let mut payload = vec![0u8; frame_len];
        async_io_read_exact(&stream, &mut payload)
            .await
            .map_err(map_read_error)?;
        Ok(payload)
    }
}

async fn async_io_write_all(
    stream: &async_io::Async<std::net::TcpStream>,
    buf: &[u8],
) -> io::Result<()> {
    let mut written = 0;
    while let Some(remaining) = buf.get(written..) {
        if remaining.is_empty() {
            break;
        }
        match stream
            .write_with(|inner| io::Write::write(&mut &*inner, remaining))
            .await
        {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write complete DNS TCP frame",
                ));
            }
            Ok(n) => written += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

async fn async_io_read_exact(
    stream: &async_io::Async<std::net::TcpStream>,
    buf: &mut [u8],
) -> io::Result<()> {
    let mut read = 0;
    while let Some(remaining) = buf.get_mut(read..) {
        if remaining.is_empty() {
            break;
        }
        match stream
            .read_with(|inner| io::Read::read(&mut &*inner, remaining))
            .await
        {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "DNS peer closed TCP connection prematurely",
                ));
            }
            Ok(n) => read += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        smol::block_on(
            verify_connected_udp_enforces_four_tuple::<AsyncIoTransport>(|sock| {
                sock.get_ref().local_addr()
            }),
        );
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
            let client = AsyncIoTransport::udp_connect(peer_addr).await.unwrap();
            let client_local = client.get_ref().local_addr().unwrap();
            assert!(client_local.is_ipv6());
            assert!(!client_local.ip().is_unspecified());
            assert_eq!(client_local.ip(), Ipv6Addr::LOCALHOST);
            assert_ne!(client_local.port(), 0);

            let (send_res, _) = AsyncIoTransport::udp_send(&client, b"v6ping".to_vec()).await;
            assert_eq!(send_res.unwrap(), 6);

            let mut peer_buf = [0u8; 32];
            let (n, observed_client) = peer.recv_from(&mut peer_buf).unwrap();
            assert_eq!(&peer_buf[..n], b"v6ping");
            assert_eq!(observed_client, client_local);

            let _ = rogue.send_to(b"rogue", client_local);
            peer.send_to(b"v6pong", client_local).unwrap();
            let (recv_res, buf) = AsyncIoTransport::udp_recv(&client, Vec::with_capacity(64)).await;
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
    fn timer_sleep_completes_and_error_mappers_classify_transport_errors() {
        smol::block_on(async {
            TimerSleep::after(Duration::from_millis(2)).await;
        });

        let connect_err =
            map_connect_error(io::Error::new(io::ErrorKind::ConnectionRefused, "refused"));
        assert!(matches!(
            connect_err,
            ExchangeTransportError::Connect { .. }
        ));

        let io_err = map_io_error(io::Error::new(io::ErrorKind::BrokenPipe, "broken"));
        assert!(matches!(io_err, ExchangeTransportError::Io { .. }));

        assert_eq!(
            map_read_error(io::Error::new(io::ErrorKind::UnexpectedEof, "eof")),
            ExchangeTransportError::UnexpectedEof
        );
        let reset_err = map_read_error(io::Error::new(io::ErrorKind::ConnectionReset, "reset"));
        assert!(matches!(reset_err, ExchangeTransportError::Io { .. }));
    }

    async fn verify_tcp_connect_refused_and_early_eof<T: DnsTransport>() {
        // Closed TCP port yields `ExchangeTransportError::Connect`.
        let closed_addr = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap()
        };
        let connect_err = T::tcp_exchange(closed_addr, vec![0, 4, 1, 2, 3, 4])
            .await
            .unwrap_err();
        assert!(
            matches!(connect_err, ExchangeTransportError::Connect { .. }),
            "expected Connect error on closed port, got {connect_err:?}"
        );

        // Peer that accepts, reads the request, and immediately closes before
        // sending the 2-byte frame length yields `ExchangeTransportError::UnexpectedEof`.
        let eof_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let eof_addr = eof_listener.local_addr().unwrap();
        let eof_peer = std::thread::spawn(move || {
            let (mut stream, _) = eof_listener.accept().unwrap();
            let mut req = [0u8; 6];
            let _ = io::Read::read_exact(&mut stream, &mut req);
            drop(stream);
        });
        let eof_err = T::tcp_exchange(eof_addr, vec![0, 4, 1, 2, 3, 4])
            .await
            .unwrap_err();
        eof_peer.join().unwrap();
        assert!(
            matches!(
                eof_err,
                ExchangeTransportError::UnexpectedEof | ExchangeTransportError::Io { .. }
            ),
            "expected UnexpectedEof/Io on early close, got {eof_err:?}"
        );
    }

    #[test]
    fn async_io_tcp_connect_refused_early_eof_and_rst() {
        smol::block_on(async {
            verify_tcp_connect_refused_and_early_eof::<AsyncIoTransport>().await;

            // Peer reads the query frame, then sets SO_LINGER(0) and closes to
            // force TCP RST (`ConnectionReset`) during `async_io_read_exact`.
            let rst_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let rst_addr = rst_listener.local_addr().unwrap();
            let rst_peer = std::thread::spawn(move || {
                let (mut stream, _) = rst_listener.accept().unwrap();
                let mut req = [0u8; 6];
                let _ = io::Read::read_exact(&mut stream, &mut req);
                let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
                drop(stream);
            });
            let rst_err = AsyncIoTransport::tcp_exchange(rst_addr, vec![0, 4, 1, 2, 3, 4])
                .await
                .unwrap_err();
            rst_peer.join().unwrap();
            assert!(
                matches!(
                    rst_err,
                    ExchangeTransportError::Io { .. } | ExchangeTransportError::UnexpectedEof
                ),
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
                std::pin::pin!(TimerSleep::after(Duration::from_millis(100))),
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
}
