//! Abstract UDP socket traits and Tokio OS UDP adapter built on `quinn-udp`.

use std::fmt::{self, Debug};
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::pin::Pin;
use std::sync::Arc;
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};

use quinn_udp::{BATCH_SIZE, UdpSockRef, UdpSocketState};
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{WSAEINVAL, WSAENOBUFS};

/// Platform `recvmmsg` batch size exposed by `quinn-udp`.
pub(super) const UDP_BATCH_SIZE: usize = BATCH_SIZE;

const MAX_EINTR_RETRIES: usize = 8;
const MAX_POLL_SEND_RETRIES: usize = 4;

/// Explicit Congestion Notification (ECN) codepoint carried in IP headers.
#[repr(u8)]
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum EcnCodepoint {
    Ect0 = 0b10,
    Ect1 = 0b01,
    Ce = 0b11,
}

/// Outgoing UDP datagram (or GSO batch) passed to [`ServerUdpSender::poll_send`].
#[derive(Debug, Clone)]
pub struct UdpTransmit<'a> {
    pub destination: SocketAddr,
    pub ecn: Option<EcnCodepoint>,
    pub contents: &'a [u8],
    pub segment_size: Option<usize>,
    pub src_ip: Option<IpAddr>,
}

/// Metadata describing one buffer populated by [`ServerUdpSocket::poll_recv`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct UdpRecvMeta {
    pub addr: SocketAddr,
    pub len: usize,
    pub stride: usize,
    pub ecn: Option<EcnCodepoint>,
    pub dst_ip: Option<IpAddr>,
}

impl Default for UdpRecvMeta {
    fn default() -> Self {
        Self {
            addr: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
            len: 0,
            stride: 0,
            ecn: None,
            dst_ip: None,
        }
    }
}

/// Per-connection asynchronous UDP transmit handle.
pub trait ServerUdpSender: Send + Debug + 'static {
    fn poll_send(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        transmit: &UdpTransmit<'_>,
    ) -> Poll<io::Result<()>>;
}

/// Abstract non-blocking UDP socket backing a server [`Endpoint`](super::Endpoint).
pub trait ServerUdpSocket: Send + Sync + Debug + 'static {
    fn create_sender(self: Arc<Self>) -> Pin<Box<dyn ServerUdpSender>>;

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [UdpRecvMeta],
    ) -> Poll<io::Result<usize>>;

    fn local_addr(&self) -> io::Result<SocketAddr>;

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        true
    }
}

pub(super) fn ecn_from_proto(ecn: Option<quinn_proto::EcnCodepoint>) -> Option<EcnCodepoint> {
    ecn.map(|code| match code {
        quinn_proto::EcnCodepoint::Ect0 => EcnCodepoint::Ect0,
        quinn_proto::EcnCodepoint::Ect1 => EcnCodepoint::Ect1,
        quinn_proto::EcnCodepoint::Ce => EcnCodepoint::Ce,
    })
}

pub(super) fn ecn_to_proto(ecn: Option<EcnCodepoint>) -> Option<quinn_proto::EcnCodepoint> {
    ecn.map(|code| match code {
        EcnCodepoint::Ect0 => quinn_proto::EcnCodepoint::Ect0,
        EcnCodepoint::Ect1 => quinn_proto::EcnCodepoint::Ect1,
        EcnCodepoint::Ce => quinn_proto::EcnCodepoint::Ce,
    })
}

fn ecn_to_udp(ecn: Option<EcnCodepoint>) -> Option<quinn_udp::EcnCodepoint> {
    ecn.map(|code| match code {
        EcnCodepoint::Ect0 => quinn_udp::EcnCodepoint::Ect0,
        EcnCodepoint::Ect1 => quinn_udp::EcnCodepoint::Ect1,
        EcnCodepoint::Ce => quinn_udp::EcnCodepoint::Ce,
    })
}

fn ecn_from_udp(ecn: Option<quinn_udp::EcnCodepoint>) -> Option<EcnCodepoint> {
    ecn.map(|code| match code {
        quinn_udp::EcnCodepoint::Ect0 => EcnCodepoint::Ect0,
        quinn_udp::EcnCodepoint::Ect1 => EcnCodepoint::Ect1,
        quinn_udp::EcnCodepoint::Ce => EcnCodepoint::Ce,
    })
}

fn try_send_os<'a>(
    state: &UdpSocketState,
    sock: impl Fn() -> UdpSockRef<'a>,
    transmit: &UdpTransmit<'_>,
    #[cfg(windows)] uso_disabled: &AtomicBool,
) -> io::Result<()> {
    let udp_tx = quinn_udp::Transmit {
        destination: transmit.destination,
        ecn: ecn_to_udp(transmit.ecn),
        contents: transmit.contents,
        segment_size: transmit.segment_size,
        src_ip: transmit.src_ip,
    };
    for attempt in 0..MAX_EINTR_RETRIES {
        match state.try_send(sock(), &udp_tx) {
            Ok(()) => return Ok(()),
            Err(err)
                if err.kind() == io::ErrorKind::Interrupted && attempt + 1 < MAX_EINTR_RETRIES =>
            {
                continue;
            }
            Err(err) if quinn_udp::is_msg_size_err(&err) => return Ok(()),
            #[cfg(unix)]
            Err(err) if err.raw_os_error() == Some(libc::ENOBUFS) => return Ok(()),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Err(err)
                if transmit.segment_size.is_some()
                    && matches!(err.raw_os_error(), Some(libc::EIO | libc::EINVAL)) =>
            {
                return Ok(());
            }
            #[cfg(windows)]
            Err(err) if err.raw_os_error() == Some(WSAENOBUFS) => return Ok(()),
            #[cfg(windows)]
            Err(err)
                if transmit.segment_size.is_some() && err.raw_os_error() == Some(WSAEINVAL) =>
            {
                uso_disabled.store(true, Ordering::Relaxed);
                return Ok(());
            }
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::from(io::ErrorKind::Interrupted))
}

fn recv_os<'a>(
    state: &UdpSocketState,
    sock: impl Fn() -> UdpSockRef<'a>,
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [UdpRecvMeta],
) -> io::Result<usize> {
    let count = bufs.len().min(meta.len()).min(BATCH_SIZE);
    if count == 0 {
        return Ok(0);
    }
    let mut raw_meta = [quinn_udp::RecvMeta::default(); BATCH_SIZE];
    for attempt in 0..MAX_EINTR_RETRIES {
        match state.recv(sock(), &mut bufs[..count], &mut raw_meta[..count]) {
            Ok(n) => {
                let n = n.min(count);
                for (dst, src) in meta.iter_mut().zip(raw_meta.iter()).take(n) {
                    *dst = UdpRecvMeta {
                        addr: src.addr,
                        len: src.len,
                        stride: src.stride,
                        ecn: ecn_from_udp(src.ecn),
                        dst_ip: src.dst_ip,
                    };
                }
                return Ok(n);
            }
            Err(err)
                if err.kind() == io::ErrorKind::Interrupted && attempt + 1 < MAX_EINTR_RETRIES =>
            {
                continue;
            }
            Err(err) if quinn_udp::is_msg_size_err(&err) => {
                if attempt + 1 < MAX_EINTR_RETRIES {
                    continue;
                }
                return Ok(0);
            }
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::from(io::ErrorKind::Interrupted))
}

/// Tokio-backed OS UDP socket using `quinn-udp` for ECN/GSO/GRO metadata.
#[derive(Debug)]
pub struct TokioUdpSocket {
    io: tokio::net::UdpSocket,
    state: UdpSocketState,
    #[cfg(windows)]
    uso_disabled: AtomicBool,
}

impl TokioUdpSocket {
    pub fn from_std(socket: UdpSocket) -> io::Result<Self> {
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Tokio server UDP socket requires an active Tokio runtime",
            ));
        }
        let state = UdpSocketState::new(UdpSockRef::from(&socket))?;
        let io = tokio::net::UdpSocket::from_std(socket)?;
        Ok(Self {
            io,
            state,
            #[cfg(windows)]
            uso_disabled: AtomicBool::new(false),
        })
    }

    fn try_send_once(&self, transmit: &UdpTransmit<'_>) -> io::Result<()> {
        self.io.try_io(tokio::io::Interest::WRITABLE, || {
            try_send_os(
                &self.state,
                || UdpSockRef::from(&self.io),
                transmit,
                #[cfg(windows)]
                &self.uso_disabled,
            )
        })
    }
}

type TokioWritableFuture = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

struct TokioUdpSender {
    socket: Arc<TokioUdpSocket>,
    // Use Tokio's multi-waiter `UdpSocket::writable()` (not single-waker
    // `poll_send_ready`) so multiple server connections sharing one socket
    // never overwrite each other's write-readiness wakers under backpressure.
    wait_writable: Option<TokioWritableFuture>,
}

impl fmt::Debug for TokioUdpSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokioUdpSender")
            .field("waiting", &self.wait_writable.is_some())
            .finish_non_exhaustive()
    }
}

impl ServerUdpSender for TokioUdpSender {
    fn poll_send(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        transmit: &UdpTransmit<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        for _ in 0..MAX_POLL_SEND_RETRIES {
            if let Some(wait) = this.wait_writable.as_mut() {
                let res = ready!(Pin::new(wait).poll(cx));
                this.wait_writable = None;
                res?;
            }
            match this.socket.try_send_once(transmit) {
                Ok(()) => return Poll::Ready(Ok(())),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    let socket = Arc::clone(&this.socket);
                    this.wait_writable = Some(Box::pin(async move { socket.io.writable().await }));
                }
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl ServerUdpSocket for TokioUdpSocket {
    fn create_sender(self: Arc<Self>) -> Pin<Box<dyn ServerUdpSender>> {
        Box::pin(TokioUdpSender {
            socket: self,
            wait_writable: None,
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [UdpRecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.io.poll_recv_ready(cx))?;
            match self.io.try_io(tokio::io::Interest::READABLE, || {
                recv_os(&self.state, || UdpSockRef::from(&self.io), bufs, meta)
            }) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        #[cfg(windows)]
        if self.uso_disabled.load(Ordering::Relaxed) {
            return 1;
        }
        self.state.max_gso_segments().max(1)
    }

    fn max_receive_segments(&self) -> usize {
        self.state.gro_segments().max(1)
    }

    fn may_fragment(&self) -> bool {
        self.state.may_fragment()
    }
}
