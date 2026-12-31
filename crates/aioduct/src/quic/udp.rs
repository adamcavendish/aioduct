//! OS UDP socket adapters built on `quinn-udp` for `tokio`, `smol`, and any
//! custom [`RuntimePoll`] implementation.

#![forbid(unsafe_code)]

#[cfg(all(feature = "http3", feature = "rustls"))]
use std::fmt;
use std::future::Future;
use std::io;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::io::IoSliceMut;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::net::{SocketAddr, UdpSocket};
use std::pin::Pin;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::sync::Arc;
#[cfg(all(windows, feature = "http3", feature = "rustls"))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};

#[cfg(all(feature = "http3", feature = "rustls"))]
use quinn_udp::{BATCH_SIZE, UdpSockRef, UdpSocketState};
#[cfg(all(windows, feature = "http3", feature = "rustls"))]
use windows_sys::Win32::Networking::WinSock::{WSAEINVAL, WSAENOBUFS};

#[cfg(all(feature = "tokio", feature = "http3", feature = "rustls"))]
use super::runtime::is_tokio_runtime;
use super::udp_api::EcnCodepoint;
#[cfg(all(feature = "http3", feature = "rustls"))]
use super::udp_api::{H3UdpSender, H3UdpSocket, UdpRecvMeta, UdpTransmit};
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::runtime::RuntimePoll;

/// Maximum consecutive `EINTR` retries before bubbling up the error.
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) const MAX_EINTR_RETRIES: usize = 8;

/// Maximum consecutive `WouldBlock` -> immediately-ready retries inside a
/// single `poll_send` call before yielding to the executor.
pub(super) const MAX_POLL_SEND_RETRIES: usize = 4;

#[cfg(all(feature = "http3", feature = "rustls"))]
fn ecn_to_udp(ecn: Option<EcnCodepoint>) -> Option<quinn_udp::EcnCodepoint> {
    ecn.map(|code| match code {
        EcnCodepoint::Ect0 => quinn_udp::EcnCodepoint::Ect0,
        EcnCodepoint::Ect1 => quinn_udp::EcnCodepoint::Ect1,
        EcnCodepoint::Ce => quinn_udp::EcnCodepoint::Ce,
    })
}

#[cfg(all(feature = "http3", feature = "rustls"))]
fn ecn_from_udp(ecn: Option<quinn_udp::EcnCodepoint>) -> Option<EcnCodepoint> {
    ecn.map(|code| match code {
        quinn_udp::EcnCodepoint::Ect0 => EcnCodepoint::Ect0,
        quinn_udp::EcnCodepoint::Ect1 => EcnCodepoint::Ect1,
        quinn_udp::EcnCodepoint::Ce => EcnCodepoint::Ce,
    })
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

#[cfg(all(feature = "http3", feature = "rustls"))]
fn to_udp_transmit<'a>(transmit: &UdpTransmit<'a>) -> quinn_udp::Transmit<'a> {
    quinn_udp::Transmit {
        destination: transmit.destination,
        ecn: ecn_to_udp(transmit.ecn),
        contents: transmit.contents,
        segment_size: transmit.segment_size,
        src_ip: transmit.src_ip,
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
fn copy_recv_meta(src: &[quinn_udp::RecvMeta], dst: &mut [UdpRecvMeta], count: usize) {
    for (out, item) in dst.iter_mut().zip(src.iter()).take(count) {
        *out = UdpRecvMeta {
            addr: item.addr,
            len: item.len,
            stride: item.stride,
            ecn: ecn_from_udp(item.ecn),
            dst_ip: item.dst_ip,
        };
    }
}

/// Classify a `quinn_udp::UdpSocketState::try_send` error:
/// - retry `EINTR` up to `MAX_EINTR_RETRIES`
/// - discard `EMSGSIZE`/`WSAEMSGSIZE` (DPLPMTUD probe or path MTU shrink / GSO
///   batch oversize, RFC 9000 §14.3) so QUIC loss/MTU recovery handles it
/// - treat transient BSD/macOS `ENOBUFS` and Linux GSO downgrade `EIO`/`EINVAL`
///   as packet loss so QUIC congestion control recovers without stalling
/// - propagate `WouldBlock` and all real fatal UDP errors immediately.
#[cfg(all(feature = "http3", feature = "rustls"))]
fn try_send_os<'a>(
    state: &UdpSocketState,
    sock: impl Fn() -> UdpSockRef<'a>,
    transmit: &UdpTransmit<'_>,
    #[cfg(windows)] uso_disabled: &AtomicBool,
) -> io::Result<()> {
    let udp_tx = to_udp_transmit(transmit);
    for attempt in 0..MAX_EINTR_RETRIES {
        match state.try_send(sock(), &udp_tx) {
            Ok(()) => return Ok(()),
            Err(err)
                if err.kind() == io::ErrorKind::Interrupted && attempt + 1 < MAX_EINTR_RETRIES =>
            {
                continue;
            }
            Err(err) if quinn_udp::is_msg_size_err(&err) => {
                // RFC 9000 §14.3: oversized DPLPMTUD probes or mid-flight MTU
                // shrinkage on single datagrams or GSO batches are treated as
                // packet loss so QUIC black-hole / MTUD recovery shrinks MTU.
                return Ok(());
            }
            #[cfg(unix)]
            Err(err) if err.raw_os_error() == Some(libc::ENOBUFS) => {
                // BSD/macOS UDP sockets signal momentary kernel mbuf exhaustion
                // with ENOBUFS without triggering writable readiness events;
                // drop the datagram and let QUIC congestion control recover.
                return Ok(());
            }
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Err(err)
                if transmit.segment_size.is_some()
                    && matches!(err.raw_os_error(), Some(libc::EIO | libc::EINVAL)) =>
            {
                // `quinn-udp` disables GSO on EIO/EINVAL for subsequent sends;
                // treat this already-scheduled GSO batch as dropped.
                return Ok(());
            }
            #[cfg(windows)]
            Err(err) if err.raw_os_error() == Some(WSAENOBUFS) => {
                // WSAENOBUFS: momentary kernel buffer exhaustion without a
                // writable readiness notification; drop and let QUIC recover.
                return Ok(());
            }
            #[cfg(windows)]
            Err(err)
                if transmit.segment_size.is_some() && err.raw_os_error() == Some(WSAEINVAL) =>
            {
                // Unlike Linux (where `quinn-udp` lowers `max_gso_segments` on
                // EIO/EINVAL), Windows `quinn-udp` keeps advertising 512 USO
                // segments after `WSAEINVAL`. Permanently disable USO on this
                // socket so subsequent transmits fall back to single datagrams
                // instead of silently blackholing every segmented batch.
                uso_disabled.store(true, Ordering::Relaxed);
                return Ok(());
            }
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::from(io::ErrorKind::Interrupted))
}

#[cfg(all(feature = "http3", feature = "rustls"))]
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
                copy_recv_meta(&raw_meta, meta, n);
                return Ok(n);
            }
            Err(err)
                if err.kind() == io::ErrorKind::Interrupted && attempt + 1 < MAX_EINTR_RETRIES =>
            {
                continue;
            }
            Err(err) if quinn_udp::is_msg_size_err(&err) => {
                // On Windows `WSARecvMsg` surfaces `WSAEMSGSIZE` for an
                // oversized/truncated datagram whereas Unix skips `MSG_TRUNC`
                // inside `quinn-udp`. Discard it instead of tearing down the
                // entire shared endpoint.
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

/// Wrap a standard OS [`std::net::UdpSocket`] into an exclusively owned
/// [`H3UdpSocket`] backed by the reactor for runtime `R`.
///
/// Available on native targets with the `http3` and `rustls` features enabled.
/// Use this inside custom [`H3UdpSocketFactory`](super::H3UdpSocketFactory)
/// implementations (such as hybrid DPDK/kernel transports or test wrappers)
/// that need standard OS UDP fallback sockets without depending on any
/// third-party QUIC runtime crate. Convert the returned `Box<dyn H3UdpSocket>`
/// to `Arc<dyn H3UdpSocket>` via `Arc::from(...)` when returning from
/// `H3UdpSocketFactory::bind_shared`, or return it directly from
/// `H3UdpSocketFactory::bind_exclusive`.
///
/// When `R` is `TokioRuntime`, this registers the socket with the active Tokio
/// reactor. For `SmolRuntime` and custom [`RuntimePoll`] runtimes, this uses
/// `async-io` directly.
///
/// # Errors
///
/// Returns [`io::ErrorKind::Unsupported`] if `R` is `TokioRuntime` and no Tokio
/// runtime is currently entered, or propagates any OS socket configuration or
/// reactor registration error.
#[cfg(all(feature = "http3", feature = "rustls"))]
pub fn wrap_h3_udp_socket<R: RuntimePoll>(socket: UdpSocket) -> io::Result<Box<dyn H3UdpSocket>> {
    #[cfg(feature = "tokio")]
    if is_tokio_runtime::<R>() {
        return Ok(Box::new(TokioUdpSocket::from_std(socket)?));
    }
    wrap_async_io_udp_socket(socket)
}

/// Wrap a standard OS [`std::net::UdpSocket`] with `async-io` for non-Tokio
/// poll runtimes and custom non-Compio local runtimes.
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) fn wrap_async_io_udp_socket(socket: UdpSocket) -> io::Result<Box<dyn H3UdpSocket>> {
    Ok(Box::new(AsyncIoUdpSocket::from_std(socket)?))
}

/// Shared fast-path + multi-waiter backpressure send loop for OS UDP senders.
///
/// Clears `wait_writable` on every `Poll::Ready` (both `Ok` and `Err`) before
/// propagating errors so reusing a sender after a failed wait never re-polls a
/// completed future.
pub(super) fn poll_send_loop<F: Future<Output = io::Result<()>> + Unpin>(
    wait_writable: &mut Option<F>,
    cx: &mut Context<'_>,
    mut try_send: impl FnMut() -> io::Result<()>,
    mut make_wait: impl FnMut() -> F,
) -> Poll<io::Result<()>> {
    for _ in 0..MAX_POLL_SEND_RETRIES {
        if let Some(wait) = wait_writable.as_mut() {
            let res = ready!(Pin::new(wait).poll(cx));
            *wait_writable = None;
            res?;
        }
        match try_send() {
            Ok(()) => return Poll::Ready(Ok(())),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                *wait_writable = Some(make_wait());
            }
            Err(err) => return Poll::Ready(Err(err)),
        }
    }
    cx.waker().wake_by_ref();
    Poll::Pending
}

#[cfg(all(feature = "tokio", feature = "http3", feature = "rustls"))]
#[derive(Debug)]
struct TokioUdpSocket {
    io: tokio::net::UdpSocket,
    state: UdpSocketState,
    #[cfg(windows)]
    uso_disabled: AtomicBool,
}

#[cfg(all(feature = "tokio", feature = "http3", feature = "rustls"))]
impl TokioUdpSocket {
    fn from_std(socket: UdpSocket) -> io::Result<Self> {
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Tokio HTTP/3 UDP socket requires an active Tokio runtime",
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

#[cfg(all(feature = "tokio", feature = "http3", feature = "rustls"))]
type TokioWritableFuture = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

#[cfg(all(feature = "tokio", feature = "http3", feature = "rustls"))]
struct TokioUdpSender {
    socket: Arc<TokioUdpSocket>,
    wait_writable: Option<TokioWritableFuture>,
}

#[cfg(all(feature = "tokio", feature = "http3", feature = "rustls"))]
impl fmt::Debug for TokioUdpSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokioUdpSender")
            .field("waiting", &self.wait_writable.is_some())
            .finish_non_exhaustive()
    }
}

#[cfg(all(feature = "tokio", feature = "http3", feature = "rustls"))]
impl H3UdpSender for TokioUdpSender {
    fn poll_send(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        transmit: &UdpTransmit<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_send_loop(
            &mut this.wait_writable,
            cx,
            || this.socket.try_send_once(transmit),
            || {
                // Use Tokio's multi-waiter `UdpSocket::writable()` (not
                // single-waker `poll_send_ready`) so multiple connections
                // sharing one socket never overwrite each other's wakers.
                let socket = Arc::clone(&this.socket);
                Box::pin(async move { socket.io.writable().await })
            },
        )
    }
}

#[cfg(all(feature = "tokio", feature = "http3", feature = "rustls"))]
impl H3UdpSocket for TokioUdpSocket {
    fn create_sender(self: Arc<Self>) -> Pin<Box<dyn H3UdpSender>> {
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

#[cfg(all(feature = "http3", feature = "rustls"))]
#[derive(Debug)]
struct AsyncIoUdpSocket {
    io: Arc<async_io::Async<UdpSocket>>,
    state: UdpSocketState,
    #[cfg(windows)]
    uso_disabled: AtomicBool,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl AsyncIoUdpSocket {
    fn from_std(socket: UdpSocket) -> io::Result<Self> {
        let state = UdpSocketState::new(UdpSockRef::from(&socket))?;
        let io = Arc::new(async_io::Async::new_nonblocking(socket)?);
        Ok(Self {
            io,
            state,
            #[cfg(windows)]
            uso_disabled: AtomicBool::new(false),
        })
    }

    fn try_send_once(&self, transmit: &UdpTransmit<'_>) -> io::Result<()> {
        try_send_os(
            &self.state,
            || UdpSockRef::from(self.io.as_ref()),
            transmit,
            #[cfg(windows)]
            &self.uso_disabled,
        )
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
struct AsyncIoUdpSender {
    socket: Arc<AsyncIoUdpSocket>,
    wait_writable: Option<async_io::WritableOwned<UdpSocket>>,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl fmt::Debug for AsyncIoUdpSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncIoUdpSender")
            .field("waiting", &self.wait_writable.is_some())
            .finish_non_exhaustive()
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl H3UdpSender for AsyncIoUdpSender {
    fn poll_send(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        transmit: &UdpTransmit<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_send_loop(
            &mut this.wait_writable,
            cx,
            || this.socket.try_send_once(transmit),
            || {
                // Use `Async::writable_owned` (per-waiter multi-task slab)
                // instead of single-waker `poll_writable`, avoiding both
                // per-packet reactor ticks on the fast path and cross-task
                // waker ping-pong livelock under shared-socket contention.
                Arc::clone(&this.socket.io).writable_owned()
            },
        )
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl H3UdpSocket for AsyncIoUdpSocket {
    fn create_sender(self: Arc<Self>) -> Pin<Box<dyn H3UdpSender>> {
        Box::pin(AsyncIoUdpSender {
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
        // Attempt the non-blocking receive first: `async_io::Async::poll_readable`
        // consumes reactor readiness on every `Poll::Ready` and re-arms the
        // poller on the next call, so checking readiness first would force a
        // reactor round-trip per datagram burst instead of draining the socket.
        loop {
            match recv_os(
                &self.state,
                || UdpSockRef::from(self.io.as_ref()),
                bufs,
                meta,
            ) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    ready!(self.io.poll_readable(cx))?;
                }
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.as_ref().as_ref().local_addr()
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

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) const UDP_BATCH_SIZE: usize = BATCH_SIZE;

#[cfg(not(all(feature = "http3", feature = "rustls")))]
pub(super) const UDP_BATCH_SIZE: usize = 32;
