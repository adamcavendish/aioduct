//! Native completion-based `compio_net::UdpSocket` adapter for QUIC endpoints
//! and connections, with platform GSO/USO, GRO, ECN, `pktinfo`, and DF/PMTUD
//! socket-option and ancillary-data (`sendmsg`/`recvmsg`) parity across Linux
//! (`io_uring`), macOS (`kqueue`), BSD, and Windows (`IOCP`).
//!
//! This is the sole `unsafe`-bearing module inside `crate::quic`: `unsafe` is
//! strictly isolated to `compio_net::UdpSocket::set_socket_option` and decoding
//! kernel-populated `AncillaryBuf` control messages via `AncillaryIter::new`.

use std::cell::Cell;
use std::fmt;
use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::rc::Rc;

use compio_buf::BufResult;
use compio_io::ancillary::{
    AncillaryBuf, AncillaryData, AncillaryIter, CodecError, ReturnFlags, ancillary_space,
};
use socket2::SockRef;

use super::endpoint::QuicDatagram;
use super::udp::MAX_EINTR_RETRIES;
use super::udp_api::{EcnCodepoint, UdpRecvMeta};

/// Aligned ancillary control-message buffer size for `send_msg`/`recv_msg`.
///
/// Sized identically to `quinn-udp`'s `cmsg::LEN` (128 bytes), which comfortably
/// fits `in6_pktinfo`/`IN6_PKTINFO` + ECN (`IP_TOS`/`IPV6_TCLASS`/`IP_ECN`) +
/// GSO/GRO (`UDP_SEGMENT`/`UDP_GRO`/`UDP_SEND_MSG_SIZE`/`UDP_COALESCED_INFO`).
pub(super) const CMSG_BUF_LEN: usize = 128;

/// Smallest `SO_SNDBUF` on Apple platforms to avoid the macOS kernel quirk
/// where `sendmsg` with ancillary data returns `EWOULDBLOCK` near `SO_SNDBUF`.
#[cfg(target_vendor = "apple")]
const APPLE_MIN_SAFE_SNDBUF: usize = 65_535 + CMSG_BUF_LEN;

/// Zero-sized ancillary marker used solely to compute `CMSG_SPACE(0)` via
/// [`ancillary_space`] without depending on optional `bytemuck` impls.
struct EmptyAncillary;

impl AncillaryData for EmptyAncillary {
    const SIZE: usize = 0;

    fn encode(&self, _buffer: &mut [MaybeUninit<u8>]) -> Result<(), CodecError> {
        Ok(())
    }

    fn decode(_buffer: &[u8]) -> Result<Self, CodecError> {
        Ok(Self)
    }
}

/// Safe fixed-width `u8` ancillary payload wrapper.
#[cfg(unix)]
struct CmsgU8(u8);

#[cfg(unix)]
impl AncillaryData for CmsgU8 {
    const SIZE: usize = size_of::<u8>();

    fn encode(&self, buffer: &mut [MaybeUninit<u8>]) -> Result<(), CodecError> {
        if buffer.len() < Self::SIZE {
            return Err(CodecError::BufferTooSmall);
        }
        buffer[0] = MaybeUninit::new(self.0);
        Ok(())
    }

    fn decode(buffer: &[u8]) -> Result<Self, CodecError> {
        let Some(&byte) = buffer.first() else {
            return Err(CodecError::BufferTooSmall);
        };
        Ok(Self(byte))
    }
}

/// Safe fixed-width `i32` ancillary payload wrapper (`libc::c_int` on Unix and
/// `c_int` on Windows).
struct CmsgI32(i32);

impl AncillaryData for CmsgI32 {
    const SIZE: usize = size_of::<i32>();

    fn encode(&self, buffer: &mut [MaybeUninit<u8>]) -> Result<(), CodecError> {
        if buffer.len() < Self::SIZE {
            return Err(CodecError::BufferTooSmall);
        }
        for (dst, &byte) in buffer.iter_mut().zip(self.0.to_ne_bytes().iter()) {
            *dst = MaybeUninit::new(byte);
        }
        Ok(())
    }

    fn decode(buffer: &[u8]) -> Result<Self, CodecError> {
        let Some(bytes) = buffer.get(..Self::SIZE) else {
            return Err(CodecError::BufferTooSmall);
        };
        let mut arr = [0u8; 4];
        arr.copy_from_slice(bytes);
        Ok(Self(i32::from_ne_bytes(arr)))
    }
}

/// Safe fixed-width `u32` ancillary payload wrapper.
#[cfg(windows)]
struct CmsgU32(u32);

#[cfg(windows)]
impl AncillaryData for CmsgU32 {
    const SIZE: usize = size_of::<u32>();

    fn encode(&self, buffer: &mut [MaybeUninit<u8>]) -> Result<(), CodecError> {
        if buffer.len() < Self::SIZE {
            return Err(CodecError::BufferTooSmall);
        }
        for (dst, &byte) in buffer.iter_mut().zip(self.0.to_ne_bytes().iter()) {
            *dst = MaybeUninit::new(byte);
        }
        Ok(())
    }

    fn decode(buffer: &[u8]) -> Result<Self, CodecError> {
        let Some(bytes) = buffer.get(..Self::SIZE) else {
            return Err(CodecError::BufferTooSmall);
        };
        let mut arr = [0u8; 4];
        arr.copy_from_slice(bytes);
        Ok(Self(u32::from_ne_bytes(arr)))
    }
}

/// Version-independent `IN_PKTINFO` ancillary wrapper (`[u8; 4]` address +
/// `u32` interface index) avoiding semver coupling between `compio-io`'s and
/// `aioduct`'s `windows-sys` crate versions.
#[cfg(windows)]
#[repr(C)]
struct WinInPktInfo {
    addr: [u8; 4],
    ifindex: u32,
}

#[cfg(windows)]
const _: () = {
    use windows_sys::Win32::Networking::WinSock::IN_PKTINFO;
    assert!(size_of::<WinInPktInfo>() == size_of::<IN_PKTINFO>());
    assert!(std::mem::offset_of!(WinInPktInfo, addr) == std::mem::offset_of!(IN_PKTINFO, ipi_addr));
    assert!(
        std::mem::offset_of!(WinInPktInfo, ifindex)
            == std::mem::offset_of!(IN_PKTINFO, ipi_ifindex)
    );
};

#[cfg(windows)]
impl AncillaryData for WinInPktInfo {
    const SIZE: usize = size_of::<Self>();

    fn encode(&self, buffer: &mut [MaybeUninit<u8>]) -> Result<(), CodecError> {
        if buffer.len() < Self::SIZE {
            return Err(CodecError::BufferTooSmall);
        }
        for (dst, &byte) in buffer[..4].iter_mut().zip(self.addr.iter()) {
            *dst = MaybeUninit::new(byte);
        }
        for (dst, &byte) in buffer[4..8]
            .iter_mut()
            .zip(self.ifindex.to_ne_bytes().iter())
        {
            *dst = MaybeUninit::new(byte);
        }
        Ok(())
    }

    fn decode(buffer: &[u8]) -> Result<Self, CodecError> {
        let Some(bytes) = buffer.get(..Self::SIZE) else {
            return Err(CodecError::BufferTooSmall);
        };
        let mut addr = [0u8; 4];
        addr.copy_from_slice(&bytes[..4]);
        let mut idx = [0u8; 4];
        idx.copy_from_slice(&bytes[4..8]);
        Ok(Self {
            addr,
            ifindex: u32::from_ne_bytes(idx),
        })
    }
}

/// Version-independent `IN6_PKTINFO` ancillary wrapper (`[u8; 16]` address +
/// `u32` interface index).
#[cfg(windows)]
#[repr(C)]
struct WinIn6PktInfo {
    addr: [u8; 16],
    ifindex: u32,
}

#[cfg(windows)]
const _: () = {
    use windows_sys::Win32::Networking::WinSock::IN6_PKTINFO;
    assert!(size_of::<WinIn6PktInfo>() == size_of::<IN6_PKTINFO>());
    assert!(
        std::mem::offset_of!(WinIn6PktInfo, addr) == std::mem::offset_of!(IN6_PKTINFO, ipi6_addr)
    );
    assert!(
        std::mem::offset_of!(WinIn6PktInfo, ifindex)
            == std::mem::offset_of!(IN6_PKTINFO, ipi6_ifindex)
    );
};

#[cfg(windows)]
impl AncillaryData for WinIn6PktInfo {
    const SIZE: usize = size_of::<Self>();

    fn encode(&self, buffer: &mut [MaybeUninit<u8>]) -> Result<(), CodecError> {
        if buffer.len() < Self::SIZE {
            return Err(CodecError::BufferTooSmall);
        }
        for (dst, &byte) in buffer[..16].iter_mut().zip(self.addr.iter()) {
            *dst = MaybeUninit::new(byte);
        }
        for (dst, &byte) in buffer[16..20]
            .iter_mut()
            .zip(self.ifindex.to_ne_bytes().iter())
        {
            *dst = MaybeUninit::new(byte);
        }
        Ok(())
    }

    fn decode(buffer: &[u8]) -> Result<Self, CodecError> {
        let Some(bytes) = buffer.get(..Self::SIZE) else {
            return Err(CodecError::BufferTooSmall);
        };
        let mut addr = [0u8; 16];
        addr.copy_from_slice(&bytes[..16]);
        let mut idx = [0u8; 4];
        idx.copy_from_slice(&bytes[16..20]);
        Ok(Self {
            addr,
            ifindex: u32::from_ne_bytes(idx),
        })
    }
}

/// Per-socket offload capability and runtime-downgrade state shared across the
/// single-threaded `compio` endpoint and connection completion shells.
struct CompioUdpState {
    local_addr: SocketAddr,
    #[cfg(target_os = "freebsd")]
    bound_v4_unspecified: bool,
    max_gso_segments: Cell<usize>,
    gro_segments: usize,
    may_fragment: bool,
    #[cfg(unix)]
    sendmsg_einval: Cell<bool>,
    #[cfg(windows)]
    uso_disabled: Cell<bool>,
    #[cfg(windows)]
    ecn_v4_supported: bool,
    #[cfg(windows)]
    ecn_v6_supported: bool,
    #[cfg(target_vendor = "apple")]
    send_buffer_size: usize,
}

impl fmt::Debug for CompioUdpState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompioUdpState")
            .field("local_addr", &self.local_addr)
            .field("max_gso_segments", &self.max_gso_segments.get())
            .field("gro_segments", &self.gro_segments)
            .field("may_fragment", &self.may_fragment)
            .finish_non_exhaustive()
    }
}

impl CompioUdpState {
    #[inline]
    fn max_transmit_segments(&self) -> usize {
        #[cfg(windows)]
        if self.uso_disabled.get() {
            return 1;
        }
        self.max_gso_segments.get().max(1)
    }
}

/// Deterministic close handle for an exclusively owned [`CompioUdpSocket`].
///
/// Calling [`Self::close`] awaits `compio_net::UdpSocket::close()`, which waits
/// for every in-flight completion operation (and every `SharedFd` clone held by
/// drivers) to finish/cancel before closing the OS socket descriptor.
#[derive(Debug)]
#[allow(dead_code)] // Consumed by exclusive endpoint disposal and compio QUIC tests.
pub(crate) struct CompioUdpCloseHandle {
    socket: compio_net::UdpSocket,
}

impl CompioUdpCloseHandle {
    /// Wait for all remaining socket references and in-flight kernel
    /// completions to drain, then close the underlying OS UDP socket.
    #[allow(dead_code)]
    pub(crate) async fn close(self) -> io::Result<()> {
        self.socket.close().await
    }
}

/// Native completion-based `compio_net::UdpSocket` backing `LocalMode` QUIC
/// endpoints and connections on `CompioRuntime`.
///
/// Intentionally `!Send + !Sync` (`Rc` + `compio_net::UdpSocket`): it stays
/// pinned to the single-threaded `compio_runtime::Runtime` that attached it.
#[derive(Clone, Debug)]
pub(crate) struct CompioUdpSocket {
    io: compio_net::UdpSocket,
    state: Rc<CompioUdpState>,
}

impl CompioUdpSocket {
    /// Attach a bound `std::net::UdpSocket` to the current `compio` runtime and
    /// configure QUIC offload/metadata socket options (DF/PMTUD, ECN, `pktinfo`,
    /// GSO/USO, and GRO).
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::Unsupported`] if no `compio_runtime::Runtime`
    /// is currently entered on this thread (never panicking), or propagates any
    /// OS socket configuration error.
    pub(crate) fn from_std(socket: UdpSocket) -> io::Result<Self> {
        compio_runtime::Runtime::try_with_current(|_| ()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "Compio HTTP/3 UDP socket requires an active Compio runtime",
            )
        })?;

        let local_addr = socket.local_addr()?;
        let is_ipv4 = local_addr.is_ipv4();
        let only_v6 = if is_ipv4 {
            false
        } else {
            SockRef::from(&socket).only_v6().unwrap_or(true)
        };

        let io = compio_net::UdpSocket::from_std(socket)?;
        let state = configure_socket(&io, local_addr, is_ipv4, only_v6)?;
        Ok(Self {
            io,
            state: Rc::new(state),
        })
    }

    /// Create a clone of the underlying `compio_net::UdpSocket` for
    /// deterministic asynchronous closure after drivers and handles drain.
    #[allow(dead_code)] // Consumed by exclusive endpoint disposal and compio QUIC tests.
    pub(crate) fn close_handle(&self) -> CompioUdpCloseHandle {
        CompioUdpCloseHandle {
            socket: self.io.clone(),
        }
    }

    /// Return the local socket address bound to this UDP socket.
    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.state.local_addr)
    }

    /// Maximum GSO/USO transmit segments currently enabled on this socket.
    #[inline]
    pub(crate) fn max_transmit_segments(&self) -> usize {
        self.state.max_transmit_segments()
    }

    /// Maximum GRO receive segments coalesced per `recv_msg` buffer.
    #[inline]
    pub(crate) fn max_receive_segments(&self) -> usize {
        self.state.gro_segments.max(1)
    }

    /// Returns `true` when IP-layer fragmentation could not be disabled.
    #[inline]
    pub(crate) fn may_fragment(&self) -> bool {
        self.state.may_fragment
    }

    /// Receive one datagram (or GRO-coalesced batch) together with source
    /// address, ECN, destination IP, and GRO stride metadata, returning the
    /// recycled buffer for zero-allocation steady-state reuse.
    ///
    /// Borrows `&self` so stack-pinned completion loops never clone the socket
    /// or heap-box per-packet futures.
    ///
    /// Returns `Ok(None)` when a truncated/oversized datagram (`MSG_TRUNC` /
    /// `WSAEMSGSIZE`) was discarded so the caller immediately re-submits
    /// without tearing down the endpoint.
    pub(super) async fn recv_msg(
        &self,
        mut buf: Vec<u8>,
    ) -> (io::Result<Option<UdpRecvMeta>>, Vec<u8>) {
        for attempt in 0..MAX_EINTR_RETRIES {
            buf.clear();
            let BufResult(res, (returned_buf, control)) = self
                .io
                .recv_msg(buf, AncillaryBuf::<CMSG_BUF_LEN>::new())
                .await;
            buf = returned_buf;

            match res {
                Ok((n, control_len, addr, flags)) => {
                    if flags.contains(ReturnFlags::TRUNC) {
                        // Discard truncated datagram rather than feeding a
                        // partial packet to QUIC or killing the endpoint.
                        return (Ok(None), buf);
                    }
                    let clamped_ctrl_len = control_len.min(control.len());
                    let meta =
                        decode_recv_meta(&control[..clamped_ctrl_len], addr, n.min(buf.len()));
                    return (Ok(Some(meta)), buf);
                }
                Err(err)
                    if err.kind() == io::ErrorKind::Interrupted
                        && attempt + 1 < MAX_EINTR_RETRIES =>
                {
                    continue;
                }
                Err(err) if is_msg_size_err(&err) => {
                    // Windows `WSARecvMsg` reports `WSAEMSGSIZE` on oversized
                    // datagrams; discard rather than killing the endpoint.
                    return (Ok(None), buf);
                }
                Err(err) => return (Err(err), buf),
            }
        }
        (Err(io::Error::from(io::ErrorKind::Interrupted)), buf)
    }

    /// Transmit one Sans-IO [`QuicDatagram`] (or GSO/USO-segmented batch) using
    /// completion-based `send_msg` (or `send_to` when no control messages are
    /// attached), returning the recycled payload buffer for reuse.
    ///
    /// Borrows `&self` so stack-pinned completion loops never clone the socket
    /// or heap-box per-packet futures.
    pub(super) async fn send_datagram(&self, dgram: QuicDatagram) -> (io::Result<()>, Vec<u8>) {
        let mut buf = dgram.payload;
        for attempt in 0..MAX_EINTR_RETRIES {
            let mut control = AncillaryBuf::<CMSG_BUF_LEN>::new();
            #[cfg_attr(
                not(any(target_os = "linux", target_os = "android", windows)),
                allow(unused_variables)
            )]
            let flags = encode_send_cmsgs(
                &self.state,
                dgram.destination,
                dgram.ecn,
                dgram.segment_size,
                dgram.src_ip,
                buf.len(),
                &mut control,
            );

            #[cfg(target_vendor = "apple")]
            if buf.len().saturating_add(control.len()) > self.state.send_buffer_size {
                // Mirror `quinn-udp`'s macOS SO_SNDBUF guard: treat as EMSGSIZE
                // (DPLPMTUD loss, RFC 9000 §14.3) instead of stalling on EWOULDBLOCK.
                return (Ok(()), buf);
            }

            let res = if control.is_empty() {
                let BufResult(res, returned_buf) = self.io.send_to(buf, dgram.destination).await;
                buf = returned_buf;
                res.map(|_| ())
            } else {
                let BufResult(res, (returned_buf, _ctrl)) =
                    self.io.send_msg(buf, control, dgram.destination).await;
                buf = returned_buf;
                res.map(|_| ())
            };

            match res {
                Ok(()) => return (Ok(()), buf),
                Err(err)
                    if err.kind() == io::ErrorKind::Interrupted
                        && attempt + 1 < MAX_EINTR_RETRIES =>
                {
                    continue;
                }
                Err(err) if is_msg_size_err(&err) => {
                    // RFC 9000 §14.3: oversized DPLPMTUD probes or mid-flight
                    // MTU shrinkage are treated as packet loss so QUIC shrinks MTU.
                    return (Ok(()), buf);
                }
                #[cfg(unix)]
                Err(err) if err.raw_os_error() == Some(libc::ENOBUFS) => {
                    // BSD/macOS momentary kernel mbuf exhaustion: drop and let
                    // QUIC congestion control recover.
                    return (Ok(()), buf);
                }
                #[cfg(any(target_os = "linux", target_os = "android"))]
                Err(err) if matches!(err.raw_os_error(), Some(libc::EIO | libc::EINVAL)) => {
                    if flags.used_gso {
                        // Adapter/driver rejected GSO; permanently disable GSO
                        // on this socket and treat the batch as dropped.
                        self.state.max_gso_segments.set(1);
                        return (Ok(()), buf);
                    }
                    if flags.used_v4_tos && !self.state.sendmsg_einval.get() {
                        // Older Linux kernels reject IP_TOS in sendmsg cmsg;
                        // disable it permanently and retry once immediately.
                        self.state.sendmsg_einval.set(true);
                        if attempt + 1 < MAX_EINTR_RETRIES {
                            continue;
                        }
                    }
                    return (Err(err), buf);
                }
                #[cfg(windows)]
                Err(err)
                    if err.raw_os_error()
                        == Some(windows_sys::Win32::Networking::WinSock::WSAENOBUFS) =>
                {
                    return (Ok(()), buf);
                }
                #[cfg(windows)]
                Err(err)
                    if flags.used_gso
                        && err.raw_os_error()
                            == Some(windows_sys::Win32::Networking::WinSock::WSAEINVAL) =>
                {
                    // Permanently disable USO on this socket so subsequent
                    // transmits fall back to single datagrams.
                    self.state.uso_disabled.set(true);
                    return (Ok(()), buf);
                }
                Err(err) => return (Err(err), buf),
            }
        }
        (Err(io::Error::from(io::ErrorKind::Interrupted)), buf)
    }
}

#[derive(Clone, Copy, Default)]
struct SendCmsgFlags {
    used_gso: bool,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    used_v4_tos: bool,
}

#[inline]
fn is_msg_size_err(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::EMSGSIZE)
    }
    #[cfg(windows)]
    {
        err.raw_os_error() == Some(windows_sys::Win32::Networking::WinSock::WSAEMSGSIZE)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = err;
        false
    }
}

#[cfg(unix)]
fn set_sockopt_supported(
    io: &compio_net::UdpSocket,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<bool> {
    // SAFETY: `level` and `name` are documented POSIX/platform integer socket
    // options taking `libc::c_int` on an open UDP socket owned by `io`.
    match unsafe { io.set_socket_option(level, name, &value) } {
        Ok(()) => Ok(true),
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP)
            ) =>
        {
            Ok(false)
        }
        Err(err) => Err(err),
    }
}

#[cfg(windows)]
fn set_sockopt_supported(
    io: &compio_net::UdpSocket,
    level: i32,
    name: i32,
    value: u32,
) -> io::Result<bool> {
    use windows_sys::Win32::Networking::WinSock::{WSAENOPROTOOPT, WSAEOPNOTSUPP};
    // SAFETY: `level` and `name` are documented Winsock DWORD/BOOL socket
    // options taking `u32` on an open UDP socket owned by `io`.
    match unsafe { io.set_socket_option(level, name, &value) } {
        Ok(()) => Ok(true),
        Err(err) if matches!(err.raw_os_error(), Some(code) if code == WSAENOPROTOOPT || code == WSAEOPNOTSUPP) => {
            Ok(false)
        }
        Err(err) => Err(err),
    }
}

#[cfg(unix)]
fn configure_socket(
    io: &compio_net::UdpSocket,
    local_addr: SocketAddr,
    is_ipv4: bool,
    only_v6: bool,
) -> io::Result<CompioUdpState> {
    const OPTION_ON: libc::c_int = 1;

    // Best-effort IPv4 ECN reception (`IP_RECVTOS`).
    #[cfg(not(any(
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "hurd",
        target_os = "solaris",
        target_os = "illumos",
    )))]
    if is_ipv4 || !only_v6 {
        // SAFETY: `IP_RECVTOS` takes a `libc::c_int` boolean flag on `io`.
        let _ = unsafe { io.set_socket_option(libc::IPPROTO_IP, libc::IP_RECVTOS, &OPTION_ON) };
    }

    let mut may_fragment = false;
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "android")),
        allow(unused_mut)
    )]
    let mut gro_segments = 1usize;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        may_fragment |= !set_sockopt_supported(
            io,
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_PROBE,
        )?;
        if is_ipv4 {
            // SAFETY: `IP_PKTINFO` takes a `libc::c_int` boolean flag on `io`.
            unsafe { io.set_socket_option(libc::IPPROTO_IP, libc::IP_PKTINFO, &OPTION_ON) }?;
        } else {
            may_fragment |= !set_sockopt_supported(
                io,
                libc::IPPROTO_IPV6,
                libc::IPV6_MTU_DISCOVER,
                libc::IPV6_PMTUDISC_PROBE,
            )?;
        }
        if io.set_gro(true).is_ok() {
            // Linux `UDP_GRO_CNT_MAX` = 64 (`net/ipv4/udp_offload.c`).
            gro_segments = 64;
        }
    }

    #[cfg(any(target_os = "freebsd", target_vendor = "apple"))]
    {
        if is_ipv4 {
            may_fragment |=
                !set_sockopt_supported(io, libc::IPPROTO_IP, libc::IP_DONTFRAG, OPTION_ON)?;
        }
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_vendor = "apple"
    )))]
    {
        if is_ipv4 {
            may_fragment = true;
        }
    }

    #[cfg(any(
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_vendor = "apple",
        target_os = "solaris",
        target_os = "illumos",
    ))]
    if is_ipv4 {
        // SAFETY: `IP_RECVDSTADDR` takes a `libc::c_int` boolean flag on `io`.
        unsafe { io.set_socket_option(libc::IPPROTO_IP, libc::IP_RECVDSTADDR, &OPTION_ON) }?;
    }

    // RFC 3542 IPv6 socket options.
    #[cfg(not(target_os = "redox"))]
    if !is_ipv4 {
        // SAFETY: `IPV6_RECVPKTINFO` and `IPV6_RECVTCLASS` take `libc::c_int`.
        unsafe {
            io.set_socket_option(libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, &OPTION_ON)?;
            io.set_socket_option(libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS, &OPTION_ON)?;
        }
        may_fragment |=
            !set_sockopt_supported(io, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, OPTION_ON)?;
    }

    #[cfg(target_vendor = "apple")]
    let send_buffer_size = {
        let sock = SockRef::from(io);
        if sock
            .send_buffer_size()
            .is_ok_and(|cur| cur < APPLE_MIN_SAFE_SNDBUF)
        {
            let _ = sock.set_send_buffer_size(APPLE_MIN_SAFE_SNDBUF);
        }
        sock.send_buffer_size().unwrap_or(usize::MAX)
    };

    let max_gso_segments = io.max_gso_segments().max(1);

    Ok(CompioUdpState {
        local_addr,
        #[cfg(target_os = "freebsd")]
        bound_v4_unspecified: local_addr.ip() == IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        max_gso_segments: Cell::new(max_gso_segments),
        gro_segments,
        may_fragment,
        sendmsg_einval: Cell::new(false),
        #[cfg(target_vendor = "apple")]
        send_buffer_size,
    })
}

#[cfg(windows)]
fn configure_socket(
    io: &compio_net::UdpSocket,
    local_addr: SocketAddr,
    is_ipv4: bool,
    only_v6: bool,
) -> io::Result<CompioUdpState> {
    use windows_sys::Win32::Networking::WinSock;

    const OPTION_ON: u32 = 1;
    let is_ipv4_capable = is_ipv4 || !only_v6;
    let is_ipv6 = !is_ipv4;
    let mut may_fragment = false;
    let mut ecn_v4_supported = false;
    let mut ecn_v6_supported = false;

    if is_ipv4_capable {
        may_fragment |=
            !set_sockopt_supported(io, WinSock::IPPROTO_IP, WinSock::IP_DONTFRAGMENT, OPTION_ON)?;
        // SAFETY: `IP_PKTINFO` takes a Winsock `DWORD` (`u32`) boolean flag.
        unsafe { io.set_socket_option(WinSock::IPPROTO_IP, WinSock::IP_PKTINFO, &OPTION_ON) }?;
        ecn_v4_supported =
            set_sockopt_supported(io, WinSock::IPPROTO_IP, WinSock::IP_RECVECN, OPTION_ON)?;
    }

    if is_ipv6 {
        may_fragment |=
            !set_sockopt_supported(io, WinSock::IPPROTO_IPV6, WinSock::IPV6_DONTFRAG, OPTION_ON)?;
        // SAFETY: `IPV6_PKTINFO` takes a Winsock `DWORD` (`u32`) boolean flag.
        unsafe { io.set_socket_option(WinSock::IPPROTO_IPV6, WinSock::IPV6_PKTINFO, &OPTION_ON) }?;
        ecn_v6_supported =
            set_sockopt_supported(io, WinSock::IPPROTO_IPV6, WinSock::IPV6_RECVECN, OPTION_ON)?;
    }

    let max_gso_segments = io.max_gso_segments().max(1);
    Ok(CompioUdpState {
        local_addr,
        max_gso_segments: Cell::new(max_gso_segments),
        // Match `quinn-udp` / `compio-net`: Windows URO stays off by default.
        gro_segments: 1,
        may_fragment,
        uso_disabled: Cell::new(false),
        ecn_v4_supported,
        ecn_v6_supported,
    })
}

fn encode_send_cmsgs(
    state: &CompioUdpState,
    destination: SocketAddr,
    ecn: Option<EcnCodepoint>,
    segment_size: Option<usize>,
    src_ip: Option<IpAddr>,
    payload_len: usize,
    control: &mut AncillaryBuf<CMSG_BUF_LEN>,
) -> SendCmsgFlags {
    let mut flags = SendCmsgFlags::default();
    let is_v4 = destination.is_ipv4()
        || matches!(destination.ip(), IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());

    let effective_gso = segment_size
        .filter(|&seg| seg > 0 && payload_len > seg && seg <= usize::from(u16::MAX))
        .filter(|_| state.max_transmit_segments() > 1);

    let want_ecn = ecn.is_some();
    let want_src_ip = src_ip.is_some();
    if !want_ecn && effective_gso.is_none() && !want_src_ip {
        return flags;
    }

    let mut builder = control.builder();

    if let Some(ecn) = ecn {
        let ecn_val = ecn as u8;
        #[cfg(unix)]
        if is_v4 {
            #[cfg(not(target_os = "netbsd"))]
            if !state.sendmsg_einval.get() {
                #[cfg(target_os = "freebsd")]
                let pushed = builder
                    .push(libc::IPPROTO_IP, libc::IP_TOS, &CmsgU8(ecn_val))
                    .is_ok();
                #[cfg(not(target_os = "freebsd"))]
                let pushed = builder
                    .push(libc::IPPROTO_IP, libc::IP_TOS, &CmsgI32(i32::from(ecn_val)))
                    .is_ok();
                #[cfg(any(target_os = "linux", target_os = "android"))]
                {
                    flags.used_v4_tos = pushed;
                }
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                let _ = pushed;
            }
        } else {
            #[cfg(not(target_os = "redox"))]
            let _ = builder.push(
                libc::IPPROTO_IPV6,
                libc::IPV6_TCLASS,
                &CmsgI32(i32::from(ecn_val)),
            );
        }

        #[cfg(windows)]
        {
            use windows_sys::Win32::Networking::WinSock;
            if is_v4 && state.ecn_v4_supported {
                let _ = builder.push(
                    WinSock::IPPROTO_IP,
                    WinSock::IP_ECN,
                    &CmsgI32(i32::from(ecn_val)),
                );
            } else if !is_v4 && state.ecn_v6_supported {
                let _ = builder.push(
                    WinSock::IPPROTO_IPV6,
                    WinSock::IPV6_ECN,
                    &CmsgI32(i32::from(ecn_val)),
                );
            }
        }
    }

    if let Some(seg) = effective_gso
        && compio_net::push_gso_segment_size(&mut builder, seg as u16).is_ok()
    {
        flags.used_gso = true;
    }

    if let Some(src_ip) = src_ip {
        encode_src_ip_cmsg(state, src_ip, &mut builder);
    }

    flags
}

#[cfg(unix)]
fn encode_src_ip_cmsg(
    #[allow(unused_variables)] state: &CompioUdpState,
    src_ip: IpAddr,
    builder: &mut compio_io::ancillary::AncillaryBuilder<'_, AncillaryBuf<CMSG_BUF_LEN>>,
) {
    match src_ip {
        IpAddr::V4(v4) => {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                let pktinfo = libc::in_pktinfo {
                    ipi_ifindex: 0,
                    ipi_spec_dst: libc::in_addr {
                        s_addr: u32::from_ne_bytes(v4.octets()),
                    },
                    ipi_addr: libc::in_addr { s_addr: 0 },
                };
                let _ = builder.push(libc::IPPROTO_IP, libc::IP_PKTINFO, &pktinfo);
            }
            #[cfg(any(
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_os = "dragonfly",
                target_vendor = "apple",
                target_os = "solaris",
                target_os = "illumos",
            ))]
            {
                #[cfg(target_os = "freebsd")]
                let encode_v4 = state.bound_v4_unspecified;
                #[cfg(not(target_os = "freebsd"))]
                let encode_v4 = true;
                if encode_v4 {
                    let addr = libc::in_addr {
                        s_addr: u32::from_ne_bytes(v4.octets()),
                    };
                    let _ = builder.push(libc::IPPROTO_IP, libc::IP_RECVDSTADDR, &addr);
                }
            }
        }
        #[cfg(not(any(target_os = "redox", target_os = "hurd")))]
        IpAddr::V6(v6) => {
            let pktinfo = libc::in6_pktinfo {
                ipi6_ifindex: 0,
                ipi6_addr: libc::in6_addr {
                    s6_addr: v6.octets(),
                },
            };
            let _ = builder.push(libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, &pktinfo);
        }
        #[cfg(any(target_os = "redox", target_os = "hurd"))]
        IpAddr::V6(_) => {}
    }
}

#[cfg(windows)]
fn encode_src_ip_cmsg(
    _state: &CompioUdpState,
    src_ip: IpAddr,
    builder: &mut compio_io::ancillary::AncillaryBuilder<'_, AncillaryBuf<CMSG_BUF_LEN>>,
) {
    use windows_sys::Win32::Networking::WinSock;

    match src_ip {
        IpAddr::V4(v4) => {
            let pktinfo = WinInPktInfo {
                addr: v4.octets(),
                ifindex: 0,
            };
            let _ = builder.push(WinSock::IPPROTO_IP, WinSock::IP_PKTINFO, &pktinfo);
        }
        IpAddr::V6(v6) => {
            let pktinfo = WinIn6PktInfo {
                addr: v6.octets(),
                ifindex: 0,
            };
            let _ = builder.push(WinSock::IPPROTO_IPV6, WinSock::IPV6_PKTINFO, &pktinfo);
        }
    }
}

fn decode_recv_meta(control: &[u8], addr: SocketAddr, len: usize) -> UdpRecvMeta {
    let mut ecn_bits = 0u8;
    let mut dst_ip = None;
    let mut stride = len;

    // Guard against `AncillaryIter::new` panicking on buffers shorter than
    // `CMSG_SPACE(0)` (e.g. empty control buffers when no cmsgs arrived).
    if control.len() >= ancillary_space::<EmptyAncillary>() {
        // SAFETY: `control` is a subslice of a `cmsghdr`-aligned `AncillaryBuf`
        // populated directly by the kernel in `recv_msg`, with length at least
        // `CMSG_SPACE(0)`.
        let iter = unsafe { AncillaryIter::new(control) };
        for cmsg in iter {
            decode_cmsg(&cmsg, &mut ecn_bits, &mut dst_ip, &mut stride);
        }
    }

    let stride = if stride == 0 { len } else { stride.min(len) };
    UdpRecvMeta {
        addr,
        len,
        stride,
        ecn: EcnCodepoint::from_bits(ecn_bits),
        dst_ip,
    }
}

#[cfg(unix)]
fn decode_cmsg(
    cmsg: &compio_io::ancillary::AncillaryRef<'_>,
    ecn_bits: &mut u8,
    dst_ip: &mut Option<IpAddr>,
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "android")),
        allow(unused_variables)
    )]
    stride: &mut usize,
) {
    match (cmsg.level(), cmsg.ty()) {
        (libc::IPPROTO_IP, libc::IP_TOS) => {
            if let Ok(CmsgU8(val)) = cmsg.data::<CmsgU8>() {
                *ecn_bits = val;
            }
        }
        #[cfg(not(any(
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
            target_os = "hurd",
            target_os = "solaris",
            target_os = "illumos",
        )))]
        (libc::IPPROTO_IP, libc::IP_RECVTOS) => {
            if let Ok(CmsgU8(val)) = cmsg.data::<CmsgU8>() {
                *ecn_bits = val;
            }
        }
        #[cfg(not(target_os = "redox"))]
        (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) => {
            // macOS occasionally returns a 1-byte `IPV6_TCLASS` cmsg rather
            // than a 4-byte `c_int` (FB48761855); try `c_int` first and fall
            // back to `u8`.
            if let Ok(CmsgI32(val)) = cmsg.data::<CmsgI32>() {
                *ecn_bits = val as u8;
            } else if let Ok(CmsgU8(val)) = cmsg.data::<CmsgU8>() {
                *ecn_bits = val;
            }
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
            if let Ok(pktinfo) = cmsg.data::<libc::in_pktinfo>() {
                *dst_ip = Some(IpAddr::V4(Ipv4Addr::from(
                    pktinfo.ipi_addr.s_addr.to_ne_bytes(),
                )));
            }
        }
        #[cfg(any(
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
            target_vendor = "apple",
            target_os = "solaris",
            target_os = "illumos",
        ))]
        (libc::IPPROTO_IP, libc::IP_RECVDSTADDR) => {
            if let Ok(in_addr) = cmsg.data::<libc::in_addr>() {
                *dst_ip = Some(IpAddr::V4(Ipv4Addr::from(in_addr.s_addr.to_ne_bytes())));
            }
        }
        #[cfg(not(any(target_os = "redox", target_os = "hurd")))]
        (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
            if let Ok(pktinfo) = cmsg.data::<libc::in6_pktinfo>() {
                *dst_ip = Some(IpAddr::V6(Ipv6Addr::from(pktinfo.ipi6_addr.s6_addr)));
            }
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        (libc::SOL_UDP, libc::UDP_GRO) => {
            if let Ok(CmsgI32(seg)) = cmsg.data::<CmsgI32>()
                && seg > 0
            {
                *stride = seg as usize;
            }
        }
        _ => {}
    }
}

#[cfg(windows)]
fn decode_cmsg(
    cmsg: &compio_io::ancillary::AncillaryRef<'_>,
    ecn_bits: &mut u8,
    dst_ip: &mut Option<IpAddr>,
    stride: &mut usize,
) {
    use windows_sys::Win32::Networking::WinSock;

    const UDP_COALESCED_INFO: i32 = WinSock::UDP_COALESCED_INFO as i32;

    match (cmsg.level(), cmsg.ty()) {
        (WinSock::IPPROTO_IP, WinSock::IP_PKTINFO) => {
            if let Ok(pktinfo) = cmsg.data::<WinInPktInfo>() {
                *dst_ip = Some(IpAddr::V4(Ipv4Addr::from(pktinfo.addr)));
            }
        }
        (WinSock::IPPROTO_IPV6, WinSock::IPV6_PKTINFO) => {
            if let Ok(pktinfo) = cmsg.data::<WinIn6PktInfo>() {
                *dst_ip = Some(IpAddr::V6(Ipv6Addr::from(pktinfo.addr)));
            }
        }
        (WinSock::IPPROTO_IP, WinSock::IP_ECN) | (WinSock::IPPROTO_IPV6, WinSock::IPV6_ECN) => {
            if let Ok(CmsgI32(val)) = cmsg.data::<CmsgI32>() {
                *ecn_bits = val as u8;
            }
        }
        (WinSock::IPPROTO_UDP, UDP_COALESCED_INFO) => {
            if let Ok(CmsgU32(seg)) = cmsg.data::<CmsgU32>()
                && seg > 0
            {
                *stride = seg as usize;
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_std_outside_compio_runtime_returns_unsupported_without_panicking() {
        let std_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let err = CompioUdpSocket::from_std(std_sock).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn cmsg_buf_len_fits_all_control_messages() {
        #[cfg(unix)]
        let max_needed = ancillary_space::<libc::in6_pktinfo>()
            + ancillary_space::<CmsgI32>()
            + ancillary_space::<CmsgI32>();
        #[cfg(windows)]
        let max_needed = ancillary_space::<WinIn6PktInfo>()
            + ancillary_space::<CmsgI32>()
            + ancillary_space::<CmsgU32>();
        assert!(
            CMSG_BUF_LEN >= max_needed,
            "CMSG_BUF_LEN ({CMSG_BUF_LEN}) < max_needed ({max_needed})"
        );
    }

    #[test]
    fn empty_and_short_control_buffers_decode_without_panicking() {
        let peer: SocketAddr = (Ipv4Addr::LOCALHOST, 4433).into();
        let meta_empty = decode_recv_meta(&[], peer, 1200);
        assert_eq!(meta_empty.addr, peer);
        assert_eq!(meta_empty.len, 1200);
        assert_eq!(meta_empty.stride, 1200);
        assert_eq!(meta_empty.ecn, None);
        assert_eq!(meta_empty.dst_ip, None);

        let aligned = AncillaryBuf::<CMSG_BUF_LEN>::new();
        let meta_zero = decode_recv_meta(&aligned, peer, 512);
        assert_eq!(meta_zero.len, 512);
        assert_eq!(meta_zero.stride, 512);
    }

    #[test]
    fn compio_udp_send_recv_roundtrip_captures_dst_ip_and_ecn_and_closes_cleanly() {
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let rx_std = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let rx_addr = rx_std.local_addr().unwrap();
            let tx_std = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let tx_addr = tx_std.local_addr().unwrap();

            let rx = CompioUdpSocket::from_std(rx_std).unwrap();
            let tx = CompioUdpSocket::from_std(tx_std).unwrap();
            let rx_close = rx.close_handle();
            let tx_close = tx.close_handle();

            let payload = b"hello compio quic udp".to_vec();
            let (send_res, returned_tx_buf) = tx
                .send_datagram(QuicDatagram {
                    destination: rx_addr,
                    ecn: Some(EcnCodepoint::Ect0),
                    segment_size: None,
                    src_ip: None,
                    payload: payload.clone(),
                    generated_while_closed: false,
                })
                .await;
            send_res.unwrap();
            assert_eq!(returned_tx_buf, payload);

            let (recv_res, recv_buf) = rx.recv_msg(Vec::with_capacity(2048)).await;
            let meta = recv_res.unwrap().expect("expected non-truncated datagram");
            assert_eq!(meta.addr, tx_addr);
            assert_eq!(meta.len, payload.len());
            assert_eq!(meta.stride, payload.len());
            assert_eq!(&recv_buf[..meta.len], payload.as_slice());
            assert_eq!(meta.dst_ip, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
            // Loopback kernels (macOS/Linux) preserve ECT(0); accept Ect0 or None on
            // stripped virtual loopback environments, never a corrupted value.
            assert!(matches!(meta.ecn, Some(EcnCodepoint::Ect0) | None));

            // Truncated datagram is silently discarded (`Ok(None)`) instead of erroring.
            let (send_big, _) = tx
                .send_datagram(QuicDatagram {
                    destination: rx_addr,
                    ecn: None,
                    segment_size: None,
                    src_ip: None,
                    payload: vec![0xAB; 64],
                    generated_while_closed: false,
                })
                .await;
            send_big.unwrap();
            let (trunc_res, _) = rx.recv_msg(Vec::with_capacity(8)).await;
            assert!(
                trunc_res.unwrap().is_none(),
                "truncated datagram must be discarded as Ok(None)"
            );

            // Deterministic close releases OS ports so immediate rebind succeeds.
            drop(rx);
            drop(tx);
            rx_close.close().await.unwrap();
            tx_close.close().await.unwrap();
            UdpSocket::bind(rx_addr).unwrap();
            UdpSocket::bind(tx_addr).unwrap();
        });
    }
}
