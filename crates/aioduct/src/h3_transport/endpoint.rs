//! Shared endpoints bind once per address family. Each exclusive endpoint
//! belongs to one outbound candidate until its drivers and socket are disposed.

use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use futures_channel::oneshot;
use quinn::{AsyncUdpSocket, UdpPoller};

use super::driver::{Driver, DriverRuntime, HandleOwner, SocketOperation};
use socket2::{Domain, Protocol, Socket, Type};

use super::lifecycle::HandshakeGuard;
use crate::runtime::transport::DialTicket;
use crate::runtime::{RuntimePoll, TransportLifetime};

/// Factory for creating custom QUIC UDP sockets used by HTTP/3 endpoints.
///
/// Pass an implementation to
/// [`HttpEngineBuilder::h3_udp_socket_factory`](crate::HttpEngineBuilder::h3_udp_socket_factory)
/// to run HTTP/3 over an alternative datagram transport such as a user-space
/// DPDK UDP stack or an in-memory simulated network.
pub trait H3UdpSocketFactory: Send + Sync + 'static {
    /// Bind a shared UDP socket for the requested local IP address.
    ///
    /// When [`HttpEngineBuilder::local_address`](crate::HttpEngineBuilder::local_address)
    /// is unset, aioduct calls this once for IPv4 (`0.0.0.0`) and once for
    /// IPv6 (`::`). Returning an [`io::Error`] with kind
    /// [`io::ErrorKind::AddrNotAvailable`] or [`io::ErrorKind::Unsupported`]
    /// indicates that the address family is unavailable on this transport.
    fn bind_shared(&self, local: IpAddr) -> io::Result<Arc<dyn AsyncUdpSocket>>;

    /// Bind an exclusively owned UDP socket for a single outbound dial candidate.
    ///
    /// Used when the client enforces a finite per-key connection limit. The
    /// returned [`Arc`] must be uniquely owned (`Arc::strong_count == 1`) so
    /// aioduct can verify deterministic I/O disposal before returning pool
    /// capacity. The call runs on a blocking worker. Cancellation waits for
    /// the worker to release any unclaimed socket before returning capacity.
    fn bind_exclusive(
        &self,
        local: IpAddr,
        remote: SocketAddr,
    ) -> io::Result<Arc<dyn AsyncUdpSocket>>;
}

/// Local address and (on Linux) interface binding options for HTTP/3 UDP sockets.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct UdpBindOptions<'a> {
    pub(crate) local: Option<IpAddr>,
    #[cfg(target_os = "linux")]
    pub(crate) interface: Option<&'a str>,
    #[cfg(not(target_os = "linux"))]
    _marker: std::marker::PhantomData<&'a ()>,
}

impl<'a> UdpBindOptions<'a> {
    pub(crate) fn from_local(local: Option<IpAddr>) -> Self {
        Self {
            local,
            #[cfg(target_os = "linux")]
            interface: None,
            #[cfg(not(target_os = "linux"))]
            _marker: std::marker::PhantomData,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn with_interface(mut self, interface: Option<&'a str>) -> Self {
        self.interface = interface;
        self
    }
}

fn bind_udp(
    ip: IpAddr,
    #[cfg(target_os = "linux")] interface: Option<&str>,
) -> io::Result<UdpSocket> {
    let addr = SocketAddr::new(ip, 0);
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    #[cfg(target_os = "linux")]
    if let Some(iface) = interface {
        if iface.is_empty() || iface.as_bytes().contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "network interface name must be non-empty and must not contain NUL bytes",
            ));
        }
        socket.bind_device(Some(iface.as_bytes()))?;
    }
    if addr.is_ipv6() {
        // On Darwin a dual-stack ephemeral bind can overlap an existing IPv4
        // socket. Only a native IPv4 bind reliably receives its QUIC replies.
        socket.set_only_v6(true)?;
    }
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

fn shared_sockets<S>(
    local: Option<IpAddr>,
    bind: impl Fn(IpAddr) -> io::Result<S>,
) -> io::Result<(Option<S>, Option<S>)> {
    let optional = |ip| match bind(ip) {
        Ok(socket) => Ok(Some(socket)),
        Err(error) if family_unavailable(&error) => Ok(None),
        Err(error) => Err(error),
    };
    Ok(match local {
        Some(ip @ IpAddr::V4(_)) => (Some(bind(ip)?), None),
        Some(ip @ IpAddr::V6(_)) => (None, Some(bind(ip)?)),
        None => match optional(Ipv4Addr::UNSPECIFIED.into())? {
            Some(v4) => (Some(v4), optional(Ipv6Addr::UNSPECIFIED.into())?),
            None => (None, Some(bind(Ipv6Addr::UNSPECIFIED.into())?)),
        },
    })
}

fn family_unavailable(error: &io::Error) -> bool {
    #[cfg(unix)]
    use libc::{EAFNOSUPPORT, EPROTONOSUPPORT};
    #[cfg(windows)]
    use windows_sys::Win32::Networking::WinSock::{
        WSAEAFNOSUPPORT as EAFNOSUPPORT, WSAEPROTONOSUPPORT as EPROTONOSUPPORT,
    };
    #[cfg(any(unix, windows))]
    if matches!(error.raw_os_error(), Some(EAFNOSUPPORT | EPROTONOSUPPORT)) {
        return true;
    }
    matches!(
        error.kind(),
        io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported
    )
}

/// A client endpoint and the observation of its specific Quinn driver.
#[derive(Clone, Debug)]
pub(crate) struct ClientEndpoint {
    raw: quinn::Endpoint,
    runtime: Arc<DriverRuntime>,
    pub(crate) driver: Driver,
}

impl ClientEndpoint {
    pub(crate) fn new(
        server: Option<quinn::ServerConfig>,
        socket: Arc<dyn AsyncUdpSocket>,
        released: Option<oneshot::Sender<()>>,
        runtime: Arc<dyn quinn::Runtime>,
    ) -> io::Result<Self> {
        let runtime = Arc::new(DriverRuntime {
            inner: runtime,
            #[cfg(test)]
            server: server.is_some(),
        });
        let driver = Driver::endpoint();
        let socket = Arc::new(CandidateSocket {
            inner: socket,
            _last_owner: LastOwner(released),
        });
        let raw = runtime.construct(&driver, || {
            quinn::Endpoint::new_with_abstract_socket(
                Default::default(),
                server,
                socket,
                runtime.clone(),
            )
        })?;
        Ok(Self {
            raw,
            runtime,
            driver,
        })
    }

    pub(crate) fn set_default_client_config(&mut self, config: quinn::ClientConfig) {
        self.raw.set_default_client_config(config);
    }

    pub(crate) fn connect(
        &self,
        addr: SocketAddr,
        name: &str,
    ) -> Result<Connecting, crate::AioductError> {
        //= references/rfc/rfc9114.txt#section-3.2
        //# HTTP/3 clients MUST support a mechanism to indicate the
        //# target host to the server during the TLS handshake.  If the server is
        //# identified by a domain name ([DNS-TERMS]), clients MUST send the
        //# Server Name Indication (SNI; [RFC6066]) TLS extension unless an
        //# alternative mechanism to indicate the target host is used.
        let driver = self.driver.connection();
        let raw = self.runtime.construct(&driver, || {
            self.raw.connect(addr, name).map_err(|error| {
                let protocol = self.driver.outcome().map_or_else(
                    || super::error::from_quinn_connect_error(error),
                    |exit| super::error::from_driver_termination(&exit),
                );
                crate::AioductError::HttpProtocol(protocol)
            })
        })?;
        let owner = Arc::new(HandleOwner {
            driver: driver.clone(),
        });
        Ok(Connecting { raw, driver, owner })
    }
}

#[cfg(test)]
impl std::ops::Deref for ClientEndpoint {
    type Target = quinn::Endpoint;
    fn deref(&self) -> &Self::Target {
        &self.raw
    }
}

#[derive(Debug)]
pub(crate) struct Connecting {
    raw: quinn::Connecting,
    pub(crate) driver: Driver,
    owner: ConnectionOwner,
}

impl Future for Connecting {
    type Output = Result<Connection, quinn::ConnectionError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.raw).poll(cx).map_ok(|conn| {
            let raw = Arc::new(conn);
            self.driver.established(&raw);
            Connection {
                raw,
                driver: self.driver.clone(),
                owner: self.owner.clone(),
            }
        })
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Connection {
    raw: Arc<quinn::Connection>,
    pub(crate) driver: Driver,
    pub(super) owner: ConnectionOwner,
}

impl std::ops::Deref for Connection {
    type Target = quinn::Connection;
    fn deref(&self) -> &Self::Target {
        &self.raw
    }
}

pub(crate) struct SharedEndpoints {
    pub(super) ipv4: Option<ClientEndpoint>,
    pub(super) ipv6: Option<ClientEndpoint>,
    pub(super) max_field_section_size: u64,
}

impl SharedEndpoints {
    #[cfg(all(test, feature = "tokio"))]
    pub(super) fn bind(
        runtime: Arc<dyn quinn::Runtime>,
        config: &quinn::ClientConfig,
        local: Option<IpAddr>,
    ) -> io::Result<Self> {
        Self::bind_with_factory(
            runtime,
            config,
            UdpBindOptions::from_local(local),
            None,
            crate::http3::DEFAULT_MAX_FIELD_SECTION_SIZE,
        )
    }

    pub(super) fn bind_with_factory(
        runtime: Arc<dyn quinn::Runtime>,
        config: &quinn::ClientConfig,
        bind: UdpBindOptions<'_>,
        socket_factory: Option<&Arc<dyn H3UdpSocketFactory>>,
        max_field_section_size: u64,
    ) -> io::Result<Self> {
        let (ipv4, ipv6) = match socket_factory {
            Some(factory) => shared_sockets(bind.local, |ip| factory.bind_shared(ip))?,
            None => shared_sockets(bind.local, |ip| {
                runtime.wrap_udp_socket(bind_udp(
                    ip,
                    #[cfg(target_os = "linux")]
                    bind.interface,
                )?)
            })?,
        };
        let endpoint = |socket: Arc<dyn AsyncUdpSocket>| -> io::Result<ClientEndpoint> {
            let mut endpoint = ClientEndpoint::new(None, socket, None, runtime.clone())?;
            endpoint.set_default_client_config(config.clone());
            Ok(endpoint)
        };
        Ok(Self {
            ipv4: ipv4.map(endpoint).transpose()?,
            ipv6: ipv6.map(endpoint).transpose()?,
            max_field_section_size,
        })
    }

    pub(crate) fn for_addr(
        &self,
        addr: SocketAddr,
    ) -> Result<&ClientEndpoint, crate::AioductError> {
        let endpoint = if addr.is_ipv4() {
            &self.ipv4
        } else {
            &self.ipv6
        };
        endpoint.as_ref().ok_or_else(|| {
            crate::AioductError::InvalidUrl(format!("no compatible HTTP/3 endpoint for {addr}"))
        })
    }

    pub(super) async fn connect<R: RuntimePoll>(
        &self,
        ticket: DialTicket,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<HandshakeGuard, crate::AioductError> {
        let endpoint = self.for_addr(addr)?;
        let (lifetime, returned) = ticket.start()?;
        let connecting = endpoint.connect(addr, server_name);
        let _ = returned.send(());
        let connecting = match connecting {
            Ok(connecting) => connecting,
            Err(error) => {
                lifetime.finish(Ok(()));
                return Err(error);
            }
        };
        lifetime.quic_started();
        let driver = connecting.driver.clone();
        // The observer holds no Quinn handle. Dropping a losing Connecting
        // releases its application reference even if this driver is stalled.
        R::spawn_send(async move {
            driver.disposed().await;
            driver.handles_disposed().await;
            lifetime.finish(Ok(()));
        });
        let connection = super::finish_connect(connecting).await?;
        Ok(HandshakeGuard::new(connection))
    }
}

// An exclusive bind may still be in progress when its dial is cancelled.
// Keep both receipts with the work, including while its result is in transit.
// In the unclaimed tuple the socket drops before this guard.
struct BindReceipt(Option<(TransportLifetime, oneshot::Sender<()>)>);

impl Drop for BindReceipt {
    fn drop(&mut self) {
        if let Some((lifetime, returned)) = self.0.take()
            && !std::thread::panicking()
        {
            lifetime.finish(Ok(()));
            let _ = returned.send(());
        }
    }
}

async fn run_bind<T: Send + 'static>(bind: impl FnOnce() -> T + Send + 'static) -> io::Result<T> {
    // Tokio's blocking pool enters the runtime, as required by factories
    // that register kernel sockets with the current Quinn reactor.
    #[cfg(feature = "tokio")]
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        return handle.spawn_blocking(bind).await.map_err(io::Error::other);
    }
    #[cfg(feature = "smol")]
    {
        Ok(smol::unblock(bind).await)
    }
    #[cfg(not(feature = "smol"))]
    {
        // A caller can supply a Quinn runtime through feature unification.
        let (send, receive) = oneshot::channel();
        std::thread::Builder::new().spawn(move || {
            let _ = send.send(bind());
        })?;
        receive.await.map_err(io::Error::other)
    }
}

fn local_bind_ip(local: Option<IpAddr>, remote: SocketAddr) -> IpAddr {
    local.unwrap_or(if remote.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    })
}

impl super::ExclusiveConfig {
    pub(super) async fn connect<R: RuntimePoll>(
        &self,
        ticket: DialTicket,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<HandshakeGuard, crate::AioductError> {
        let receipt = BindReceipt(Some(ticket.start()?));
        let bind_ip = local_bind_ip(self.local, addr);
        let (socket, mut receipt) = if let Some(factory) = self.socket_factory.clone() {
            run_bind(move || (factory.bind_exclusive(bind_ip, addr), receipt)).await?
        } else {
            (
                self.runtime.wrap_udp_socket(bind_udp(
                    bind_ip,
                    #[cfg(target_os = "linux")]
                    self.interface.as_deref(),
                )?),
                receipt,
            )
        };
        let endpoint = ExclusiveEndpoint::from_socket(self.runtime.clone(), &self.client, socket?)?;
        let (mut lifetime, returned) = receipt
            .0
            .take()
            .ok_or_else(|| io::Error::other("missing HTTP/3 bind receipt"))?;
        let connecting = endpoint.endpoint.connect(addr, server_name);
        let driver = connecting.as_ref().ok().map(|connecting| {
            lifetime.quic_started();
            connecting.driver.clone()
        });
        R::spawn_send(async move {
            if let Some(driver) = &driver {
                crate::timeout::race_deadline(lifetime.close_requested(), async {
                    driver.terminated().await;
                })
                .await;
            }
            lifetime.finish(endpoint.dispose(driver.as_ref()).await);
        });
        let _ = returned.send(());
        Ok(HandshakeGuard::new(
            super::finish_connect(connecting?).await?,
        ))
    }
}

/// The socket is private to the endpoint and its pollers. Field order drops
/// each native owner before notifying the retirement task.
#[derive(Debug)]
struct CandidateSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    _last_owner: LastOwner,
}

#[derive(Debug)]
struct LastOwner(Option<oneshot::Sender<()>>);

pub(super) type ConnectionOwner = Arc<HandleOwner>;

impl Drop for LastOwner {
    fn drop(&mut self) {
        if let Some(done) = self.0.take() {
            let _ = done.send(());
        }
    }
}

#[derive(Debug)]
struct CandidatePoller {
    inner: Pin<Box<dyn UdpPoller>>,
    _socket: Arc<CandidateSocket>,
}

impl UdpPoller for CandidatePoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner
            .as_mut()
            .poll_writable(cx)
            .map_err(|error| SocketOperation::Writable.record(error))
    }
}

impl AsyncUdpSocket for CandidateSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(CandidatePoller {
            inner: self.inner.clone().create_io_poller(),
            _socket: self,
        })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        self.inner
            .try_send(transmit)
            .map_err(|error| SocketOperation::Send.record(error))
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner
            .poll_recv(cx, bufs, meta)
            .map_err(|error| SocketOperation::Receive.record(error))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

pub(super) struct ExclusiveEndpoint {
    pub(super) endpoint: ClientEndpoint,
    socket: Arc<dyn AsyncUdpSocket>,
    released: oneshot::Receiver<()>,
}

impl ExclusiveEndpoint {
    /// The caller has reserved capacity. Bind the family of this destination
    /// directly so IPv4 also works on hosts with IPv6-only wildcard sockets.
    #[cfg(all(test, feature = "tokio"))]
    pub(super) fn bind(
        runtime: Arc<dyn quinn::Runtime>,
        config: &quinn::ClientConfig,
        local: Option<IpAddr>,
        remote: SocketAddr,
    ) -> io::Result<Self> {
        let socket = runtime.wrap_udp_socket(bind_udp(
            local_bind_ip(local, remote),
            #[cfg(target_os = "linux")]
            None,
        )?)?;
        Self::from_socket(runtime, config, socket)
    }

    fn from_socket(
        runtime: Arc<dyn quinn::Runtime>,
        config: &quinn::ClientConfig,
        socket: Arc<dyn AsyncUdpSocket>,
    ) -> io::Result<Self> {
        if Arc::strong_count(&socket) != 1 {
            return Err(io::Error::other(
                "H3UdpSocketFactory::bind_exclusive must return a uniquely owned socket",
            ));
        }
        let (done, released) = oneshot::channel();
        let mut endpoint = ClientEndpoint::new(None, socket.clone(), Some(done), runtime)?;
        endpoint.set_default_client_config(config.clone());
        Ok(Self {
            endpoint,
            socket,
            released,
        })
    }

    /// Wait for both driver destructors and any surviving stream/poller.
    /// The I/O receipt covers local resources. The driver retains its terminal
    /// outcome for the handshake and established requests.
    pub(super) async fn dispose(self, connection: Option<&Driver>) -> io::Result<()> {
        let Self {
            endpoint,
            mut socket,
            released,
        } = self;
        let endpoint_driver = endpoint.driver.clone();
        endpoint.raw.close(0x100u32.into(), b"H3 candidate retired");
        drop(endpoint);
        if let Some(driver) = connection {
            driver.disposed().await;
            driver.handles_disposed().await;
        }
        endpoint_driver.disposed().await;
        released
            .await
            .map_err(|_| io::Error::other("lost HTTP/3 socket ownership receipt"))?;
        if Arc::get_mut(&mut socket).is_none() {
            return Err(io::Error::other(
                "HTTP/3 runtime still owns the candidate socket",
            ));
        }
        drop(socket);
        Ok(())
    }
}

#[cfg(all(test, feature = "tokio"))]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn cancelled_factory_bind_keeps_capacity_until_the_worker_drops_its_socket() {
        use std::sync::mpsc;

        use parking_lot::Mutex;
        use quinn::Runtime as _;

        use crate::runtime::tokio_rt::TokioRuntime;

        struct SlowBind {
            started: Mutex<Option<oneshot::Sender<SocketAddr>>>,
            resume: Mutex<mpsc::Receiver<()>>,
        }

        impl H3UdpSocketFactory for SlowBind {
            fn bind_shared(&self, _: IpAddr) -> io::Result<Arc<dyn AsyncUdpSocket>> {
                unreachable!()
            }

            fn bind_exclusive(
                &self,
                ip: IpAddr,
                _: SocketAddr,
            ) -> io::Result<Arc<dyn AsyncUdpSocket>> {
                let socket = bind_udp(
                    ip,
                    #[cfg(target_os = "linux")]
                    None,
                )?;
                self.started
                    .lock()
                    .take()
                    .unwrap()
                    .send(socket.local_addr()?)
                    .unwrap();
                // Bound the wait so a regression fails instead of hanging the executor.
                self.resume
                    .lock()
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
                quinn::TokioRuntime.wrap_udp_socket(socket)
            }
        }

        aioduct_test_server::tls::install_crypto_provider();
        let tls = crate::tls::RustlsConnector::danger_accept_invalid_certs();
        let (started, ready) = oneshot::channel();
        let (resume, wait) = mpsc::channel();
        let config = super::super::ExclusiveConfig {
            runtime: Arc::new(quinn::TokioRuntime),
            client: super::super::quinn_client_config(tls.config().clone()).unwrap(),
            local: Some(Ipv4Addr::LOCALHOST.into()),
            #[cfg(target_os = "linux")]
            interface: None,
            socket_factory: Some(Arc::new(SlowBind {
                started: Mutex::new(Some(started)),
                resume: Mutex::new(wait),
            })),
            max_field_section_size: crate::http3::DEFAULT_MAX_FIELD_SECTION_SIZE,
        };
        let (ticket, receipt) = DialTicket::new();
        let mut connect = Box::pin(config.connect::<TokioRuntime>(
            ticket,
            (Ipv4Addr::LOCALHOST, 443).into(),
            "localhost",
        ));
        assert!(futures_util::poll!(&mut connect).is_pending());
        let local = ready.await.unwrap();
        drop(connect);
        let mut disposed = std::pin::pin!(receipt.disposed());
        assert!(futures_util::poll!(&mut disposed).is_pending());
        assert_eq!(
            UdpSocket::bind(local).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        resume.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), disposed)
            .await
            .unwrap()
            .unwrap();
        UdpSocket::bind(local).unwrap();
    }

    #[test]
    fn wildcard_bind_accepts_a_single_family_and_propagates_other_errors() {
        for v4_available in [false, true] {
            let bind = |ip: IpAddr| {
                if ip.is_ipv4() == v4_available {
                    bind_udp(
                        Ipv4Addr::LOCALHOST.into(),
                        #[cfg(target_os = "linux")]
                        None,
                    )
                } else {
                    Err(io::ErrorKind::AddrNotAvailable.into())
                }
            };
            let (v4, v6) = shared_sockets(None, bind).unwrap();
            assert_eq!((v4.is_some(), v6.is_some()), (v4_available, !v4_available));
            let missing = if v4_available {
                Ipv6Addr::LOCALHOST.into()
            } else {
                Ipv4Addr::LOCALHOST.into()
            };
            assert_eq!(
                shared_sockets(Some(missing), bind).unwrap_err().kind(),
                io::ErrorKind::AddrNotAvailable
            );
        }
        let both_missing =
            shared_sockets::<UdpSocket>(None, |_| Err(io::ErrorKind::AddrNotAvailable.into()));
        assert_eq!(
            both_missing.unwrap_err().kind(),
            io::ErrorKind::AddrNotAvailable
        );
        let exhausted = shared_sockets(None, |ip| {
            if ip.is_ipv4() {
                bind_udp(
                    ip,
                    #[cfg(target_os = "linux")]
                    None,
                )
            } else {
                Err(io::ErrorKind::AddrInUse.into())
            }
        });
        assert_eq!(exhausted.unwrap_err().kind(), io::ErrorKind::AddrInUse);
    }

    #[test]
    fn native_ipv6_socket_is_v6_only() {
        match bind_udp(
            Ipv6Addr::UNSPECIFIED.into(),
            #[cfg(target_os = "linux")]
            None,
        ) {
            Ok(socket) => assert!(socket2::SockRef::from(&socket).only_v6().unwrap()),
            Err(error) if family_unavailable(&error) => {}
            Err(error) => panic!("binding IPv6 failed: {error}"),
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_bind_udp_enforces_interface_binding() {
        for invalid in ["", "\0lo", "lo\0"] {
            let err = bind_udp(Ipv4Addr::LOCALHOST.into(), Some(invalid))
                .expect_err("empty or NUL-containing interface name must fail closed");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }

        let missing = bind_udp(Ipv4Addr::LOCALHOST.into(), Some("aioduct-no-such-if0"))
            .expect_err("binding UDP socket to a nonexistent interface must fail");
        assert!(
            matches!(
                missing.raw_os_error(),
                Some(libc::ENODEV | libc::EPERM | libc::EACCES)
            ),
            "expected SO_BINDTODEVICE OS error, got {missing:?}"
        );
    }

    #[tokio::test]
    async fn finished_unpolled_handshake_preserves_quinn_timeout() {
        aioduct_test_server::tls::install_crypto_provider();
        let tls = crate::tls::RustlsConnector::danger_accept_invalid_certs();
        let mut config = super::super::quinn_client_config(tls.config().clone()).unwrap();
        let mut transport = quinn::TransportConfig::default();
        transport.initial_rtt(Duration::from_millis(10));
        transport.max_idle_timeout(Some(Duration::from_millis(100).try_into().unwrap()));
        config.transport_config(Arc::new(transport));
        let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let remote = sink.local_addr().unwrap();
        let shared =
            SharedEndpoints::bind(Arc::new(quinn::TokioRuntime), &config, Some(remote.ip()))
                .unwrap();
        let connecting = shared
            .for_addr(remote)
            .unwrap()
            .connect(remote, "localhost")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), connecting.driver.disposed())
            .await
            .unwrap();
        let error = super::super::finish_connect(connecting).await.unwrap_err();
        assert!(
            matches!(
                error.http_protocol(),
                Some(crate::HttpProtocolError::Timeout {
                    version: Some(crate::HttpProtocolVersion::Http3),
                    ..
                })
            ),
            "{error:?}"
        );
    }

    async fn retained_handshake<R: RuntimePoll>(runtime: Arc<dyn quinn::Runtime>) {
        aioduct_test_server::tls::install_crypto_provider();
        let tls = crate::tls::RustlsConnector::danger_accept_invalid_certs();
        let mut config = super::super::quinn_client_config(tls.config().clone()).unwrap();
        let mut transport = quinn::TransportConfig::default();
        transport.initial_rtt(Duration::from_millis(10));
        config.transport_config(Arc::new(transport));
        let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let remote = sink.local_addr().unwrap();
        let endpoint =
            ExclusiveEndpoint::bind(runtime, &config, Some(remote.ip()), remote).unwrap();
        let local = endpoint.endpoint.local_addr().unwrap();
        let endpoint_driver = endpoint.endpoint.driver.clone();
        let connecting = endpoint.endpoint.connect(remote, "localhost").unwrap();
        let driver = connecting.driver.clone();
        let cleanup = async {
            let mut disposed = std::pin::pin!(endpoint.dispose(Some(&driver)));
            assert!(futures_util::poll!(&mut disposed).is_pending());
            driver.disposed().await;
            endpoint_driver.disposed().await;
            assert!(futures_util::poll!(&mut disposed).is_pending());
            assert_eq!(
                UdpSocket::bind(local).unwrap_err().kind(),
                io::ErrorKind::AddrInUse
            );
            drop(connecting);
            disposed.await.unwrap();
            assert!(matches!(
                driver.outcome().as_deref(),
                Some(super::super::driver::DriverTermination::Finished(_))
            ));
        };
        crate::timeout::race_deadline(cleanup, R::sleep(Duration::from_secs(5)))
            .await
            .expect("retained handshake did not release its socket");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn retained_handshake_joins_native_socket_after_drivers_on_tokio() {
        retained_handshake::<crate::runtime::TokioRuntime>(Arc::new(quinn::TokioRuntime)).await;
    }

    #[tokio::test]
    async fn retained_runtime_socket_prevents_disposal_confirmation() {
        aioduct_test_server::tls::install_crypto_provider();
        let tls = crate::tls::RustlsConnector::danger_accept_invalid_certs();
        let config = super::super::quinn_client_config(tls.config().clone()).unwrap();
        let remote: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let endpoint = ExclusiveEndpoint::bind(
            Arc::new(quinn::TokioRuntime),
            &config,
            Some(remote.ip()),
            remote,
        )
        .unwrap();
        let retained = endpoint.socket.clone();
        let local = retained.local_addr().unwrap();
        assert!(endpoint.dispose(None).await.is_err());
        assert_eq!(
            UdpSocket::bind(local).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        drop(retained);
    }

    #[cfg(feature = "smol")]
    #[test]
    fn retained_handshake_joins_native_socket_after_drivers_on_smol() {
        smol::block_on(retained_handshake::<crate::runtime::SmolRuntime>(Arc::new(
            quinn::SmolRuntime,
        )));
    }
}
