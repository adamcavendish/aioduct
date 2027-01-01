//! Shared endpoints bind once per address family. Each exclusive endpoint
//! belongs to one outbound candidate until its drivers and socket are disposed.

use std::cell::RefCell;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::rc::Rc;
use std::sync::Arc;

use futures_channel::oneshot;
use socket2::{Domain, Protocol, Socket, Type};

use super::handshake::ConnectedQuicHandshake;
use super::lifecycle::HandshakeGuard;
use super::zero_rtt::{ZeroRttKey, ZeroRttStore, build_zero_rtt_client_config};
use crate::quic::driver_state::Driver;
use crate::quic::{
    H3UdpSocket, H3UdpSocketFactory, LocalQuicConnecting, LocalQuicConnection, LocalQuicEndpoint,
    LocalQuicRuntime, LocalUdpSocket, QuicConnecting, QuicConnection, QuicEndpoint, QuicRuntime,
    spawn_blocking_bind, spawn_blocking_bind_local,
};
use crate::runtime::transport::DialTicket;
use crate::runtime::{RuntimeLocal, RuntimePoll, TransportLifetime};

/// Isolated QUIC-only TLS + transport configuration used to build per-endpoint
/// `ClientConfig`s when HTTP/3 0-RTT is enabled.
#[derive(Clone)]
pub(super) struct ZeroRttEndpointConfig {
    pub(super) base_tls: Arc<rustls::ClientConfig>,
    pub(super) transport_config: Arc<quinn_proto::TransportConfig>,
    pub(super) store: Arc<ZeroRttStore>,
}

impl ZeroRttEndpointConfig {
    pub(super) fn client_config(
        &self,
        key: ZeroRttKey,
        required_ticket_gen: Option<u64>,
    ) -> Result<(quinn_proto::ClientConfig, u64), crate::AioductError> {
        build_zero_rtt_client_config(
            &self.base_tls,
            &self.transport_config,
            &self.store,
            key,
            required_ticket_gen,
        )
    }
}

/// Local address, port, and (on Linux) interface binding options for HTTP/3 UDP sockets.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct UdpBindOptions<'a> {
    pub(crate) local: Option<IpAddr>,
    pub(crate) port: u16,
    #[cfg(target_os = "linux")]
    pub(crate) interface: Option<&'a str>,
    #[cfg(not(target_os = "linux"))]
    _marker: std::marker::PhantomData<&'a ()>,
}

impl<'a> UdpBindOptions<'a> {
    pub(crate) fn from_local(local: Option<IpAddr>) -> Self {
        Self {
            local,
            port: 0,
            #[cfg(target_os = "linux")]
            interface: None,
            #[cfg(not(target_os = "linux"))]
            _marker: std::marker::PhantomData,
        }
    }

    pub(crate) fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn with_interface(mut self, interface: Option<&'a str>) -> Self {
        self.interface = interface;
        self
    }
}

fn bind_udp(
    addr: SocketAddr,
    #[cfg(target_os = "linux")] interface: Option<&str>,
) -> io::Result<UdpSocket> {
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
    is_family_unavailable(error.kind(), error.raw_os_error())
}

pub(super) fn is_family_unavailable(kind: io::ErrorKind, raw_os_error: Option<i32>) -> bool {
    #[cfg(unix)]
    if matches!(
        raw_os_error,
        Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT)
    ) {
        return true;
    }
    #[cfg(windows)]
    if matches!(
        raw_os_error,
        Some(
            windows_sys::Win32::Networking::WinSock::WSAEAFNOSUPPORT
                | windows_sys::Win32::Networking::WinSock::WSAEPROTONOSUPPORT
        )
    ) {
        return true;
    }
    #[cfg(not(any(unix, windows)))]
    let _ = raw_os_error;
    matches!(
        kind,
        io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported
    )
}

fn map_connect_error(driver: &Driver, error: quinn_proto::ConnectError) -> crate::AioductError {
    let protocol = driver.outcome().map_or_else(
        || super::error::from_quic_connect_error(error),
        |exit| super::error::from_driver_termination(&exit),
    );
    crate::AioductError::HttpProtocol(protocol)
}

/// Initiate an outbound QUIC connection on `endpoint`, translating connect
/// errors (or any already-recorded endpoint driver failure) into `AioductError`.
pub(crate) fn connect_endpoint(
    endpoint: &QuicEndpoint,
    addr: SocketAddr,
    name: &str,
) -> Result<QuicConnecting, crate::AioductError> {
    //= references/rfc/rfc7838.txt#section-2.1
    //# Clients MUST have reasonable assurances that the alternative service
    //# is under control of and valid for the whole origin.  This mitigates
    //# the attack described in Section 9.2.
    //
    //= references/rfc/rfc9114.txt#section-3.1
    //# Upon receiving a
    //# server certificate in the TLS handshake, the client MUST verify that
    //# the certificate is an acceptable match for the URI's origin server
    //# using the process described in Section 4.3.4 of [HTTP].  If the
    //# certificate cannot be verified with respect to the URI's origin
    //# server, the client MUST NOT consider the server authoritative for
    //# that origin.
    //
    //= references/rfc/rfc9114.txt#section-3.2
    //# HTTP/3 clients MUST support a mechanism to indicate the
    //# target host to the server during the TLS handshake.  If the server is
    //# identified by a domain name ([DNS-TERMS]), clients MUST send the
    //# Server Name Indication (SNI; [RFC6066]) TLS extension unless an
    //# alternative mechanism to indicate the target host is used.
    endpoint
        .connect(addr, name)
        .map_err(|error| map_connect_error(endpoint.driver(), error))
}

/// Initiate an outbound QUIC connection on `endpoint`, optionally overriding
/// the endpoint's default [`quinn_proto::ClientConfig`].
pub(super) fn connect_endpoint_with(
    endpoint: &QuicEndpoint,
    config_override: Option<quinn_proto::ClientConfig>,
    addr: SocketAddr,
    name: &str,
) -> Result<QuicConnecting, crate::AioductError> {
    let result = match config_override {
        Some(config) => endpoint.connect_with(config, addr, name),
        None => endpoint.connect(addr, name),
    };
    result.map_err(|error| map_connect_error(endpoint.driver(), error))
}

/// Initiate an outbound thread-local QUIC connection on `endpoint`, translating
/// connect errors (or any already-recorded endpoint driver failure) into
/// `AioductError`.
pub(crate) fn connect_local_endpoint(
    endpoint: &LocalQuicEndpoint,
    addr: SocketAddr,
    name: &str,
) -> Result<LocalQuicConnecting, crate::AioductError> {
    connect_local_endpoint_with(endpoint, None, addr, name)
}

/// Initiate an outbound thread-local QUIC connection on `endpoint`, optionally
/// overriding the endpoint's default [`quinn_proto::ClientConfig`].
pub(super) fn connect_local_endpoint_with(
    endpoint: &LocalQuicEndpoint,
    config_override: Option<quinn_proto::ClientConfig>,
    addr: SocketAddr,
    name: &str,
) -> Result<LocalQuicConnecting, crate::AioductError> {
    let result = match config_override {
        Some(config) => endpoint.connect_with(config, addr, name),
        None => endpoint.connect(addr, name),
    };
    result.map_err(|error| map_connect_error(endpoint.driver(), error))
}

enum SharedSlot {
    /// Bound OS UDP socket awaiting lazy attachment to the active runtime on
    /// first dial so `TokioClient::builder().http3(Http3Mode::Strict).build()`,
    /// `TokioClient::with_http3()`, and `BlockingTokioClient` work outside any
    /// Tokio runtime context while still validating local addresses, Linux
    /// `SO_BINDTODEVICE`, and address-family availability eagerly in `.build()`.
    PendingStd(UdpSocket),
    /// Bound custom `H3UdpSocketFactory` socket awaiting lazy endpoint spawn
    /// on first dial.
    PendingFactory(Arc<dyn H3UdpSocket>),
    /// Attached and running QUIC endpoint.
    Attached(QuicEndpoint),
    /// Family unavailable on this host or excluded by local address binding.
    Unavailable,
}

/// Thread-safe shared HTTP/3 UDP endpoints for [`SendMode`](crate::SendMode)
/// clients.
///
/// Eagerly binds and validates OS UDP sockets (or custom factory sockets) at
/// build time so invalid local addresses, Linux `SO_BINDTODEVICE` errors, and
/// address-family availability fail fast during client construction, while
/// deferring reactor registration and `EndpointDriver` spawning until the first
/// QUIC dial inside an active runtime.
pub struct SharedEndpoints {
    pub(super) has_ipv4: bool,
    pub(super) has_ipv6: bool,
    ipv4: parking_lot::Mutex<SharedSlot>,
    ipv6: parking_lot::Mutex<SharedSlot>,
    runtime: Arc<dyn QuicRuntime>,
    client: quinn_proto::ClientConfig,
    pub(super) zero_rtt: Option<ZeroRttEndpointConfig>,
    pub(super) max_field_section_size: u64,
    pub(super) sni_enabled: bool,
}

impl SharedEndpoints {
    #[cfg(all(test, feature = "tokio"))]
    pub(super) fn bind(
        runtime: Arc<dyn QuicRuntime>,
        config: &quinn_proto::ClientConfig,
        local: Option<IpAddr>,
    ) -> io::Result<Self> {
        Self::bind_with_factory(
            runtime,
            config,
            None,
            UdpBindOptions::from_local(local),
            None,
            crate::http3::DEFAULT_MAX_FIELD_SECTION_SIZE,
            true,
        )
    }

    pub(super) fn bind_with_factory(
        runtime: Arc<dyn QuicRuntime>,
        config: &quinn_proto::ClientConfig,
        zero_rtt: Option<ZeroRttEndpointConfig>,
        bind: UdpBindOptions<'_>,
        socket_factory: Option<&dyn H3UdpSocketFactory>,
        max_field_section_size: u64,
        sni_enabled: bool,
    ) -> io::Result<Self> {
        let (ipv4, ipv6) = match socket_factory {
            Some(factory) => {
                let (v4, v6) = shared_sockets(bind.local, |ip| {
                    factory.bind_shared(SocketAddr::new(ip, bind.port))
                })?;
                (
                    v4.map_or(SharedSlot::Unavailable, SharedSlot::PendingFactory),
                    v6.map_or(SharedSlot::Unavailable, SharedSlot::PendingFactory),
                )
            }
            None => {
                let (v4, v6) = shared_sockets(bind.local, |ip| {
                    bind_udp(
                        SocketAddr::new(ip, bind.port),
                        #[cfg(target_os = "linux")]
                        bind.interface,
                    )
                })?;
                (
                    v4.map_or(SharedSlot::Unavailable, SharedSlot::PendingStd),
                    v6.map_or(SharedSlot::Unavailable, SharedSlot::PendingStd),
                )
            }
        };
        Ok(Self {
            has_ipv4: !matches!(ipv4, SharedSlot::Unavailable),
            has_ipv6: !matches!(ipv6, SharedSlot::Unavailable),
            ipv4: parking_lot::Mutex::new(ipv4),
            ipv6: parking_lot::Mutex::new(ipv6),
            runtime,
            client: config.clone(),
            zero_rtt,
            max_field_section_size,
            sni_enabled,
        })
    }

    #[cfg(all(test, feature = "tokio"))]
    pub(crate) fn is_attached(&self, ipv4: bool) -> bool {
        let slot = if ipv4 { &self.ipv4 } else { &self.ipv6 };
        matches!(&*slot.lock(), SharedSlot::Attached(_))
    }

    #[cfg(test)]
    pub(crate) fn quic_now(&self) -> crate::core::time::MonoTime {
        self.runtime.now()
    }

    /// Return the [`QuicEndpoint`] for `addr`'s address family, lazily
    /// attaching the pre-bound socket and spawning its background receive shell
    /// once on first use.
    pub(crate) fn for_addr(&self, addr: SocketAddr) -> Result<QuicEndpoint, crate::AioductError> {
        let slot = if addr.is_ipv4() {
            &self.ipv4
        } else {
            &self.ipv6
        };
        let mut guard = slot.lock();
        match &*guard {
            SharedSlot::Attached(endpoint) => return Ok(endpoint.clone()),
            SharedSlot::Unavailable => {
                return Err(crate::AioductError::Io(crate::error::IoError::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("no compatible HTTP/3 endpoint for {addr}"),
                )));
            }
            SharedSlot::PendingStd(_) | SharedSlot::PendingFactory(_) => {}
        }

        // Verify the active runtime context BEFORE taking ownership of the
        // pre-bound socket so an out-of-runtime dial fails cleanly without
        // discarding the socket for subsequent in-runtime dials.
        self.runtime.ensure_spawn_context()?;

        let pending = std::mem::replace(&mut *guard, SharedSlot::Unavailable);
        let socket: Arc<dyn H3UdpSocket> = match pending {
            SharedSlot::PendingStd(std_socket) => {
                Arc::from(self.runtime.wrap_udp_socket(std_socket)?)
            }
            SharedSlot::PendingFactory(sock) => sock,
            SharedSlot::Attached(endpoint) => {
                *guard = SharedSlot::Attached(endpoint.clone());
                return Ok(endpoint);
            }
            SharedSlot::Unavailable => {
                return Err(crate::AioductError::Io(crate::error::IoError::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("no compatible HTTP/3 endpoint for {addr}"),
                )));
            }
        };

        let mut endpoint = QuicEndpoint::new(
            quinn_proto::EndpointConfig::default(),
            socket,
            Arc::clone(&self.runtime),
        );
        endpoint.set_default_client_config(self.client.clone());
        *guard = SharedSlot::Attached(endpoint.clone());
        Ok(endpoint)
    }

    pub(super) async fn connect<R: RuntimePoll>(
        &self,
        ticket: DialTicket,
        addr: SocketAddr,
        server_name: &str,
        config_override: Option<quinn_proto::ClientConfig>,
    ) -> Result<HandshakeGuard, crate::AioductError> {
        match self
            .connect_with_mode::<R>(ticket, addr, server_name, config_override, false)
            .await?
        {
            ConnectedQuicHandshake::OneRtt(guard) => Ok(guard),
            ConnectedQuicHandshake::ZeroRtt { connection, .. } => Ok(connection),
        }
    }

    pub(super) async fn connect_0rtt<R: RuntimePoll>(
        &self,
        ticket: DialTicket,
        addr: SocketAddr,
        server_name: &str,
        config: quinn_proto::ClientConfig,
    ) -> Result<ConnectedQuicHandshake<HandshakeGuard<QuicConnection>>, crate::AioductError> {
        self.connect_with_mode::<R>(ticket, addr, server_name, Some(config), true)
            .await
    }

    async fn connect_with_mode<R: RuntimePoll>(
        &self,
        ticket: DialTicket,
        addr: SocketAddr,
        server_name: &str,
        config_override: Option<quinn_proto::ClientConfig>,
        attempt_0rtt: bool,
    ) -> Result<ConnectedQuicHandshake<HandshakeGuard<QuicConnection>>, crate::AioductError> {
        let endpoint = self.for_addr(addr)?;
        let (lifetime, returned) = ticket.start()?;
        let connecting = connect_endpoint_with(&endpoint, config_override, addr, server_name);
        let _ = returned.send(());
        let connecting = match connecting {
            Ok(connecting) => connecting,
            Err(error) => {
                lifetime.finish(Ok(()));
                return Err(error);
            }
        };
        lifetime.quic_started();
        let driver = connecting.driver().clone();
        // The observer holds no QUIC handle. Dropping a losing Connecting
        // releases its application reference even if this driver is stalled.
        R::spawn_send(async move {
            driver.disposed().await;
            driver.handles_disposed().await;
            lifetime.finish(Ok(()));
        });
        if attempt_0rtt {
            match super::handshake::finish_connect_0rtt(connecting).await? {
                ConnectedQuicHandshake::ZeroRtt {
                    connection,
                    accepted,
                } => Ok(ConnectedQuicHandshake::ZeroRtt {
                    connection: HandshakeGuard::new(connection),
                    accepted,
                }),
                ConnectedQuicHandshake::OneRtt(connection) => Ok(ConnectedQuicHandshake::OneRtt(
                    HandshakeGuard::new(connection),
                )),
            }
        } else {
            let connection = super::finish_connect(connecting).await?;
            Ok(ConnectedQuicHandshake::OneRtt(HandshakeGuard::new(
                connection,
            )))
        }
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
        config_override: Option<quinn_proto::ClientConfig>,
    ) -> Result<HandshakeGuard, crate::AioductError> {
        match self
            .connect_with_mode::<R>(ticket, addr, server_name, config_override, false)
            .await?
        {
            ConnectedQuicHandshake::OneRtt(guard) => Ok(guard),
            ConnectedQuicHandshake::ZeroRtt { connection, .. } => Ok(connection),
        }
    }

    pub(super) async fn connect_0rtt<R: RuntimePoll>(
        &self,
        ticket: DialTicket,
        addr: SocketAddr,
        server_name: &str,
        config: quinn_proto::ClientConfig,
    ) -> Result<ConnectedQuicHandshake<HandshakeGuard<QuicConnection>>, crate::AioductError> {
        self.connect_with_mode::<R>(ticket, addr, server_name, Some(config), true)
            .await
    }

    async fn connect_with_mode<R: RuntimePoll>(
        &self,
        ticket: DialTicket,
        addr: SocketAddr,
        server_name: &str,
        config_override: Option<quinn_proto::ClientConfig>,
        attempt_0rtt: bool,
    ) -> Result<ConnectedQuicHandshake<HandshakeGuard<QuicConnection>>, crate::AioductError> {
        self.runtime.ensure_spawn_context()?;
        let receipt = BindReceipt(Some(ticket.start()?));
        let bind_ip = local_bind_ip(self.local, addr);
        let (socket, mut receipt) = if let Some(factory) = self.socket_factory.clone() {
            spawn_blocking_bind::<R, _>(move || (factory.bind_exclusive(bind_ip, addr), receipt))
                .await?
        } else {
            (
                self.runtime.wrap_udp_socket(bind_udp(
                    SocketAddr::new(bind_ip, 0),
                    #[cfg(target_os = "linux")]
                    self.interface.as_deref(),
                )?),
                receipt,
            )
        };
        let client_cfg = config_override.as_ref().unwrap_or(&self.client);
        let endpoint = ExclusiveEndpoint::from_socket(self.runtime.clone(), client_cfg, socket?);
        let (mut lifetime, returned) = receipt
            .0
            .take()
            .ok_or_else(|| io::Error::other("missing HTTP/3 bind receipt"))?;
        let connecting = connect_endpoint(&endpoint.endpoint, addr, server_name);
        let driver = connecting.as_ref().ok().map(|connecting| {
            lifetime.quic_started();
            connecting.driver().clone()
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
        let connecting = connecting?;
        if attempt_0rtt {
            match super::handshake::finish_connect_0rtt(connecting).await? {
                ConnectedQuicHandshake::ZeroRtt {
                    connection,
                    accepted,
                } => Ok(ConnectedQuicHandshake::ZeroRtt {
                    connection: HandshakeGuard::new(connection),
                    accepted,
                }),
                ConnectedQuicHandshake::OneRtt(connection) => Ok(ConnectedQuicHandshake::OneRtt(
                    HandshakeGuard::new(connection),
                )),
            }
        } else {
            Ok(ConnectedQuicHandshake::OneRtt(HandshakeGuard::new(
                super::finish_connect(connecting).await?,
            )))
        }
    }
}

pub(super) struct ExclusiveEndpoint {
    pub(super) endpoint: QuicEndpoint,
    socket: Arc<dyn H3UdpSocket>,
}

impl ExclusiveEndpoint {
    /// The caller has reserved capacity. Bind the family of this destination
    /// directly so IPv4 also works on hosts with IPv6-only wildcard sockets.
    #[cfg(all(test, any(feature = "tokio", feature = "smol")))]
    pub(super) fn bind(
        runtime: Arc<dyn QuicRuntime>,
        config: &quinn_proto::ClientConfig,
        local: Option<IpAddr>,
        remote: SocketAddr,
    ) -> io::Result<Self> {
        let socket = runtime.wrap_udp_socket(bind_udp(
            SocketAddr::new(local_bind_ip(local, remote), 0),
            #[cfg(target_os = "linux")]
            None,
        )?)?;
        Ok(Self::from_socket(runtime, config, socket))
    }

    fn from_socket(
        runtime: Arc<dyn QuicRuntime>,
        config: &quinn_proto::ClientConfig,
        socket: Box<dyn H3UdpSocket>,
    ) -> Self {
        let socket: Arc<dyn H3UdpSocket> = Arc::from(socket);
        let mut endpoint = QuicEndpoint::new(
            quinn_proto::EndpointConfig::default(),
            Arc::clone(&socket),
            runtime,
        );
        endpoint.set_default_client_config(config.clone());
        Self { endpoint, socket }
    }

    /// Wait for both driver destructors and any surviving stream/sender handles,
    /// then verify exclusive ownership before dropping the candidate socket.
    pub(super) async fn dispose(self, connection: Option<&Driver>) -> io::Result<()> {
        let Self {
            endpoint,
            mut socket,
        } = self;
        let endpoint_driver = endpoint.driver().clone();
        endpoint.close(0x100u32.into(), b"H3 candidate retired");
        drop(endpoint);
        if let Some(driver) = connection {
            driver.disposed().await;
            driver.handles_disposed().await;
        }
        endpoint_driver.disposed().await;
        if Arc::get_mut(&mut socket).is_none() {
            return Err(io::Error::other(
                "HTTP/3 runtime still owns the candidate socket",
            ));
        }
        drop(socket);
        Ok(())
    }
}

enum LocalSharedSlot {
    /// Bound OS UDP socket awaiting lazy attachment to the active thread-local
    /// runtime on first dial so `CompioClient::builder().build()` works outside
    /// `compio_runtime::Runtime::block_on` and inside `BlockingCompioClient`.
    PendingStd(UdpSocket),
    /// Bound custom `H3UdpSocketFactory` socket awaiting lazy endpoint spawn on
    /// first dial.
    PendingFactory(Arc<dyn H3UdpSocket>),
    /// Attached and running thread-local QUIC endpoint.
    Attached(LocalQuicEndpoint),
    /// Family unavailable on this host or excluded by local address binding.
    Unavailable,
}

/// Thread-local shared HTTP/3 UDP endpoints.
///
/// Eagerly binds and validates OS UDP sockets (or custom factory sockets) at
/// build time so invalid local addresses, Linux `SO_BINDTODEVICE` errors, and
/// address-family availability fail fast during client construction, while
/// deferring `compio_net::UdpSocket::from_std` and `spawn_local` until the
/// first QUIC dial inside an active thread-local runtime.
pub struct LocalSharedEndpoints {
    pub(super) has_ipv4: bool,
    pub(super) has_ipv6: bool,
    ipv4: RefCell<LocalSharedSlot>,
    ipv6: RefCell<LocalSharedSlot>,
    runtime: Rc<dyn LocalQuicRuntime>,
    client: quinn_proto::ClientConfig,
    pub(super) zero_rtt: Option<ZeroRttEndpointConfig>,
    pub(super) max_field_section_size: u64,
    pub(super) sni_enabled: bool,
}

impl LocalSharedEndpoints {
    pub(super) fn bind_with_factory(
        runtime: Rc<dyn LocalQuicRuntime>,
        config: &quinn_proto::ClientConfig,
        zero_rtt: Option<ZeroRttEndpointConfig>,
        bind: UdpBindOptions<'_>,
        socket_factory: Option<&dyn H3UdpSocketFactory>,
        max_field_section_size: u64,
        sni_enabled: bool,
    ) -> io::Result<Self> {
        let (ipv4, ipv6) = match socket_factory {
            Some(factory) => {
                let (v4, v6) = shared_sockets(bind.local, |ip| {
                    factory.bind_shared(SocketAddr::new(ip, bind.port))
                })?;
                (
                    v4.map_or(
                        LocalSharedSlot::Unavailable,
                        LocalSharedSlot::PendingFactory,
                    ),
                    v6.map_or(
                        LocalSharedSlot::Unavailable,
                        LocalSharedSlot::PendingFactory,
                    ),
                )
            }
            None => {
                let (v4, v6) = shared_sockets(bind.local, |ip| {
                    bind_udp(
                        SocketAddr::new(ip, bind.port),
                        #[cfg(target_os = "linux")]
                        bind.interface,
                    )
                })?;
                (
                    v4.map_or(LocalSharedSlot::Unavailable, LocalSharedSlot::PendingStd),
                    v6.map_or(LocalSharedSlot::Unavailable, LocalSharedSlot::PendingStd),
                )
            }
        };
        Ok(Self {
            has_ipv4: !matches!(ipv4, LocalSharedSlot::Unavailable),
            has_ipv6: !matches!(ipv6, LocalSharedSlot::Unavailable),
            ipv4: RefCell::new(ipv4),
            ipv6: RefCell::new(ipv6),
            runtime,
            client: config.clone(),
            zero_rtt,
            max_field_section_size,
            sni_enabled,
        })
    }

    #[cfg(all(test, feature = "compio"))]
    pub(crate) fn is_attached(&self, ipv4: bool) -> bool {
        let slot = if ipv4 { &self.ipv4 } else { &self.ipv6 };
        matches!(&*slot.borrow(), LocalSharedSlot::Attached(_))
    }

    #[cfg(test)]
    pub(crate) fn quic_now(&self) -> crate::core::time::MonoTime {
        self.runtime.now()
    }

    /// Return the thread-local [`LocalQuicEndpoint`] for `addr`'s address
    /// family, lazily attaching the pre-bound socket and spawning its
    /// background receive shell on first use.
    pub(crate) fn for_addr(
        &self,
        addr: SocketAddr,
    ) -> Result<LocalQuicEndpoint, crate::AioductError> {
        let slot = if addr.is_ipv4() {
            &self.ipv4
        } else {
            &self.ipv6
        };
        match &*slot.borrow() {
            LocalSharedSlot::Attached(endpoint) => return Ok(endpoint.clone()),
            LocalSharedSlot::Unavailable => {
                return Err(crate::AioductError::Io(crate::error::IoError::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("no compatible HTTP/3 endpoint for {addr}"),
                )));
            }
            LocalSharedSlot::PendingStd(_) | LocalSharedSlot::PendingFactory(_) => {}
        }

        // Verify the active thread-local runtime context BEFORE taking ownership
        // of the pre-bound socket so an out-of-runtime dial fails cleanly
        // without discarding the socket for subsequent in-runtime dials.
        self.runtime.ensure_spawn_context()?;

        let pending = {
            let mut guard = slot.borrow_mut();
            match &*guard {
                LocalSharedSlot::Attached(endpoint) => return Ok(endpoint.clone()),
                LocalSharedSlot::Unavailable => {
                    return Err(crate::AioductError::Io(crate::error::IoError::new(
                        io::ErrorKind::AddrNotAvailable,
                        format!("no compatible HTTP/3 endpoint for {addr}"),
                    )));
                }
                LocalSharedSlot::PendingStd(_) | LocalSharedSlot::PendingFactory(_) => {
                    std::mem::replace(&mut *guard, LocalSharedSlot::Unavailable)
                }
            }
        };

        let socket = match pending {
            LocalSharedSlot::PendingStd(std_socket) => self.runtime.wrap_udp_socket(std_socket)?,
            LocalSharedSlot::PendingFactory(sock) => LocalUdpSocket::Poll(sock),
            LocalSharedSlot::Attached(endpoint) => return Ok(endpoint),
            LocalSharedSlot::Unavailable => {
                return Err(crate::AioductError::Io(crate::error::IoError::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("no compatible HTTP/3 endpoint for {addr}"),
                )));
            }
        };

        let mut endpoint = LocalQuicEndpoint::new(
            quinn_proto::EndpointConfig::default(),
            socket,
            Rc::clone(&self.runtime),
        );
        endpoint.set_default_client_config(self.client.clone());
        *slot.borrow_mut() = LocalSharedSlot::Attached(endpoint.clone());
        Ok(endpoint)
    }

    pub(super) async fn connect<R: RuntimeLocal>(
        &self,
        ticket: DialTicket,
        addr: SocketAddr,
        server_name: &str,
        config_override: Option<quinn_proto::ClientConfig>,
    ) -> Result<HandshakeGuard<LocalQuicConnection>, crate::AioductError> {
        match self
            .connect_with_mode::<R>(ticket, addr, server_name, config_override, false)
            .await?
        {
            ConnectedQuicHandshake::OneRtt(guard) => Ok(guard),
            ConnectedQuicHandshake::ZeroRtt { connection, .. } => Ok(connection),
        }
    }

    pub(super) async fn connect_0rtt<R: RuntimeLocal>(
        &self,
        ticket: DialTicket,
        addr: SocketAddr,
        server_name: &str,
        config: quinn_proto::ClientConfig,
    ) -> Result<ConnectedQuicHandshake<HandshakeGuard<LocalQuicConnection>>, crate::AioductError>
    {
        self.connect_with_mode::<R>(ticket, addr, server_name, Some(config), true)
            .await
    }

    async fn connect_with_mode<R: RuntimeLocal>(
        &self,
        ticket: DialTicket,
        addr: SocketAddr,
        server_name: &str,
        config_override: Option<quinn_proto::ClientConfig>,
        attempt_0rtt: bool,
    ) -> Result<ConnectedQuicHandshake<HandshakeGuard<LocalQuicConnection>>, crate::AioductError>
    {
        let endpoint = self.for_addr(addr)?;
        let (lifetime, returned) = ticket.start()?;
        let connecting = connect_local_endpoint_with(&endpoint, config_override, addr, server_name);
        let _ = returned.send(());
        let connecting = match connecting {
            Ok(connecting) => connecting,
            Err(error) => {
                lifetime.finish(Ok(()));
                return Err(error);
            }
        };
        lifetime.quic_started();
        let driver = connecting.driver().clone();
        R::spawn_local(async move {
            driver.disposed().await;
            driver.handles_disposed().await;
            lifetime.finish(Ok(()));
        });
        if attempt_0rtt {
            match super::handshake::finish_connect_0rtt(connecting).await? {
                ConnectedQuicHandshake::ZeroRtt {
                    connection,
                    accepted,
                } => Ok(ConnectedQuicHandshake::ZeroRtt {
                    connection: HandshakeGuard::new(connection),
                    accepted,
                }),
                ConnectedQuicHandshake::OneRtt(connection) => Ok(ConnectedQuicHandshake::OneRtt(
                    HandshakeGuard::new(connection),
                )),
            }
        } else {
            let connection = super::finish_connect(connecting).await?;
            Ok(ConnectedQuicHandshake::OneRtt(HandshakeGuard::new(
                connection,
            )))
        }
    }
}

impl super::LocalExclusiveConfig {
    pub(super) async fn connect<R: RuntimeLocal>(
        &self,
        ticket: DialTicket,
        addr: SocketAddr,
        server_name: &str,
        config_override: Option<quinn_proto::ClientConfig>,
    ) -> Result<HandshakeGuard<LocalQuicConnection>, crate::AioductError> {
        match self
            .connect_with_mode::<R>(ticket, addr, server_name, config_override, false)
            .await?
        {
            ConnectedQuicHandshake::OneRtt(guard) => Ok(guard),
            ConnectedQuicHandshake::ZeroRtt { connection, .. } => Ok(connection),
        }
    }

    pub(super) async fn connect_0rtt<R: RuntimeLocal>(
        &self,
        ticket: DialTicket,
        addr: SocketAddr,
        server_name: &str,
        config: quinn_proto::ClientConfig,
    ) -> Result<ConnectedQuicHandshake<HandshakeGuard<LocalQuicConnection>>, crate::AioductError>
    {
        self.connect_with_mode::<R>(ticket, addr, server_name, Some(config), true)
            .await
    }

    async fn connect_with_mode<R: RuntimeLocal>(
        &self,
        ticket: DialTicket,
        addr: SocketAddr,
        server_name: &str,
        config_override: Option<quinn_proto::ClientConfig>,
        attempt_0rtt: bool,
    ) -> Result<ConnectedQuicHandshake<HandshakeGuard<LocalQuicConnection>>, crate::AioductError>
    {
        self.runtime.ensure_spawn_context()?;
        let receipt = BindReceipt(Some(ticket.start()?));
        let bind_ip = local_bind_ip(self.local, addr);
        let (socket, mut receipt) = if let Some(factory) = self.socket_factory.clone() {
            let (bound, receipt) = spawn_blocking_bind_local::<R, _>(move || {
                (factory.bind_exclusive(bind_ip, addr), receipt)
            })
            .await?;
            (
                bound.map(|sock| LocalUdpSocket::Poll(Arc::from(sock))),
                receipt,
            )
        } else {
            (
                bind_udp(
                    SocketAddr::new(bind_ip, 0),
                    #[cfg(target_os = "linux")]
                    self.interface.as_deref(),
                )
                .and_then(|std_sock| self.runtime.wrap_udp_socket(std_sock)),
                receipt,
            )
        };
        let client_cfg = config_override.as_ref().unwrap_or(&self.client);
        let endpoint =
            LocalExclusiveEndpoint::from_socket(Rc::clone(&self.runtime), client_cfg, socket?);
        let (mut lifetime, returned) = receipt
            .0
            .take()
            .ok_or_else(|| io::Error::other("missing HTTP/3 bind receipt"))?;
        let connecting = connect_local_endpoint(&endpoint.endpoint, addr, server_name);
        let driver = connecting.as_ref().ok().map(|connecting| {
            lifetime.quic_started();
            connecting.driver().clone()
        });
        R::spawn_local(async move {
            if let Some(driver) = &driver {
                crate::timeout::race_deadline(lifetime.close_requested(), async {
                    driver.terminated().await;
                })
                .await;
            }
            lifetime.finish(endpoint.dispose(driver.as_ref()).await);
        });
        let _ = returned.send(());
        let connecting = connecting?;
        if attempt_0rtt {
            match super::handshake::finish_connect_0rtt(connecting).await? {
                ConnectedQuicHandshake::ZeroRtt {
                    connection,
                    accepted,
                } => Ok(ConnectedQuicHandshake::ZeroRtt {
                    connection: HandshakeGuard::new(connection),
                    accepted,
                }),
                ConnectedQuicHandshake::OneRtt(connection) => Ok(ConnectedQuicHandshake::OneRtt(
                    HandshakeGuard::new(connection),
                )),
            }
        } else {
            Ok(ConnectedQuicHandshake::OneRtt(HandshakeGuard::new(
                super::finish_connect(connecting).await?,
            )))
        }
    }
}

enum LocalExclusiveBackend {
    #[cfg(feature = "compio")]
    Compio(crate::quic::CompioUdpCloseHandle),
    Poll(Arc<dyn H3UdpSocket>),
}

pub(super) struct LocalExclusiveEndpoint {
    pub(super) endpoint: LocalQuicEndpoint,
    backend: LocalExclusiveBackend,
}

impl LocalExclusiveEndpoint {
    #[cfg(all(test, feature = "compio"))]
    pub(super) fn bind(
        runtime: Rc<dyn LocalQuicRuntime>,
        config: &quinn_proto::ClientConfig,
        local: Option<IpAddr>,
        remote: SocketAddr,
    ) -> io::Result<Self> {
        runtime.ensure_spawn_context()?;
        let socket = runtime.wrap_udp_socket(bind_udp(
            SocketAddr::new(local_bind_ip(local, remote), 0),
            #[cfg(target_os = "linux")]
            None,
        )?)?;
        Ok(Self::from_socket(runtime, config, socket))
    }

    fn from_socket(
        runtime: Rc<dyn LocalQuicRuntime>,
        config: &quinn_proto::ClientConfig,
        socket: LocalUdpSocket,
    ) -> Self {
        let backend = match &socket {
            #[cfg(feature = "compio")]
            LocalUdpSocket::Compio(sock) => LocalExclusiveBackend::Compio(sock.close_handle()),
            LocalUdpSocket::Poll(sock) => LocalExclusiveBackend::Poll(Arc::clone(sock)),
        };
        let mut endpoint =
            LocalQuicEndpoint::new(quinn_proto::EndpointConfig::default(), socket, runtime);
        endpoint.set_default_client_config(config.clone());
        Self { endpoint, backend }
    }

    /// Wait for both driver destructors and any surviving stream/sender handles,
    /// then deterministically close/verify exclusive ownership of the candidate
    /// UDP socket so its local port can be rebound immediately.
    pub(super) async fn dispose(self, connection: Option<&Driver>) -> io::Result<()> {
        let Self { endpoint, backend } = self;
        let endpoint_driver = endpoint.driver().clone();
        endpoint.close(0x100u32.into(), b"H3 candidate retired");
        drop(endpoint);
        if let Some(driver) = connection {
            driver.disposed().await;
            driver.handles_disposed().await;
        }
        endpoint_driver.disposed().await;
        match backend {
            #[cfg(feature = "compio")]
            LocalExclusiveBackend::Compio(close_handle) => close_handle.close().await,
            LocalExclusiveBackend::Poll(mut socket) => {
                if Arc::get_mut(&mut socket).is_none() {
                    return Err(io::Error::other(
                        "HTTP/3 runtime still owns the candidate socket",
                    ));
                }
                drop(socket);
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(any(feature = "tokio", feature = "smol"))]
    use std::time::Duration;

    use super::*;
    #[cfg(any(feature = "tokio", feature = "smol"))]
    use crate::quic::RuntimePollQuic;

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn cancelled_factory_bind_keeps_capacity_until_the_worker_drops_its_socket() {
        use std::sync::mpsc;

        use parking_lot::Mutex;

        use crate::runtime::tokio_rt::TokioRuntime;

        struct SlowBind {
            started: Mutex<Option<oneshot::Sender<SocketAddr>>>,
            resume: Mutex<mpsc::Receiver<()>>,
        }

        impl H3UdpSocketFactory for SlowBind {
            fn bind_shared(&self, _: SocketAddr) -> io::Result<Arc<dyn H3UdpSocket>> {
                unreachable!()
            }

            fn bind_exclusive(
                &self,
                ip: IpAddr,
                _: SocketAddr,
            ) -> io::Result<Box<dyn H3UdpSocket>> {
                let socket = bind_udp(
                    SocketAddr::new(ip, 0),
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
                crate::quic::wrap_h3_udp_socket::<TokioRuntime>(socket)
            }
        }

        aioduct_test_server::tls::install_crypto_provider();
        let tls = crate::tls::RustlsConnector::danger_accept_invalid_certs();
        let (started, ready) = oneshot::channel();
        let (resume, wait) = mpsc::channel();
        let config = super::super::ExclusiveConfig {
            runtime: Arc::new(RuntimePollQuic::<TokioRuntime>::new()),
            client: super::super::quic_client_config(tls.config().clone()).unwrap(),
            zero_rtt: None,
            local: Some(Ipv4Addr::LOCALHOST.into()),
            #[cfg(target_os = "linux")]
            interface: None,
            socket_factory: Some(Arc::new(SlowBind {
                started: Mutex::new(Some(started)),
                resume: Mutex::new(wait),
            })),
            max_field_section_size: crate::http3::DEFAULT_MAX_FIELD_SECTION_SIZE,
            sni_enabled: true,
        };
        let (ticket, receipt) = DialTicket::new();
        let mut connect = Box::pin(config.connect::<TokioRuntime>(
            ticket,
            (Ipv4Addr::LOCALHOST, 443).into(),
            "localhost",
            None,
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
                        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0),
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
                    SocketAddr::new(ip, 0),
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
            SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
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
            let err = bind_udp(
                SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0),
                Some(invalid),
            )
            .expect_err("empty or NUL-containing interface name must fail closed");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }

        let missing = bind_udp(
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0),
            Some("aioduct-no-such-if0"),
        )
        .expect_err("binding UDP socket to a nonexistent interface must fail");
        assert!(
            matches!(
                missing.raw_os_error(),
                Some(libc::ENODEV | libc::EPERM | libc::EACCES)
            ),
            "expected SO_BINDTODEVICE OS error, got {missing:?}"
        );
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn finished_unpolled_handshake_preserves_quic_timeout() {
        aioduct_test_server::tls::install_crypto_provider();
        let tls = crate::tls::RustlsConnector::danger_accept_invalid_certs();
        let mut config = super::super::quic_client_config(tls.config().clone()).unwrap();
        let mut transport = quinn_proto::TransportConfig::default();
        transport.initial_rtt(Duration::from_millis(10));
        transport.max_idle_timeout(Some(Duration::from_millis(100).try_into().unwrap()));
        config.transport_config(Arc::new(transport));
        let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let remote = sink.local_addr().unwrap();
        let shared = SharedEndpoints::bind(
            Arc::new(RuntimePollQuic::<crate::runtime::TokioRuntime>::new()),
            &config,
            Some(remote.ip()),
        )
        .unwrap();
        let connecting =
            connect_endpoint(&shared.for_addr(remote).unwrap(), remote, "localhost").unwrap();
        tokio::time::timeout(Duration::from_secs(5), connecting.driver().disposed())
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

    #[cfg(any(feature = "tokio", feature = "smol"))]
    async fn retained_handshake<R: RuntimePoll>() {
        aioduct_test_server::tls::install_crypto_provider();
        let tls = crate::tls::RustlsConnector::danger_accept_invalid_certs();
        let mut config = super::super::quic_client_config(tls.config().clone()).unwrap();
        let mut transport = quinn_proto::TransportConfig::default();
        transport.initial_rtt(Duration::from_millis(10));
        config.transport_config(Arc::new(transport));
        let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let remote = sink.local_addr().unwrap();
        let endpoint = ExclusiveEndpoint::bind(
            Arc::new(RuntimePollQuic::<R>::new()),
            &config,
            Some(remote.ip()),
            remote,
        )
        .unwrap();
        let local = endpoint.endpoint.local_addr().unwrap();
        let endpoint_driver = endpoint.endpoint.driver().clone();
        let connecting = connect_endpoint(&endpoint.endpoint, remote, "localhost").unwrap();
        let driver = connecting.driver().clone();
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
                Some(crate::quic::driver_state::DriverTermination::Finished(_))
            ));
        };
        crate::timeout::race_deadline(cleanup, R::sleep(Duration::from_secs(5)))
            .await
            .expect("retained handshake did not release its socket");
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn retained_handshake_joins_native_socket_after_drivers_on_tokio() {
        retained_handshake::<crate::runtime::TokioRuntime>().await;
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn retained_runtime_socket_prevents_disposal_confirmation() {
        aioduct_test_server::tls::install_crypto_provider();
        let tls = crate::tls::RustlsConnector::danger_accept_invalid_certs();
        let config = super::super::quic_client_config(tls.config().clone()).unwrap();
        let remote: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let endpoint = ExclusiveEndpoint::bind(
            Arc::new(RuntimePollQuic::<crate::runtime::TokioRuntime>::new()),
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
        smol::block_on(retained_handshake::<crate::runtime::SmolRuntime>());
    }
}
