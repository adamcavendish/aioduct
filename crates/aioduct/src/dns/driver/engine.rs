//! Unified generic Sans-IO DNS driver loop parameterized over [`DnsTransport`].
//!
//! Drives both ordinary lookups (`ResolveRequest`) and streaming endpoint
//! discovery (`EndpointQuery`) through one inline, structured-concurrency loop
//! with zero internal `dyn Future` erasure. UDP exchanges and custom-runtime
//! fallback exchanges run with zero detached background tasks, while pooled
//! TCP, DoT, and DoH HTTP/2 connections on built-in runtimes delegate to
//! runtime-scoped drivers inside [`super::pool`]. `rustc` automatically
//! derives `Send` for poll-based transports (`tokio`, `smol`, `async-io`) and
//! `!Send` for completion-based transports (`compio`).

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use futures_core::Stream;
use parking_lot::Mutex;
use pin_project_lite::pin_project;

use super::GetrandomDnsRng;
use super::pool::DnsConnPool;
#[cfg(any(feature = "dot", feature = "doh"))]
use super::tls::DnsTlsConfig;
use super::transport::{DnsTransport, FramedDnsQuery, UDP_RECV_BUF_LEN};
use crate::AioductError;
use crate::dns::config::NameServer;
#[cfg(feature = "doh")]
use crate::dns::config::ValidatedDohEndpoint;
#[cfg(feature = "dot")]
use crate::dns::config::ValidatedTlsServerName;
use crate::dns::machine::exchange::{ExchangeTransportError, QueryTransport, QueryTransportKind};
use crate::dns::machine::lookup::{
    ExchangeId, LookupAction, LookupEvent, LookupMachine, LookupResult,
};
use crate::dns::resolver::DnsResolverState;
use crate::endpoint_discovery::types::{EndpointAnswer, EndpointQuery, ResolveRequest};

/// Maximum number of consecutive immediate UDP continuation / retry cycles
/// before cooperatively yielding back to the executor so a rapid burst of
/// spoofed or oversized UDP datagrams cannot starve sibling tasks on
/// single-threaded executors (`CompioRuntime`, `SmolRuntime`, `AsyncIoTransport`).
const MAX_CONSECUTIVE_UDP_CYCLES: u8 = 16;

/// Drive one ordinary hostname resolution lookup to completion on transport `T`.
pub(super) async fn run_resolve<T: DnsTransport>(
    state: Arc<DnsResolverState>,
    request: ResolveRequest,
) -> Result<Vec<SocketAddr>, AioductError> {
    match drive_lookup_machine::<T>(state, DriverMode::Resolve(request), None).await {
        LookupResult::Addresses(result) => result,
        LookupResult::Endpoints(Ok(())) => Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "DNS lookup completed without address result",
        )
        .into()),
        LookupResult::Endpoints(Err(err)) => Err(err),
    }
}

/// Drive one streaming endpoint discovery lookup inline on transport `T`.
///
/// The returned stream is always `Unpin`, drops active UDP and unpooled
/// exchange sockets immediately on drop (while pooled TCP/DoT/DoH connections
/// remain managed by [`DnsConnPool`] for reuse or idle/shutdown eviction), and
/// automatically derives `Send` whenever `T`'s sockets and futures are `Send`.
pub(super) fn drive_endpoints<T: DnsTransport>(
    state: Arc<DnsResolverState>,
    query: EndpointQuery,
) -> impl Stream<Item = Result<EndpointAnswer, AioductError>> + Unpin {
    let output = Arc::new(Mutex::new(VecDeque::new()));
    let sink = InlineSink {
        output: Arc::clone(&output),
    };
    let producer = async move {
        let _ = drive_lookup_machine::<T>(state, DriverMode::Endpoints(query), Some(sink)).await;
    };
    InlineStream {
        output,
        producer: Some(Box::pin(producer)),
    }
}

enum DriverMode {
    Resolve(ResolveRequest),
    Endpoints(EndpointQuery),
}

impl DriverMode {
    const fn deadline(&self) -> Option<Instant> {
        match self {
            Self::Resolve(req) => req.deadline,
            Self::Endpoints(query) => query.deadline,
        }
    }

    const fn is_endpoints(&self) -> bool {
        matches!(self, Self::Endpoints(_))
    }
}

// ── Inline single-task stream adapter (zero detached tasks, zero unsafe) ─────

struct InlineSink<Item> {
    output: Arc<Mutex<VecDeque<Item>>>,
}

impl<Item> InlineSink<Item> {
    async fn emit(&mut self, item: Item) {
        self.output.lock().push_back(item);
        YieldToStream { yielded: false }.await;
    }
}

/// Yields control back to [`InlineStream::poll_next`] immediately without
/// scheduling an extraneous executor wakeup because `poll_next` pops the
/// queued item and returns `Poll::Ready(Some(item))`.
struct YieldToStream {
    yielded: bool,
}

impl Future for YieldToStream {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            Poll::Pending
        }
    }
}

/// Cooperatively yields back to the async executor once, waking `cx.waker()`
/// so single-threaded executors can schedule sibling tasks between bursts of
/// ready UDP datagrams.
struct YieldToExecutor {
    yielded: bool,
}

impl YieldToExecutor {
    const fn new() -> Self {
        Self { yielded: false }
    }
}

impl Future for YieldToExecutor {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

struct InlineStream<Fut, Item> {
    output: Arc<Mutex<VecDeque<Item>>>,
    producer: Option<Pin<Box<Fut>>>,
}

impl<Fut, Item> Stream for InlineStream<Fut, Item>
where
    Fut: Future<Output = ()>,
{
    type Item = Item;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(item) = self.output.lock().pop_front() {
            return Poll::Ready(Some(item));
        }
        let Some(producer) = self.producer.as_mut() else {
            return Poll::Ready(None);
        };
        match producer.as_mut().poll(cx) {
            Poll::Ready(()) => {
                self.producer = None;
                Poll::Ready(self.output.lock().pop_front())
            }
            Poll::Pending => match self.output.lock().pop_front() {
                Some(item) => Poll::Ready(Some(item)),
                None => Poll::Pending,
            },
        }
    }
}

// ── Deadline timers parameterized over `DnsTransport` ────────────────────────

pin_project! {
    /// Sleep until an absolute monotonic `end` on transport `T`, re-arming if
    /// `T::sleep` wakes early.
    pub(super) struct SleepUntil<T: DnsTransport> {
        end: Instant,
        #[pin]
        sleep: Option<T::Sleep>,
    }
}

impl<T: DnsTransport> SleepUntil<T> {
    pub(super) const fn new(end: Instant) -> Self {
        Self { end, sleep: None }
    }
}

impl<T: DnsTransport> Future for SleepUntil<T> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        crate::runtime::time::poll_until_deadline(T::now, T::sleep_until, *this.end, this.sleep, cx)
    }
}

pin_project! {
    /// Race an operation future `F` against an absolute monotonic `deadline`
    /// on transport `T`, returning `None` if `deadline` elapses first.
    struct RaceDeadline<T: DnsTransport, F> {
        #[pin]
        fut: F,
        #[pin]
        timer: SleepUntil<T>,
    }
}

impl<T: DnsTransport, F: Future> Future for RaceDeadline<T, F> {
    type Output = Option<F::Output>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        if T::now() >= this.timer.end {
            return Poll::Ready(None);
        }
        if let Poll::Ready(output) = this.fut.poll(cx) {
            return Poll::Ready(Some(output));
        }
        if this.timer.poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        Poll::Pending
    }
}

fn race_until_deadline<T: DnsTransport, F: Future>(
    deadline: Instant,
    fut: F,
) -> RaceDeadline<T, F> {
    RaceDeadline {
        fut,
        timer: SleepUntil::new(deadline),
    }
}

// ── Concrete-typed sub-exchange step execution ───────────────────────────────

/// Returns `true` for Windows `WSAEMSGSIZE` (error code `10040`), which Windows
/// returns when a received UDP datagram exceeds the receive buffer instead of
/// truncating as Unix does.
fn is_udp_msgsize_error(err: &io::Error) -> bool {
    #[cfg(windows)]
    {
        err.raw_os_error() == Some(10040)
    }
    #[cfg(not(windows))]
    {
        let _ = err;
        false
    }
}

enum ExchangeStep<T: DnsTransport> {
    /// Initial execution for a [`LookupAction::SendQuery`].
    Start {
        id: ExchangeId,
        server: NameServer,
        transport: QueryTransport,
        packet: Vec<u8>,
        deadline: Instant,
        pool: Arc<DnsConnPool>,
        #[cfg(any(feature = "dot", feature = "doh"))]
        tls: Arc<DnsTlsConfig>,
    },
    /// Continue receiving on the same connected ephemeral UDP socket and owned
    /// buffer after [`LookupMachine`] silently ignored a spoofed or malformed
    /// UDP datagram (RFC 5452 §9.1).
    ContinueUdp {
        id: ExchangeId,
        server_addr: SocketAddr,
        sock: T::UdpSocket,
        buf: Vec<u8>,
        deadline: Instant,
    },
}

enum ExchangeStepOutcome<T: DnsTransport> {
    UdpPacket {
        id: ExchangeId,
        server_addr: SocketAddr,
        sock: T::UdpSocket,
        buf: Vec<u8>,
        len: usize,
        deadline: Instant,
    },
    StreamPacket {
        id: ExchangeId,
        from: SocketAddr,
        transport: QueryTransportKind,
        packet: Vec<u8>,
    },
    #[cfg(feature = "doh")]
    DohPacket {
        id: ExchangeId,
        from: SocketAddr,
        packet: Vec<u8>,
        age_secs: u32,
    },
    Timeout {
        id: ExchangeId,
    },
    TransportError {
        id: ExchangeId,
        server: SocketAddr,
        transport: QueryTransportKind,
        error: ExchangeTransportError,
    },
}

struct InFlightExchange<F> {
    id: ExchangeId,
    fut: Pin<Box<F>>,
}

enum DriverWake<T: DnsTransport> {
    Exchange(ExchangeStepOutcome<T>),
    OverallDeadline,
}

async fn run_exchange_step<T: DnsTransport>(step: ExchangeStep<T>) -> ExchangeStepOutcome<T> {
    match step {
        ExchangeStep::Start {
            id,
            server,
            transport,
            packet,
            deadline,
            pool,
            #[cfg(any(feature = "dot", feature = "doh"))]
            tls,
        } => match transport {
            QueryTransport::Udp => run_udp_start::<T>(id, server.addr, packet, deadline).await,
            QueryTransport::Tcp => {
                run_tcp_exchange::<T>(id, server.addr, packet, deadline, pool).await
            }
            #[cfg(feature = "dot")]
            QueryTransport::DoT { tls_server_name } => {
                run_dot_exchange::<T>(
                    id,
                    server.addr,
                    tls_server_name,
                    packet,
                    deadline,
                    tls,
                    pool,
                )
                .await
            }
            #[cfg(not(feature = "dot"))]
            QueryTransport::DoT { .. } => ExchangeStepOutcome::TransportError {
                id,
                server: server.addr,
                transport: QueryTransportKind::DoT,
                error: ExchangeTransportError::Unsupported,
            },
            #[cfg(feature = "doh")]
            QueryTransport::DoH { endpoint } => {
                run_doh_exchange::<T>(id, server.addr, endpoint, packet, deadline, tls, pool).await
            }
            #[cfg(not(feature = "doh"))]
            QueryTransport::DoH { .. } => ExchangeStepOutcome::TransportError {
                id,
                server: server.addr,
                transport: QueryTransportKind::DoH,
                error: ExchangeTransportError::Unsupported,
            },
            QueryTransport::DoQ { .. } | QueryTransport::Mdns => {
                ExchangeStepOutcome::TransportError {
                    id,
                    server: server.addr,
                    transport: transport.kind(),
                    error: ExchangeTransportError::Unsupported,
                }
            }
        },
        ExchangeStep::ContinueUdp {
            id,
            server_addr,
            sock,
            buf,
            deadline,
        } => recv_udp_once::<T>(id, server_addr, sock, buf, deadline).await,
    }
}

async fn send_udp_retrying_eintr<T: DnsTransport>(
    sock: &T::UdpSocket,
    mut packet: Vec<u8>,
) -> io::Result<usize> {
    let mut retries: u8 = 0;
    loop {
        let (res, returned) = T::udp_send(sock, packet).await;
        packet = returned;
        match res {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                retries = retries.saturating_add(1);
                if retries >= MAX_CONSECUTIVE_UDP_CYCLES {
                    retries = 0;
                    YieldToExecutor::new().await;
                }
            }
            other => return other,
        }
    }
}

async fn recv_udp_resilient<T: DnsTransport>(
    sock: &T::UdpSocket,
    mut buf: Vec<u8>,
) -> (io::Result<usize>, Vec<u8>) {
    let mut retries: u8 = 0;
    loop {
        let (res, returned) = T::udp_recv(sock, buf).await;
        buf = returned;
        match res {
            Err(err) if err.kind() == io::ErrorKind::Interrupted || is_udp_msgsize_error(&err) => {
                retries = retries.saturating_add(1);
                if retries >= MAX_CONSECUTIVE_UDP_CYCLES {
                    retries = 0;
                    YieldToExecutor::new().await;
                }
            }
            other => return (other, buf),
        }
    }
}

/// Validates that an upstream name server target has both a concrete
/// (non-unspecified) IP address and a non-zero port before touching OS sockets,
/// avoiding platform-specific divergence where Unix silently routes `0.0.0.0`
/// to loopback while Windows returns `WSAEADDRNOTAVAIL`.
fn validate_server_target(server_addr: SocketAddr) -> Result<(), ExchangeTransportError> {
    if server_addr.port() == 0 || server_addr.ip().to_canonical().is_unspecified() {
        return Err(ExchangeTransportError::Connect {
            message: format!("invalid DNS name server target `{server_addr}`"),
        });
    }
    Ok(())
}

async fn run_udp_start<T: DnsTransport>(
    id: ExchangeId,
    server_addr: SocketAddr,
    packet: Vec<u8>,
    deadline: Instant,
) -> ExchangeStepOutcome<T> {
    if T::now() >= deadline {
        return ExchangeStepOutcome::Timeout { id };
    }
    if let Err(error) = validate_server_target(server_addr) {
        return ExchangeStepOutcome::TransportError {
            id,
            server: server_addr,
            transport: QueryTransportKind::Udp,
            error,
        };
    }

    let sock = match race_until_deadline::<T, _>(deadline, T::udp_connect(server_addr)).await {
        Some(Ok(sock)) => sock,
        Some(Err(err)) => {
            return ExchangeStepOutcome::TransportError {
                id,
                server: server_addr,
                transport: QueryTransportKind::Udp,
                error: ExchangeTransportError::Io {
                    message: err.to_string(),
                },
            };
        }
        None => return ExchangeStepOutcome::Timeout { id },
    };

    let expected_len = packet.len();
    match race_until_deadline::<T, _>(deadline, send_udp_retrying_eintr::<T>(&sock, packet)).await {
        Some(Ok(sent)) if sent == expected_len => {}
        Some(Ok(_)) => {
            return ExchangeStepOutcome::TransportError {
                id,
                server: server_addr,
                transport: QueryTransportKind::Udp,
                error: ExchangeTransportError::Io {
                    message: "short UDP datagram send".to_owned(),
                },
            };
        }
        Some(Err(err)) => {
            return ExchangeStepOutcome::TransportError {
                id,
                server: server_addr,
                transport: QueryTransportKind::Udp,
                error: ExchangeTransportError::Io {
                    message: err.to_string(),
                },
            };
        }
        None => return ExchangeStepOutcome::Timeout { id },
    }

    let buf = Vec::with_capacity(UDP_RECV_BUF_LEN);
    recv_udp_once::<T>(id, server_addr, sock, buf, deadline).await
}

async fn recv_udp_once<T: DnsTransport>(
    id: ExchangeId,
    server_addr: SocketAddr,
    sock: T::UdpSocket,
    buf: Vec<u8>,
    deadline: Instant,
) -> ExchangeStepOutcome<T> {
    if T::now() >= deadline {
        return ExchangeStepOutcome::Timeout { id };
    }

    match race_until_deadline::<T, _>(deadline, recv_udp_resilient::<T>(&sock, buf)).await {
        Some((Ok(len), buf)) => ExchangeStepOutcome::UdpPacket {
            id,
            server_addr,
            sock,
            buf,
            len,
            deadline,
        },
        Some((Err(err), _)) => ExchangeStepOutcome::TransportError {
            id,
            server: server_addr,
            transport: QueryTransportKind::Udp,
            error: ExchangeTransportError::Io {
                message: err.to_string(),
            },
        },
        None => ExchangeStepOutcome::Timeout { id },
    }
}

async fn run_tcp_exchange<T: DnsTransport>(
    id: ExchangeId,
    server_addr: SocketAddr,
    packet: Vec<u8>,
    deadline: Instant,
    pool: Arc<DnsConnPool>,
) -> ExchangeStepOutcome<T> {
    if T::now() >= deadline {
        return ExchangeStepOutcome::Timeout { id };
    }
    if let Err(error) = validate_server_target(server_addr) {
        return ExchangeStepOutcome::TransportError {
            id,
            server: server_addr,
            transport: QueryTransportKind::Tcp,
            error,
        };
    }

    let query = match FramedDnsQuery::encode(&packet) {
        Ok(query) => query,
        Err(error) => {
            return ExchangeStepOutcome::TransportError {
                id,
                server: server_addr,
                transport: QueryTransportKind::Tcp,
                error,
            };
        }
    };

    match race_until_deadline::<T, _>(deadline, T::pooled_tcp_exchange(&pool, server_addr, query))
        .await
    {
        Some(Ok(response)) => ExchangeStepOutcome::StreamPacket {
            id,
            from: server_addr,
            transport: QueryTransportKind::Tcp,
            packet: response,
        },
        Some(Err(error)) => ExchangeStepOutcome::TransportError {
            id,
            server: server_addr,
            transport: QueryTransportKind::Tcp,
            error,
        },
        None => ExchangeStepOutcome::Timeout { id },
    }
}

#[cfg(feature = "dot")]
async fn run_dot_exchange<T: DnsTransport>(
    id: ExchangeId,
    server_addr: SocketAddr,
    tls_server_name: Arc<ValidatedTlsServerName>,
    packet: Vec<u8>,
    deadline: Instant,
    tls: Arc<DnsTlsConfig>,
    pool: Arc<DnsConnPool>,
) -> ExchangeStepOutcome<T> {
    if T::now() >= deadline {
        return ExchangeStepOutcome::Timeout { id };
    }
    if let Err(error) = validate_server_target(server_addr) {
        return ExchangeStepOutcome::TransportError {
            id,
            server: server_addr,
            transport: QueryTransportKind::DoT,
            error,
        };
    }

    match race_until_deadline::<T, _>(
        deadline,
        T::pooled_dot_exchange(&pool, server_addr, &tls_server_name, &packet, &tls),
    )
    .await
    {
        Some(Ok(response)) => ExchangeStepOutcome::StreamPacket {
            id,
            from: server_addr,
            transport: QueryTransportKind::DoT,
            packet: response,
        },
        Some(Err(error)) => ExchangeStepOutcome::TransportError {
            id,
            server: server_addr,
            transport: QueryTransportKind::DoT,
            error,
        },
        None => ExchangeStepOutcome::Timeout { id },
    }
}

#[cfg(feature = "doh")]
async fn run_doh_exchange<T: DnsTransport>(
    id: ExchangeId,
    server_addr: SocketAddr,
    endpoint: Arc<ValidatedDohEndpoint>,
    packet: Vec<u8>,
    deadline: Instant,
    tls: Arc<DnsTlsConfig>,
    pool: Arc<DnsConnPool>,
) -> ExchangeStepOutcome<T> {
    if T::now() >= deadline {
        return ExchangeStepOutcome::Timeout { id };
    }
    if let Err(error) = validate_server_target(server_addr) {
        return ExchangeStepOutcome::TransportError {
            id,
            server: server_addr,
            transport: QueryTransportKind::DoH,
            error,
        };
    }

    match race_until_deadline::<T, _>(
        deadline,
        T::pooled_doh_exchange(&pool, server_addr, &endpoint, &packet, &tls),
    )
    .await
    {
        Some(Ok(reply)) => ExchangeStepOutcome::DohPacket {
            id,
            from: server_addr,
            packet: reply.packet,
            age_secs: reply.age_secs,
        },
        Some(Err(error)) => ExchangeStepOutcome::TransportError {
            id,
            server: server_addr,
            transport: QueryTransportKind::DoH,
            error,
        },
        None => ExchangeStepOutcome::Timeout { id },
    }
}

// ── Unified driver loop ──────────────────────────────────────────────────────

async fn finish_error(
    is_endpoints: bool,
    err: AioductError,
    answer_sink: &mut Option<InlineSink<Result<EndpointAnswer, AioductError>>>,
) -> LookupResult {
    if is_endpoints {
        if let Some(sink) = answer_sink.as_mut() {
            sink.emit(Err(err)).await;
        }
        LookupResult::Endpoints(Ok(()))
    } else {
        LookupResult::Addresses(Err(err))
    }
}

async fn drive_lookup_machine<T: DnsTransport>(
    state: Arc<DnsResolverState>,
    mode: DriverMode,
    answer_sink: Option<InlineSink<Result<EndpointAnswer, AioductError>>>,
) -> LookupResult {
    drive_lookup_machine_with_rng::<T>(state, mode, answer_sink, GetrandomDnsRng::new()).await
}

async fn drive_lookup_machine_with_rng<T: DnsTransport>(
    state: Arc<DnsResolverState>,
    mode: DriverMode,
    mut answer_sink: Option<InlineSink<Result<EndpointAnswer, AioductError>>>,
    mut rng: GetrandomDnsRng,
) -> LookupResult {
    let overall_deadline = mode.deadline();
    let is_endpoints = mode.is_endpoints();

    let now = T::now();
    if overall_deadline.is_some_and(|end| now >= end) {
        return finish_error(is_endpoints, AioductError::Timeout, &mut answer_sink).await;
    }

    let current = match overall_deadline {
        Some(end) => {
            match race_until_deadline::<T, _>(end, state.system_config.reload_if_needed(T::now))
                .await
            {
                Some(current) => current,
                None => {
                    return finish_error(is_endpoints, AioductError::Timeout, &mut answer_sink)
                        .await;
                }
            }
        }
        None => state.system_config.reload_if_needed(T::now).await,
    };

    let mut machine = match mode {
        DriverMode::Resolve(request) => {
            LookupMachine::new_resolve(request, current, state.machine_config.clone())
        }
        DriverMode::Endpoints(query) => {
            LookupMachine::new_endpoints(query, current, state.machine_config.clone())
        }
    };

    // Refill OS entropy OUTSIDE `state.with_shared_state` so `getrandom::fill`
    // syscalls never execute while holding the shared `cache` + `tracker` locks.
    // Any OS entropy error is deferred inside `rng` and only surfaced if this
    // step actually draws entropy, so IP literals, `/etc/hosts`, cache hits,
    // and DoH (`id = 0`) still succeed cleanly.
    rng.prefill();

    let start_now = T::now();
    state.with_shared_state(|cache, tracker| {
        machine.start(cache, tracker, &mut rng, start_now);
    });

    let mut in_flight = Vec::new();
    let mut overall_timer = overall_deadline.map(|end| Box::pin(SleepUntil::<T>::new(end)));
    let mut poll_cursor: usize = 0;
    let mut consecutive_udp_continues: u8 = 0;

    loop {
        while let Some(action) = machine.poll_action() {
            match action {
                LookupAction::SendQuery {
                    id,
                    server,
                    transport,
                    packet,
                    deadline,
                } => {
                    in_flight.push(InFlightExchange {
                        id,
                        fut: Box::pin(run_exchange_step::<T>(ExchangeStep::Start {
                            id,
                            server,
                            transport,
                            packet,
                            deadline,
                            pool: Arc::clone(&state.pool),
                            #[cfg(any(feature = "dot", feature = "doh"))]
                            tls: Arc::clone(&state.tls),
                        })),
                    });
                }
                LookupAction::CancelExchange { id } => {
                    in_flight.retain(|entry| entry.id != id);
                }
                LookupAction::EmitAnswer(answer) => {
                    consecutive_udp_continues = 0;
                    if let Some(sink) = answer_sink.as_mut() {
                        sink.emit(Ok(answer)).await;
                    }
                }
                LookupAction::Finish(result) => {
                    in_flight.clear();
                    if let LookupResult::Endpoints(Err(err)) = result {
                        if let Some(sink) = answer_sink.as_mut() {
                            sink.emit(Err(err)).await;
                        }
                        return LookupResult::Endpoints(Ok(()));
                    }
                    return result;
                }
            }
        }

        if machine.is_complete() {
            in_flight.clear();
            return if is_endpoints {
                LookupResult::Endpoints(Ok(()))
            } else {
                LookupResult::Addresses(Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "DNS lookup finished without producing an outcome",
                )
                .into()))
            };
        }

        if in_flight.is_empty() {
            let err: AioductError = io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "DNS lookup stalled with no active exchanges",
            )
            .into();
            return finish_error(is_endpoints, err, &mut answer_sink).await;
        }

        let wake = poll_fn(|cx| {
            if overall_deadline.is_some_and(|end| T::now() >= end) {
                return Poll::Ready(DriverWake::OverallDeadline);
            }
            let len = in_flight.len();
            if len > 0 {
                let start = poll_cursor % len;
                poll_cursor = poll_cursor.wrapping_add(1);
                for offset in 0..len {
                    let idx = (start + offset) % len;
                    if let Some(entry) = in_flight.get_mut(idx)
                        && let Poll::Ready(outcome) = entry.fut.as_mut().poll(cx)
                    {
                        in_flight.swap_remove(idx);
                        return Poll::Ready(DriverWake::Exchange(outcome));
                    }
                }
            }
            if let Some(timer) = overall_timer.as_mut()
                && timer.as_mut().poll(cx).is_ready()
            {
                return Poll::Ready(DriverWake::OverallDeadline);
            }
            Poll::Pending
        })
        .await;

        let event_now = T::now();
        if matches!(wake, DriverWake::Exchange(_)) {
            rng.prefill();
        }
        match wake {
            DriverWake::OverallDeadline => {
                consecutive_udp_continues = 0;
                state.with_shared_state(|cache, tracker| {
                    machine.handle_event(
                        LookupEvent::DeadlineExpired { now: event_now },
                        cache,
                        tracker,
                        &mut rng,
                    );
                });
            }
            DriverWake::Exchange(ExchangeStepOutcome::UdpPacket {
                id,
                server_addr,
                sock,
                buf,
                len,
                deadline,
            }) => {
                // `sock` is kernel-connected to `server_addr`, enforcing the
                // full 4-tuple `(local_ip, local_port, server_ip, server_port)`
                // before this point.
                let packet_slice = buf.get(..len).unwrap_or(&buf);
                state.with_shared_state(|cache, tracker| {
                    machine.handle_event(
                        LookupEvent::ExchangeResponse {
                            id,
                            from: server_addr,
                            transport: QueryTransportKind::Udp,
                            packet: packet_slice,
                            now: event_now,
                        },
                        cache,
                        tracker,
                        &mut rng,
                    );
                });

                //= references/rfc/rfc5452.txt#section-9.1
                //# A mismatch and the response MUST be considered invalid.
                // If `LookupMachine` silently ignored a spoofed/mismatched or
                // malformed UDP datagram, `id` stays active: keep receiving on
                // the same connected UDP socket and owned buffer until deadline.
                if machine.is_exchange_active(id) {
                    in_flight.push(InFlightExchange {
                        id,
                        fut: Box::pin(run_exchange_step::<T>(ExchangeStep::ContinueUdp {
                            id,
                            server_addr,
                            sock,
                            buf,
                            deadline,
                        })),
                    });
                    consecutive_udp_continues = consecutive_udp_continues.saturating_add(1);
                    if consecutive_udp_continues >= MAX_CONSECUTIVE_UDP_CYCLES {
                        consecutive_udp_continues = 0;
                        YieldToExecutor::new().await;
                    }
                } else {
                    consecutive_udp_continues = 0;
                }
                continue;
            }
            DriverWake::Exchange(ExchangeStepOutcome::StreamPacket {
                id,
                from,
                transport,
                packet,
            }) => {
                consecutive_udp_continues = 0;
                state.with_shared_state(|cache, tracker| {
                    machine.handle_event(
                        LookupEvent::ExchangeResponse {
                            id,
                            from,
                            transport,
                            packet: &packet,
                            now: event_now,
                        },
                        cache,
                        tracker,
                        &mut rng,
                    );
                });
            }
            #[cfg(feature = "doh")]
            DriverWake::Exchange(ExchangeStepOutcome::DohPacket {
                id,
                from,
                packet,
                age_secs,
            }) => {
                consecutive_udp_continues = 0;
                state.with_shared_state(|cache, tracker| {
                    machine.handle_event(
                        LookupEvent::ExchangeDohResponse {
                            id,
                            from,
                            packet: &packet,
                            age_secs,
                            now: event_now,
                        },
                        cache,
                        tracker,
                        &mut rng,
                    );
                });
            }
            DriverWake::Exchange(ExchangeStepOutcome::Timeout { id }) => {
                consecutive_udp_continues = 0;
                state.with_shared_state(|cache, tracker| {
                    machine.handle_event(
                        LookupEvent::ExchangeTimeout { id, now: event_now },
                        cache,
                        tracker,
                        &mut rng,
                    );
                });
            }
            DriverWake::Exchange(ExchangeStepOutcome::TransportError {
                id,
                server,
                transport,
                error,
            }) => {
                consecutive_udp_continues = 0;
                state.with_shared_state(|cache, tracker| {
                    machine.handle_event(
                        LookupEvent::ExchangeTransportError {
                            id,
                            server,
                            transport,
                            error,
                            now: event_now,
                        },
                        cache,
                        tracker,
                        &mut rng,
                    );
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::UdpSocket;
    use std::time::Duration;

    use futures_util::StreamExt;

    use super::*;
    use crate::dns::cache::{DnsCacheConfig, SharedDnsCache};
    use crate::dns::config::{DnsConfig, LookupSource, NameServerProtocol, SystemConfigSnapshot};
    use crate::dns::driver::transport::TestAsyncIoTransport;
    use crate::dns::machine::lookup::LookupMachineConfig;
    use crate::dns::servers::SharedServerTracker;
    use crate::dns::system_conf::reloader::SystemConfig;
    use crate::endpoint_discovery::types::EndpointSelection;
    use crate::{AddressFamily, EndpointDiscoveryErrorKind};

    fn test_state(server_addr: SocketAddr) -> Arc<DnsResolverState> {
        let config = DnsConfig::from_name_servers([NameServer::udp(server_addr).unwrap()])
            .with_lookup_order([LookupSource::Dns])
            .with_timeout(Duration::from_secs(2))
            .with_attempts(1)
            .with_cache_max_entries(0);
        let snapshot = SystemConfigSnapshot {
            config,
            hosts: Default::default(),
        };
        Arc::new(DnsResolverState {
            system_config: SystemConfig::from_snapshot(snapshot),
            cache: SharedDnsCache::new(DnsCacheConfig::default().with_max_entries(0)),
            tracker: SharedServerTracker::new(),
            machine_config: LookupMachineConfig::default(),
            pool: Arc::new(DnsConnPool::new()),
            #[cfg(any(feature = "dot", feature = "doh"))]
            tls: Arc::new(DnsTlsConfig::default_lazy()),
        })
    }

    fn assert_rng_permanent_dns_error(err: &AioductError) {
        assert!(
            matches!(err, AioductError::DnsEntropy(_)),
            "expected direct AioductError::DnsEntropy, got {err:?}"
        );
        assert_eq!(
            err.root_cause().downcast_ref::<getrandom::Error>(),
            Some(&getrandom::Error::UNSUPPORTED),
            "RNG error must preserve original getrandom::Error source: {err:?}"
        );
        assert!(
            err.to_string().contains("DNS cryptographic RNG failed"),
            "expected DNS cryptographic RNG error, got {err:?}"
        );
        assert!(err.is_dns(), "RNG error must satisfy is_dns(): {err:?}");
        assert!(!err.is_timeout());
        assert!(!err.is_connect());
        assert_eq!(
            EndpointDiscoveryErrorKind::classify(err),
            EndpointDiscoveryErrorKind::Permanent,
            "RNG error must classify as Permanent (never Transient): {err:?}"
        );
    }

    #[test]
    fn rng_failure_fails_closed_before_sending_any_query() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let state = test_state(server.local_addr().unwrap());

        // Ordinary resolve fails closed with zero wire traffic.
        let res = smol::block_on(drive_lookup_machine_with_rng::<TestAsyncIoTransport>(
            Arc::clone(&state),
            DriverMode::Resolve(
                ResolveRequest::new("rng-fail.test.", 443)
                    .with_address_family(AddressFamily::Ipv4Only),
            ),
            None,
            GetrandomDnsRng::with_error(getrandom::Error::UNSUPPORTED),
        ));
        match res {
            LookupResult::Addresses(Err(err)) => assert_rng_permanent_dns_error(&err),
            other => panic!("expected RNG failure, got {other:?}"),
        }

        // Endpoint discovery also emits the RNG error and sends zero wire traffic.
        let output = Arc::new(Mutex::new(VecDeque::new()));
        let sink = InlineSink {
            output: Arc::clone(&output),
        };
        let query = EndpointQuery {
            host: "rng-fail.test.".to_owned(),
            port: 443,
            address_family: AddressFamily::Ipv4Only,
            selection: EndpointSelection::Initial,
            deadline: Some(Instant::now() + Duration::from_secs(2)),
        };
        let mut stream = InlineStream {
            output,
            producer: Some(Box::pin(async move {
                let _ = drive_lookup_machine_with_rng::<TestAsyncIoTransport>(
                    state,
                    DriverMode::Endpoints(query),
                    Some(sink),
                    GetrandomDnsRng::with_error(getrandom::Error::UNSUPPORTED),
                )
                .await;
            })),
        };
        smol::block_on(async {
            let item = stream.next().await.unwrap();
            match item {
                Err(err) => assert_rng_permanent_dns_error(&err),
                other => panic!("expected RNG failure from stream, got {other:?}"),
            }
            assert!(stream.next().await.is_none());
        });

        let mut buf = [0u8; 64];
        assert_eq!(
            server.recv_from(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "no DNS query bytes may be transmitted when OS RNG fails"
        );
    }

    #[test]
    fn invalid_server_targets_fail_deterministically_without_connecting() {
        // Defense-in-depth guard in the driver even if an internal caller
        // bypasses `NameServer::udp` / `NameServer::tcp` validation via
        // `NameServer::new`.
        for server in [
            NameServer::new("0.0.0.0:53".parse().unwrap(), NameServerProtocol::Udp),
            NameServer::new("127.0.0.1:0".parse().unwrap(), NameServerProtocol::Udp),
            NameServer::new("[::]:53".parse().unwrap(), NameServerProtocol::Udp),
            NameServer::new(
                "[::ffff:0.0.0.0]:53".parse().unwrap(),
                NameServerProtocol::Udp,
            ),
            NameServer::new("0.0.0.0:53".parse().unwrap(), NameServerProtocol::Tcp),
            NameServer::new("127.0.0.1:0".parse().unwrap(), NameServerProtocol::Tcp),
            NameServer::new(
                "[::ffff:0.0.0.0]:53".parse().unwrap(),
                NameServerProtocol::Tcp,
            ),
        ] {
            let config = DnsConfig::from_name_servers([server])
                .with_lookup_order([LookupSource::Dns])
                .with_timeout(Duration::from_secs(2))
                .with_attempts(1)
                .with_cache_max_entries(0);
            let snapshot = SystemConfigSnapshot {
                config,
                hosts: Default::default(),
            };
            let state = Arc::new(DnsResolverState {
                system_config: SystemConfig::from_snapshot(snapshot),
                cache: SharedDnsCache::new(DnsCacheConfig::default().with_max_entries(0)),
                tracker: SharedServerTracker::new(),
                machine_config: LookupMachineConfig::default(),
                pool: Arc::new(DnsConnPool::new()),
                #[cfg(any(feature = "dot", feature = "doh"))]
                tls: Arc::new(DnsTlsConfig::default_lazy()),
            });

            let res = smol::block_on(drive_lookup_machine::<TestAsyncIoTransport>(
                state,
                DriverMode::Resolve(
                    ResolveRequest::new("invalid-target.test.", 443)
                        .with_address_family(AddressFamily::Ipv4Only),
                ),
                None,
            ));
            assert!(
                matches!(
                    res,
                    LookupResult::Addresses(Err(ref err))
                        if err.to_string().contains("invalid DNS name server target")
                ),
                "expected deterministic connect failure, got {res:?}"
            );
        }
    }

    #[test]
    fn mid_lookup_rng_failure_fails_closed_before_failover_query() {
        let primary = UdpSocket::bind("127.0.0.1:0").unwrap();
        let secondary = UdpSocket::bind("127.0.0.1:0").unwrap();
        primary.set_nonblocking(true).unwrap();
        secondary.set_nonblocking(true).unwrap();

        let config = DnsConfig::from_name_servers([
            NameServer::udp(primary.local_addr().unwrap()).unwrap(),
            NameServer::udp(secondary.local_addr().unwrap()).unwrap(),
        ])
        .with_lookup_order([LookupSource::Dns])
        .with_timeout(Duration::from_millis(200))
        .with_attempts(1)
        .with_cache_max_entries(0);
        let snapshot = SystemConfigSnapshot {
            config,
            hosts: Default::default(),
        };
        let state = Arc::new(DnsResolverState {
            system_config: SystemConfig::from_snapshot(snapshot),
            cache: SharedDnsCache::new(DnsCacheConfig::default().with_max_entries(0)),
            tracker: SharedServerTracker::new(),
            machine_config: LookupMachineConfig::default(),
            pool: Arc::new(DnsConnPool::new()),
            #[cfg(any(feature = "dot", feature = "doh"))]
            tls: Arc::new(DnsTlsConfig::default_lazy()),
        });

        // First query draws 1x u16 TXID + 1x u64 0x20 word (2 calls), then
        // `Timeout` failover to `secondary` hits `UNSUPPORTED` before sending.
        let res = smol::block_on(drive_lookup_machine_with_rng::<TestAsyncIoTransport>(
            state,
            DriverMode::Resolve(
                ResolveRequest::new("mid-fail.test.", 443)
                    .with_address_family(AddressFamily::Ipv4Only),
            ),
            None,
            GetrandomDnsRng::failing_after_calls(2, getrandom::Error::UNSUPPORTED),
        ));
        match res {
            LookupResult::Addresses(Err(err)) => assert_rng_permanent_dns_error(&err),
            other => panic!("expected mid-lookup RNG failure, got {other:?}"),
        }

        let mut buf = [0u8; 512];
        assert!(
            primary.recv_from(&mut buf).is_ok(),
            "first query should have been transmitted before timeout"
        );
        assert_eq!(
            secondary.recv_from(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "secondary server must receive zero bytes after mid-lookup RNG failure"
        );
    }

    #[test]
    fn connected_udp_connection_refused_fails_over_fast_before_timeout() {
        let closed_addr = {
            let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            sock.local_addr().unwrap()
        };
        let secondary = UdpSocket::bind("127.0.0.1:0").unwrap();
        let secondary_addr = secondary.local_addr().unwrap();
        secondary
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();

        let responder = std::thread::spawn(move || {
            let mut req = [0u8; 512];
            let (len, peer) = secondary.recv_from(&mut req).unwrap();
            // Echo a minimal NOERROR A=192.0.2.99 answer copying TXID & question.
            let mut reply = Vec::with_capacity(len + 16);
            reply.extend_from_slice(&req[..2]); // TXID
            reply.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, NOERROR
            reply.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
            reply.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
            reply.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
            reply.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
            // Walk question wire name + QTYPE + QCLASS.
            let mut pos = 12;
            while pos < len && req[pos] != 0 {
                pos += 1 + usize::from(req[pos]);
            }
            let qend = pos + 1 + 4;
            reply.extend_from_slice(&req[12..qend]);
            // Compressed pointer to offset 12, TYPE=A, CLASS=IN, TTL=60, RDLEN=4, 192.0.2.99
            reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 99]);
            secondary.send_to(&reply, peer).unwrap();
        });

        let config = DnsConfig::from_name_servers([
            NameServer::udp(closed_addr).unwrap(),
            NameServer::udp(secondary_addr).unwrap(),
        ])
        .with_lookup_order([LookupSource::Dns])
        .with_timeout(Duration::from_secs(5))
        .with_attempts(1)
        .with_cache_max_entries(0);
        let snapshot = SystemConfigSnapshot {
            config,
            hosts: Default::default(),
        };
        let state = Arc::new(DnsResolverState {
            system_config: SystemConfig::from_snapshot(snapshot),
            cache: SharedDnsCache::new(DnsCacheConfig::default().with_max_entries(0)),
            tracker: SharedServerTracker::new(),
            machine_config: LookupMachineConfig::default(),
            pool: Arc::new(DnsConnPool::new()),
            #[cfg(any(feature = "dot", feature = "doh"))]
            tls: Arc::new(DnsTlsConfig::default_lazy()),
        });

        let started = Instant::now();
        let res = smol::block_on(drive_lookup_machine::<TestAsyncIoTransport>(
            state,
            DriverMode::Resolve(
                ResolveRequest::new("fast-failover.test.", 443)
                    .with_address_family(AddressFamily::Ipv4Only),
            ),
            None,
        ));
        let elapsed = started.elapsed();
        responder.join().unwrap();

        match res {
            LookupResult::Addresses(Ok(addrs)) => {
                assert_eq!(addrs, vec!["192.0.2.99:443".parse::<SocketAddr>().unwrap()]);
            }
            other => panic!("expected failover A record, got {other:?}"),
        }
        assert!(
            elapsed < Duration::from_secs(2),
            "connected UDP ECONNREFUSED should fail over immediately instead of waiting 5s timeout (took {elapsed:?})"
        );
    }

    // ── Single unified scripted transport for error/retry/timer paths ───────

    use crate::runtime::RuntimeCompletion;
    use crate::runtime::fake::{FakeRuntime, FakeSleep};

    #[derive(Clone, Copy)]
    enum ScriptedSleepMode {
        FakeClock,
        ImmediateEarlyWake,
    }

    #[derive(Clone, Copy)]
    enum ScriptedConnectMode {
        Ok,
        Error,
        Hang,
    }

    #[derive(Clone, Copy)]
    enum ScriptedSendMode {
        ShortWrite,
        Error,
        Hang,
        RetryEintr,
    }

    #[derive(Clone, Copy)]
    struct ScriptedConfig {
        sleep: ScriptedSleepMode,
        connect: ScriptedConnectMode,
        send: ScriptedSendMode,
    }

    std::thread_local! {
        static SCRIPTED_CFG: std::cell::Cell<ScriptedConfig> = const {
            std::cell::Cell::new(ScriptedConfig {
                sleep: ScriptedSleepMode::FakeClock,
                connect: ScriptedConnectMode::Ok,
                send: ScriptedSendMode::RetryEintr,
            })
        };
    }

    fn with_scripted_cfg<T>(cfg: ScriptedConfig, f: impl FnOnce() -> T) -> T {
        struct Reset(ScriptedConfig);
        impl Drop for Reset {
            fn drop(&mut self) {
                SCRIPTED_CFG.with(|c| c.set(self.0));
            }
        }
        let _reset = Reset(SCRIPTED_CFG.with(|c| c.replace(cfg)));
        f()
    }

    enum ScriptedSleep {
        Fake(FakeSleep),
        Immediate,
    }

    impl Future for ScriptedSleep {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            match &mut *self {
                Self::Fake(timer) => Pin::new(timer).poll(cx),
                Self::Immediate => Poll::Ready(()),
            }
        }
    }

    struct ScriptedUdpSocket {
        send_mode: ScriptedSendMode,
        send_eintr_remaining: std::sync::atomic::AtomicU8,
        recv_eintr_remaining: std::sync::atomic::AtomicU8,
    }

    struct ScriptedTransport;

    impl DnsTransport for ScriptedTransport {
        type UdpSocket = ScriptedUdpSocket;
        type Sleep = ScriptedSleep;
        type TcpStream = super::super::transport::AsyncIoTcpStream;
        #[cfg(feature = "doh")]
        type H2Exec = super::super::transport::SendInlineExecutor;

        fn now() -> Instant {
            FakeRuntime::now()
        }

        fn sleep_until(deadline: Instant) -> Self::Sleep {
            match SCRIPTED_CFG.with(std::cell::Cell::get).sleep {
                ScriptedSleepMode::FakeClock => {
                    ScriptedSleep::Fake(FakeRuntime::sleep_until(deadline))
                }
                ScriptedSleepMode::ImmediateEarlyWake => ScriptedSleep::Immediate,
            }
        }

        async fn udp_connect(_server: SocketAddr) -> io::Result<Self::UdpSocket> {
            let cfg = SCRIPTED_CFG.with(std::cell::Cell::get);
            match cfg.connect {
                ScriptedConnectMode::Ok => Ok(ScriptedUdpSocket {
                    send_mode: cfg.send,
                    send_eintr_remaining: std::sync::atomic::AtomicU8::new(
                        MAX_CONSECUTIVE_UDP_CYCLES,
                    ),
                    recv_eintr_remaining: std::sync::atomic::AtomicU8::new(
                        MAX_CONSECUTIVE_UDP_CYCLES,
                    ),
                }),
                ScriptedConnectMode::Error => Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "udp connect denied",
                )),
                ScriptedConnectMode::Hang => std::future::pending().await,
            }
        }

        async fn udp_send(sock: &Self::UdpSocket, packet: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
            match sock.send_mode {
                ScriptedSendMode::ShortWrite => (Ok(packet.len().saturating_sub(1)), packet),
                ScriptedSendMode::Error => (
                    Err(io::Error::new(
                        io::ErrorKind::NetworkUnreachable,
                        "net unreachable",
                    )),
                    packet,
                ),
                ScriptedSendMode::Hang => std::future::pending().await,
                ScriptedSendMode::RetryEintr => {
                    if sock
                        .send_eintr_remaining
                        .load(std::sync::atomic::Ordering::SeqCst)
                        > 0
                    {
                        sock.send_eintr_remaining
                            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                        return (
                            Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")),
                            packet,
                        );
                    }
                    let len = packet.len();
                    (Ok(len), packet)
                }
            }
        }

        async fn udp_recv(
            sock: &Self::UdpSocket,
            mut buf: Vec<u8>,
        ) -> (io::Result<usize>, Vec<u8>) {
            if sock
                .recv_eintr_remaining
                .load(std::sync::atomic::Ordering::SeqCst)
                > 0
            {
                sock.recv_eintr_remaining
                    .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                return (
                    Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")),
                    buf,
                );
            }
            buf.clear();
            buf.extend_from_slice(b"ok");
            (Ok(2), buf)
        }

        async fn tcp_exchange(
            _server: SocketAddr,
            _query: FramedDnsQuery,
        ) -> Result<Vec<u8>, ExchangeTransportError> {
            std::future::pending().await
        }

        async fn tcp_connect(_server: SocketAddr) -> io::Result<Self::TcpStream> {
            std::future::pending().await
        }
    }

    fn sample_exchange_id() -> ExchangeId {
        let state = test_state("127.0.0.1:5353".parse().unwrap());
        let current = state.system_config.current();
        let mut machine = LookupMachine::new_resolve(
            ResolveRequest::new("id.test.", 443).with_address_family(AddressFamily::Ipv4Only),
            current,
            state.machine_config.clone(),
        );
        let mut rng = GetrandomDnsRng::new();
        state.with_shared_state(|cache, tracker| {
            machine.start(cache, tracker, &mut rng, Instant::now());
        });
        let Some(LookupAction::SendQuery { id, .. }) = machine.poll_action() else {
            unreachable!("first action is SendQuery")
        };
        id
    }

    #[test]
    fn sleep_until_handles_past_deadline_early_wake_rearm_and_race_timeout() {
        FakeRuntime::enter(|rt| {
            // Advance virtual time slightly so `past` is strictly before `now`.
            rt.advance(Duration::from_millis(10));
            with_scripted_cfg(
                ScriptedConfig {
                    sleep: ScriptedSleepMode::ImmediateEarlyWake,
                    connect: ScriptedConnectMode::Ok,
                    send: ScriptedSendMode::RetryEintr,
                },
                || {
                    let mut cx = Context::from_waker(std::task::Waker::noop());
                    // Already-elapsed deadline finishes immediately.
                    let past = FakeRuntime::now() - Duration::from_millis(5);
                    assert!(
                        std::pin::pin!(SleepUntil::<ScriptedTransport>::new(past))
                            .poll(&mut cx)
                            .is_ready()
                    );

                    // Early-waking underlying timer re-arms and cooperatively yields
                    // until virtual clock passes `end` (zero busy-spin).
                    let end = FakeRuntime::now() + Duration::from_millis(10);
                    let mut sleep = std::pin::pin!(SleepUntil::<ScriptedTransport>::new(end));
                    assert!(sleep.as_mut().poll(&mut cx).is_pending());
                    rt.advance(Duration::from_millis(10));
                    assert!(sleep.as_mut().poll(&mut cx).is_ready());
                    assert!(FakeRuntime::now() >= end);
                },
            );

            // `race_until_deadline` returns `None` when FakeClock reaches deadline.
            with_scripted_cfg(
                ScriptedConfig {
                    sleep: ScriptedSleepMode::FakeClock,
                    connect: ScriptedConnectMode::Ok,
                    send: ScriptedSendMode::RetryEintr,
                },
                || {
                    let end = FakeRuntime::now() + Duration::from_secs(5);
                    let timed_out: Option<()> =
                        rt.block_on(race_until_deadline::<ScriptedTransport, _>(
                            end,
                            std::future::pending(),
                        ));
                    assert!(timed_out.is_none());
                    assert_eq!(FakeRuntime::now(), end);
                    assert_eq!(rt.pending_timers(), 0);
                },
            );
        });
    }

    #[test]
    fn inline_stream_drains_buffered_items_and_returns_none_after_completion() {
        let output = Arc::new(Mutex::new(VecDeque::from([1u32, 2u32])));
        let mut stream = InlineStream {
            output,
            producer: Some(Box::pin(async {})),
        };
        smol::block_on(async {
            assert_eq!(stream.next().await, Some(1));
            assert_eq!(stream.next().await, Some(2));
            assert_eq!(stream.next().await, None);
            // Polling again after producer has completed stays `None`.
            assert_eq!(stream.next().await, None);
        });
    }

    #[test]
    fn unsupported_transports_return_unsupported_transport_error() {
        let id = sample_exchange_id();
        let server = NameServer::udp("127.0.0.1:5353".parse().unwrap()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let transports = vec![
            #[cfg(not(feature = "dot"))]
            QueryTransport::DoT {
                tls_server_name: Arc::new(
                    crate::dns::config::parse_tls_server_name("dns.example").unwrap(),
                ),
            },
            #[cfg(not(feature = "doh"))]
            QueryTransport::DoH {
                endpoint: Arc::new(
                    crate::dns::config::parse_doh_endpoint_url("https://dns.example/dns-query")
                        .unwrap(),
                ),
            },
            QueryTransport::DoQ {
                tls_server_name: "dns.example".to_owned(),
            },
            QueryTransport::Mdns,
        ];
        let pool = Arc::new(DnsConnPool::new());
        smol::block_on(async {
            for transport in transports {
                let expected_kind = transport.kind();
                let outcome = run_exchange_step::<TestAsyncIoTransport>(ExchangeStep::Start {
                    id,
                    server: server.clone(),
                    transport,
                    packet: vec![0u8; 12],
                    deadline,
                    #[cfg(any(feature = "dot", feature = "doh"))]
                    tls: Arc::new(DnsTlsConfig::default_lazy()),
                    pool: Arc::clone(&pool),
                })
                .await;
                assert!(
                    matches!(
                        outcome,
                        ExchangeStepOutcome::TransportError {
                            transport: kind,
                            error: ExchangeTransportError::Unsupported,
                            ..
                        } if kind == expected_kind
                    ),
                    "expected Unsupported for {expected_kind:?}"
                );
            }
        });
    }

    #[cfg(any(feature = "dot", feature = "doh"))]
    #[test]
    fn encrypted_dns_step_guards_past_deadline_invalid_target_and_connect_timeout() {
        FakeRuntime::enter(|rt| {
            rt.advance(Duration::from_millis(10));
            let id = sample_exchange_id();
            let addr: SocketAddr = "127.0.0.1:8853".parse().unwrap();
            let invalid: SocketAddr = "0.0.0.0:8853".parse().unwrap();
            let past = FakeRuntime::now() - Duration::from_millis(5);
            let tls = Arc::new(DnsTlsConfig::default_lazy());
            let pool = Arc::new(DnsConnPool::new());

            rt.block_on(async {
                #[cfg(feature = "dot")]
                {
                    let dot_sni =
                        Arc::new(crate::dns::config::parse_tls_server_name("dns.example").unwrap());
                    assert!(matches!(
                        run_dot_exchange::<ScriptedTransport>(
                            id,
                            addr,
                            Arc::clone(&dot_sni),
                            vec![0u8; 12],
                            past,
                            Arc::clone(&tls),
                            Arc::clone(&pool),
                        )
                        .await,
                        ExchangeStepOutcome::Timeout { .. }
                    ));
                    assert!(matches!(
                        run_dot_exchange::<ScriptedTransport>(
                            id,
                            invalid,
                            Arc::clone(&dot_sni),
                            vec![0u8; 12],
                            FakeRuntime::now() + Duration::from_secs(2),
                            Arc::clone(&tls),
                            Arc::clone(&pool),
                        )
                        .await,
                        ExchangeStepOutcome::TransportError {
                            transport: QueryTransportKind::DoT,
                            error: ExchangeTransportError::Connect { .. },
                            ..
                        }
                    ));
                    let dot_deadline = FakeRuntime::now() + Duration::from_secs(3);
                    assert!(matches!(
                        run_dot_exchange::<ScriptedTransport>(
                            id,
                            addr,
                            dot_sni,
                            vec![0u8; 12],
                            dot_deadline,
                            Arc::clone(&tls),
                            Arc::clone(&pool),
                        )
                        .await,
                        ExchangeStepOutcome::Timeout { .. }
                    ));
                    assert_eq!(FakeRuntime::now(), dot_deadline);
                }

                #[cfg(feature = "doh")]
                {
                    let doh_ep = Arc::new(
                        crate::dns::config::parse_doh_endpoint_url("https://dns.example/dns-query")
                            .unwrap(),
                    );
                    assert!(matches!(
                        run_doh_exchange::<ScriptedTransport>(
                            id,
                            addr,
                            Arc::clone(&doh_ep),
                            vec![0u8; 12],
                            past,
                            Arc::clone(&tls),
                            Arc::clone(&pool),
                        )
                        .await,
                        ExchangeStepOutcome::Timeout { .. }
                    ));
                    assert!(matches!(
                        run_doh_exchange::<ScriptedTransport>(
                            id,
                            invalid,
                            Arc::clone(&doh_ep),
                            vec![0u8; 12],
                            FakeRuntime::now() + Duration::from_secs(2),
                            Arc::clone(&tls),
                            Arc::clone(&pool),
                        )
                        .await,
                        ExchangeStepOutcome::TransportError {
                            transport: QueryTransportKind::DoH,
                            error: ExchangeTransportError::Connect { .. },
                            ..
                        }
                    ));
                    let doh_deadline = FakeRuntime::now() + Duration::from_secs(3);
                    assert!(matches!(
                        run_doh_exchange::<ScriptedTransport>(
                            id,
                            addr,
                            doh_ep,
                            vec![0u8; 12],
                            doh_deadline,
                            Arc::clone(&tls),
                            Arc::clone(&pool),
                        )
                        .await,
                        ExchangeStepOutcome::Timeout { .. }
                    ));
                    assert_eq!(FakeRuntime::now(), doh_deadline);
                }
            });
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn udp_and_tcp_step_error_retry_and_timeout_branches() {
        let id = sample_exchange_id();
        let addr: SocketAddr = "127.0.0.1:5353".parse().unwrap();

        let pool = Arc::new(DnsConnPool::new());
        // 1. Past deadlines short-circuit immediately on real TestAsyncIoTransport too.
        smol::block_on(async {
            let wall_past = Instant::now() - Duration::from_millis(5);
            assert!(matches!(
                run_udp_start::<TestAsyncIoTransport>(id, addr, vec![1, 2, 3], wall_past).await,
                ExchangeStepOutcome::Timeout { .. }
            ));
            assert!(matches!(
                run_tcp_exchange::<TestAsyncIoTransport>(
                    id,
                    addr,
                    vec![1, 2, 3],
                    wall_past,
                    Arc::clone(&pool),
                )
                .await,
                ExchangeStepOutcome::Timeout { .. }
            ));
        });

        FakeRuntime::enter(|rt| {
            rt.advance(Duration::from_millis(10));
            let past = FakeRuntime::now() - Duration::from_millis(5);
            let future = FakeRuntime::now() + Duration::from_secs(10);

            // Past deadline short-circuits on UDP continue as well.
            let dummy_sock = rt.block_on(ScriptedTransport::udp_connect(addr)).unwrap();
            assert!(matches!(
                rt.block_on(recv_udp_once::<ScriptedTransport>(
                    id,
                    addr,
                    dummy_sock,
                    Vec::new(),
                    past,
                )),
                ExchangeStepOutcome::Timeout { .. }
            ));

            // 2. UDP connect error and UDP connect timeout.
            with_scripted_cfg(
                ScriptedConfig {
                    sleep: ScriptedSleepMode::FakeClock,
                    connect: ScriptedConnectMode::Error,
                    send: ScriptedSendMode::RetryEintr,
                },
                || {
                    assert!(matches!(
                        rt.block_on(run_udp_start::<ScriptedTransport>(
                            id,
                            addr,
                            vec![1, 2, 3],
                            future,
                        )),
                        ExchangeStepOutcome::TransportError {
                            error: ExchangeTransportError::Io { .. },
                            ..
                        }
                    ));
                },
            );
            with_scripted_cfg(
                ScriptedConfig {
                    sleep: ScriptedSleepMode::FakeClock,
                    connect: ScriptedConnectMode::Hang,
                    send: ScriptedSendMode::RetryEintr,
                },
                || {
                    let deadline = FakeRuntime::now() + Duration::from_secs(2);
                    assert!(matches!(
                        rt.block_on(run_udp_start::<ScriptedTransport>(
                            id,
                            addr,
                            vec![1, 2, 3],
                            deadline,
                        )),
                        ExchangeStepOutcome::Timeout { .. }
                    ));
                    assert_eq!(FakeRuntime::now(), deadline);
                },
            );

            // 3. UDP short send, send error, and send timeout.
            with_scripted_cfg(
                ScriptedConfig {
                    sleep: ScriptedSleepMode::FakeClock,
                    connect: ScriptedConnectMode::Ok,
                    send: ScriptedSendMode::ShortWrite,
                },
                || {
                    assert!(matches!(
                        rt.block_on(run_udp_start::<ScriptedTransport>(
                            id,
                            addr,
                            vec![1, 2, 3],
                            FakeRuntime::now() + Duration::from_secs(10),
                        )),
                        ExchangeStepOutcome::TransportError {
                            error: ExchangeTransportError::Io { ref message },
                            ..
                        } if message.contains("short UDP datagram send")
                    ));
                },
            );
            with_scripted_cfg(
                ScriptedConfig {
                    sleep: ScriptedSleepMode::FakeClock,
                    connect: ScriptedConnectMode::Ok,
                    send: ScriptedSendMode::Error,
                },
                || {
                    assert!(matches!(
                        rt.block_on(run_udp_start::<ScriptedTransport>(
                            id,
                            addr,
                            vec![1, 2, 3],
                            FakeRuntime::now() + Duration::from_secs(10),
                        )),
                        ExchangeStepOutcome::TransportError {
                            error: ExchangeTransportError::Io { .. },
                            ..
                        }
                    ));
                },
            );
            with_scripted_cfg(
                ScriptedConfig {
                    sleep: ScriptedSleepMode::FakeClock,
                    connect: ScriptedConnectMode::Ok,
                    send: ScriptedSendMode::Hang,
                },
                || {
                    let deadline = FakeRuntime::now() + Duration::from_secs(2);
                    assert!(matches!(
                        rt.block_on(run_udp_start::<ScriptedTransport>(
                            id,
                            addr,
                            vec![1, 2, 3],
                            deadline,
                        )),
                        ExchangeStepOutcome::Timeout { .. }
                    ));
                    assert_eq!(FakeRuntime::now(), deadline);
                },
            );

            // 4. UDP EINTR retry loop + cooperative yield on both send and recv.
            with_scripted_cfg(
                ScriptedConfig {
                    sleep: ScriptedSleepMode::FakeClock,
                    connect: ScriptedConnectMode::Ok,
                    send: ScriptedSendMode::RetryEintr,
                },
                || {
                    let eintr_outcome = rt.block_on(run_udp_start::<ScriptedTransport>(
                        id,
                        addr,
                        vec![1, 2, 3, 4],
                        FakeRuntime::now() + Duration::from_secs(10),
                    ));
                    assert!(matches!(
                        eintr_outcome,
                        ExchangeStepOutcome::UdpPacket { len: 2, .. }
                    ));
                },
            );

            // 5. TCP oversized frame (>65535 bytes) yields Framing error, and
            //    pending TCP exchange hits deadline Timeout.
            assert!(matches!(
                rt.block_on(run_tcp_exchange::<ScriptedTransport>(
                    id,
                    addr,
                    vec![0u8; usize::from(u16::MAX) + 1],
                    FakeRuntime::now() + Duration::from_secs(10),
                    Arc::clone(&pool),
                )),
                ExchangeStepOutcome::TransportError {
                    error: ExchangeTransportError::Framing { .. },
                    ..
                }
            ));
            let tcp_deadline = FakeRuntime::now() + Duration::from_secs(3);
            assert!(matches!(
                rt.block_on(run_tcp_exchange::<ScriptedTransport>(
                    id,
                    addr,
                    vec![1, 2, 3, 4],
                    tcp_deadline,
                    Arc::clone(&pool),
                )),
                ExchangeStepOutcome::Timeout { .. }
            ));
            assert_eq!(FakeRuntime::now(), tcp_deadline);
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn expired_overall_deadline_and_udp_tc_mid_lookup_rng_failure() {
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let state = test_state(silent.local_addr().unwrap());

        smol::block_on(async {
            // 1. Already-expired overall deadline on both Resolve and Endpoints.
            let past = Instant::now() - Duration::from_millis(5);
            let expired_resolve = drive_lookup_machine::<TestAsyncIoTransport>(
                Arc::clone(&state),
                DriverMode::Resolve(
                    ResolveRequest::new("expired.test.", 443)
                        .with_address_family(AddressFamily::Ipv4Only)
                        .with_deadline(Some(past)),
                ),
                None,
            )
            .await;
            assert!(matches!(
                expired_resolve,
                LookupResult::Addresses(Err(AioductError::Timeout))
            ));

            let mut expired_stream = drive_endpoints::<TestAsyncIoTransport>(
                Arc::clone(&state),
                EndpointQuery {
                    host: "expired.test.".to_owned(),
                    port: 443,
                    address_family: AddressFamily::Ipv4Only,
                    selection: EndpointSelection::Initial,
                    deadline: Some(past),
                },
            );
            assert!(matches!(
                expired_stream.next().await,
                Some(Err(AioductError::Timeout))
            ));
            assert!(expired_stream.next().await.is_none());

            // 2. Overall deadline expiring while a silent server exchange is in flight
            //    triggers `overall_timer` inside `poll_fn` on Endpoints mode.
            let mut timed_out_stream = drive_endpoints::<TestAsyncIoTransport>(
                Arc::clone(&state),
                EndpointQuery {
                    host: "slow.test.".to_owned(),
                    port: 443,
                    address_family: AddressFamily::Ipv4Only,
                    selection: EndpointSelection::Initial,
                    deadline: Some(Instant::now() + Duration::from_millis(25)),
                },
            );
            assert!(matches!(
                timed_out_stream.next().await,
                Some(Err(AioductError::Timeout))
            ));
            assert!(timed_out_stream.next().await.is_none());
        });

        // 3. UDP TC=1 response triggers TCP fallback inside the UdpPacket event
        //    branch, where mid-lookup RNG failure must fail closed immediately
        //    without opening any TCP connection.
        let tc_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tc_addr = tc_udp.local_addr().unwrap();
        tc_udp
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let responder = std::thread::spawn(move || {
            let mut req = [0u8; 512];
            let (len, peer) = tc_udp.recv_from(&mut req).unwrap();
            let mut reply = Vec::with_capacity(len);
            reply.extend_from_slice(&req[..2]); // TXID
            reply.extend_from_slice(&0x8380u16.to_be_bytes()); // QR=1, TC=1, RD=1, RA=1
            reply.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
            reply.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
            reply.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
            reply.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
            let mut pos = 12;
            while pos < len && req[pos] != 0 {
                pos += 1 + usize::from(req[pos]);
            }
            reply.extend_from_slice(&req[12..pos + 1 + 4]);
            tc_udp.send_to(&reply, peer).unwrap();
        });

        let tc_state = test_state(tc_addr);
        let res = smol::block_on(drive_lookup_machine_with_rng::<TestAsyncIoTransport>(
            tc_state,
            DriverMode::Resolve(
                ResolveRequest::new("tc-rng-fail.test.", 443)
                    .with_address_family(AddressFamily::Ipv4Only),
            ),
            None,
            GetrandomDnsRng::failing_after_calls(2, getrandom::Error::UNSUPPORTED),
        ));
        responder.join().unwrap();
        match res {
            LookupResult::Addresses(Err(err)) => assert_rng_permanent_dns_error(&err),
            other => panic!("expected RNG failure on TC=1 TCP fallback, got {other:?}"),
        }
    }

    #[test]
    fn fake_runtime_rng_failure_fails_closed_immediately_with_zero_packets_and_permanent_kind() {
        FakeRuntime::enter(|rt| {
            let start = FakeRuntime::now();
            // `ScriptedConnectMode::Hang` would park forever if any UDP connect
            // were attempted; immediate return at `start` proves zero packets
            // and zero socket attempts occurred.
            with_scripted_cfg(
                ScriptedConfig {
                    sleep: ScriptedSleepMode::FakeClock,
                    connect: ScriptedConnectMode::Hang,
                    send: ScriptedSendMode::Hang,
                },
                || {
                    let state = test_state("192.0.2.53:53".parse().unwrap());

                    // 1. Ordinary resolve fails immediately at `start` (zero virtual time elapsed).
                    let resolve_res =
                        rt.block_on(drive_lookup_machine_with_rng::<ScriptedTransport>(
                            Arc::clone(&state),
                            DriverMode::Resolve(
                                ResolveRequest::new("fake-rng-fail.test.", 443)
                                    .with_address_family(AddressFamily::Any),
                            ),
                            None,
                            GetrandomDnsRng::with_error(getrandom::Error::UNSUPPORTED),
                        ));
                    match resolve_res {
                        LookupResult::Addresses(Err(err)) => assert_rng_permanent_dns_error(&err),
                        other => panic!("expected immediate RNG error, got {other:?}"),
                    }
                    assert_eq!(FakeRuntime::now(), start);
                    assert_eq!(rt.pending_timers(), 0);

                    // 2. Mid-step dual-stack failure (after AAAA draws 2 calls, A fails)
                    //    strips unsent AAAA query and fails closed immediately with zero packets.
                    let dual_res = rt.block_on(drive_lookup_machine_with_rng::<ScriptedTransport>(
                        Arc::clone(&state),
                        DriverMode::Resolve(
                            ResolveRequest::new("fake-rng-dual.test.", 443)
                                .with_address_family(AddressFamily::Any),
                        ),
                        None,
                        GetrandomDnsRng::failing_after_calls(2, getrandom::Error::UNSUPPORTED),
                    ));
                    match dual_res {
                        LookupResult::Addresses(Err(err)) => assert_rng_permanent_dns_error(&err),
                        other => panic!("expected dual-stack mid-step RNG error, got {other:?}"),
                    }
                    assert_eq!(FakeRuntime::now(), start);
                    assert_eq!(rt.pending_timers(), 0);

                    // 3. Streaming endpoint discovery emits Permanent DNS error and terminates.
                    let output = Arc::new(Mutex::new(VecDeque::new()));
                    let sink = InlineSink {
                        output: Arc::clone(&output),
                    };
                    let query = EndpointQuery {
                        host: "fake-rng-ep.test.".to_owned(),
                        port: 443,
                        address_family: AddressFamily::Any,
                        selection: EndpointSelection::Initial,
                        deadline: Some(start + Duration::from_secs(5)),
                    };
                    let mut stream = InlineStream {
                        output,
                        producer: Some(Box::pin(async move {
                            let _ = drive_lookup_machine_with_rng::<ScriptedTransport>(
                                state,
                                DriverMode::Endpoints(query),
                                Some(sink),
                                GetrandomDnsRng::with_error(getrandom::Error::UNSUPPORTED),
                            )
                            .await;
                        })),
                    };
                    rt.block_on(async {
                        let first = stream.next().await.expect("expected error item");
                        match first {
                            Err(err) => assert_rng_permanent_dns_error(&err),
                            other => {
                                panic!("expected RNG error from endpoint stream, got {other:?}")
                            }
                        }
                        assert!(stream.next().await.is_none());
                    });
                    assert_eq!(FakeRuntime::now(), start);
                    assert_eq!(rt.pending_timers(), 0);
                },
            );
        });
    }

    #[test]
    fn fake_runtime_deferred_prefill_error_preserves_zero_entropy_paths_and_aborts_post_wake_followups()
     {
        use std::net::{Ipv4Addr, Ipv6Addr};
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::dns::cache::{CacheEntryMeta, CacheKey, CacheScope, PositiveEntryInput};
        use crate::dns::hosts::HostsTable;
        use crate::dns::wire::{DnsClass, Name, Rdata, Record, RecordType};

        #[derive(Clone, Copy)]
        enum MockReplyKind {
            Answer,
            Truncated,
        }

        struct MockTransportState {
            reply_kind: MockReplyKind,
            udp_sends: AtomicUsize,
            tcp_exchanges: AtomicUsize,
            #[cfg(feature = "doh")]
            tcp_connects: AtomicUsize,
        }

        std::thread_local! {
            static MOCK_TRANSPORT: std::cell::RefCell<Option<Arc<MockTransportState>>> =
                const { std::cell::RefCell::new(None) };
        }

        struct MockUdpSocket {
            pending_reply: Mutex<Option<Vec<u8>>>,
        }

        struct MockReplyTransport;

        fn build_mock_udp_reply(req: &[u8], kind: MockReplyKind) -> Vec<u8> {
            let mut pos = 12;
            while pos < req.len() && req[pos] != 0 {
                pos += 1 + usize::from(req[pos]);
            }
            let qend = pos + 1 + 4;
            let qtype = u16::from_be_bytes([req[pos + 1], req[pos + 2]]);
            let mut reply = Vec::with_capacity(qend + 32);
            reply.extend_from_slice(&req[..2]); // TXID
            match kind {
                MockReplyKind::Truncated => {
                    reply.extend_from_slice(&0x8380u16.to_be_bytes()); // QR=1, TC=1, RD=1, RA=1
                    reply.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
                    reply.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
                    reply.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
                    reply.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
                    reply.extend_from_slice(&req[12..qend]);
                }
                MockReplyKind::Answer => {
                    reply.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1
                    reply.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
                    reply.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
                    reply.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
                    reply.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
                    reply.extend_from_slice(&req[12..qend]);
                    reply.extend_from_slice(&[0xC0, 0x0C]); // Name pointer -> QNAME
                    reply.extend_from_slice(&qtype.to_be_bytes());
                    reply.extend_from_slice(&1u16.to_be_bytes()); // IN
                    reply.extend_from_slice(&60u32.to_be_bytes()); // TTL=60
                    if qtype == 28 {
                        let ip = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 7);
                        reply.extend_from_slice(&16u16.to_be_bytes());
                        reply.extend_from_slice(&ip.octets());
                    } else {
                        let ip = Ipv4Addr::new(192, 0, 2, 77);
                        reply.extend_from_slice(&4u16.to_be_bytes());
                        reply.extend_from_slice(&ip.octets());
                    }
                }
            }
            reply
        }

        impl DnsTransport for MockReplyTransport {
            type UdpSocket = MockUdpSocket;
            type Sleep = FakeSleep;
            type TcpStream = super::super::transport::AsyncIoTcpStream;
            #[cfg(feature = "doh")]
            type H2Exec = super::super::transport::SendInlineExecutor;

            fn now() -> Instant {
                FakeRuntime::now()
            }

            fn sleep_until(deadline: Instant) -> Self::Sleep {
                FakeRuntime::sleep_until(deadline)
            }

            async fn udp_connect(_server: SocketAddr) -> io::Result<Self::UdpSocket> {
                Ok(MockUdpSocket {
                    pending_reply: Mutex::new(None),
                })
            }

            async fn udp_send(
                sock: &Self::UdpSocket,
                packet: Vec<u8>,
            ) -> (io::Result<usize>, Vec<u8>) {
                let kind = MOCK_TRANSPORT.with(|cell| {
                    let st = cell.borrow().as_ref().cloned().unwrap();
                    st.udp_sends.fetch_add(1, Ordering::SeqCst);
                    st.reply_kind
                });
                let reply = build_mock_udp_reply(&packet, kind);
                *sock.pending_reply.lock() = Some(reply);
                let len = packet.len();
                (Ok(len), packet)
            }

            async fn udp_recv(
                sock: &Self::UdpSocket,
                mut buf: Vec<u8>,
            ) -> (io::Result<usize>, Vec<u8>) {
                let reply = sock.pending_reply.lock().take().unwrap();
                buf.clear();
                buf.extend_from_slice(&reply);
                (Ok(reply.len()), buf)
            }

            async fn tcp_exchange(
                _server: SocketAddr,
                _query: FramedDnsQuery,
            ) -> Result<Vec<u8>, ExchangeTransportError> {
                MOCK_TRANSPORT.with(|cell| {
                    let st = cell.borrow().as_ref().cloned().unwrap();
                    st.tcp_exchanges.fetch_add(1, Ordering::SeqCst);
                });
                Err(ExchangeTransportError::Connect {
                    message: "mock tcp connect refused".to_owned(),
                })
            }

            async fn tcp_connect(_server: SocketAddr) -> io::Result<Self::TcpStream> {
                #[cfg(feature = "doh")]
                MOCK_TRANSPORT.with(|cell| {
                    if let Some(st) = cell.borrow().as_ref() {
                        st.tcp_connects.fetch_add(1, Ordering::SeqCst);
                    }
                });
                Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "mock tls tcp connect refused",
                ))
            }
        }

        let with_mock = |reply_kind: MockReplyKind, f: &dyn Fn(&Arc<MockTransportState>)| {
            let st = Arc::new(MockTransportState {
                reply_kind,
                udp_sends: AtomicUsize::new(0),
                tcp_exchanges: AtomicUsize::new(0),
                #[cfg(feature = "doh")]
                tcp_connects: AtomicUsize::new(0),
            });
            struct Clear;
            impl Drop for Clear {
                fn drop(&mut self) {
                    MOCK_TRANSPORT.with(|cell| *cell.borrow_mut() = None);
                }
            }
            MOCK_TRANSPORT.with(|cell| *cell.borrow_mut() = Some(Arc::clone(&st)));
            let _clear = Clear;
            f(&st);
        };

        FakeRuntime::enter(|rt| {
            let start = FakeRuntime::now();
            let server = NameServer::udp("192.0.2.53:53".parse().unwrap()).unwrap();
            let hosts = HostsTable::parse("192.0.2.42 hosts-hit.test\n");
            let config = DnsConfig::from_name_servers([server.clone()])
                .with_lookup_order([LookupSource::Files, LookupSource::Dns])
                .with_timeout(Duration::from_secs(2))
                .with_attempts(1)
                .with_cache_max_entries(16);
            let snapshot = SystemConfigSnapshot { config, hosts };
            let state = Arc::new(DnsResolverState {
                system_config: SystemConfig::from_snapshot(snapshot),
                cache: SharedDnsCache::new(DnsCacheConfig::default().with_max_entries(16)),
                tracker: SharedServerTracker::new(),
                machine_config: LookupMachineConfig::default(),
                pool: Arc::new(DnsConnPool::new()),
                #[cfg(any(feature = "dot", feature = "doh"))]
                tls: Arc::new(DnsTlsConfig::default_lazy()),
            });
            let cached_name = Name::from_ascii("cached-hit.test.").unwrap();
            state.cache.insert_positive(
                CacheKey::new(cached_name.clone(), RecordType::A, CacheScope::Global),
                PositiveEntryInput {
                    records: vec![Record::new(
                        cached_name,
                        DnsClass::In,
                        60,
                        Rdata::A(Ipv4Addr::new(192, 0, 2, 99)),
                    )],
                    chain_min_ttl: None,
                    meta: CacheEntryMeta {
                        responder: server.addr,
                        trust_negative_responses: true,
                        authenticated_data: false,
                    },
                },
                start,
            );

            // (a) Entropy-free lookups succeed even when `prefill()` fails.
            with_mock(MockReplyKind::Answer, &|st| {
                // 1. IP literal.
                let ip_res = rt.block_on(drive_lookup_machine_with_rng::<MockReplyTransport>(
                    Arc::clone(&state),
                    DriverMode::Resolve(ResolveRequest::new("192.0.2.1", 443)),
                    None,
                    GetrandomDnsRng::with_error(getrandom::Error::UNSUPPORTED),
                ));
                assert_eq!(
                    match ip_res {
                        LookupResult::Addresses(Ok(addrs)) => addrs,
                        other => panic!("expected IP literal success, got {other:?}"),
                    },
                    vec!["192.0.2.1:443".parse::<SocketAddr>().unwrap()]
                );

                // 2. `/etc/hosts` hit.
                let hosts_res = rt.block_on(drive_lookup_machine_with_rng::<MockReplyTransport>(
                    Arc::clone(&state),
                    DriverMode::Resolve(
                        ResolveRequest::new("hosts-hit.test", 443)
                            .with_address_family(AddressFamily::Ipv4Only),
                    ),
                    None,
                    GetrandomDnsRng::with_error(getrandom::Error::UNSUPPORTED),
                ));
                assert_eq!(
                    match hosts_res {
                        LookupResult::Addresses(Ok(addrs)) => addrs,
                        other => panic!("expected hosts hit success, got {other:?}"),
                    },
                    vec!["192.0.2.42:443".parse::<SocketAddr>().unwrap()]
                );

                // 3. DNS cache hit.
                let cache_res = rt.block_on(drive_lookup_machine_with_rng::<MockReplyTransport>(
                    Arc::clone(&state),
                    DriverMode::Resolve(
                        ResolveRequest::new("cached-hit.test.", 443)
                            .with_address_family(AddressFamily::Ipv4Only),
                    ),
                    None,
                    GetrandomDnsRng::with_error(getrandom::Error::UNSUPPORTED),
                ));
                assert_eq!(
                    match cache_res {
                        LookupResult::Addresses(Ok(addrs)) => addrs,
                        other => panic!("expected cache hit success, got {other:?}"),
                    },
                    vec!["192.0.2.99:443".parse::<SocketAddr>().unwrap()]
                );
                assert_eq!(st.udp_sends.load(Ordering::SeqCst), 0);

                // 4. DoH (`id = 0`) builds & dispatches query without RNG even when prefill fails.
                #[cfg(feature = "doh")]
                {
                    let doh_server = NameServer::doh(
                        "192.0.2.53:443".parse().unwrap(),
                        "https://dns.example.test/dns-query",
                    )
                    .unwrap();
                    let doh_config = DnsConfig::from_name_servers([doh_server])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_secs(2))
                        .with_attempts(1)
                        .with_cache_max_entries(0);
                    let doh_state = Arc::new(DnsResolverState {
                        system_config: SystemConfig::from_snapshot(SystemConfigSnapshot {
                            config: doh_config,
                            hosts: Default::default(),
                        }),
                        cache: SharedDnsCache::new(DnsCacheConfig::default().with_max_entries(0)),
                        tracker: SharedServerTracker::new(),
                        machine_config: LookupMachineConfig::default(),
                        pool: Arc::new(DnsConnPool::new()),
                        tls: Arc::new(DnsTlsConfig::default_lazy()),
                    });
                    let doh_res = rt.block_on(drive_lookup_machine_with_rng::<MockReplyTransport>(
                        doh_state,
                        DriverMode::Resolve(
                            ResolveRequest::new("doh-zero-id.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        ),
                        None,
                        GetrandomDnsRng::with_error(getrandom::Error::UNSUPPORTED),
                    ));
                    assert_eq!(st.tcp_connects.load(Ordering::SeqCst), 1);
                    match doh_res {
                        LookupResult::Addresses(Err(err)) => {
                            assert!(
                                !err.to_string().contains("DNS cryptographic RNG failed"),
                                "DoH (id = 0) must not fail on RNG error: {err:?}"
                            );
                        }
                        other => panic!("expected mock DoH connect error, got {other:?}"),
                    }
                }
            });

            // 200 ASCII letters (4 labels x 50 letters + `.test.`), so dual-stack
            // `AAAA` + `A` draws `2 * (2 + 32) = 68` bytes in `start`, leaving
            // `128 - 68 = 60 < MIN_PREFILL_BYTES (72)` and forcing a refill on the
            // very next `DriverWake::Exchange(_)`.
            let long_host = format!(
                "{}.{}.{}.{}.test.",
                "a".repeat(50),
                "b".repeat(50),
                "c".repeat(50),
                "d".repeat(50)
            );
            let uncached_state = test_state("192.0.2.53:53".parse().unwrap());

            // (b) Final valid UDP responses arriving on `DriverWake::Exchange(_)`
            //     succeed even when post-wake `prefill()` fails right before wake.
            with_mock(MockReplyKind::Answer, &|st| {
                let res = rt.block_on(drive_lookup_machine_with_rng::<MockReplyTransport>(
                    Arc::clone(&uncached_state),
                    DriverMode::Resolve(
                        ResolveRequest::new(&long_host, 443)
                            .with_address_family(AddressFamily::Any),
                    ),
                    None,
                    GetrandomDnsRng::failing_after_refills(1, getrandom::Error::UNSUPPORTED),
                ));
                let addrs = match res {
                    LookupResult::Addresses(Ok(addrs)) => addrs,
                    other => panic!("expected final answers to survive prefill error: {other:?}"),
                };
                assert_eq!(addrs.len(), 2);
                assert!(addrs.contains(&"[2001:db8::7]:443".parse::<SocketAddr>().unwrap()));
                assert!(addrs.contains(&"192.0.2.77:443".parse::<SocketAddr>().unwrap()));
                assert_eq!(st.udp_sends.load(Ordering::SeqCst), 2);
                assert_eq!(st.tcp_exchanges.load(Ordering::SeqCst), 0);
            });

            // (c) Post-wake follow-up needing RNG (TC=1 -> TCP fallback) fails
            //     closed immediately after post-wake `prefill()` records
            //     `pending_error`, with zero TCP attempts and Permanent kind.
            with_mock(MockReplyKind::Truncated, &|st| {
                let res = rt.block_on(drive_lookup_machine_with_rng::<MockReplyTransport>(
                    Arc::clone(&uncached_state),
                    DriverMode::Resolve(
                        ResolveRequest::new(&long_host, 443)
                            .with_address_family(AddressFamily::Any),
                    ),
                    None,
                    GetrandomDnsRng::failing_after_refills(1, getrandom::Error::UNSUPPORTED),
                ));
                match res {
                    LookupResult::Addresses(Err(err)) => assert_rng_permanent_dns_error(&err),
                    other => panic!("expected post-wake TC=1 RNG failure, got {other:?}"),
                }
                assert_eq!(
                    st.udp_sends.load(Ordering::SeqCst),
                    1,
                    "abort_fatal must cancel the unpolled sibling exchange before it hits the wire"
                );
                assert_eq!(
                    st.tcp_exchanges.load(Ordering::SeqCst),
                    0,
                    "failed post-wake prefill must abort before sending any TCP fallback query"
                );
            });
            assert_eq!(FakeRuntime::now(), start);
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(start_paused = true)]
    async fn tokio_paused_time_advances_dns_driver_without_busy_spin() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::dns::driver::transport::TokioTransport;

        // 1. SleepUntil<TokioTransport> advances cleanly with zero busy-spin.
        let polls = Arc::new(AtomicUsize::new(0));
        let polls_check = Arc::clone(&polls);
        let end = TokioTransport::now() + Duration::from_secs(30);
        let mut timer = std::pin::pin!(SleepUntil::<TokioTransport>::new(end));
        poll_fn(|cx| {
            polls_check.fetch_add(1, Ordering::SeqCst);
            timer.as_mut().poll(cx)
        })
        .await;
        assert_eq!(TokioTransport::now(), end);
        assert!(
            polls.load(Ordering::SeqCst) <= 2,
            "SleepUntil<TokioTransport> must not busy-spin under paused Tokio time (polled {} times)",
            polls.load(Ordering::SeqCst)
        );

        // 2. race_until_deadline::<TokioTransport, _> fires at virtual deadline.
        let race_end = TokioTransport::now() + Duration::from_secs(10);
        let timed_out: Option<()> =
            race_until_deadline::<TokioTransport, _>(race_end, std::future::pending()).await;
        assert!(timed_out.is_none());
        assert_eq!(TokioTransport::now(), race_end);

        // 3. Full DNS driver loop (resolve + endpoints) times out cleanly on a
        //    silent socket under paused Tokio time without spinning on wall clock.
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let config =
            DnsConfig::from_name_servers([NameServer::udp(silent.local_addr().unwrap()).unwrap()])
                .with_lookup_order([LookupSource::Dns])
                .with_timeout(Duration::from_secs(30))
                .with_attempts(1)
                .with_cache_max_entries(0);
        let snapshot = SystemConfigSnapshot {
            config,
            hosts: Default::default(),
        };
        let state = Arc::new(DnsResolverState {
            system_config: SystemConfig::from_snapshot(snapshot),
            cache: SharedDnsCache::new(DnsCacheConfig::default().with_max_entries(0)),
            tracker: SharedServerTracker::new(),
            machine_config: LookupMachineConfig::default(),
            pool: Arc::new(DnsConnPool::new()),
            #[cfg(any(feature = "dot", feature = "doh"))]
            tls: Arc::new(DnsTlsConfig::default_lazy()),
        });

        let resolve_deadline = TokioTransport::now() + Duration::from_secs(5);
        let resolve_res = drive_lookup_machine::<TokioTransport>(
            Arc::clone(&state),
            DriverMode::Resolve(
                ResolveRequest::new("paused-tokio.test.", 443)
                    .with_address_family(AddressFamily::Ipv4Only)
                    .with_deadline(Some(resolve_deadline)),
            ),
            None,
        )
        .await;
        assert!(matches!(
            resolve_res,
            LookupResult::Addresses(Err(AioductError::Timeout))
        ));
        assert!(TokioTransport::now() >= resolve_deadline);

        let ep_deadline = TokioTransport::now() + Duration::from_secs(5);
        let mut stream = drive_endpoints::<TokioTransport>(
            state,
            EndpointQuery {
                host: "paused-tokio-ep.test.".to_owned(),
                port: 443,
                address_family: AddressFamily::Ipv4Only,
                selection: EndpointSelection::Initial,
                deadline: Some(ep_deadline),
            },
        );
        assert!(matches!(
            stream.next().await,
            Some(Err(AioductError::Timeout))
        ));
        assert!(stream.next().await.is_none());
        assert!(TokioTransport::now() >= ep_deadline);
    }
}
