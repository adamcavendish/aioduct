//! Happy Eyeballs v2 (RFC 8305) connection racing.
//!
//! When connecting to a host that resolves to multiple addresses (e.g. both IPv6
//! and IPv4), this module races connections in parallel with staggered starts:
//!
//! 1. Addresses are interleaved by family so neither starves the other. The
//!    family of the first address leads, so a caller preference such as
//!    [`AddressFamily::PreferIpv4`](crate::AddressFamily::PreferIpv4) (which
//!    puts IPv4 first) is honored: `[v4, v6, v4, v6, ...]`. Default resolver
//!    order typically leads with IPv6.
//! 2. The first connection attempt begins immediately.
//! 3. Every 250 ms (the Connection Attempt Delay), the next address is tried
//!    while all previous attempts **stay alive**.
//! 4. The first attempt to connect wins; the other candidates receive a close request.
//! 5. If all in-flight attempts fail before the timer fires, the next address
//!    can start after the RFC 8305 §5 minimum spacing of 10 ms.
//!
//! Dropping the race withdraws interest in its candidates. Each native dial
//! stays supervised until the connector returns and unclaimed I/O is disposed.

use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::pin::pin;
use std::sync::{Arc, OnceLock};
use std::task::Poll;
use std::time::{Duration, Instant};

use crate::error::AioductError;
use crate::observer::{ConnectAttempt, ConnectAttemptObserver, TransportKind};
use crate::runtime::RuntimeCompletion;

pub(crate) const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);
const MIN_ATTEMPT_DELAY: Duration = Duration::from_millis(10);

#[cfg(test)]
pub(crate) fn interleave_addrs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    interleave(addrs)
}

fn interleave<M: Copy + Into<SocketAddr>>(addrs: &[M]) -> Vec<M> {
    // Interleave by family so neither starves the other. The family of the
    // first address leads, preserving any caller-expressed preference (e.g.
    // `AddressFamily::PreferIpv4` puts IPv4 first). RFC 8305 interleaves by
    // family but does not mandate IPv6-first; leading with the first address's
    // family keeps the resolver/preference ordering meaningful.
    let lead_is_v6 = addrs.first().is_none_or(|&a| a.into().is_ipv6());
    let (v6, v4): (Vec<&M>, Vec<&M>) = addrs.iter().partition(|&&a| a.into().is_ipv6());
    let mut result = Vec::with_capacity(addrs.len());
    let (mut first, mut second) = if lead_is_v6 {
        (v6.into_iter(), v4.into_iter())
    } else {
        (v4.into_iter(), v6.into_iter())
    };
    loop {
        let a = first.next();
        let b = second.next();
        if a.is_none() && b.is_none() {
            break;
        }
        if let Some(addr) = a {
            result.push(*addr);
        }
        if let Some(addr) = b {
            result.push(*addr);
        }
    }
    result
}

/// The native dialing task reports the first poll that actually invoked its
/// connector. A singleton or the last candidate has no successor to wake.
#[derive(Default)]
pub(crate) struct AttemptStart {
    next: Option<futures_channel::oneshot::Sender<Instant>>,
    fallback: Option<futures_channel::oneshot::Sender<Instant>>,
    tcp: Option<PendingTcp>,
}

/// Only managed TCP attempts need to distinguish a pending socket from
/// middleware waiting before invocation or after the socket has connected.
#[derive(Clone, Default)]
pub(crate) struct PendingTcp(Arc<TcpInterval>);

#[derive(Default)]
struct TcpInterval {
    start: OnceLock<Instant>,
    end: OnceLock<Instant>,
}

impl PendingTcp {
    /// The supervisor can finish cancellation on another thread before the
    /// losing attempt drops. Classify at selection time, not at drop time.
    pub(crate) fn stalled_at(&self, selected: Instant) -> bool {
        self.0.start.get().is_some_and(|&at| {
            selected.saturating_duration_since(at) >= HAPPY_EYEBALLS_DELAY
                && self.0.end.get().is_none_or(|&end| end > selected)
        })
    }
}

impl AttemptStart {
    pub(crate) fn track_tcp(&mut self) -> PendingTcp {
        self.tcp.get_or_insert_default().clone()
    }

    pub(crate) fn channel() -> (Self, futures_channel::oneshot::Receiver<Instant>) {
        let (tx, rx) = futures_channel::oneshot::channel();
        (
            Self {
                next: Some(tx),
                ..Self::default()
            },
            rx,
        )
    }

    pub(crate) fn is_observed(&self) -> bool {
        self.next.is_some() || self.fallback.is_some() || self.tcp.is_some()
    }

    pub(crate) fn fallback_clock(&mut self) -> futures_channel::oneshot::Receiver<Instant> {
        let (tx, rx) = futures_channel::oneshot::channel();
        self.fallback = Some(tx);
        rx
    }

    fn record(self, pending: bool) -> Option<PendingTcp> {
        if !self.is_observed() {
            return None;
        }
        let at = Instant::now();
        let tcp = self.tcp.filter(|_| pending);
        if let Some(tcp) = &tcp {
            let _ = tcp.0.start.set(at);
        }
        for tx in [self.next, self.fallback].into_iter().flatten() {
            let _ = tx.send(at);
        }
        tcp
    }

    #[cfg(feature = "smol")]
    pub(crate) fn observe_blocking<T>(self, connect: impl FnOnce() -> T) -> T {
        let tcp = self.record(true);
        let result = connect();
        if let Some(tcp) = tcp {
            let _ = tcp.0.end.set(Instant::now());
        }
        result
    }

    #[cfg(any(test, feature = "compio", all(feature = "http3", feature = "rustls")))]
    pub(crate) async fn observe<F: Future>(self, future: F) -> F::Output {
        if self.is_observed() {
            Self::observe_with(|| self, future).await
        } else {
            future.await
        }
    }

    pub(crate) async fn observe_with<F: Future>(
        start: impl FnOnce() -> Self,
        future: F,
    ) -> F::Output {
        let mut start = Some(start);
        let mut tcp = None;
        let mut future = pin!(future);
        poll_fn(|cx| {
            let result = future.as_mut().poll(cx);
            if let Some(take) = start.take() {
                tcp = take().record(result.is_pending());
            } else if result.is_ready()
                && let Some(tcp) = &tcp
            {
                let _ = tcp.0.end.set(Instant::now());
            }
            result
        })
        .await
    }
}

/// Withdrawal of one address does not invalidate its siblings. Only the
/// transport adapter knows whether an error permits another attempt.
pub(crate) enum Attempt<T> {
    Connected(T),
    SkipMember,
    Reroute,
    RetryableFailure(AioductError),
    Fatal(AioductError),
}

enum RaceEvent<T, A> {
    Completed(usize, Attempt<T>),
    Admitted(io::Result<Option<A>>),
}

/// An address waiting for a physical slot must never stall a viable dial.
/// Only one admission can be pending per race. Start the stagger for the
/// following address when the preceding address actually gets a slot.
pub(crate) async fn race<R, A, T, Reserve, Dial>(
    addrs: &[SocketAddr],
    kind: TransportKind,
    observer: Option<&impl ConnectAttemptObserver>,
    reserve: impl Fn() -> Reserve,
    connect: impl Fn(A, SocketAddr, AttemptStart) -> Dial,
) -> Result<(T, SocketAddr), AioductError>
where
    R: RuntimeCompletion,
    Reserve: Future<Output = io::Result<A>>,
    Dial: Future<Output = Result<T, AioductError>>,
{
    Ok(
        race_while::<R, _, _, _, _>(addrs, kind, observer, reserve, || true, connect)
            .await?
            .unwrap_or_else(|| unreachable!("unconditional dial admission")),
    )
}

/// Recheck an advertised route after capacity admission, immediately before
/// starting each candidate. A withdrawn route returns the request to dispatch.
pub(crate) async fn race_while<R, A, T, Reserve, Dial>(
    addrs: &[SocketAddr],
    kind: TransportKind,
    observer: Option<&impl ConnectAttemptObserver>,
    reserve: impl Fn() -> Reserve,
    route_is_current: impl Fn() -> bool,
    connect: impl Fn(A, SocketAddr, AttemptStart) -> Dial,
) -> Result<Option<(T, SocketAddr)>, AioductError>
where
    R: RuntimeCompletion,
    Reserve: Future<Output = io::Result<A>>,
    Dial: Future<Output = Result<T, AioductError>>,
{
    race_candidates::<R, _, _, _, _, _>(
        addrs,
        /* solo_first */ false,
        |_| async { reserve().await.map(Some) },
        |slot, addr, index, started| {
            let route_is_current = &route_is_current;
            let connect = &connect;
            ControlFlow::Continue(async move {
                if !route_is_current() {
                    return Attempt::Reroute;
                }
                // Unmanaged TCP and QUIC retain their existing retry policy.
                match observed(observer, kind, addr, index, async {
                    connect(slot, addr, started).await
                })
                .await
                {
                    Ok(stream) => Attempt::Connected(stream),
                    Err(error) => Attempt::RetryableFailure(error),
                }
            })
        },
    )
    .await
}

/// # Panics
///
/// The connection attempt sequence must fit the observer's 32-bit counter.
pub(crate) async fn observed<T>(
    observer: Option<&impl ConnectAttemptObserver>,
    kind: TransportKind,
    addr: SocketAddr,
    index: usize,
    connect: impl Future<Output = Result<T, AioductError>>,
) -> Result<T, AioductError> {
    let mut scope = observer.and_then(|observer| {
        observer.connect_attempt_scope(ConnectAttempt {
            sequence: u32::try_from(index)
                .unwrap_or_else(|_| unreachable!("connection attempt sequence overflow")),
            kind,
            remote_addr: addr,
        })
    });
    let result = connect.await;
    if let Some(scope) = &mut scope {
        match &result {
            Ok(_) => scope.succeeded(),
            Err(error) => scope.failed(error),
        }
    }
    result
}

/// Keep the full identity, including any membership generation, through
/// interleaving and capacity admission. A skipped slot never starts a timer.
pub(crate) async fn race_candidates<R, M, A, T, Reserve, Dial>(
    addrs: &[M],
    solo_first: bool,
    reserve: impl Fn(M) -> Reserve,
    dial: impl Fn(A, M, usize, AttemptStart) -> ControlFlow<T, Dial>,
) -> Result<Option<(T, M)>, AioductError>
where
    R: RuntimeCompletion,
    M: Copy + Into<SocketAddr>,
    Reserve: Future<Output = io::Result<Option<A>>>,
    Dial: Future<Output = Attempt<T>>,
{
    let Some(&first) = addrs.first() else {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no addresses to connect to",
        )
        .into());
    };
    if addrs.len() == 1 {
        let Some(slot) = reserve(first).await? else {
            return Ok(None);
        };
        let attempt = match dial(slot, first, 0, AttemptStart::default()) {
            ControlFlow::Break(ready) => return Ok(Some((ready, first))),
            ControlFlow::Continue(attempt) => attempt,
        };
        return match attempt.await {
            Attempt::Connected(stream) => Ok(Some((stream, first))),
            Attempt::SkipMember | Attempt::Reroute => Ok(None),
            Attempt::RetryableFailure(error) | Attempt::Fatal(error) => Err(error),
        };
    }

    let addrs = interleave(addrs);
    let mut next = 0;
    let mut starting = None::<futures_channel::oneshot::Receiver<Instant>>;
    let mut attempts = Vec::<(M, std::pin::Pin<Box<Dial>>)>::new();
    let mut failure = None;
    let mut last_start = None;
    let mut delay = pin!(None::<R::Sleep>);
    let mut admission = pin!(None::<Reserve>);
    loop {
        if attempts.is_empty() && next == addrs.len() {
            return failure.map_or(Ok(None), Err);
        }
        let event = poll_fn(|cx| {
            let completed = attempts
                .iter_mut()
                .enumerate()
                .find_map(|(index, (_, attempt))| match attempt.as_mut().poll(cx) {
                    Poll::Ready(result) => Some(RaceEvent::Completed(index, result)),
                    Poll::Pending => None,
                });
            if let Some(rx) = starting.as_mut()
                && let Poll::Ready(result) = std::pin::Pin::new(rx).poll(cx)
            {
                starting = None;
                if let Ok(at) = result {
                    last_start = Some(at);
                    let spacing = if attempts.is_empty() {
                        MIN_ATTEMPT_DELAY
                    } else {
                        HAPPY_EYEBALLS_DELAY
                    };
                    let remaining = spacing.saturating_sub(at.elapsed());
                    delay.set((!remaining.is_zero()).then(|| R::sleep(remaining)));
                }
            }
            if let Some(completed) = completed {
                return Poll::Ready(completed);
            }
            let waiting_for_first = solo_first && next == 1 && !attempts.is_empty();
            if next < addrs.len() && starting.is_none() && !waiting_for_first {
                if admission.is_none()
                    && delay
                        .as_mut()
                        .as_pin_mut()
                        .is_none_or(|timer| timer.poll(cx).is_ready())
                {
                    admission.set(Some(reserve(addrs[next])));
                }
                if let Some(slot) = admission.as_mut().as_pin_mut()
                    && let Poll::Ready(result) = slot.poll(cx)
                {
                    return Poll::Ready(RaceEvent::Admitted(result));
                }
            }
            Poll::Pending
        })
        .await;
        match event {
            RaceEvent::Completed(index, result) => {
                // A layer can finish before a supervisor on another thread
                // reports its first poll. Wait for the receipt or revocation.
                let (addr, finished) = attempts.remove(index);
                drop(finished);
                match result {
                    Attempt::Connected(stream) => return Ok(Some((stream, addr))),
                    Attempt::Reroute => return Ok(None),
                    Attempt::Fatal(error) => return Err(error),
                    Attempt::RetryableFailure(error) => failure = Some(error),
                    Attempt::SkipMember => {}
                }
                if attempts.is_empty() && admission.is_none() && next < addrs.len() {
                    let remaining = last_start.map_or(Duration::ZERO, |at| {
                        MIN_ATTEMPT_DELAY.saturating_sub(at.elapsed())
                    });
                    delay.set((!remaining.is_zero()).then(|| R::sleep(remaining)));
                }
            }
            RaceEvent::Admitted(slot) => {
                admission.set(None);
                delay.set(None);
                let Some(slot) = slot? else {
                    next += 1;
                    continue;
                };
                let addr = addrs[next];
                let (started, rx) = if next + 1 < addrs.len() {
                    let (started, rx) = AttemptStart::channel();
                    (started, Some(rx))
                } else {
                    (AttemptStart::default(), None)
                };
                // Admission may have claimed a sender. Commit that handoff
                // before polling an older candidate that could now be ready.
                let attempt = match dial(slot, addr, next, started) {
                    ControlFlow::Break(ready) => return Ok(Some((ready, addr))),
                    ControlFlow::Continue(attempt) => attempt,
                };
                starting = rx;
                attempts.push((addr, Box::pin(attempt)));
                next += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use tokio::sync::{mpsc, oneshot};

    use super::*;
    use crate::runtime::{ConnectorLocal, ConnectorSend, TransportLifetime};
    use crate::timeout::race_deadline;

    fn test_ticket() -> std::future::Ready<io::Result<crate::runtime::transport::DialTicket>> {
        std::future::ready(Ok(crate::runtime::transport::DialTicket::new().0))
    }

    fn into_io_error(error: AioductError) -> io::Error {
        match error {
            AioductError::Io(error) => error,
            error => io::Error::other(error),
        }
    }

    #[cfg(any(feature = "tokio", feature = "smol"))]
    async fn connect_happy_eyeballs<R: crate::runtime::RuntimePoll, C: ConnectorSend>(
        connector: &C,
        addrs: &[SocketAddr],
        local: Option<IpAddr>,
    ) -> io::Result<(C::Stream, SocketAddr)> {
        race::<R, _, _, _, _>(
            addrs,
            TransportKind::Tcp,
            None::<&CandidateRecords>,
            test_ticket,
            |ticket, addr, started| async move {
                let ticket = ticket.with_start(started);
                crate::runtime::transport::connect_send::<R, C>(connector, addr, local, ticket)
                    .await
                    .map_err(AioductError::Io)
            },
        )
        .await
        .map_err(into_io_error)
    }

    #[cfg(feature = "compio")]
    async fn connect_happy_eyeballs_local<
        R: crate::runtime::RuntimeLocal,
        C: ConnectorLocal + Clone,
    >(
        connector: &C,
        addrs: &[SocketAddr],
        local: Option<IpAddr>,
    ) -> io::Result<(C::Stream, SocketAddr)> {
        race::<R, _, _, _, _>(
            addrs,
            TransportKind::Tcp,
            None::<&CandidateRecords>,
            test_ticket,
            |ticket, addr, started| async move {
                let ticket = ticket.with_start(started);
                crate::runtime::transport::connect_local::<R, C>(connector, addr, local, ticket)
                    .await
                    .map_err(AioductError::Io)
            },
        )
        .await
        .map_err(into_io_error)
    }

    #[derive(Debug)]
    struct DummyStream;

    impl hyper::rt::Read for DummyStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl hyper::rt::Write for DummyStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(0))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl crate::runtime::SocketConfig for DummyStream {
        fn set_keepalive(
            &self,
            _time: Duration,
            _interval: Option<Duration>,
            _retries: Option<u32>,
        ) -> io::Result<()> {
            Ok(())
        }
    }

    #[derive(Clone)]
    struct PendingConnector {
        started: mpsc::UnboundedSender<PendingAttempt>,
    }

    struct PendingAttempt {
        addr: SocketAddr,
        finished: oneshot::Receiver<()>,
    }

    async fn pending_attempt(
        connector: PendingConnector,
        addr: SocketAddr,
        mut lifetime: TransportLifetime,
    ) -> io::Result<DummyStream> {
        let (finish, finished) = oneshot::channel();
        connector
            .started
            .send(PendingAttempt { addr, finished })
            .unwrap();
        lifetime.close_requested().await;
        lifetime.finish(Ok(()));
        let _ = finish.send(());
        Err(io::ErrorKind::Interrupted.into())
    }

    impl ConnectorSend for PendingConnector {
        type Stream = DummyStream;

        fn connect(
            &self,
            addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
            pending_attempt(self.clone(), addr, lifetime)
        }
    }

    impl ConnectorLocal for PendingConnector {
        type Stream = DummyStream;

        async fn connect(
            &self,
            addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<Self::Stream> {
            pending_attempt(self.clone(), addr, lifetime).await
        }
    }

    async fn assert_parent_cancellation<R: RuntimeCompletion>(
        connect: impl AsyncFnOnce(
            &PendingConnector,
            &[SocketAddr],
            Option<IpAddr>,
        ) -> io::Result<(DummyStream, SocketAddr)>,
    ) {
        let (started, mut attempts) = mpsc::unbounded_channel();
        let connector = PendingConnector { started };
        let addrs = pending_addrs();
        let check = async {
            // The stagger controls admission, not when the executor polls the second dial.
            // Drop the race only after both connectors have actually started.
            let mut pending = Vec::new();
            let both_started = async {
                for addr in addrs {
                    let attempt = attempts.recv().await.unwrap();
                    assert_eq!(attempt.addr, addr);
                    pending.push(attempt);
                }
            };
            let result = race_deadline(connect(&connector, &addrs, None), both_started).await;
            assert!(
                result.is_none(),
                "a pending dial completed before cancellation"
            );
            for attempt in pending {
                assert!(
                    attempt.finished.await.is_ok(),
                    "{} dropped without acknowledging close",
                    attempt.addr
                );
            }
        };
        race_deadline(check, R::sleep(Duration::from_secs(5)))
            .await
            .expect("both dials should start and acknowledge parent cancellation");
    }

    #[derive(Default)]
    #[allow(dead_code)]
    struct CandidateRecords(Mutex<Vec<(u32, &'static str)>>);

    impl ConnectAttemptObserver for CandidateRecords {
        fn connect_attempt_started(&self, attempt: ConnectAttempt) {
            self.0.lock().unwrap().push((attempt.sequence, "started"));
        }

        fn connect_attempt_succeeded(&self, attempt: ConnectAttempt) {
            self.0.lock().unwrap().push((attempt.sequence, "succeeded"));
        }

        fn connect_attempt_failed(&self, attempt: ConnectAttempt, _error: &AioductError) {
            self.0.lock().unwrap().push((attempt.sequence, "failed"));
        }

        fn connect_attempt_cancelled(&self, attempt: ConnectAttempt) {
            self.0.lock().unwrap().push((attempt.sequence, "cancelled"));
        }
    }

    #[derive(Debug)]
    #[allow(dead_code)]
    struct CandidateSource;

    impl std::fmt::Display for CandidateSource {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("candidate source")
        }
    }

    impl std::error::Error for CandidateSource {}

    #[derive(Clone, Copy)]
    #[allow(dead_code)]
    struct ErrorThenSuccessConnector;

    impl ConnectorSend for ErrorThenSuccessConnector {
        type Stream = DummyStream;

        #[allow(clippy::manual_async_fn)]
        fn connect(
            &self,
            addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
            async move {
                lifetime.finish(Ok(()));
                if addr.port() == 1 {
                    Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        CandidateSource,
                    ))
                } else {
                    Ok(DummyStream)
                }
            }
        }
    }

    #[cfg(feature = "compio")]
    impl ConnectorLocal for ErrorThenSuccessConnector {
        type Stream = DummyStream;

        async fn connect(
            &self,
            addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<Self::Stream> {
            lifetime.finish(Ok(()));
            if addr.port() == 1 {
                Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    CandidateSource,
                ))
            } else {
                Ok(DummyStream)
            }
        }
    }

    #[allow(dead_code)]
    struct ErrorSourceRecords(AtomicBool);

    impl ConnectAttemptObserver for ErrorSourceRecords {
        fn connect_attempt_started(&self, _attempt: ConnectAttempt) {}
        fn connect_attempt_succeeded(&self, _attempt: ConnectAttempt) {}
        fn connect_attempt_cancelled(&self, _attempt: ConnectAttempt) {}

        fn connect_attempt_failed(&self, _attempt: ConnectAttempt, error: &AioductError) {
            let AioductError::Io(error) = error else {
                return;
            };
            if error
                .get_ref()
                .and_then(|source| source.downcast_ref::<CandidateSource>())
                .is_some()
            {
                self.0.store(true, Ordering::SeqCst);
            }
        }
    }

    fn pending_addrs() -> [SocketAddr; 2] {
        [
            "192.0.2.1:80".parse().unwrap(),
            "198.51.100.1:80".parse().unwrap(),
        ]
    }

    #[test]
    fn tcp_stall_is_measured_at_selection_even_if_cancellation_completed_before_drop() {
        let pending = PendingTcp::default();
        let start = Instant::now();
        let selected = start + HAPPY_EYEBALLS_DELAY;
        assert!(!pending.stalled_at(selected));
        pending.0.start.set(start).unwrap();
        let end = selected + Duration::from_millis(1);
        pending.0.end.set(end).unwrap();
        assert!(!pending.stalled_at(selected - Duration::from_nanos(1)));
        assert!(pending.stalled_at(selected));
        assert!(!pending.stalled_at(end));
    }

    #[test]
    fn interleave_leads_with_first_family_v6() {
        // First address is IPv6 → IPv6 leads, families interleaved.
        let addrs = vec![
            "[::1]:80".parse().unwrap(),
            "127.0.0.1:80".parse().unwrap(),
            "[::2]:80".parse().unwrap(),
            "10.0.0.1:80".parse().unwrap(),
        ];
        let result = interleave_addrs(&addrs);
        assert!(result[0].is_ipv6());
        assert!(result[1].is_ipv4());
        assert!(result[2].is_ipv6());
        assert!(result[3].is_ipv4());
    }

    #[test]
    fn interleave_leads_with_first_family_v4() {
        // First address is IPv4 (e.g. after AddressFamily::PreferIpv4) → IPv4
        // leads, so the preference survives interleaving.
        let addrs = vec![
            "10.0.0.1:80".parse().unwrap(),
            "10.0.0.2:80".parse().unwrap(),
            "[::1]:80".parse().unwrap(),
            "[::2]:80".parse().unwrap(),
        ];
        let result = interleave_addrs(&addrs);
        assert!(result[0].is_ipv4());
        assert!(result[1].is_ipv6());
        assert!(result[2].is_ipv4());
        assert!(result[3].is_ipv6());
    }

    #[test]
    fn interleave_only_v4() {
        let addrs = vec![
            "1.1.1.1:443".parse().unwrap(),
            "8.8.8.8:443".parse().unwrap(),
        ];
        let result = interleave_addrs(&addrs);
        assert_eq!(result.len(), 2);
        assert!(result.iter().all(|a| a.is_ipv4()));
    }

    #[test]
    fn interleave_empty() {
        let result = interleave_addrs(&[]);
        assert!(result.is_empty());
    }

    #[test]
    fn interleave_only_v6() {
        let addrs = vec!["[::1]:443".parse().unwrap(), "[::2]:443".parse().unwrap()];
        let result = interleave_addrs(&addrs);
        assert_eq!(result.len(), 2);
        assert!(result.iter().all(|a| a.is_ipv6()));
    }

    #[test]
    fn interleave_single_v4() {
        let addrs = vec!["1.2.3.4:80".parse().unwrap()];
        let result = interleave_addrs(&addrs);
        assert_eq!(result.len(), 1);
        assert!(result[0].is_ipv4());
    }

    #[test]
    fn interleave_single_v6() {
        let addrs = vec!["[::1]:80".parse().unwrap()];
        let result = interleave_addrs(&addrs);
        assert_eq!(result.len(), 1);
        assert!(result[0].is_ipv6());
    }

    #[test]
    fn interleave_uneven_more_v6() {
        let addrs = vec![
            "[::1]:80".parse().unwrap(),
            "[::2]:80".parse().unwrap(),
            "[::3]:80".parse().unwrap(),
            "1.1.1.1:80".parse().unwrap(),
        ];
        let result = interleave_addrs(&addrs);
        assert_eq!(result.len(), 4);
        assert!(result[0].is_ipv6()); // ::1
        assert!(result[1].is_ipv4()); // 1.1.1.1
        assert!(result[2].is_ipv6()); // ::2
        assert!(result[3].is_ipv6()); // ::3
    }

    #[test]
    fn interleave_uneven_more_v4() {
        let addrs = vec![
            "1.1.1.1:80".parse().unwrap(),
            "2.2.2.2:80".parse().unwrap(),
            "3.3.3.3:80".parse().unwrap(),
            "[::1]:80".parse().unwrap(),
        ];
        let result = interleave_addrs(&addrs);
        assert_eq!(result.len(), 4);
        // First address is IPv4, so IPv4 leads; the lone IPv6 slots in second.
        assert!(result[0].is_ipv4()); // 1.1.1.1
        assert!(result[1].is_ipv6()); // ::1
        assert!(result[2].is_ipv4()); // 2.2.2.2
        assert!(result[3].is_ipv4()); // 3.3.3.3
    }

    #[test]
    fn interleave_preserves_order_within_family() {
        let addrs = vec![
            "1.0.0.1:80".parse().unwrap(),
            "[2001:db8::1]:80".parse().unwrap(),
            "8.8.8.8:80".parse().unwrap(),
            "[2001:db8::2]:80".parse().unwrap(),
        ];
        let result = interleave_addrs(&addrs);
        let v6: Vec<_> = result.iter().filter(|a| a.is_ipv6()).collect();
        let v4: Vec<_> = result.iter().filter(|a| a.is_ipv4()).collect();
        assert_eq!(v6[0].to_string(), "[2001:db8::1]:80");
        assert_eq!(v6[1].to_string(), "[2001:db8::2]:80");
        assert_eq!(v4[0].to_string(), "1.0.0.1:80");
        assert_eq!(v4[1].to_string(), "8.8.8.8:80");
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn connect_empty_addrs_errors() {
        use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};
        let connector = TcpConnector;
        let result =
            connect_happy_eyeballs::<TokioRuntime, TcpConnector>(&connector, &[], None).await;
        let err = result.err().expect("should be an error");
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn connect_single_addr_succeeds() {
        use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};
        let connector = TcpConnector;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stream, connected_addr) =
            connect_happy_eyeballs::<TokioRuntime, TcpConnector>(&connector, &[addr], None)
                .await
                .unwrap();
        assert_eq!(connected_addr, addr);
        drop(stream);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn connect_multi_addrs_first_succeeds() {
        use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};
        let connector = TcpConnector;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = listener.local_addr().unwrap();
        let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let (stream, connected_addr) = connect_happy_eyeballs::<TokioRuntime, TcpConnector>(
            &connector,
            &[good_addr, bad_addr],
            None,
        )
        .await
        .unwrap();
        assert_eq!(connected_addr, good_addr);
        drop(stream);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn connect_multi_addrs_second_succeeds() {
        use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};
        let connector = TcpConnector;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = listener.local_addr().unwrap();
        let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let (stream, connected_addr) = connect_happy_eyeballs::<TokioRuntime, TcpConnector>(
            &connector,
            &[bad_addr, good_addr],
            None,
        )
        .await
        .unwrap();
        assert_eq!(connected_addr, good_addr);
        drop(stream);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn tokio_a_claimed_sender_wins_before_repolling_an_older_dial() {
        let addrs = ["127.0.0.1:1", "127.0.0.1:2"].map(|s| s.parse::<SocketAddr>().unwrap());
        let ready = std::cell::Cell::new(false);
        let winner = race_candidates::<crate::runtime::TokioRuntime, _, _, _, _, _>(
            &addrs,
            /* solo_first */ false,
            |addr| {
                // The first candidate becomes ready during the warm claim.
                ready.set(addr == addrs[1]);
                std::future::ready(Ok(Some(())))
            },
            |(), addr, _, started| {
                if addr == addrs[1] {
                    return ControlFlow::Break(());
                }
                ControlFlow::Continue(started.observe(poll_fn(|_| {
                    if ready.get() {
                        Poll::Ready(Attempt::Connected(()))
                    } else {
                        Poll::Pending
                    }
                })))
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner.1, addrs[1]);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn tokio_middleware_failure_cannot_overtake_the_first_poll_receipt() {
        let addrs = ["127.0.0.1:1", "127.0.0.1:2"].map(|s| s.parse::<SocketAddr>().unwrap());
        let held = Mutex::new(None);
        let race = race::<crate::runtime::TokioRuntime, _, _, _, _>(
            &addrs,
            TransportKind::Tcp,
            None::<&CandidateRecords>,
            || std::future::ready(Ok(())),
            |(), addr, started| {
                // The supervisor owns the first poll, but its middleware
                // has already given up waiting on another thread.
                if addr == addrs[0] {
                    *held.lock().unwrap() = Some(started);
                    std::future::ready(Err(io::Error::from(io::ErrorKind::TimedOut).into()))
                } else {
                    std::future::ready(Ok(()))
                }
            },
        );
        let mut race = Box::pin(race);
        assert!(futures_util::poll!(&mut race).is_pending());
        let started = held.lock().unwrap().take().unwrap();
        let at = Instant::now();
        started.observe(std::future::ready(())).await;
        assert_eq!(race.await.unwrap().1, addrs[1]);
        assert!(at.elapsed() >= MIN_ATTEMPT_DELAY);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn tokio_skipped_candidates_neither_wait_for_revoked_tickets_nor_hide_the_last_failure() {
        let addrs =
            ["127.0.0.1:1", "127.0.0.1:2", "[::1]:3"].map(|s| s.parse::<SocketAddr>().unwrap());
        let held = Mutex::new(None);
        let order = Mutex::new(Vec::new());
        let result = race_candidates::<crate::runtime::TokioRuntime, _, _, (), _, _>(
            &addrs,
            /* solo_first */ false,
            |addr| {
                order.lock().unwrap().push(addr);
                std::future::ready(Ok((addr != addrs[1]).then_some(())))
            },
            |(), addr, _, started| {
                let outcome = if addr == addrs[0] {
                    let ticket = crate::runtime::transport::DialTicket::new()
                        .0
                        .with_start(started);
                    ticket.control().close();
                    *held.lock().unwrap() = Some(ticket);
                    Attempt::SkipMember
                } else {
                    Attempt::RetryableFailure(
                        io::Error::from(io::ErrorKind::ConnectionReset).into(),
                    )
                };
                ControlFlow::Continue(std::future::ready(outcome))
            },
        );
        let error = tokio::time::timeout(Duration::from_secs(1), result)
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(error, AioductError::Io(err) if err.kind() == io::ErrorKind::ConnectionReset)
        );
        assert_eq!(*order.lock().unwrap(), [addrs[0], addrs[2], addrs[1]]);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn withdrawn_candidate_returns_without_dialing_or_reporting_an_attempt() {
        let records = CandidateRecords::default();
        let admitted = std::cell::Cell::new(false);
        let result = race_while::<crate::runtime::TokioRuntime, _, (), _, _>(
            &["127.0.0.1:443".parse().unwrap()],
            TransportKind::Quic,
            Some(&records),
            || async {
                admitted.set(true);
                Ok(())
            },
            || {
                assert!(admitted.get());
                false
            },
            |(), _, _| async { panic!("withdrawn candidate reached the connector") },
        )
        .await
        .unwrap();
        assert!(result.is_none());
        assert!(records.0.lock().unwrap().is_empty());
    }

    #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
    #[test]
    fn immediate_failures_preserve_minimum_spacing_between_each_dial() {
        #[cfg(feature = "tokio")]
        check_minimum_spacing::<crate::runtime::TokioRuntime>();
        #[cfg(feature = "smol")]
        check_minimum_spacing::<crate::runtime::SmolRuntime>();
        #[cfg(feature = "compio")]
        check_minimum_spacing::<crate::runtime::CompioRuntime>();
    }

    #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
    fn check_minimum_spacing<R: RuntimeCompletion>() {
        let addrs = ["127.0.0.1:1", "[::1]:2", "127.0.0.1:3"].map(|s| s.parse().unwrap());
        let starts = Mutex::new(Vec::new());
        let result = R::block_on(race::<R, _, (), _, _>(
            &addrs,
            TransportKind::Tcp,
            None::<&CandidateRecords>,
            || std::future::ready(Ok(())),
            |(), _, started| {
                started.observe(async {
                    starts.lock().unwrap().push(Instant::now());
                    Err(io::Error::from(io::ErrorKind::ConnectionRefused).into())
                })
            },
        ))
        .unwrap();
        assert!(result.is_err());
        let starts = starts.into_inner().unwrap();
        assert_eq!(starts.len(), addrs.len());
        assert!(
            starts
                .windows(2)
                .all(|pair| pair[1] - pair[0] >= MIN_ATTEMPT_DELAY)
        );
    }

    #[cfg(any(feature = "tokio", feature = "compio"))]
    #[derive(Default, Clone)]
    struct RecordDials<C>(C, std::sync::Arc<Mutex<Vec<Instant>>>);

    #[cfg(feature = "tokio")]
    impl<C: ConnectorSend> ConnectorSend for RecordDials<C> {
        type Stream = C::Stream;
        async fn connect(
            &self,
            addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<Self::Stream> {
            self.1.lock().unwrap().push(Instant::now());
            self.0.connect(addr, lifetime).await
        }
    }

    #[cfg(feature = "compio")]
    impl<C: ConnectorLocal + Clone> ConnectorLocal for RecordDials<C> {
        type Stream = C::Stream;
        async fn connect(
            &self,
            addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<Self::Stream> {
            self.1.lock().unwrap().push(Instant::now());
            self.0.connect(addr, lifetime).await
        }
    }

    #[cfg(any(feature = "tokio", feature = "compio"))]
    async fn stalled_dial_spacing<C, F: Future<Output = io::Result<(S, SocketAddr)>>, S>(
        connector: &RecordDials<C>,
        dial: F,
    ) {
        let mut dial = pin!(dial);
        assert!(futures_util::poll!(&mut dial).is_pending());
        assert!(connector.1.lock().unwrap().is_empty());
        // The race has queued the native task on this single-thread executor.
        std::thread::sleep(Duration::from_millis(45));
        assert!(dial.await.is_err());
        let starts = connector.1.lock().unwrap();
        assert_eq!(starts.len(), 2);
        assert!(starts[1] - starts[0] >= MIN_ATTEMPT_DELAY, "{starts:?}");
    }

    #[cfg(any(feature = "tokio", feature = "compio"))]
    fn refused_loopback_addrs() -> [SocketAddr; 2] {
        let sockets = [(); 2].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        sockets
            .each_ref()
            .map(|socket| socket.local_addr().unwrap())
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(flavor = "current_thread")]
    async fn supervised_tcp_dials_stay_spaced_after_executor_stall() {
        use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};
        let connector = RecordDials::<TcpConnector>::default();
        let addrs = refused_loopback_addrs();
        stalled_dial_spacing(
            &connector,
            connect_happy_eyeballs::<TokioRuntime, _>(&connector, &addrs, None),
        )
        .await;
    }

    #[cfg(feature = "compio")]
    #[test]
    fn local_supervised_tcp_dials_stay_spaced_after_executor_stall() {
        use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};
        CompioRuntime::block_on(async {
            let connector = RecordDials::<TcpConnector>::default();
            let addrs = refused_loopback_addrs();
            stalled_dial_spacing(
                &connector,
                connect_happy_eyeballs_local::<CompioRuntime, _>(&connector, &addrs, None),
            )
            .await;
        })
        .unwrap();
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn observed_connect_reports_each_candidate() {
        use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};

        let connector = TcpConnector;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = listener.local_addr().unwrap();
        let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let records = CandidateRecords::default();

        let (stream, connected_addr) = race::<TokioRuntime, _, _, _, _>(
            &[bad_addr, good_addr],
            TransportKind::Tcp,
            Some(&records),
            test_ticket,
            |ticket, addr, started| async move {
                let ticket = ticket.with_start(started);
                crate::runtime::transport::connect_send::<TokioRuntime, TcpConnector>(
                    &connector, addr, None, ticket,
                )
                .await
                .map_err(AioductError::Io)
            },
        )
        .await
        .unwrap();
        assert_eq!(connected_addr, good_addr);
        drop(stream);

        assert_eq!(
            *records.0.lock().unwrap(),
            [
                (0, "started"),
                (0, "failed"),
                (1, "started"),
                (1, "succeeded"),
            ]
        );
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn observed_candidate_failure_keeps_the_original_error_source() {
        use crate::runtime::tokio_rt::TokioRuntime;

        let connector = ErrorThenSuccessConnector;
        let records = ErrorSourceRecords(AtomicBool::new(false));
        let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let good_addr: SocketAddr = "127.0.0.1:2".parse().unwrap();

        let (_, connected_addr) = race::<TokioRuntime, _, _, _, _>(
            &[bad_addr, good_addr],
            TransportKind::Tcp,
            Some(&records),
            test_ticket,
            |ticket, addr, started| async move {
                let ticket = ticket.with_start(started);
                crate::runtime::transport::connect_send::<TokioRuntime, ErrorThenSuccessConnector>(
                    &connector, addr, None, ticket,
                )
                .await
                .map_err(AioductError::Io)
            },
        )
        .await
        .unwrap();

        assert_eq!(connected_addr, good_addr);
        assert!(records.0.load(Ordering::SeqCst));
    }

    #[cfg(feature = "compio")]
    #[test]
    fn local_observed_candidate_failure_keeps_the_original_error_source() {
        use crate::runtime::compio_rt::CompioRuntime;

        compio_runtime::Runtime::new().unwrap().block_on(async {
            let connector = ErrorThenSuccessConnector;
            let records = ErrorSourceRecords(AtomicBool::new(false));
            let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
            let good_addr: SocketAddr = "127.0.0.1:2".parse().unwrap();

            let (_, connected_addr) = race::<CompioRuntime, _, _, _, _>(
                &[bad_addr, good_addr],
                TransportKind::Tcp,
                Some(&records),
                test_ticket,
                |ticket, addr, started| async move {
                    let ticket = ticket.with_start(started);
                    crate::runtime::transport::connect_local::<
                        CompioRuntime,
                        ErrorThenSuccessConnector,
                    >(&connector, addr, None, ticket)
                    .await
                    .map_err(AioductError::Io)
                },
            )
            .await
            .unwrap();

            assert_eq!(connected_addr, good_addr);
            assert!(records.0.load(Ordering::SeqCst));
        });
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn connect_all_fail() {
        use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};
        let connector = TcpConnector;
        let bad1: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let bad2: SocketAddr = "127.0.0.1:2".parse().unwrap();
        let result =
            connect_happy_eyeballs::<TokioRuntime, TcpConnector>(&connector, &[bad1, bad2], None)
                .await;
        assert!(result.is_err());
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn parent_cancellation_signals_tokio_attempts() {
        use crate::runtime::tokio_rt::TokioRuntime;

        assert_parent_cancellation::<TokioRuntime>(
            connect_happy_eyeballs::<TokioRuntime, PendingConnector>,
        )
        .await;
    }

    #[cfg(feature = "compio")]
    #[test]
    fn local_connect_empty_addrs_errors() {
        use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let connector = TcpConnector;
            let result =
                connect_happy_eyeballs_local::<CompioRuntime, TcpConnector>(&connector, &[], None)
                    .await;
            let err = result.err().expect("should be an error");
            assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
        });
    }

    #[cfg(feature = "compio")]
    #[test]
    fn local_connect_single_addr_succeeds() {
        use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let connector = TcpConnector;
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let (_stream, connected_addr) = connect_happy_eyeballs_local::<
                CompioRuntime,
                TcpConnector,
            >(&connector, &[addr], None)
            .await
            .unwrap();
            assert_eq!(connected_addr, addr);
        });
    }

    #[cfg(feature = "compio")]
    #[test]
    fn local_connect_multi_addrs_first_succeeds() {
        use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let connector = TcpConnector;
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let good_addr = listener.local_addr().unwrap();
            let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
            let (_stream, connected_addr) = connect_happy_eyeballs_local::<
                CompioRuntime,
                TcpConnector,
            >(&connector, &[good_addr, bad_addr], None)
            .await
            .unwrap();
            assert_eq!(connected_addr, good_addr);
        });
    }

    #[cfg(feature = "compio")]
    #[test]
    fn local_connect_multi_addrs_second_succeeds() {
        use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let connector = TcpConnector;
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let good_addr = listener.local_addr().unwrap();
            let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
            let (_stream, connected_addr) = connect_happy_eyeballs_local::<
                CompioRuntime,
                TcpConnector,
            >(&connector, &[bad_addr, good_addr], None)
            .await
            .unwrap();
            assert_eq!(connected_addr, good_addr);
        });
    }

    #[cfg(feature = "compio")]
    #[test]
    fn local_connect_all_fail() {
        use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let connector = TcpConnector;
            let bad1: SocketAddr = "127.0.0.1:1".parse().unwrap();
            let bad2: SocketAddr = "127.0.0.1:2".parse().unwrap();
            let result = connect_happy_eyeballs_local::<CompioRuntime, TcpConnector>(
                &connector,
                &[bad1, bad2],
                None,
            )
            .await;
            assert!(result.is_err());
        });
    }

    #[cfg(feature = "compio")]
    #[test]
    fn parent_cancellation_signals_compio_attempts() {
        use crate::runtime::compio_rt::CompioRuntime;

        compio_runtime::Runtime::new().unwrap().block_on(
            assert_parent_cancellation::<CompioRuntime>(
                connect_happy_eyeballs_local::<CompioRuntime, PendingConnector>,
            ),
        );
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn connect_single_addr_with_local_address() {
        use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};
        let connector = TcpConnector;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let local_ip: IpAddr = "127.0.0.1".parse().unwrap();
        let result = connect_happy_eyeballs::<TokioRuntime, TcpConnector>(
            &connector,
            &[addr],
            Some(local_ip),
        )
        .await;
        assert!(result.is_ok());
        let (_, connected_addr) = result.unwrap();
        assert_eq!(connected_addr, addr);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn connect_multi_with_local_address() {
        use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};
        let connector = TcpConnector;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = listener.local_addr().unwrap();
        let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let local_ip: IpAddr = "127.0.0.1".parse().unwrap();
        let result = connect_happy_eyeballs::<TokioRuntime, TcpConnector>(
            &connector,
            &[bad_addr, good_addr],
            Some(local_ip),
        )
        .await;
        assert!(result.is_ok());
    }

    #[cfg(feature = "compio")]
    #[test]
    fn local_connect_single_with_local_address() {
        use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let connector = TcpConnector;
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let local_ip: IpAddr = "127.0.0.1".parse().unwrap();
            let result = connect_happy_eyeballs_local::<CompioRuntime, TcpConnector>(
                &connector,
                &[addr],
                Some(local_ip),
            )
            .await;
            assert!(result.is_ok());
        });
    }

    #[cfg(feature = "compio")]
    #[test]
    fn local_connect_multi_with_local_address() {
        use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let connector = TcpConnector;
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let good_addr = listener.local_addr().unwrap();
            let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
            let local_ip: IpAddr = "127.0.0.1".parse().unwrap();
            let result = connect_happy_eyeballs_local::<CompioRuntime, TcpConnector>(
                &connector,
                &[bad_addr, good_addr],
                Some(local_ip),
            )
            .await;
            assert!(result.is_ok());
        });
    }

    // ── smol tests ────────────────────────────────────────────────────

    #[cfg(feature = "smol")]
    #[test]
    fn smol_connect_empty_addrs_errors() {
        use crate::runtime::smol_rt::{SmolRuntime, TcpConnector};
        smol::block_on(async {
            let connector = TcpConnector;
            let result =
                connect_happy_eyeballs::<SmolRuntime, TcpConnector>(&connector, &[], None).await;
            let err = result.err().expect("should be an error");
            assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
        });
    }

    #[cfg(feature = "smol")]
    #[test]
    fn smol_connect_single_addr_succeeds() {
        use crate::runtime::smol_rt::{SmolRuntime, TcpConnector};
        smol::block_on(async {
            let connector = TcpConnector;
            let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (_stream, connected_addr) =
                connect_happy_eyeballs::<SmolRuntime, TcpConnector>(&connector, &[addr], None)
                    .await
                    .unwrap();
            assert_eq!(connected_addr, addr);
        });
    }

    #[cfg(feature = "smol")]
    #[test]
    fn smol_connect_multi_addrs_second_succeeds() {
        use crate::runtime::smol_rt::{SmolRuntime, TcpConnector};
        smol::block_on(async {
            let connector = TcpConnector;
            let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let good_addr = listener.local_addr().unwrap();
            let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
            let (_stream, connected_addr) = connect_happy_eyeballs::<SmolRuntime, TcpConnector>(
                &connector,
                &[bad_addr, good_addr],
                None,
            )
            .await
            .unwrap();
            assert_eq!(connected_addr, good_addr);
        });
    }

    #[cfg(feature = "smol")]
    #[test]
    fn smol_connect_all_fail() {
        use crate::runtime::smol_rt::{SmolRuntime, TcpConnector};
        smol::block_on(async {
            let connector = TcpConnector;
            let bad1: SocketAddr = "127.0.0.1:1".parse().unwrap();
            let bad2: SocketAddr = "127.0.0.1:2".parse().unwrap();
            let result = connect_happy_eyeballs::<SmolRuntime, TcpConnector>(
                &connector,
                &[bad1, bad2],
                None,
            )
            .await;
            assert!(result.is_err());
        });
    }

    #[cfg(feature = "smol")]
    #[test]
    fn parent_cancellation_signals_smol_attempts() {
        use crate::runtime::smol_rt::SmolRuntime;

        smol::block_on(assert_parent_cancellation::<SmolRuntime>(
            connect_happy_eyeballs::<SmolRuntime, PendingConnector>,
        ));
    }

    #[cfg(feature = "smol")]
    #[test]
    fn smol_connect_single_with_local_address() {
        use crate::runtime::smol_rt::{SmolRuntime, TcpConnector};
        smol::block_on(async {
            let connector = TcpConnector;
            let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let local_ip: IpAddr = "127.0.0.1".parse().unwrap();
            let result = connect_happy_eyeballs::<SmolRuntime, TcpConnector>(
                &connector,
                &[addr],
                Some(local_ip),
            )
            .await;
            assert!(result.is_ok());
        });
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn waiting_for_capacity_keeps_polling_the_viable_first_dial() {
        use crate::runtime::TokioRuntime;
        use std::cell::Cell;

        let addrs = pending_addrs();
        let (ready, signal) = futures_channel::oneshot::channel();
        let wake_first = Cell::new(Some(ready));
        let first_dial = Cell::new(Some(signal));
        let reservations = Cell::new(0);
        let records = CandidateRecords::default();

        let race = race::<TokioRuntime, _, _, _, _>(
            &addrs,
            TransportKind::Tcp,
            Some(&records),
            || {
                let index = reservations.replace(reservations.get() + 1);
                let signal = (index == 1).then(|| wake_first.take().unwrap());
                async move {
                    if let Some(signal) = signal {
                        signal.send(()).unwrap();
                        std::future::pending::<()>().await;
                    }
                    Ok(())
                }
            },
            |(), _, started| {
                let signal = first_dial.take().expect("only one candidate was admitted");
                started.observe(async move {
                    signal.await.unwrap();
                    Ok(())
                })
            },
        );
        let ((), winner) = tokio::time::timeout(Duration::from_secs(3), race)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(winner, addrs[0]);
        assert_eq!(reservations.get(), 2);
        assert_eq!(
            *records.0.lock().unwrap(),
            [(0, "started"), (0, "succeeded")]
        );
    }

    /// Tests the DeadlineReached path: first address is non-routable (hangs),
    /// so the happy-eyeballs timer fires and tries the second (good) address.
    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn connect_deadline_reached_then_second_succeeds() {
        use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};
        let connector = TcpConnector;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = listener.local_addr().unwrap();
        // TEST-NET-1: non-routable, connection will hang (triggers DeadlineReached)
        let hanging_addr: SocketAddr = "192.0.2.1:80".parse().unwrap();
        let (stream, connected_addr) = connect_happy_eyeballs::<TokioRuntime, TcpConnector>(
            &connector,
            &[hanging_addr, good_addr],
            None,
        )
        .await
        .unwrap();
        assert_eq!(connected_addr, good_addr);
        drop(stream);
    }
}
