use std::future::{Future, poll_fn, ready};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::ops::ControlFlow;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use futures_channel::{mpsc, oneshot};
use futures_core::Stream;
use futures_util::StreamExt;

use super::machine::{FIRST_ADDRESS_FAMILY_COUNT, MAX_ATTEMPT_DELAY};
use super::*;
use crate::core::time::MonoTime;
use crate::error::AioductError;
use crate::observer::{ConnectAttempt, ConnectAttemptObserver, TransportKind};
use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};
use crate::runtime::time::MonoClock;
use crate::runtime::{ConnectorLocal, ConnectorSend, RuntimeCompletion, TransportLifetime};
use crate::timeout::race_deadline;

fn test_ticket() -> std::future::Ready<io::Result<crate::runtime::transport::DialTicket>> {
    std::future::ready(Ok(crate::runtime::transport::DialTicket::new().0))
}

fn into_io_error(error: AioductError) -> io::Error {
    match error {
        AioductError::Io(error) => io::Error::new(error.kind(), error.to_string()),
        error => io::Error::other(error),
    }
}

async fn connect_happy_eyeballs<R: crate::runtime::RuntimePoll, C: ConnectorSend>(
    connector: &C,
    addrs: &[SocketAddr],
    local: Option<IpAddr>,
) -> io::Result<(C::Stream, SocketAddr)> {
    race_send::<R, _, _, _, _>(
        addrs,
        TransportKind::Tcp,
        None,
        test_ticket,
        |ticket, addr, started| async move {
            let ticket = ticket.with_start(started);
            crate::runtime::transport::connect_send::<R, C>(connector, addr, local, ticket)
                .await
                .map_err(AioductError::from)
        },
    )
    .await
    .map_err(into_io_error)
}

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
        None,
        test_ticket,
        |ticket, addr, started| async move {
            let ticket = ticket.with_start(started);
            crate::runtime::transport::connect_local::<R, C>(connector, addr, local, ticket)
                .await
                .map_err(AioductError::from)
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

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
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
        .unbounded_send(PendingAttempt { addr, finished })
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

async fn assert_parent_cancellation_addrs<R: RuntimeCompletion>(
    addrs: &[SocketAddr],
    connect: impl AsyncFnOnce(
        &PendingConnector,
        &[SocketAddr],
        Option<IpAddr>,
    ) -> io::Result<(DummyStream, SocketAddr)>,
) {
    let (started, mut attempts) = mpsc::unbounded();
    let connector = PendingConnector { started };
    let check = async {
        // The stagger controls admission, not when the executor polls the second dial.
        // Drop the race only after every target connector has actually started.
        let mut pending = Vec::new();
        let all_started = async {
            for &addr in addrs {
                let attempt = attempts.next().await.unwrap();
                assert_eq!(attempt.addr, addr);
                pending.push(attempt);
            }
        };
        let result = race_deadline(connect(&connector, addrs, None), all_started).await;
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
        .expect("dials should start and acknowledge parent cancellation");
}

#[test]
fn parent_cancellation_signals_fake_send_and_local_attempts() {
    let addrs = pending_addrs();
    FakeRuntime::enter(|rt| {
        rt.block_on(assert_parent_cancellation_addrs::<FakeRuntime>(
            &addrs,
            connect_happy_eyeballs::<FakeRuntime, PendingConnector>,
        ));
    });
    FakeLocalRuntime::enter(|rt| {
        rt.block_on(assert_parent_cancellation_addrs::<FakeLocalRuntime>(
            &addrs,
            connect_happy_eyeballs_local::<FakeLocalRuntime, PendingConnector>,
        ));
    });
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

    fn connect_attempt_selected(&self, attempt: ConnectAttempt) {
        self.0.lock().unwrap().push((attempt.sequence, "selected"));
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
        if error.kind() == io::ErrorKind::ConnectionRefused && error.message() == "candidate source"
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

//= references/rfc/rfc8305.txt#section-4
//= type=test
//# It is important that the ordered list involve all
//# addresses from both families that have been received by this point,
//# as this allows the client to get the racing effect of Happy Eyeballs
//# for the entire list, not just the first IPv4 and first IPv6
//# addresses.
//= references/rfc/rfc8305.txt#section-4
//= type=test
//# Next, the client SHOULD modify the ordered list to interleave address
//# families.  Whichever address family is first in the list should be
//# followed by an address of the other address family; that is, if the
//# first address in the sorted list is IPv6, then the first IPv4 address
//# should be moved up in the list to be second in the list.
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

#[test]
fn interleave_treats_ipv4_mapped_ipv6_as_ipv4() {
    let v6_1: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
    let v6_2: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
    let mapped_1: SocketAddr = "[::ffff:192.0.2.1]:443".parse().unwrap();
    let mapped_2: SocketAddr = "[::ffff:192.0.2.2]:443".parse().unwrap();
    let v4_1: SocketAddr = "10.0.0.1:443".parse().unwrap();

    assert_eq!(
        interleave_addrs(&[v6_1, v6_2, mapped_1, mapped_2]),
        vec![v6_1, mapped_1, v6_2, mapped_2]
    );
    assert_eq!(
        interleave_addrs(&[mapped_1, v4_1, v6_1, v6_2]),
        vec![mapped_1, v6_1, v4_1, v6_2]
    );
}

//= references/rfc/rfc8305.txt#section-5
//= type=test
//# A simple implementation can have a fixed delay for how long to wait
//# before starting the next connection attempt.  This delay is referred
//# to as the "Connection Attempt Delay".  One recommended value for a
//# default delay is 250 milliseconds.
//= references/rfc/rfc8305.txt#section-5
//= type=test
//# The Connection Attempt
//# Delay SHOULD have an upper bound, referred to as the "Maximum
//# Connection Attempt Delay".  The current recommended value is 2
//# seconds.
//= references/rfc/rfc8305.txt#section-8
//= type=test
//#    o  First Address Family Count (Section 4): The number of addresses
//#       belonging to the first address family (such as IPv6) that should
//#       be attempted before attempting another address family.
//#       Recommended to be 1; 2 may be used to more aggressively favor a
//#       particular address family.
//= references/rfc/rfc8305.txt#section-8
//= type=test
//#    o  Connection Attempt Delay (Section 5): The time to wait between
//#       connection attempts in the absence of RTT data.  Recommended to be
//#       250 milliseconds.
//= references/rfc/rfc8305.txt#section-8
//= type=test
//#    o  Minimum Connection Attempt Delay (Section 5): The minimum time to
//#       wait between connection attempts.  Recommended to be 100
//#       milliseconds.  MUST NOT be less than 10 milliseconds.
//= references/rfc/rfc8305.txt#section-8
//= type=test
//#    o  Maximum Connection Attempt Delay (Section 5): The maximum time to
//#       wait between connection attempts.  Recommended to be 2 seconds.
#[test]
fn delay_constants_match_rfc8305_bounds() {
    assert_eq!(FIRST_ADDRESS_FAMILY_COUNT, 1);
    assert_eq!(HAPPY_EYEBALLS_DELAY, Duration::from_millis(250));
    assert_eq!(MIN_ATTEMPT_DELAY, Duration::from_millis(10));
    assert_eq!(MAX_ATTEMPT_DELAY, Duration::from_secs(2));
    assert!(HAPPY_EYEBALLS_DELAY >= MIN_ATTEMPT_DELAY);
    assert!(HAPPY_EYEBALLS_DELAY <= MAX_ATTEMPT_DELAY);
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn connect_empty_addrs_errors() {
    use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};
    let connector = TcpConnector;
    let result = connect_happy_eyeballs::<TokioRuntime, TcpConnector>(&connector, &[], None).await;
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

fn assert_claimed_sender_wins_before_repolling_older_dial<R: RuntimeCompletion>(
    rt: &crate::runtime::fake::FakeHandle,
) {
    let addrs = ["127.0.0.1:1", "127.0.0.1:2"].map(|s| s.parse::<SocketAddr>().unwrap());
    let first_ready = std::cell::Cell::new(false);
    let winner = rt
        .block_on(race_candidates::<R, _, _, _, _, _>(
            MonoClock::for_runtime::<R>(),
            &addrs,
            &mut None,
            ready(()),
            |addr| {
                // The first candidate becomes ready during the warm claim.
                first_ready.set(addr == addrs[1]);
                ready(Ok(Admission::Ready(())))
            },
            |(), addr, _, started| {
                if addr == addrs[1] {
                    return ControlFlow::Break(());
                }
                ControlFlow::Continue(started.observe(poll_fn(|_| {
                    if first_ready.get() {
                        Poll::Ready(Attempt::Connected(()))
                    } else {
                        Poll::Pending
                    }
                })))
            },
        ))
        .unwrap()
        .unwrap();
    assert_eq!(winner.1, addrs[1]);
}

#[test]
fn claimed_sender_wins_before_repolling_an_older_dial() {
    FakeRuntime::enter(assert_claimed_sender_wins_before_repolling_older_dial::<FakeRuntime>);
    FakeLocalRuntime::enter(
        assert_claimed_sender_wins_before_repolling_older_dial::<FakeLocalRuntime>,
    );
}

fn assert_ready_older_attempt_wins_before_reserving_next<R: RuntimeCompletion>(
    rt: &crate::runtime::fake::FakeHandle,
) {
    // Case 1: Attempt 1 fails after >= 10ms and dropping it makes Attempt 0 ready;
    // Attempt 0 must win without ever calling `reserve(addrs[2])`.
    let addrs =
        ["127.0.0.1:1", "127.0.0.1:2", "127.0.0.1:3"].map(|s| s.parse::<SocketAddr>().unwrap());
    let a0_ready = std::rc::Rc::new(std::cell::Cell::new(false));
    let reserved = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    struct ReleaseOnDrop(std::rc::Rc<std::cell::Cell<bool>>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }
    let a0_ready_dial = std::rc::Rc::clone(&a0_ready);
    let reserved_ref = std::rc::Rc::clone(&reserved);
    let winner = rt
        .block_on(race_candidates::<R, _, _, (), _, _>(
            MonoClock::for_runtime::<R>(),
            &addrs,
            &mut None,
            ready(()),
            move |addr| {
                reserved_ref.borrow_mut().push(addr);
                ready(Ok(Admission::Ready(())))
            },
            move |(), addr, _, started| {
                let a0_ready = std::rc::Rc::clone(&a0_ready_dial);
                if addr == addrs[0] {
                    ControlFlow::Continue(Box::pin(started.observe(poll_fn(move |_| {
                        if a0_ready.get() {
                            Poll::Ready(Attempt::Connected(()))
                        } else {
                            Poll::Pending
                        }
                    })))
                        as Pin<Box<dyn Future<Output = Attempt<()>>>>)
                } else if addr == addrs[1] {
                    ControlFlow::Continue(Box::pin(started.observe(async move {
                        let _guard = ReleaseOnDrop(a0_ready);
                        R::sleep(Duration::from_millis(20)).await;
                        Attempt::RetryableFailure(
                            io::Error::from(io::ErrorKind::ConnectionRefused).into(),
                        )
                    }))
                        as Pin<Box<dyn Future<Output = Attempt<()>>>>)
                } else {
                    panic!("candidate 2 must not be dialed when attempt 0 is already ready");
                }
            },
        ))
        .unwrap()
        .unwrap();
    assert_eq!(winner.1, addrs[0]);
    assert_eq!(*reserved.borrow(), [addrs[0], addrs[1]]);

    // Case 2: `reserve(addrs[1])` returns `SkipMember` while Attempt 0 becomes ready;
    // Attempt 0 must win without ever calling `reserve(addrs[2])`.
    let a0_ready = std::rc::Rc::new(std::cell::Cell::new(false));
    let reserved = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let a0_ready_reserve = std::rc::Rc::clone(&a0_ready);
    let a0_ready_dial = std::rc::Rc::clone(&a0_ready);
    let reserved_ref = std::rc::Rc::clone(&reserved);
    let winner = rt
        .block_on(race_candidates::<R, _, _, (), _, _>(
            MonoClock::for_runtime::<R>(),
            &addrs,
            &mut None,
            ready(()),
            move |addr| {
                reserved_ref.borrow_mut().push(addr);
                if addr == addrs[1] {
                    a0_ready_reserve.set(true);
                    ready(Ok(Admission::SkipMember))
                } else {
                    ready(Ok(Admission::Ready(())))
                }
            },
            move |(), addr, _, started| {
                let a0_ready = std::rc::Rc::clone(&a0_ready_dial);
                if addr == addrs[0] {
                    ControlFlow::Continue(started.observe(poll_fn(move |_| {
                        if a0_ready.get() {
                            Poll::Ready(Attempt::Connected(()))
                        } else {
                            Poll::Pending
                        }
                    })))
                } else {
                    panic!("candidate {addr} must not be dialed after SkipMember");
                }
            },
        ))
        .unwrap()
        .unwrap();
    assert_eq!(winner.1, addrs[0]);
    assert_eq!(*reserved.borrow(), [addrs[0], addrs[1]]);
}

#[test]
fn ready_older_attempt_wins_before_reserving_next_after_failure_or_skip() {
    FakeRuntime::enter(assert_ready_older_attempt_wins_before_reserving_next::<FakeRuntime>);
    FakeLocalRuntime::enter(
        assert_ready_older_attempt_wins_before_reserving_next::<FakeLocalRuntime>,
    );
}

fn assert_single_pass_polling<R: RuntimeCompletion>(rt: &crate::runtime::fake::FakeHandle) {
    let addrs = ["127.0.0.1:1", "127.0.0.1:2"].map(|s| s.parse::<SocketAddr>().unwrap());
    let polls = std::rc::Rc::new(std::cell::Cell::new(0usize));
    let polls_dial = std::rc::Rc::clone(&polls);
    let reserved_second = std::rc::Rc::new(std::cell::Cell::new(false));
    let reserved_second_fn = std::rc::Rc::clone(&reserved_second);
    let mut failure = Some(AioductError::from(io::Error::from(
        io::ErrorKind::ConnectionReset,
    )));
    {
        let mut race = pin!(race_candidates::<R, _, _, (), _, _>(
            MonoClock::for_runtime::<R>(),
            &addrs,
            &mut failure,
            ready(()),
            move |addr| {
                if addr == addrs[0] {
                    Box::pin(ready(Ok(Admission::Ready(()))))
                        as Pin<Box<dyn Future<Output = io::Result<Admission<()>>>>>
                } else {
                    let flag = std::rc::Rc::clone(&reserved_second_fn);
                    Box::pin(poll_fn(move |_| {
                        flag.set(true);
                        Poll::Pending
                    }))
                }
            },
            move |(), _addr, _, started| {
                let polls = std::rc::Rc::clone(&polls_dial);
                ControlFlow::Continue(started.observe(poll_fn(move |_| {
                    polls.set(polls.get() + 1);
                    Poll::Pending
                })))
            },
        ));

        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        // First outer poll starts attempt 0, receives start receipt, and arms 250ms timer;
        // attempt 0 must be polled exactly once and candidate 1 must not be reserved yet.
        assert!(race.as_mut().poll(&mut cx).is_pending());
        assert_eq!(polls.get(), 1);
        assert!(!reserved_second.get());

        // Advance to 250ms stagger -> delay fires, allow_parallel resolves, reserve(1)
        // starts and pends; attempt 0 must be polled exactly once during this outer poll.
        rt.advance(HAPPY_EYEBALLS_DELAY);
        assert!(race.as_mut().poll(&mut cx).is_pending());
        assert_eq!(polls.get(), 2);
        assert!(
            reserved_second.get(),
            "250ms stagger must actually materialize and poll reserve(addrs[1])"
        );
    }
    // Entry cleared any pre-existing failure even though the race was dropped mid-flight.
    assert!(failure.is_none());
}

#[test]
fn single_pass_polling_does_not_repoll_active_attempt_on_start_or_stagger() {
    FakeRuntime::enter(assert_single_pass_polling::<FakeRuntime>);
    FakeLocalRuntime::enter(assert_single_pass_polling::<FakeLocalRuntime>);
}

fn assert_single_or_empty_outcomes<R: RuntimeCompletion>(rt: &crate::runtime::fake::FakeHandle) {
    let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
    let stale = || {
        Some(AioductError::from(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "stale",
        )))
    };

    // Empty address list fails with AddrNotAvailable and clears stale failure.
    let mut failure = stale();
    let err = rt
        .block_on(race_candidates::<R, SocketAddr, (), (), _, _>(
            MonoClock::for_runtime::<R>(),
            &[],
            &mut failure,
            std::future::pending(),
            |_| ready(Ok(Admission::Ready(()))),
            |(), _, _, _| ControlFlow::<(), std::future::Ready<Attempt<()>>>::Break(()),
        ))
        .unwrap_err();
    assert!(matches!(err, AioductError::Io(e) if e.kind() == io::ErrorKind::AddrNotAvailable));
    assert!(failure.is_none());

    // Single candidate ControlFlow::Break immediate win.
    let mut failure = stale();
    let won = rt
        .block_on(race_candidates::<R, _, _, usize, _, _>(
            MonoClock::for_runtime::<R>(),
            &[addr],
            &mut failure,
            std::future::pending(),
            |_| ready(Ok(Admission::Ready(()))),
            |(), _, _, _| ControlFlow::<usize, std::future::Ready<Attempt<usize>>>::Break(7),
        ))
        .unwrap();
    assert_eq!(won, Some((7, addr, 0)));
    assert!(failure.is_none());

    // Single candidate Admission::SkipMember and Admission::Reroute -> Ok(None).
    for skip in [true, false] {
        let mut failure = stale();
        let outcome = rt
            .block_on(race_candidates::<
                R,
                _,
                (),
                (),
                _,
                std::future::Ready<Attempt<()>>,
            >(
                MonoClock::for_runtime::<R>(),
                &[addr],
                &mut failure,
                std::future::pending(),
                move |_| {
                    ready(Ok(if skip {
                        Admission::SkipMember
                    } else {
                        Admission::Reroute
                    }))
                },
                |(), _, _, _| panic!("dial must not be called when admission does not succeed"),
            ))
            .unwrap();
        assert_eq!(outcome, None);
        assert!(failure.is_none());
    }

    // Single candidate Admission failure -> Err(io_err) and failure cleared.
    let mut failure = stale();
    let err = rt
        .block_on(race_candidates::<
            R,
            _,
            (),
            (),
            _,
            std::future::Ready<Attempt<()>>,
        >(
            MonoClock::for_runtime::<R>(),
            &[addr],
            &mut failure,
            std::future::pending(),
            |_| ready(Err(io::Error::new(io::ErrorKind::WouldBlock, "no slot"))),
            |(), _, _, _| panic!("dial must not be called on admission error"),
        ))
        .unwrap_err();
    assert!(matches!(err, AioductError::Io(e) if e.kind() == io::ErrorKind::WouldBlock));
    assert!(failure.is_none());

    // Single candidate Attempt::Connected -> Ok(Some(...)), plus AttemptStart observation hooks.
    let clock = MonoClock::for_runtime::<R>();
    let mut failure = stale();
    let pending_tcp = std::rc::Rc::new(std::cell::RefCell::new(None::<PendingTcp>));
    let fallback_rx =
        std::rc::Rc::new(std::cell::RefCell::new(None::<oneshot::Receiver<MonoTime>>));
    let pending_tcp_dial = std::rc::Rc::clone(&pending_tcp);
    let fallback_rx_dial = std::rc::Rc::clone(&fallback_rx);
    let won = rt
        .block_on(race_candidates::<R, _, _, usize, _, _>(
            clock,
            &[addr],
            &mut failure,
            std::future::pending(),
            |_| ready(Ok(Admission::Ready(()))),
            move |(), _, _, mut started| {
                *pending_tcp_dial.borrow_mut() = started.track_tcp();
                *fallback_rx_dial.borrow_mut() = started.fallback_clock();
                ControlFlow::Continue(started.observe(async {
                    R::sleep(Duration::from_millis(5)).await;
                    Attempt::Connected(9)
                }))
            },
        ))
        .unwrap();
    assert_eq!(won, Some((9, addr, 0)));
    assert!(failure.is_none());
    let observed_start = fallback_rx
        .borrow_mut()
        .as_mut()
        .unwrap()
        .try_recv()
        .unwrap()
        .expect("single-candidate AttemptStart must record fallback clock");
    let tcp = pending_tcp.borrow();
    let tcp = tcp.as_ref().unwrap();
    assert!(tcp.pending_at(observed_start));
    assert!(!tcp.pending_at(clock.now()));

    // Single candidate Attempt::SkipMember and Attempt::Reroute -> Ok(None).
    for skip in [true, false] {
        let mut failure = stale();
        let outcome = rt
            .block_on(race_candidates::<R, _, _, (), _, _>(
                MonoClock::for_runtime::<R>(),
                &[addr],
                &mut failure,
                std::future::pending(),
                |_| ready(Ok(Admission::Ready(()))),
                move |(), _, _, _| {
                    ControlFlow::Continue(ready(if skip {
                        Attempt::SkipMember
                    } else {
                        Attempt::Reroute
                    }))
                },
            ))
            .unwrap();
        assert_eq!(outcome, None);
        assert!(failure.is_none());
    }

    // Single candidate Attempt::RetryableFailure -> Err(err) directly, failure == None.
    let retry_err = AioductError::from(io::Error::new(
        io::ErrorKind::ConnectionRefused,
        "single retryable",
    ));
    let mut failure = stale();
    let err = rt
        .block_on(race_candidates::<R, _, _, (), _, _>(
            MonoClock::for_runtime::<R>(),
            &[addr],
            &mut failure,
            std::future::pending(),
            |_| ready(Ok(Admission::Ready(()))),
            |(), _, _, _| {
                ControlFlow::Continue(ready(Attempt::RetryableFailure(retry_err.clone())))
            },
        ))
        .unwrap_err();
    assert_eq!(err, retry_err);
    assert!(failure.is_none());

    // Single candidate Attempt::Fatal -> Err(err) directly, failure == None.
    let fatal_err = AioductError::from(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "single fatal",
    ));
    let mut failure = stale();
    let err = rt
        .block_on(race_candidates::<R, _, _, (), _, _>(
            MonoClock::for_runtime::<R>(),
            &[addr],
            &mut failure,
            std::future::pending(),
            |_| ready(Ok(Admission::Ready(()))),
            |(), _, _, _| ControlFlow::Continue(ready(Attempt::Fatal(fatal_err.clone()))),
        ))
        .unwrap_err();
    assert_eq!(err, fatal_err);
    assert!(failure.is_none());
}

#[test]
fn race_single_or_empty_covers_all_admission_and_attempt_outcomes() {
    FakeRuntime::enter(assert_single_or_empty_outcomes::<FakeRuntime>);
    FakeLocalRuntime::enter(assert_single_or_empty_outcomes::<FakeLocalRuntime>);
}

fn assert_lazy_allow_parallel_gating<R: RuntimeCompletion>(rt: &crate::runtime::fake::FakeHandle) {
    let addrs = ["127.0.0.1:1", "127.0.0.1:2"].map(|s| s.parse::<SocketAddr>().unwrap());

    // Case 1: allow_parallel is not polled before 250ms, blocks candidate 1
    // while pending, and admits candidate 1 immediately once signaled.
    let gate_polls = std::rc::Rc::new(std::cell::Cell::new(0usize));
    let gate_polls_fut = std::rc::Rc::clone(&gate_polls);
    let (gate_tx, mut gate_rx) = oneshot::channel::<()>();
    let reserved = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let reserved_ref = std::rc::Rc::clone(&reserved);
    let mut failure = None;
    {
        let mut race = pin!(race_candidates::<R, _, _, (), _, _>(
            MonoClock::for_runtime::<R>(),
            &addrs,
            &mut failure,
            poll_fn(move |cx| {
                gate_polls_fut.set(gate_polls_fut.get() + 1);
                Pin::new(&mut gate_rx).poll(cx).map(|_| ())
            }),
            move |addr| {
                reserved_ref.borrow_mut().push(addr);
                ready(Ok(Admission::Ready(())))
            },
            move |(), addr, _, started| {
                if addr == addrs[0] {
                    ControlFlow::Continue(Box::pin(
                        started.observe(std::future::pending::<Attempt<()>>()),
                    )
                        as Pin<Box<dyn Future<Output = Attempt<()>>>>)
                } else {
                    ControlFlow::Continue(Box::pin(started.observe(ready(Attempt::Connected(()))))
                        as Pin<Box<dyn Future<Output = Attempt<()>>>>)
                }
            },
        ));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(race.as_mut().poll(&mut cx).is_pending());
        assert_eq!(
            gate_polls.get(),
            0,
            "allow_parallel must stay lazy before 250ms"
        );
        assert_eq!(*reserved.borrow(), [addrs[0]]);

        rt.advance(HAPPY_EYEBALLS_DELAY - Duration::from_millis(1));
        assert!(race.as_mut().poll(&mut cx).is_pending());
        assert_eq!(gate_polls.get(), 0);

        rt.advance(Duration::from_millis(1));
        assert!(race.as_mut().poll(&mut cx).is_pending());
        assert_eq!(gate_polls.get(), 1, "allow_parallel polled once at 250ms");
        assert_eq!(
            *reserved.borrow(),
            [addrs[0]],
            "candidate 1 blocked by gate"
        );

        gate_tx.send(()).unwrap();
        let Poll::Ready(Ok(Some(((), winner, idx)))) = race.as_mut().poll(&mut cx) else {
            panic!("candidate 1 should win once allow_parallel resolves");
        };
        assert_eq!((winner, idx), (addrs[1], 1));
        assert_eq!(*reserved.borrow(), [addrs[0], addrs[1]]);
    }
    assert!(failure.is_none());

    // Case 2: once candidate 0 finishes with RetryableFailure, candidate 1
    // bypasses a never-resolving allow_parallel after MIN_ATTEMPT_DELAY.
    let gate_polls = std::rc::Rc::new(std::cell::Cell::new(0usize));
    let gate_polls_fut = std::rc::Rc::clone(&gate_polls);
    let err0 = AioductError::from(io::Error::new(
        io::ErrorKind::ConnectionRefused,
        "c0 refused",
    ));
    let err0_dial = err0.clone();
    let mut failure = None;
    let winner = rt
        .block_on(race_candidates::<R, _, _, (), _, _>(
            MonoClock::for_runtime::<R>(),
            &addrs,
            &mut failure,
            poll_fn(move |_| {
                gate_polls_fut.set(gate_polls_fut.get() + 1);
                Poll::Pending
            }),
            |_| ready(Ok(Admission::Ready(()))),
            move |(), addr, _, started| {
                let err0 = err0_dial.clone();
                if addr == addrs[0] {
                    ControlFlow::Continue(Box::pin(started.observe(async move {
                        R::sleep(Duration::from_millis(20)).await;
                        Attempt::RetryableFailure(err0)
                    }))
                        as Pin<Box<dyn Future<Output = Attempt<()>>>>)
                } else {
                    ControlFlow::Continue(Box::pin(started.observe(ready(Attempt::Connected(()))))
                        as Pin<Box<dyn Future<Output = Attempt<()>>>>)
                }
            },
        ))
        .unwrap();
    assert_eq!(winner, Some(((), addrs[1], 1)));
    assert_eq!(
        gate_polls.get(),
        0,
        "allow_parallel must not be polled once c0 ends"
    );
    assert_eq!(failure, Some(err0));
}

#[test]
fn multi_race_lazy_allow_parallel_gating_and_bypass_after_first_finishes() {
    FakeRuntime::enter(assert_lazy_allow_parallel_gating::<FakeRuntime>);
    FakeLocalRuntime::enter(assert_lazy_allow_parallel_gating::<FakeLocalRuntime>);
}

fn assert_terminal_aborts_and_cancellation_preserve_failure<R: RuntimeCompletion>(
    rt: &crate::runtime::fake::FakeHandle,
) {
    let addrs =
        ["127.0.0.1:1", "127.0.0.1:2", "127.0.0.1:3"].map(|s| s.parse::<SocketAddr>().unwrap());
    let err0 = AioductError::from(io::Error::new(
        io::ErrorKind::ConnectionRefused,
        "c0 retryable",
    ));

    struct DropFlag(std::rc::Rc<std::cell::Cell<bool>>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }

    // Case 1: Mid-flight drop after c0 RetryableFailure while c1 is pending
    // preserves `err0` in `*failure` and drops c1 cleanly.
    let c1_dropped = std::rc::Rc::new(std::cell::Cell::new(false));
    let c1_dropped_dial = std::rc::Rc::clone(&c1_dropped);
    let err0_dial = err0.clone();
    let mut failure = Some(AioductError::from(io::Error::from(
        io::ErrorKind::ConnectionReset,
    )));
    {
        let mut race = pin!(race_candidates::<R, _, _, (), _, _>(
            MonoClock::for_runtime::<R>(),
            &addrs[..2],
            &mut failure,
            ready(()),
            |_| ready(Ok(Admission::Ready(()))),
            move |(), addr, _, started| {
                let err0 = err0_dial.clone();
                let c1_dropped = std::rc::Rc::clone(&c1_dropped_dial);
                if addr == addrs[0] {
                    ControlFlow::Continue(Box::pin(started.observe(async move {
                        R::sleep(Duration::from_millis(15)).await;
                        Attempt::RetryableFailure(err0)
                    }))
                        as Pin<Box<dyn Future<Output = Attempt<()>>>>)
                } else {
                    ControlFlow::Continue(Box::pin(started.observe(async move {
                        let _guard = DropFlag(c1_dropped);
                        std::future::pending::<Attempt<()>>().await
                    }))
                        as Pin<Box<dyn Future<Output = Attempt<()>>>>)
                }
            },
        ));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(race.as_mut().poll(&mut cx).is_pending());
        rt.advance(Duration::from_millis(15));
        assert!(race.as_mut().poll(&mut cx).is_pending());
        assert!(!c1_dropped.get());
    }
    assert!(c1_dropped.get());
    assert_eq!(failure, Some(err0.clone()));

    // Case 2: Attempt::Fatal cancels active peer and preserves prior RetryableFailure.
    let c1_dropped = std::rc::Rc::new(std::cell::Cell::new(false));
    let c1_dropped_dial = std::rc::Rc::clone(&c1_dropped);
    let fatal_err = AioductError::from(io::Error::new(io::ErrorKind::PermissionDenied, "c2 fatal"));
    let err0_dial = err0.clone();
    let fatal_dial = fatal_err.clone();
    let mut failure = None;
    let err = rt
        .block_on(race_candidates::<R, _, _, (), _, _>(
            MonoClock::for_runtime::<R>(),
            &addrs,
            &mut failure,
            ready(()),
            |_| ready(Ok(Admission::Ready(()))),
            move |(), addr, _, started| {
                let err0 = err0_dial.clone();
                let fatal_err = fatal_dial.clone();
                let c1_dropped = std::rc::Rc::clone(&c1_dropped_dial);
                if addr == addrs[0] {
                    ControlFlow::Continue(Box::pin(started.observe(async move {
                        R::sleep(Duration::from_millis(15)).await;
                        Attempt::RetryableFailure(err0)
                    }))
                        as Pin<Box<dyn Future<Output = Attempt<()>>>>)
                } else if addr == addrs[1] {
                    ControlFlow::Continue(Box::pin(started.observe(async move {
                        let _guard = DropFlag(c1_dropped);
                        std::future::pending::<Attempt<()>>().await
                    }))
                        as Pin<Box<dyn Future<Output = Attempt<()>>>>)
                } else {
                    ControlFlow::Continue(Box::pin(
                        started.observe(ready(Attempt::Fatal(fatal_err))),
                    )
                        as Pin<Box<dyn Future<Output = Attempt<()>>>>)
                }
            },
        ))
        .unwrap_err();
    assert_eq!(err, fatal_err);
    assert!(c1_dropped.get());
    assert_eq!(failure, Some(err0.clone()));

    // Case 3: Attempt::Reroute cancels active peer and preserves prior RetryableFailure.
    let c1_dropped = std::rc::Rc::new(std::cell::Cell::new(false));
    let c1_dropped_dial = std::rc::Rc::clone(&c1_dropped);
    let err0_dial = err0.clone();
    let mut failure = None;
    let outcome = rt
        .block_on(race_candidates::<R, _, _, (), _, _>(
            MonoClock::for_runtime::<R>(),
            &addrs,
            &mut failure,
            ready(()),
            |_| ready(Ok(Admission::Ready(()))),
            move |(), addr, _, started| {
                let err0 = err0_dial.clone();
                let c1_dropped = std::rc::Rc::clone(&c1_dropped_dial);
                if addr == addrs[0] {
                    ControlFlow::Continue(Box::pin(started.observe(async move {
                        R::sleep(Duration::from_millis(15)).await;
                        Attempt::RetryableFailure(err0)
                    }))
                        as Pin<Box<dyn Future<Output = Attempt<()>>>>)
                } else if addr == addrs[1] {
                    ControlFlow::Continue(Box::pin(started.observe(async move {
                        let _guard = DropFlag(c1_dropped);
                        std::future::pending::<Attempt<()>>().await
                    }))
                        as Pin<Box<dyn Future<Output = Attempt<()>>>>)
                } else {
                    ControlFlow::Continue(Box::pin(started.observe(ready(Attempt::Reroute)))
                        as Pin<Box<dyn Future<Output = Attempt<()>>>>)
                }
            },
        ))
        .unwrap();
    assert_eq!(outcome, None);
    assert!(c1_dropped.get());
    assert_eq!(failure, Some(err0.clone()));

    // Case 4: Admission::Reroute and reserve Err cancel active peer and preserve prior RetryableFailure.
    for reroute in [true, false] {
        let c1_dropped = std::rc::Rc::new(std::cell::Cell::new(false));
        let c1_dropped_dial = std::rc::Rc::clone(&c1_dropped);
        let err0_dial = err0.clone();
        let mut failure = None;
        let result = rt.block_on(race_candidates::<R, _, _, (), _, _>(
            MonoClock::for_runtime::<R>(),
            &addrs,
            &mut failure,
            ready(()),
            move |addr| {
                if addr == addrs[2] {
                    if reroute {
                        ready(Ok(Admission::Reroute))
                    } else {
                        ready(Err(io::Error::new(io::ErrorKind::WouldBlock, "admit err")))
                    }
                } else {
                    ready(Ok(Admission::Ready(())))
                }
            },
            move |(), addr, _, started| {
                let err0 = err0_dial.clone();
                let c1_dropped = std::rc::Rc::clone(&c1_dropped_dial);
                if addr == addrs[0] {
                    ControlFlow::Continue(Box::pin(started.observe(async move {
                        R::sleep(Duration::from_millis(15)).await;
                        Attempt::RetryableFailure(err0)
                    }))
                        as Pin<Box<dyn Future<Output = Attempt<()>>>>)
                } else {
                    ControlFlow::Continue(Box::pin(started.observe(async move {
                        let _guard = DropFlag(c1_dropped);
                        std::future::pending::<Attempt<()>>().await
                    }))
                        as Pin<Box<dyn Future<Output = Attempt<()>>>>)
                }
            },
        ));
        if reroute {
            assert_eq!(result.unwrap(), None);
        } else {
            assert!(matches!(
                result.unwrap_err(),
                AioductError::Io(e) if e.kind() == io::ErrorKind::WouldBlock
            ));
        }
        assert!(c1_dropped.get());
        assert_eq!(failure, Some(err0.clone()));
    }
}

#[test]
fn multi_race_terminal_aborts_and_mid_flight_cancellation_preserve_retryable_failure() {
    FakeRuntime::enter(assert_terminal_aborts_and_cancellation_preserve_failure::<FakeRuntime>);
    FakeLocalRuntime::enter(
        assert_terminal_aborts_and_cancellation_preserve_failure::<FakeLocalRuntime>,
    );
}

fn assert_middleware_failure_cannot_overtake_first_poll_receipt<R: RuntimeCompletion>(
    rt: &crate::runtime::fake::FakeHandle,
) {
    let addrs = ["127.0.0.1:1", "127.0.0.1:2"].map(|s| s.parse::<SocketAddr>().unwrap());
    let held = Mutex::new(None);
    let clock = MonoClock::for_runtime::<R>();
    let start = clock.now();
    let winner = rt.block_on(async {
        let race = race::<R, _, _, _, _>(
            &addrs,
            TransportKind::Tcp,
            None,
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
        started.observe(std::future::ready(())).await;
        race.await.unwrap().1
    });
    assert_eq!(winner, addrs[1]);
    assert!(clock.now().saturating_duration_since(start) >= MIN_ATTEMPT_DELAY);
}

#[test]
fn middleware_failure_cannot_overtake_the_first_poll_receipt() {
    FakeRuntime::enter(assert_middleware_failure_cannot_overtake_first_poll_receipt::<FakeRuntime>);
    FakeLocalRuntime::enter(
        assert_middleware_failure_cannot_overtake_first_poll_receipt::<FakeLocalRuntime>,
    );
}

fn assert_skipped_candidates_behavior<R: RuntimeCompletion>(rt: &crate::runtime::fake::FakeHandle) {
    let addrs = ["127.0.0.1:1", "127.0.0.1:2", "[::1]:3"].map(|s| s.parse::<SocketAddr>().unwrap());
    let held = Mutex::new(None);
    let order = Mutex::new(Vec::new());
    let mut last_error = None;
    let error = rt.block_on(async {
        let result = race_candidates::<R, _, _, (), _, _>(
            MonoClock::for_runtime::<R>(),
            &addrs,
            &mut last_error,
            ready(()),
            |addr| {
                order.lock().unwrap().push(addr);
                ready(Ok(if addr == addrs[1] {
                    Admission::SkipMember
                } else {
                    Admission::Ready(())
                }))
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
        race_deadline(result, R::sleep(Duration::from_secs(1)))
            .await
            .expect("skipped candidate race should not stall on revoked ticket")
            .unwrap_err()
    });
    assert!(matches!(error, AioductError::Io(err) if err.kind() == io::ErrorKind::ConnectionReset));
    assert!(last_error.is_none());
    assert_eq!(*order.lock().unwrap(), [addrs[0], addrs[2], addrs[1]]);
}

//= references/rfc/rfc8305.txt#section-6
//= type=test
//# If the removed address had not yet
//# had a connection attempt started, it SHOULD be removed from the list
//# of addresses to try.
#[test]
fn skipped_candidates_neither_wait_for_revoked_tickets_nor_hide_the_last_failure() {
    FakeRuntime::enter(assert_skipped_candidates_behavior::<FakeRuntime>);
    FakeLocalRuntime::enter(assert_skipped_candidates_behavior::<FakeLocalRuntime>);
}

fn assert_withdrawn_candidate_returns_without_dialing<R: RuntimeCompletion>(
    rt: &crate::runtime::fake::FakeHandle,
) {
    let records = CandidateRecords::default();
    let admitted = std::cell::Cell::new(false);
    let result = rt
        .block_on(race_while::<R, _, (), _, _>(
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
        ))
        .unwrap();
    assert!(result.is_none());
    assert!(records.0.lock().unwrap().is_empty());
}

#[test]
fn withdrawn_candidate_returns_without_dialing_or_reporting_an_attempt() {
    FakeRuntime::enter(assert_withdrawn_candidate_returns_without_dialing::<FakeRuntime>);
    FakeLocalRuntime::enter(assert_withdrawn_candidate_returns_without_dialing::<FakeLocalRuntime>);
}

//= references/rfc/rfc8305.txt#section-5
//= type=test
//# The Connection Attempt Delay MUST have a lower bound, especially if
//# it is computed using historical data.  More specifically, a
//# subsequent connection MUST NOT be started within 10 milliseconds of
//# the previous attempt.
#[test]
fn immediate_failures_preserve_minimum_spacing_between_each_dial() {
    FakeRuntime::enter(|rt| check_minimum_spacing::<FakeRuntime>(|fut| rt.block_on(fut)));
    FakeLocalRuntime::enter(|rt| {
        check_minimum_spacing::<FakeLocalRuntime>(|fut| rt.block_on(fut));
    });
}

fn check_minimum_spacing<R: RuntimeCompletion>(
    drive: impl FnOnce(
        Pin<&mut dyn Future<Output = Result<((), SocketAddr), AioductError>>>,
    ) -> Result<((), SocketAddr), AioductError>,
) {
    let addrs = ["127.0.0.1:1", "[::1]:2", "127.0.0.1:3"].map(|s| s.parse().unwrap());
    let clock = MonoClock::for_runtime::<R>();
    let starts = Mutex::new(Vec::new());
    let result = {
        let mut fut = pin!(race::<R, _, (), _, _>(
            &addrs,
            TransportKind::Tcp,
            None,
            || std::future::ready(Ok(())),
            |(), _, started| {
                started.observe(async {
                    starts.lock().unwrap().push(clock.now());
                    Err(io::Error::from(io::ErrorKind::ConnectionRefused).into())
                })
            },
        ));
        drive(fut.as_mut())
    };
    assert!(result.is_err());
    let starts = starts.into_inner().unwrap();
    assert_eq!(starts.len(), addrs.len());
    assert!(
        starts
            .windows(2)
            .all(|pair| pair[1].saturating_duration_since(pair[0]) >= MIN_ATTEMPT_DELAY)
    );
}

#[cfg(any(feature = "tokio", feature = "compio"))]
#[derive(Clone)]
struct RecordDials<C> {
    inner: C,
    clock: MonoClock,
    starts: std::sync::Arc<Mutex<Vec<MonoTime>>>,
}

#[cfg(any(feature = "tokio", feature = "compio"))]
impl<C: Default> RecordDials<C> {
    fn new<R: RuntimeCompletion>() -> Self {
        Self {
            inner: C::default(),
            clock: MonoClock::for_runtime::<R>(),
            starts: std::sync::Arc::new(Mutex::new(Vec::new())),
        }
    }
}

#[cfg(feature = "tokio")]
impl<C: ConnectorSend> ConnectorSend for RecordDials<C> {
    type Stream = C::Stream;
    async fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        self.starts.lock().unwrap().push(self.clock.now());
        self.inner.connect(addr, lifetime).await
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
        self.starts.lock().unwrap().push(self.clock.now());
        self.inner.connect(addr, lifetime).await
    }
}

#[cfg(any(feature = "tokio", feature = "compio"))]
async fn stalled_dial_spacing<C, F: Future<Output = io::Result<(S, SocketAddr)>>, S>(
    connector: &RecordDials<C>,
    dial: F,
) {
    let mut dial = pin!(dial);
    assert!(futures_util::poll!(&mut dial).is_pending());
    assert!(connector.starts.lock().unwrap().is_empty());
    // The race has queued the native task on this single-thread executor.
    std::thread::sleep(Duration::from_millis(25));
    assert!(dial.await.is_err());
    let starts = connector.starts.lock().unwrap();
    assert_eq!(starts.len(), 2);
    assert!(
        starts[1].saturating_duration_since(starts[0]) >= MIN_ATTEMPT_DELAY,
        "{starts:?}"
    );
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
    let connector = RecordDials::<TcpConnector>::new::<TokioRuntime>();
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
        let connector = RecordDials::<TcpConnector>::new::<CompioRuntime>();
        let addrs = refused_loopback_addrs();
        stalled_dial_spacing(
            &connector,
            connect_happy_eyeballs_local::<CompioRuntime, _>(&connector, &addrs, None),
        )
        .await;
    })
    .unwrap();
}

#[test]
fn observed_connect_reports_each_candidate() {
    let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let good_addr: SocketAddr = "127.0.0.1:2".parse().unwrap();

    FakeRuntime::enter(|rt| {
        let connector = ErrorThenSuccessConnector;
        let records = CandidateRecords::default();
        let (_, connected_addr) = rt
            .block_on(race::<FakeRuntime, _, _, _, _>(
                &[bad_addr, good_addr],
                TransportKind::Tcp,
                Some(&records),
                test_ticket,
                |ticket, addr, started| async move {
                    let ticket = ticket.with_start(started);
                    crate::runtime::transport::connect_send::<FakeRuntime, ErrorThenSuccessConnector>(
                        &connector, addr, None, ticket,
                    )
                    .await
                    .map_err(AioductError::from)
                },
            ))
            .unwrap();
        assert_eq!(connected_addr, good_addr);
        assert_eq!(
            *records.0.lock().unwrap(),
            [
                (0, "started"),
                (0, "failed"),
                (1, "started"),
                (1, "succeeded"),
                (1, "selected"),
            ]
        );
    });

    FakeLocalRuntime::enter(|rt| {
        let connector = ErrorThenSuccessConnector;
        let records = CandidateRecords::default();
        let (_, connected_addr) = rt
            .block_on(race::<FakeLocalRuntime, _, _, _, _>(
                &[bad_addr, good_addr],
                TransportKind::Tcp,
                Some(&records),
                test_ticket,
                |ticket, addr, started| async move {
                    let ticket = ticket.with_start(started);
                    crate::runtime::transport::connect_local::<
                        FakeLocalRuntime,
                        ErrorThenSuccessConnector,
                    >(&connector, addr, None, ticket)
                    .await
                    .map_err(AioductError::from)
                },
            ))
            .unwrap();
        assert_eq!(connected_addr, good_addr);
        assert_eq!(
            *records.0.lock().unwrap(),
            [
                (0, "started"),
                (0, "failed"),
                (1, "started"),
                (1, "succeeded"),
                (1, "selected"),
            ]
        );
    });
}

#[test]
fn observed_candidate_failure_keeps_the_original_error_source() {
    let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let good_addr: SocketAddr = "127.0.0.1:2".parse().unwrap();

    FakeRuntime::enter(|rt| {
        let connector = ErrorThenSuccessConnector;
        let records = ErrorSourceRecords(AtomicBool::new(false));
        let (_, connected_addr) = rt
            .block_on(race::<FakeRuntime, _, _, _, _>(
                &[bad_addr, good_addr],
                TransportKind::Tcp,
                Some(&records),
                test_ticket,
                |ticket, addr, started| async move {
                    let ticket = ticket.with_start(started);
                    crate::runtime::transport::connect_send::<FakeRuntime, ErrorThenSuccessConnector>(
                        &connector, addr, None, ticket,
                    )
                    .await
                    .map_err(AioductError::from)
                },
            ))
            .unwrap();
        assert_eq!(connected_addr, good_addr);
        assert!(records.0.load(Ordering::SeqCst));
    });

    FakeLocalRuntime::enter(|rt| {
        let connector = ErrorThenSuccessConnector;
        let records = ErrorSourceRecords(AtomicBool::new(false));
        let (_, connected_addr) = rt
            .block_on(race::<FakeLocalRuntime, _, _, _, _>(
                &[bad_addr, good_addr],
                TransportKind::Tcp,
                Some(&records),
                test_ticket,
                |ticket, addr, started| async move {
                    let ticket = ticket.with_start(started);
                    crate::runtime::transport::connect_local::<
                        FakeLocalRuntime,
                        ErrorThenSuccessConnector,
                    >(&connector, addr, None, ticket)
                    .await
                    .map_err(AioductError::from)
                },
            ))
            .unwrap();
        assert_eq!(connected_addr, good_addr);
        assert!(records.0.load(Ordering::SeqCst));
    });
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
                .map_err(AioductError::from)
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
        connect_happy_eyeballs::<TokioRuntime, TcpConnector>(&connector, &[bad1, bad2], None).await;
    assert!(result.is_err());
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn parent_cancellation_signals_tokio_attempts() {
    use crate::runtime::tokio_rt::TokioRuntime;

    let addrs = pending_addrs();
    assert_parent_cancellation_addrs::<TokioRuntime>(
        &addrs,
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
        let (_stream, connected_addr) =
            connect_happy_eyeballs_local::<CompioRuntime, TcpConnector>(&connector, &[addr], None)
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
        let (_stream, connected_addr) =
            connect_happy_eyeballs_local::<CompioRuntime, TcpConnector>(
                &connector,
                &[good_addr, bad_addr],
                None,
            )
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
        let (_stream, connected_addr) =
            connect_happy_eyeballs_local::<CompioRuntime, TcpConnector>(
                &connector,
                &[bad_addr, good_addr],
                None,
            )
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

    let single = [pending_addrs()[0]];
    compio_runtime::Runtime::new()
        .unwrap()
        .block_on(assert_parent_cancellation_addrs::<CompioRuntime>(
            &single,
            connect_happy_eyeballs_local::<CompioRuntime, PendingConnector>,
        ));
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn connect_single_addr_with_local_address() {
    use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};
    let connector = TcpConnector;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let local_ip: IpAddr = "127.0.0.1".parse().unwrap();
    let result =
        connect_happy_eyeballs::<TokioRuntime, TcpConnector>(&connector, &[addr], Some(local_ip))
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
        let result =
            connect_happy_eyeballs::<SmolRuntime, TcpConnector>(&connector, &[bad1, bad2], None)
                .await;
        assert!(result.is_err());
    });
}

#[cfg(feature = "smol")]
#[test]
fn parent_cancellation_signals_smol_attempts() {
    use crate::runtime::smol_rt::SmolRuntime;

    let single = [pending_addrs()[0]];
    smol::block_on(assert_parent_cancellation_addrs::<SmolRuntime>(
        &single,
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

#[test]
fn waiting_for_capacity_keeps_polling_the_viable_first_dial() {
    use std::cell::Cell;

    FakeRuntime::enter(|rt| {
        rt.block_on(async {
            let addrs = pending_addrs();
            let (ready, signal) = futures_channel::oneshot::channel();
            let wake_first = Cell::new(Some(ready));
            let first_dial = Cell::new(Some(signal));
            let reservations = Cell::new(0);
            let records = CandidateRecords::default();

            let race = race::<FakeRuntime, _, _, _, _>(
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
            let ((), winner) = race_deadline(race, FakeRuntime::sleep(Duration::from_secs(3)))
                .await
                .expect("waiting for capacity timed out")
                .unwrap();
            assert_eq!(winner, addrs[0]);
            assert_eq!(reservations.get(), 2);
            assert_eq!(
                *records.0.lock().unwrap(),
                [(0, "started"), (0, "succeeded"), (0, "selected")]
            );
        });
    });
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

#[derive(Clone)]
struct ScriptedConnector {
    clock: MonoClock,
    started: mpsc::UnboundedSender<ScriptedAttempt>,
}

impl ScriptedConnector {
    fn new<R: RuntimeCompletion>(started: mpsc::UnboundedSender<ScriptedAttempt>) -> Self {
        Self {
            clock: MonoClock::for_runtime::<R>(),
            started,
        }
    }
}

struct ScriptedAttempt {
    addr: SocketAddr,
    started_at: MonoTime,
    outcome: oneshot::Sender<io::Result<()>>,
    cancelled: oneshot::Receiver<()>,
    finished: oneshot::Receiver<()>,
}

async fn scripted_attempt(
    connector: ScriptedConnector,
    addr: SocketAddr,
    mut lifetime: TransportLifetime,
) -> io::Result<DummyStream> {
    let started_at = connector.clock.now();
    let (outcome_tx, outcome_rx) = oneshot::channel();
    let (cancel_tx, cancel_rx) = oneshot::channel();
    let (finish_tx, finish_rx) = oneshot::channel();
    connector
        .started
        .unbounded_send(ScriptedAttempt {
            addr,
            started_at,
            outcome: outcome_tx,
            cancelled: cancel_rx,
            finished: finish_rx,
        })
        .unwrap();
    let result = match race_deadline(outcome_rx, lifetime.close_requested()).await {
        Some(Ok(Ok(()))) => {
            lifetime.finish(Ok(()));
            Ok(DummyStream)
        }
        Some(Ok(Err(error))) => {
            lifetime.finish(Ok(()));
            Err(error)
        }
        Some(Err(_)) | None => {
            let _ = cancel_tx.send(());
            lifetime.finish(Ok(()));
            Err(io::ErrorKind::Interrupted.into())
        }
    };
    let _ = finish_tx.send(());
    result
}

impl ConnectorSend for ScriptedConnector {
    type Stream = DummyStream;

    fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        scripted_attempt(self.clone(), addr, lifetime)
    }
}

impl ConnectorLocal for ScriptedConnector {
    type Stream = DummyStream;

    async fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        scripted_attempt(self.clone(), addr, lifetime).await
    }
}

async fn race_scripted_send<R: crate::runtime::RuntimePoll>(
    connector: &ScriptedConnector,
    addrs: &[SocketAddr],
    records: Option<&CandidateRecords>,
) -> Result<(DummyStream, SocketAddr), AioductError> {
    race_send::<R, _, _, _, _>(
        addrs,
        TransportKind::Tcp,
        records.map(|r| r as &dyn ConnectAttemptObserver),
        test_ticket,
        |ticket, addr, started| async move {
            let ticket = ticket.with_start(started);
            crate::runtime::transport::connect_send::<R, ScriptedConnector>(
                connector, addr, None, ticket,
            )
            .await
            .map_err(AioductError::from)
        },
    )
    .await
}

async fn race_scripted_local<R: crate::runtime::RuntimeLocal>(
    connector: &ScriptedConnector,
    addrs: &[SocketAddr],
    records: Option<&CandidateRecords>,
) -> Result<(DummyStream, SocketAddr), AioductError> {
    race::<R, _, _, _, _>(
        addrs,
        TransportKind::Tcp,
        records.map(|r| r as &dyn ConnectAttemptObserver),
        test_ticket,
        |ticket, addr, started| async move {
            let ticket = ticket.with_start(started);
            crate::runtime::transport::connect_local::<R, ScriptedConnector>(
                connector, addr, None, ticket,
            )
            .await
            .map_err(AioductError::from)
        },
    )
    .await
}

fn dual_stack_three_addrs() -> [SocketAddr; 3] {
    [
        "[2001:db8::1]:443".parse().unwrap(),
        "192.0.2.1:443".parse().unwrap(),
        "[2001:db8::2]:443".parse().unwrap(),
    ]
}

//= references/rfc/rfc8305.txt#section-5
//= type=test
//# In order
//# to avoid unreasonable network load, connection attempts SHOULD NOT be
//# made simultaneously.  Instead, one connection attempt to a single
//# address is started first, followed by the others in the list, one at
//# a time.  Starting a new connection attempt does not affect previous
//# attempts, as multiple connection attempts may occur in parallel.
//= references/rfc/rfc8305.txt#section-5
//= type=test
//# Once one of the connection attempts succeeds (generally when the TCP
//# handshake completes), all other connections attempts that have not
//# yet succeeded SHOULD be canceled.
//= references/rfc/rfc8305.txt#section-5
//= type=test
//# Any address that was not yet
//# attempted as a connection SHOULD be ignored.
async fn assert_staggered_race_and_loser_cancellation<R: RuntimeCompletion>(
    run_race: impl AsyncFn(
        &ScriptedConnector,
        &[SocketAddr],
        Option<&CandidateRecords>,
    ) -> Result<(DummyStream, SocketAddr), AioductError>,
) {
    let addrs = dual_stack_three_addrs();

    // Case 1: second attempt wins after Connection Attempt Delay; first stays alive
    // in parallel until second succeeds, then is cancelled; third is never attempted.
    {
        let (started_tx, mut attempts) = mpsc::unbounded();
        let connector = ScriptedConnector::new::<R>(started_tx);
        let records = CandidateRecords::default();
        let mut race_fut = pin!(run_race(&connector, &addrs, Some(&records)));

        let check = async {
            let mut first = None::<ScriptedAttempt>;
            let mut second_finished = None::<oneshot::Receiver<()>>;
            let handle =
                |attempt: ScriptedAttempt,
                 first: &mut Option<ScriptedAttempt>,
                 second_finished: &mut Option<oneshot::Receiver<()>>| {
                    if first.is_none() {
                        *first = Some(attempt);
                    } else if second_finished.is_none() {
                        let first_ref = first.as_mut().unwrap();
                        assert_eq!(first_ref.addr, addrs[0]);
                        assert_eq!(attempt.addr, addrs[1]);
                        assert!(
                            attempt
                                .started_at
                                .saturating_duration_since(first_ref.started_at)
                                >= HAPPY_EYEBALLS_DELAY,
                            "second attempt started too early"
                        );
                        assert_eq!(
                            first_ref.cancelled.try_recv(),
                            Ok(None),
                            "starting second attempt must keep first attempt alive"
                        );
                        attempt.outcome.send(Ok(())).unwrap();
                        *second_finished = Some(attempt.finished);
                    } else {
                        panic!(
                            "unattempted third address {} should be ignored",
                            attempt.addr
                        );
                    }
                };
            let winner = poll_fn(|cx| {
                while let Ok(attempt) = attempts.try_recv() {
                    handle(attempt, &mut first, &mut second_finished);
                }
                if let Poll::Ready(result) = race_fut.as_mut().poll(cx) {
                    return Poll::Ready(result.unwrap().1);
                }
                if let Poll::Ready(Some(attempt)) = Pin::new(&mut attempts).poll_next(cx) {
                    handle(attempt, &mut first, &mut second_finished);
                    cx.waker().wake_by_ref();
                }
                Poll::Pending
            })
            .await;

            assert_eq!(winner, addrs[1]);
            let first = first.expect("first attempt should have started");
            assert!(
                second_finished
                    .expect("second attempt should have started")
                    .await
                    .is_ok()
            );
            assert!(
                first.cancelled.await.is_ok(),
                "losing first attempt must be cancelled on second success"
            );
            assert!(
                first.finished.await.is_ok(),
                "losing first attempt must finish disposal"
            );
            assert!(
                attempts.try_recv().is_err(),
                "third address must remain unattempted"
            );
            let recorded = records.0.lock().unwrap().clone();
            assert!(recorded.contains(&(0, "started")));
            assert!(recorded.contains(&(1, "started")));
            assert!(recorded.contains(&(1, "succeeded")));
            assert!(recorded.contains(&(0, "cancelled")));
            assert_eq!(recorded.last(), Some(&(1, "selected")));
            assert!(!recorded.iter().any(|&(seq, _)| seq == 2));
        };
        race_deadline(check, R::sleep(Duration::from_secs(5)))
            .await
            .expect("staggered race case 1 timed out");
    }

    // Case 2: first attempt wins AFTER second attempt has already started;
    // second attempt is cancelled and third is never attempted.
    {
        let (started_tx, mut attempts) = mpsc::unbounded();
        let connector = ScriptedConnector::new::<R>(started_tx);
        let mut race_fut = pin!(run_race(&connector, &addrs, None));

        let check = async {
            let mut first = None::<ScriptedAttempt>;
            let mut second = None::<ScriptedAttempt>;
            let winner = poll_fn(|cx| {
                let handle = |attempt: ScriptedAttempt,
                              first: &mut Option<ScriptedAttempt>,
                              second: &mut Option<ScriptedAttempt>| {
                    if first.is_none() {
                        *first = Some(attempt);
                    } else if second.is_none() {
                        let first_ref = first.as_mut().unwrap();
                        assert_eq!(
                            first_ref.cancelled.try_recv(),
                            Ok(None),
                            "first attempt must remain alive while second starts"
                        );
                        let first_owned = first.take().unwrap();
                        first_owned.outcome.send(Ok(())).unwrap();
                        *second = Some(attempt);
                    } else {
                        panic!(
                            "unattempted third address {} should be ignored",
                            attempt.addr
                        );
                    }
                };
                while let Ok(attempt) = attempts.try_recv() {
                    handle(attempt, &mut first, &mut second);
                }
                if let Poll::Ready(result) = race_fut.as_mut().poll(cx) {
                    return Poll::Ready(result.unwrap().1);
                }
                if let Poll::Ready(Some(attempt)) = Pin::new(&mut attempts).poll_next(cx) {
                    handle(attempt, &mut first, &mut second);
                    cx.waker().wake_by_ref();
                }
                Poll::Pending
            })
            .await;

            assert_eq!(winner, addrs[0]);
            let second = second.expect("second attempt should have started");
            assert!(
                second.cancelled.await.is_ok(),
                "losing second attempt must be cancelled when first wins"
            );
            assert!(
                second.finished.await.is_ok(),
                "losing second attempt must finish disposal"
            );
            assert!(
                attempts.try_recv().is_err(),
                "third address must remain unattempted"
            );
        };
        race_deadline(check, R::sleep(Duration::from_secs(5)))
            .await
            .expect("staggered race case 2 timed out");
    }
}

async fn assert_latest_failure_advances_while_older_stays_pending<R: RuntimeCompletion>(
    run_race: impl AsyncFn(
        &ScriptedConnector,
        &[SocketAddr],
        Option<&CandidateRecords>,
    ) -> Result<(DummyStream, SocketAddr), AioductError>,
) {
    let addrs = dual_stack_three_addrs();
    let (started_tx, mut attempts) = mpsc::unbounded();
    let connector = ScriptedConnector::new::<R>(started_tx);
    let mut race_fut = pin!(run_race(&connector, &addrs, None));

    let check = async {
        let mut first = None::<ScriptedAttempt>;
        let mut second_started_at = None::<MonoTime>;
        let mut third_started_at = None::<MonoTime>;

        let winner = poll_fn(|cx| {
            let handle = |attempt: ScriptedAttempt,
                          first: &mut Option<ScriptedAttempt>,
                          second_started_at: &mut Option<MonoTime>,
                          third_started_at: &mut Option<MonoTime>| {
                if first.is_none() {
                    assert_eq!(attempt.addr, addrs[0]);
                    *first = Some(attempt);
                } else if second_started_at.is_none() {
                    assert_eq!(attempt.addr, addrs[1]);
                    *second_started_at = Some(attempt.started_at);
                    // Fail the latest attempt immediately while the older attempt stays pending.
                    attempt
                        .outcome
                        .send(Err(io::Error::from(io::ErrorKind::ConnectionRefused)))
                        .unwrap();
                } else if third_started_at.is_none() {
                    assert_eq!(attempt.addr, addrs[2]);
                    *third_started_at = Some(attempt.started_at);
                    assert_eq!(
                        first.as_mut().unwrap().cancelled.try_recv(),
                        Ok(None),
                        "older attempt must remain alive while third starts"
                    );
                    attempt.outcome.send(Ok(())).unwrap();
                } else {
                    panic!("unexpected extra attempt for {}", attempt.addr);
                }
            };
            while let Ok(attempt) = attempts.try_recv() {
                handle(
                    attempt,
                    &mut first,
                    &mut second_started_at,
                    &mut third_started_at,
                );
            }
            if let Poll::Ready(result) = race_fut.as_mut().poll(cx) {
                return Poll::Ready(result.unwrap().1);
            }
            if let Poll::Ready(Some(attempt)) = Pin::new(&mut attempts).poll_next(cx) {
                handle(
                    attempt,
                    &mut first,
                    &mut second_started_at,
                    &mut third_started_at,
                );
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        })
        .await;

        assert_eq!(winner, addrs[2]);
        let spacing = third_started_at
            .unwrap()
            .saturating_duration_since(second_started_at.unwrap());
        assert!(
            spacing >= MIN_ATTEMPT_DELAY,
            "third attempt violated RFC 8305 minimum 10ms spacing: {spacing:?}"
        );
        assert!(
            spacing < Duration::from_millis(150),
            "third attempt waited out Connection Attempt Delay after second failed: {spacing:?}"
        );
        let first = first.unwrap();
        assert!(
            first.cancelled.await.is_ok(),
            "older pending attempt must be cancelled once third wins"
        );
        assert!(first.finished.await.is_ok());
    };
    race_deadline(check, R::sleep(Duration::from_secs(5)))
        .await
        .expect("latest failure advance test timed out");
}

async fn assert_older_failure_does_not_shorten_latest_delay<R: RuntimeCompletion>(
    run_race: impl AsyncFn(
        &ScriptedConnector,
        &[SocketAddr],
        Option<&CandidateRecords>,
    ) -> Result<(DummyStream, SocketAddr), AioductError>,
) {
    let addrs = dual_stack_three_addrs();
    let (started_tx, mut attempts) = mpsc::unbounded();
    let connector = ScriptedConnector::new::<R>(started_tx);
    let mut race_fut = pin!(run_race(&connector, &addrs, None));

    let check = async {
        let mut first = None::<ScriptedAttempt>;
        let mut second = None::<ScriptedAttempt>;
        let mut wait_after_first_fail = pin!(None::<R::Sleep>);

        let winner = poll_fn(|cx| {
            let handle =
                |attempt: ScriptedAttempt,
                 first: &mut Option<ScriptedAttempt>,
                 second: &mut Option<ScriptedAttempt>,
                 wait: &mut std::pin::Pin<&mut Option<R::Sleep>>| {
                    if first.is_none() {
                        assert_eq!(attempt.addr, addrs[0]);
                        *first = Some(attempt);
                    } else if second.is_none() {
                        assert_eq!(attempt.addr, addrs[1]);
                        // Fail the OLDER attempt immediately after the second starts.
                        let first_owned = first.take().unwrap();
                        first_owned
                            .outcome
                            .send(Err(io::Error::from(io::ErrorKind::ConnectionRefused)))
                            .unwrap();
                        *second = Some(attempt);
                        wait.set(Some(R::sleep(Duration::from_millis(80))));
                    } else {
                        panic!(
                            "third attempt {} started early after older attempt failed",
                            attempt.addr
                        );
                    }
                };
            while let Ok(attempt) = attempts.try_recv() {
                handle(attempt, &mut first, &mut second, &mut wait_after_first_fail);
            }
            if let Some(timer) = wait_after_first_fail.as_mut().as_pin_mut()
                && timer.poll(cx).is_ready()
            {
                wait_after_first_fail.set(None);
                // 80 ms after the older attempt failed (> 10 ms min spacing,
                // < 250 ms Connection Attempt Delay): third must NOT have
                // started, and second can now win cleanly.
                second.take().unwrap().outcome.send(Ok(())).unwrap();
            }
            if let Poll::Ready(result) = race_fut.as_mut().poll(cx) {
                return Poll::Ready(result.unwrap().1);
            }
            if let Poll::Ready(Some(attempt)) = Pin::new(&mut attempts).poll_next(cx) {
                handle(attempt, &mut first, &mut second, &mut wait_after_first_fail);
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        })
        .await;

        assert_eq!(winner, addrs[1]);
        assert!(
            attempts.try_recv().is_err(),
            "third address must never have been attempted"
        );
    };
    race_deadline(check, R::sleep(Duration::from_secs(5)))
        .await
        .expect("older failure preserves latest delay test timed out");
}

#[test]
fn staggered_race_cancels_losers_and_ignores_unattempted_across_runtimes() {
    FakeRuntime::enter(|rt| {
        rt.block_on(assert_staggered_race_and_loser_cancellation::<FakeRuntime>(
            race_scripted_send::<FakeRuntime>,
        ));
    });
    FakeLocalRuntime::enter(|rt| {
        rt.block_on(assert_staggered_race_and_loser_cancellation::<
            FakeLocalRuntime,
        >(race_scripted_local::<FakeLocalRuntime>));
    });
}

#[test]
fn latest_failure_advances_next_attempt_while_older_stays_pending_across_runtimes() {
    FakeRuntime::enter(|rt| {
        rt.block_on(assert_latest_failure_advances_while_older_stays_pending::<
            FakeRuntime,
        >(race_scripted_send::<FakeRuntime>));
    });
    FakeLocalRuntime::enter(|rt| {
        rt.block_on(assert_latest_failure_advances_while_older_stays_pending::<
            FakeLocalRuntime,
        >(race_scripted_local::<FakeLocalRuntime>));
    });
}

#[test]
fn older_attempt_failure_does_not_shorten_latest_delay_across_runtimes() {
    FakeRuntime::enter(|rt| {
        rt.block_on(assert_older_failure_does_not_shorten_latest_delay::<
            FakeRuntime,
        >(race_scripted_send::<FakeRuntime>));
    });
    FakeLocalRuntime::enter(|rt| {
        rt.block_on(assert_older_failure_does_not_shorten_latest_delay::<
            FakeLocalRuntime,
        >(race_scripted_local::<FakeLocalRuntime>));
    });
}

#[test]
fn simultaneous_readiness_returns_winner_and_drops_loser() {
    FakeRuntime::enter(|rt| {
        rt.block_on(check_simultaneous_readiness::<FakeRuntime>());
    });
    FakeLocalRuntime::enter(|rt| {
        rt.block_on(check_simultaneous_readiness::<FakeLocalRuntime>());
    });
}

async fn check_simultaneous_readiness<R: RuntimeCompletion>() {
    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let addrs = dual_stack_three_addrs();

    // Both in-flight attempts ready on the same poll -> first wins, second dropped, third never reserved.
    let both_ready = Arc::new(AtomicBool::new(false));
    let loser_dropped = Arc::new(AtomicBool::new(false));
    let reserved = Arc::new(Mutex::new(Vec::new()));
    let winner = race_candidates::<R, _, _, (), _, _>(
        MonoClock::for_runtime::<R>(),
        &addrs,
        &mut None,
        ready(()),
        |addr| {
            reserved.lock().unwrap().push(addr);
            ready(Ok(Admission::Ready(())))
        },
        |(), addr, _, started| {
            let both_ready = Arc::clone(&both_ready);
            let loser_dropped = Arc::clone(&loser_dropped);
            ControlFlow::Continue(started.observe(async move {
                let _guard = (addr == addrs[1]).then(|| DropFlag(loser_dropped));
                let mut armed = false;
                poll_fn(|cx| {
                    if addr == addrs[1] && !armed {
                        armed = true;
                        both_ready.store(true, Ordering::SeqCst);
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    if both_ready.load(Ordering::SeqCst) {
                        Poll::Ready(Attempt::Connected(()))
                    } else {
                        Poll::Pending
                    }
                })
                .await
            }))
        },
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(winner.1, addrs[0]);
    assert!(loser_dropped.load(Ordering::SeqCst));
    assert_eq!(*reserved.lock().unwrap(), vec![addrs[0], addrs[1]]);

    // First fails and second succeeds on the same poll -> second wins, third never reserved.
    let trigger = Arc::new(AtomicBool::new(false));
    let reserved = Arc::new(Mutex::new(Vec::new()));
    let winner = race_candidates::<R, _, _, (), _, _>(
        MonoClock::for_runtime::<R>(),
        &addrs,
        &mut None,
        ready(()),
        |addr| {
            reserved.lock().unwrap().push(addr);
            ready(Ok(Admission::Ready(())))
        },
        |(), addr, _, started| {
            let trigger = Arc::clone(&trigger);
            ControlFlow::Continue(started.observe(async move {
                let mut armed = false;
                poll_fn(|cx| {
                    if addr == addrs[1] && !armed {
                        armed = true;
                        trigger.store(true, Ordering::SeqCst);
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    if trigger.load(Ordering::SeqCst) {
                        if addr == addrs[0] {
                            Poll::Ready(Attempt::RetryableFailure(
                                io::Error::from(io::ErrorKind::ConnectionRefused).into(),
                            ))
                        } else {
                            Poll::Ready(Attempt::Connected(()))
                        }
                    } else {
                        Poll::Pending
                    }
                })
                .await
            }))
        },
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(winner.1, addrs[1]);
    assert_eq!(*reserved.lock().unwrap(), vec![addrs[0], addrs[1]]);
}
