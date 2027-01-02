use std::future::{poll_fn, ready};
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll};

use tokio::sync::{Notify, mpsc};
use tokio::task::yield_now;
use tokio::time::advance;

use super::*;
use crate::client::ConnectionDeadline;
use crate::happy_eyeballs::HAPPY_EYEBALLS_DELAY;
use crate::pool::scheduler::{DialObservation, DialOutcome, TriedMembers};
use crate::pool::{ActiveReservation, BalancedDial, DialCandidates, TcpFailover};
use crate::runtime::transport::connect_send;
use crate::runtime::{ConnectorSend, SocketConfig};

fn deadline(pool: &Pool) -> ConnectionDeadline {
    AttemptTimeouts::with_clock(pool.clock(), Some(Duration::from_secs(5)), None).start_connection()
}

fn observe(observation: DialObservation<Connection>) {
    tokio::spawn(observation.run());
}

async fn cold(
    pool: &Pool,
    key: &PoolKey,
) -> (
    DialCandidates<Connection>,
    Box<ActiveReservation<BoxBodySend>>,
) {
    let TcpAdmission::Dial(dials, active) =
        balanced::<DevPollRuntime, _>(pool, key, AddressFamily::Any, true)
            .await
            .unwrap()
    else {
        panic!("expected a cold member")
    };
    (dials, active)
}

#[test]
fn tokio_balanced_dial_future_is_send() {
    fn assert_send(_: impl Send) {}

    let client =
        crate::HttpEngine::<DevPollRuntime, crate::runtime::test_runtime::DevTcpConnector>::new();
    let (mut dials, mut active) = client.inner.core.pool.reserve_tcp(&key()).unwrap();
    let uri = "https://service.test/".parse().unwrap();
    assert_send(client.inner.dial_balanced(
        &mut dials,
        &mut active,
        deadline(&client.inner.core.pool),
        &uri,
        None,
    ));
}

/// In-memory stream holding `TransportLifetime` until dropped so `Controlled`
/// exercises the real transport supervisor without OS loopback sockets.
struct DummyStream(Option<TransportLifetime>);

impl Drop for DummyStream {
    fn drop(&mut self) {
        if let Some(lifetime) = self.0.take() {
            lifetime.finish(Ok(()));
        }
    }
}

impl crate::io::PollRead for DummyStream {
    fn poll_read(
        &mut self,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<crate::io::ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(crate::io::empty_read_buf_error()));
        }
        Poll::Ready(Ok(crate::io::ReadStatus::Eof))
    }
}

impl crate::io::PollWrite for DummyStream {
    fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl SocketConfig for DummyStream {
    fn set_keepalive(
        &self,
        _time: Duration,
        _interval: Option<Duration>,
        _retries: Option<u32>,
    ) -> io::Result<()> {
        Ok(())
    }
}

/// Drive the real transport supervisor. A blocked operation deliberately
/// holds its receipt after cancellation until the test permits disposal.
#[derive(Clone)]
struct Controlled {
    started: mpsc::UnboundedSender<SocketAddr>,
    proceed: Arc<Notify>,
    winner: SocketAddr,
    cancelled: Arc<Notify>,
    dispose: Arc<Notify>,
}

impl Controlled {
    fn new(winner: SocketAddr) -> (Self, mpsc::UnboundedReceiver<SocketAddr>) {
        let (started, rx) = mpsc::unbounded_channel();
        (
            Self {
                started,
                proceed: Arc::default(),
                winner,
                cancelled: Arc::default(),
                dispose: Arc::default(),
            },
            rx,
        )
    }
}

impl ConnectorSend for Controlled {
    type Stream = DummyStream;

    async fn connect(
        &self,
        addr: SocketAddr,
        mut lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        self.started.send(addr).unwrap();
        if addr == self.winner {
            let result =
                crate::timeout::race_deadline(self.proceed.notified(), lifetime.close_requested())
                    .await;
            if result.is_some() {
                Ok(DummyStream(Some(lifetime)))
            } else {
                self.cancelled.notify_one();
                self.dispose.notified().await;
                lifetime.finish(Ok(()));
                Err(io::ErrorKind::Interrupted.into())
            }
        } else {
            lifetime.close_requested().await;
            self.cancelled.notify_one();
            self.dispose.notified().await;
            lifetime.finish(Ok(()));
            Err(io::ErrorKind::Interrupted.into())
        }
    }
}

#[tokio::test(start_paused = true)]
async fn tokio_withdrawal_or_a_tcp_winner_releases_only_the_losing_negotiation() {
    for withdraw in [true, false] {
        let pool = pool(2, 1, 2);
        let key = key();
        let (a, b) = (member(1, 1), member(2, 2));
        pool.publish_members(&key.origin, &[a]);
        let (mut dials, mut active) = cold(&pool, &key).await;
        pool.publish_members(&key.origin, &[a, b]);
        let winner = if withdraw { a } else { b };
        let (connector, mut rx) = Controlled::new(winner.address);
        let failures = Mutex::new(Vec::new());
        let physical = pool.inner.lock().unwrap().physical.clone();
        let race = dials.race_send::<DevPollRuntime, _, _>(
            &mut active,
            deadline(&pool),
            None,
            observe,
            |addr, ticket| connect_send::<DevPollRuntime, _>(&connector, addr, None, ticket),
            |addr, generation, kind| failures.lock().unwrap().push((addr, generation, kind)),
        );
        let control = async {
            assert_eq!(rx.recv().await, Some(a.address));
            assert_eq!(rx.recv().await, Some(b.address));
            assert_eq!(pool.snapshot().connections, 2);
            assert_eq!(physical.lock().negotiating.len(), 2);
            if withdraw {
                pool.publish_members(&key.origin, &[a, member(2, 3)]);
                connector.cancelled.notified().await;
            }
            connector.proceed.notify_one();
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(race, control)
        })
        .await
        .unwrap();
        let BalancedDial::Connected(_stream, _candidate, addr) = result.unwrap() else {
            panic!("a viable candidate was cancelled")
        };
        assert_eq!(addr, winner.address);
        assert_eq!(dials.member_address(), Some(addr));
        assert_eq!(
            active.negotiation.as_ref().unwrap().2,
            Some((&winner).into())
        );
        assert_eq!(physical.lock().negotiating.len(), 1);
        assert_eq!(pool.snapshot().connections, 2, "waiting for disposal");
        assert!(rx.try_recv().is_err());
        let expected = if withdraw {
            vec![]
        } else {
            vec![(a.address, a.generation, io::ErrorKind::TimedOut)]
        };
        assert_eq!(*failures.lock().unwrap(), expected);
        connector.dispose.notify_one();
        tokio::time::timeout(Duration::from_secs(2), async {
            while pool.snapshot().connections != 1 {
                yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}

async fn warm_fallback(
    pool: &Pool,
    dials: &mut DialCandidates<Connection>,
    active: &mut ActiveReservation<BoxBodySend>,
    a: Member,
    c: Member,
    fail: bool,
) -> Box<Connection> {
    assert_eq!(dials.member_address(), Some(c.address));
    let (connector, mut rx) = Controlled::new(a.address);
    let failures = Mutex::new(Vec::new());
    let start = DevPollRuntime::now();
    let result = dials
        .race_send::<DevPollRuntime, _, _>(
            active,
            deadline(pool),
            None,
            observe,
            |addr, ticket| {
                let connector = &connector;
                async move {
                    assert_eq!(addr, c.address);
                    if fail {
                        return Err(io::ErrorKind::ConnectionRefused.into());
                    }
                    connect_send::<DevPollRuntime, _>(connector, addr, None, ticket).await
                }
            },
            |addr, generation, kind| failures.lock().unwrap().push((addr, generation, kind)),
        )
        .await
        .unwrap();
    let BalancedDial::Reuse(sender) = result else {
        panic!("expected warm fallback")
    };
    assert!(active.negotiation.is_none());
    let kind = if fail {
        io::ErrorKind::ConnectionRefused
    } else {
        assert!(DevPollRuntime::now().saturating_duration_since(start) >= HAPPY_EYEBALLS_DELAY);
        assert_eq!(rx.try_recv().unwrap(), c.address);
        connector.dispose.notify_one();
        io::ErrorKind::TimedOut
    };
    assert!(rx.try_recv().is_err());
    assert_eq!(*failures.lock().unwrap(), [(c.address, c.generation, kind)]);
    sender
}

#[tokio::test(start_paused = true)]
async fn tokio_warm_fallback_claims_a_sender_only_on_fast_failure_or_stalled_tcp() {
    for fail in [true, false] {
        let pool = pool(2, 1, 2);
        let key = key();
        let (a, c) = (member(1, 1), member(3, 3));
        pool.publish_members(&key.origin, &[a, c]);
        let warm = establish(&pool, &key, a, make_h2_conn().await).await;
        let (mut dials, mut active) = cold(&pool, &key).await;
        let sender = warm_fallback(&pool, &mut dials, &mut active, a, c, fail).await;
        assert_eq!(sender.physical_id, warm.physical_id);
        assert_eq!(pool.snapshot().in_flight_requests, 2);
        drop(sender);
        assert_eq!(pool.snapshot().in_flight_requests, 1);
    }
}

#[tokio::test(start_paused = true)]
async fn tokio_version_fallback_recovers_the_same_auto_h1_after_a_cold_failure_or_stall() {
    for fail in [true, false] {
        let pool = pool(2, 1, 2);
        let auto = key();
        let mut h1 = auto.clone();
        h1.protocol = ProtocolHint::Http1;
        let a = member(1, 1);
        let c = Member {
            address: "[::1]:443".parse().unwrap(),
            ..member(3, 3)
        };
        pool.publish_members(&auto.origin, &[a, c]);
        let warm = establish(&pool, &auto, a, make_h1_conn().await).await;
        let id = warm.physical_id;
        yield_now().await;
        pool.checkin(auto.clone(), warm);
        let lookup = TcpReuse::Balanced {
            recovery_peers: Default::default(),
            failover: None,
            family: AddressFamily::PreferIpv6,
            reuse: true,
            auto_h1: Some(&auto),
        };
        let TcpAdmission::Dial(mut dials, mut active) = pool
            .acquire_tcp::<DevPollRuntime>(&h1, lookup, &mut deadline(&pool), None)
            .await
            .unwrap()
        else {
            panic!("expected preferred cold member");
        };
        let sender = warm_fallback(&pool, &mut dials, &mut active, a, c, fail).await;
        assert_eq!(sender.physical_id, id);
        assert_eq!(sender.key.as_ref(), Some(&auto));
        assert_eq!(sender.member, Some((&a).into()));
    }
}

#[tokio::test(start_paused = true)]
async fn tokio_middleware_before_and_after_tcp_cannot_consume_the_syn_interval() {
    let pool = pool(2, 1, 2);
    let key = key();
    let (a, c) = (member(1, 1), member(3, 3));
    pool.publish_members(&key.origin, &[a, c]);
    let _warm = establish(&pool, &key, a, make_h2_conn().await).await;
    let (mut dials, mut active) = cold(&pool, &key).await;
    let (connector, mut rx) = Controlled::new(c.address);
    connector.proceed.notify_one();
    let result = dials
        .race_send::<DevPollRuntime, _, _>(
            &mut active,
            deadline(&pool),
            None,
            observe,
            |addr, ticket| {
                let connector = &connector;
                async move {
                    tokio::time::sleep(HAPPY_EYEBALLS_DELAY).await;
                    let tcp =
                        connect_send::<DevPollRuntime, _>(connector, addr, None, ticket).await?;
                    tokio::time::sleep(HAPPY_EYEBALLS_DELAY).await;
                    Ok(tcp)
                }
            },
            |_, _, _| panic!("only a pending TCP socket can stall"),
        )
        .await
        .unwrap();
    assert!(matches!(result,BalancedDial::Connected(_,_,addr) if addr == c.address));
    assert_eq!(rx.try_recv().unwrap(), c.address);
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn tokio_withdrawal_at_supervisor_start_releases_capacity_before_rerouting() {
    let pool = pool(1, 1, 1);
    let key = key();
    pool.publish_members(&key.origin, &[member(1, 1)]);
    let (mut dials, mut active) = cold(&pool, &key).await;
    let result = dials
        .race_send::<DevPollRuntime, (), _>(
            &mut active,
            deadline(&pool),
            None,
            |observation| {
                observe(observation);
                pool.publish_members(&key.origin, &[]);
            },
            |_, _| async { panic!("withdrawn candidate reached the connector") },
            |_, _, _| panic!("withdrawal is not a dial failure"),
        )
        .await
        .unwrap();
    assert!(matches!(result, BalancedDial::Reroute));
    assert_eq!(pool.snapshot().connections, 0);
    let replacement = member(1, 2);
    pool.publish_members(&key.origin, &[replacement]);
    let (next, _) = cold(&pool, &key).await;
    assert_eq!(next.member_generation(), Some(replacement.generation));
}

#[tokio::test(start_paused = true)]
async fn tokio_stale_pre_invocation_ticket_skips_to_the_next_generation_safe_candidate() {
    let pool = pool(2, 1, 2);
    let key = key();
    let (a, b, c) = (member(1, 1), member(2, 2), member(3, 3));
    pool.publish_members(&key.origin, &[a]);
    let (mut dials, mut active) = cold(&pool, &key).await;
    pool.publish_members(&key.origin, &[a, b, c]);
    let retained = Mutex::new(None);
    let (connector, mut rx) = Controlled::new(c.address);
    connector.proceed.notify_one();
    let mut race = Box::pin(dials.race_send::<DevPollRuntime, _, _>(
        &mut active,
        deadline(&pool),
        None,
        observe,
        |addr, ticket| {
            let (retained, connector) = (&retained, &connector);
            async move {
                if addr == a.address {
                    *retained.lock().unwrap() = Some(ticket);
                    return std::future::pending().await;
                }
                assert_eq!(addr, c.address, "B was replaced before it got a slot");
                connect_send::<DevPollRuntime, _>(connector, addr, None, ticket).await
            }
        },
        |_, _, _| panic!("revocation is not a failure"),
    ));
    assert!(poll(&mut race).is_pending());
    let replacement = member(2, 4);
    let until = pool.now().plus(Duration::from_millis(30));
    pool.member_publisher(&key.origin)
        .publish([(&a, Some(until)), (&replacement, None), (&c, None)].into_iter())
        .run();
    assert!(matches!(race.await.unwrap(),BalancedDial::Connected(_,_,addr) if addr == c.address));
    assert!(pool.now() >= until);
    assert!(retained.lock().unwrap().take().unwrap().start().is_err());
    assert_eq!(rx.try_recv().unwrap(), c.address);
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn tokio_full_or_negotiating_members_cannot_be_dialed_as_alternates() {
    let pool = pool(4, 1, 1);
    let key = key();
    let (a, b, c) = (member(1, 1), member(2, 2), member(3, 3));
    pool.publish_members(&key.origin, &[a, b, c]);
    let _full = establish(&pool, &key, b, make_h2_conn().await).await;
    let _negotiating = acquire::<DevPollRuntime, _>(&pool, &key, c).await.unwrap();
    let (mut dials, mut active) = cold(&pool, &key).await;
    let result = dials
        .race_send::<DevPollRuntime, (), _>(
            &mut active,
            deadline(&pool),
            None,
            observe,
            |addr, _| {
                assert_eq!(addr, a.address);
                ready(Err(io::ErrorKind::ConnectionRefused.into()))
            },
            |addr, _, kind| {
                assert_eq!(addr, a.address);
                assert_eq!(kind, io::ErrorKind::ConnectionRefused);
            },
        )
        .await;
    assert!(matches!(result, Err(error) if error.remote_addr() == Some(a.address)));
}

#[tokio::test]
async fn tokio_only_transport_failures_can_switch_addresses() {
    let pool = pool(2, 1, 1);
    let key = key();
    let (a, b) = (member(1, 1), member(2, 2));
    pool.publish_members(&key.origin, &[a, b]);
    for error in [
        io::Error::from(io::ErrorKind::PermissionDenied),
        io::Error::from(io::ErrorKind::InvalidData),
        #[cfg(feature = "rustls")]
        io::Error::new(
            io::ErrorKind::ConnectionReset,
            io::Error::other(rustls::Error::NoApplicationProtocol),
        ),
        #[cfg(feature = "rustls")]
        io::Error::new(
            io::ErrorKind::ConnectionReset,
            Box::new(rustls::Error::NoApplicationProtocol),
        ),
        #[cfg(feature = "rustls")]
        io::Error::new(
            io::ErrorKind::ConnectionReset,
            Arc::new(rustls::Error::NoApplicationProtocol),
        ),
        #[cfg(feature = "rustls")]
        io::Error::new(
            io::ErrorKind::ConnectionReset,
            Box::new(io::Error::other(rustls::Error::NoApplicationProtocol)),
        ),
    ] {
        let (mut dials, mut active) = cold(&pool, &key).await;
        let first = dials.member_address();
        let error = Mutex::new(Some(error));
        let result = dials
            .race_send::<DevPollRuntime, (), _>(
                &mut active,
                deadline(&pool),
                None,
                observe,
                |addr, _| {
                    assert_eq!(Some(addr), first);
                    ready(Err(error.lock().unwrap().take().unwrap()))
                },
                |_, _, _| panic!("fatal errors must not count as endpoint failures"),
            )
            .await;
        assert!(matches!(result, Err(error) if error.remote_addr() == first));
        assert!(active.negotiation.is_none());
        yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn tokio_only_a_connect_timeout_charges_a_pending_syn_before_warm_fallback() {
    for request_first in [true, false] {
        let pool = pool(2, 1, 2);
        let key = key();
        let (a, c) = (member(1, 1), member(3, 3));
        pool.publish_members(&key.origin, &[a, c]);
        let _warm = establish(&pool, &key, a, make_h2_conn().await).await;
        let (mut dials, mut active) = cold(&pool, &key).await;
        let short = Duration::from_millis(50);
        let budget = if request_first {
            AttemptTimeouts::with_clock(pool.clock(), Some(Duration::from_secs(2)), Some(short))
        } else {
            AttemptTimeouts::with_clock(pool.clock(), Some(short), None)
        }
        .start_connection();
        let failures = Mutex::new(Vec::new());
        let (connector, _rx) = Controlled::new(a.address);
        let result = dials
            .race_send::<DevPollRuntime, _, _>(
                &mut active,
                budget,
                None,
                observe,
                |addr, ticket| connect_send::<DevPollRuntime, _>(&connector, addr, None, ticket),
                |addr, generation, kind| failures.lock().unwrap().push((addr, generation, kind)),
            )
            .await;
        if request_first {
            assert!(matches!(result, Err(AioductError::Timeout)));
            assert!(failures.lock().unwrap().is_empty());
        } else {
            assert!(matches!(result, Err(AioductError::ConnectTimeout)));
            assert_eq!(
                *failures.lock().unwrap(),
                [(c.address, c.generation, io::ErrorKind::TimedOut)]
            );
        }
        assert_eq!(pool.snapshot().in_flight_requests, 1);
        assert!(
            pool.inner
                .lock()
                .unwrap()
                .physical
                .lock()
                .negotiating
                .is_empty()
        );
        connector.dispose.notify_one();
    }
}

#[tokio::test]
async fn tokio_a_fast_failure_waits_for_disposal_before_reusing_the_only_physical_slot() {
    let pool = pool(1, 1, 1);
    let key = key();
    let (a, b) = (member(1, 1), member(2, 2));
    pool.publish_members(&key.origin, &[a]);
    let (mut dials, mut active) = cold(&pool, &key).await;
    pool.publish_members(&key.origin, &[a, b]);
    let (connector, mut rx) = Controlled::new(b.address);
    connector.proceed.notify_one();
    let retained = Mutex::new(None);
    let mut race = Box::pin(dials.race_send::<DevPollRuntime, _, _>(
        &mut active,
        deadline(&pool),
        None,
        observe,
        |addr, ticket| {
            let (retained, connector) = (&retained, &connector);
            async move {
                if addr == a.address {
                    *retained.lock().unwrap() = Some(ticket.start().unwrap());
                    return Err(io::ErrorKind::ConnectionRefused.into());
                }
                connect_send::<DevPollRuntime, _>(connector, addr, None, ticket).await
            }
        },
        |addr, _, kind| {
            assert_eq!(addr, a.address);
            assert_eq!(kind, io::ErrorKind::ConnectionRefused);
        },
    ));
    assert!(poll(&mut race).is_pending());
    assert_eq!(pool.snapshot().connections, 1);
    assert!(rx.try_recv().is_err());
    let (lifetime, returned) = retained.lock().unwrap().take().unwrap();
    lifetime.finish(Ok(()));
    assert!(poll(&mut race).is_pending());
    returned.send(()).unwrap();
    assert!(matches!(race.await.unwrap(),BalancedDial::Connected(_,_,addr) if addr==b.address));
    assert_eq!(rx.try_recv().unwrap(), b.address);
}

#[tokio::test]
async fn tokio_fast_failure_can_claim_idle_h1_but_fresh_requests_never_do() {
    for reuse in [true, false] {
        let pool = pool(3, 1, 1);
        let mut key = key();
        key.protocol = ProtocolHint::Http1;
        let (a, c) = (member(1, 1), member(3, 3));
        pool.publish_members(&key.origin, &[a, c]);
        // While the H1 sender is in use the cold endpoint has lower load.
        let h1 = establish(&pool, &key, a, make_h1_conn().await).await;
        let id = h1.physical_id;
        let TcpAdmission::Dial(mut dials, mut active) =
            balanced::<DevPollRuntime, _>(&pool, &key, AddressFamily::Any, reuse)
                .await
                .unwrap()
        else {
            panic!("expected cold C")
        };
        assert_eq!(dials.member_address(), Some(c.address));
        yield_now().await;
        pool.checkin(key.clone(), h1);
        let calls = Mutex::new(Vec::new());
        let result = dials
            .race_send::<DevPollRuntime, (), _>(
                &mut active,
                deadline(&pool),
                None,
                observe,
                |addr, _| {
                    calls.lock().unwrap().push(addr);
                    ready(Err(io::ErrorKind::ConnectionRefused.into()))
                },
                |_, _, _| {},
            )
            .await;
        if reuse {
            assert!(matches!(result,Ok(BalancedDial::Reuse(sender)) if sender.physical_id == id));
            assert_eq!(*calls.lock().unwrap(), [c.address]);
        } else {
            assert!(result.is_err());
            assert_eq!(*calls.lock().unwrap(), [c.address, a.address]);
            assert_eq!(super::reuse(&pool, &key, a).await.physical_id, id);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn tokio_returning_a_sender_wakes_an_alternate_at_the_physical_cap() {
    for (h2, other_first) in [(false, false), (true, false), (false, true), (true, true)] {
        let pool = pool(2, 2, 1);
        let mut key = key();
        if !h2 {
            key.protocol = ProtocolHint::Http1;
        }
        let (a, b) = (member(1, 1), member(2, 2));
        pool.publish_members(&key.origin, &[a, b]);
        let conn = if h2 {
            make_h2_conn().await
        } else {
            make_h1_conn().await
        };
        let busy = establish(&pool, &key, b, conn).await;
        let id = busy.physical_id;
        let (mut dials, mut active) = cold(&pool, &key).await;
        if other_first {
            // A cold alternate waiting for capacity cannot hide a later sender.
            pool.publish_members(&key.origin, &[a, member(3, 3), b]);
        }
        let (connector, mut rx) = Controlled::new(b.address);
        let mut race = Box::pin(dials.race_send::<DevPollRuntime, _, _>(
            &mut active,
            deadline(&pool),
            None,
            observe,
            |addr, ticket| connect_send::<DevPollRuntime, _>(&connector, addr, None, ticket),
            |addr, _, kind| {
                assert_eq!(addr, a.address);
                assert_eq!(kind, io::ErrorKind::TimedOut);
            },
        ));
        let physical = pool.inner.lock().unwrap().physical.clone();
        // Wait until both the running attempt and the blocked admission are listening.
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                assert!(poll(&mut race).is_pending());
                if physical
                    .lock()
                    .dial_capacity
                    .values()
                    .any(|event| event.total_listeners() == 2)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        if h2 {
            drop(busy);
        } else {
            pool.checkin(key.clone(), busy);
        }
        let result = tokio::time::timeout(Duration::from_secs(1), race)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(result, BalancedDial::Reuse(sender) if sender.physical_id == id));
        assert_eq!(rx.try_recv().unwrap(), a.address);
        assert!(rx.try_recv().is_err());
        connector.dispose.notify_one();
    }
}

#[tokio::test]
async fn tokio_fast_failure_reselects_if_the_warm_sender_was_taken() {
    let pool = pool(3, 1, 1);
    let mut key = key();
    key.protocol = ProtocolHint::Http1;
    let (a, c, d) = (member(1, 1), member(3, 3), member(4, 4));
    pool.publish_members(&key.origin, &[a, c]);
    let busy = establish(&pool, &key, a, make_h1_conn().await).await;
    let (mut dials, mut active) = cold(&pool, &key).await;
    pool.publish_members(&key.origin, &[a, c, d]);
    yield_now().await;
    pool.checkin(key.clone(), busy);
    let fail = Notify::new();
    let mut race = Box::pin(dials.race_send::<DevPollRuntime, _, _>(
        &mut active,
        deadline(&pool),
        None,
        observe,
        |addr, _| {
            let fail = &fail;
            async move {
                if addr == c.address {
                    fail.notified().await;
                    Err(io::ErrorKind::ConnectionRefused.into())
                } else {
                    assert_eq!(addr, d.address);
                    Ok(())
                }
            }
        },
        |addr, _, kind| {
            assert_eq!(addr, c.address);
            assert_eq!(kind, io::ErrorKind::ConnectionRefused);
        },
    ));
    assert!(poll(&mut race).is_pending());
    let _other = reuse(&pool, &key, a).await;
    fail.notify_one();
    assert!(
        matches!(race.await.unwrap(), BalancedDial::Connected(_, _, addr) if addr == d.address)
    );
}

#[tokio::test]
async fn tokio_handshake_failover_releases_a_refused_h1_follower_before_reselection() {
    let pool = pool(3, 1, 1);
    let key = key();
    let (a, b) = (member(1, 1), member(2, 2));
    pool.publish_members(&key.origin, &[a]);
    let leader = balanced::<DevPollRuntime, _>(&pool, &key, AddressFamily::Any, true)
        .await
        .unwrap();
    let mut follower = pin!(cold(&pool, &key));
    assert!(poll(&mut follower).is_pending());
    let _leader = attach(&pool, &key, leader, make_h1_conn().await).await;
    let (mut dials, mut active) = follower.await;
    assert_eq!(
        dials.direct_protocol(&[a.address], &mut active, |_| true),
        ProtocolHint::Http1
    );
    pool.publish_members(&key.origin, &[a, b]);
    let result = dials
        .race_send::<DevPollRuntime, (), _>(
            &mut active,
            deadline(&pool),
            None,
            observe,
            |addr, _| {
                assert_eq!(addr, a.address);
                ready(Err(io::ErrorKind::ConnectionRefused.into()))
            },
            |_, _, _| {},
        )
        .await;
    assert!(result.is_err());
    drop(active);
    assert!(
        dials
            .wait_for_failover::<DevPollRuntime>(deadline(&pool))
            .await
            .unwrap()
    );
    let mut failover = TcpFailover {
        tried: dials.take_tried().unwrap(),
        error: result.err().map(Box::new),
    };
    let admission = reselect(&pool, &key, &mut failover).await.unwrap();
    assert_eq!(address(&admission), b.address);
}

#[tokio::test]
async fn tokio_h1_redial_keeps_the_original_negotiation_until_established() {
    let pool = pool(2, 1, 1);
    let key = key();
    let a = member(1, 1);
    pool.publish_members(&key.origin, &[a]);
    let (mut dials, mut active) = cold(&pool, &key).await;
    let physical = pool.inner.lock().unwrap().physical.clone();
    let original = active.negotiation.clone();
    for redial in [false, true] {
        if redial {
            dials.prepare_direct_h1_redial();
        }
        let result = dials
            .race_send::<DevPollRuntime, _, _>(
                &mut active,
                deadline(&pool),
                None,
                observe,
                |addr, _| ready(Ok(addr)),
                |_, _, _| panic!("successful connection"),
            )
            .await
            .unwrap();
        assert!(matches!(result, BalancedDial::Connected(_, _, addr) if addr == a.address));
        assert_eq!(active.negotiation, original);
        assert_eq!(physical.lock().negotiating.len(), 1);
    }
    drop(active);
    assert!(physical.lock().negotiating.is_empty());
}

#[tokio::test]
async fn tokio_withdrawal_rechecks_warm_capacity_before_another_cold_dial() {
    let pool = pool(3, 1, 2);
    let key = key();
    let (a, c, d) = (member(1, 1), member(3, 3), member(4, 4));
    pool.publish_members(&key.origin, &[a, c]);
    let warm = establish(&pool, &key, a, make_h2_conn().await).await;
    let (mut dials, mut active) = cold(&pool, &key).await;
    pool.publish_members(&key.origin, &[a, c, d]);
    let mut race = Box::pin(dials.race_send::<DevPollRuntime, (), _>(
        &mut active,
        deadline(&pool),
        None,
        observe,
        |addr, _| {
            assert_eq!(addr, c.address, "a warm sender is still available");
            std::future::pending()
        },
        |_, _, _| panic!("withdrawal is not a failure"),
    ));
    assert!(poll(&mut race).is_pending());
    pool.publish_members(&key.origin, &[a, d]);
    assert!(
        matches!(race.await.unwrap(), BalancedDial::Reuse(sender) if sender.physical_id == warm.physical_id)
    );
}

#[tokio::test(start_paused = true)]
async fn tokio_request_deadline_wakes_a_dial_waiting_on_middleware() {
    let pool = pool(1, 1, 1);
    let key = key();
    pool.publish_members(&key.origin, &[member(1, 1)]);
    let (mut dials, mut active) = cold(&pool, &key).await;
    let budget = AttemptTimeouts::with_clock(pool.clock(), None, Some(Duration::from_millis(50)))
        .start_connection();
    let race = dials.race_send::<DevPollRuntime, (), _>(
        &mut active,
        budget,
        None,
        observe,
        |_, _| std::future::pending(),
        |_, _, _| panic!("request expired"),
    );
    let result = tokio::select! {
        biased;
        () = tokio::time::sleep(Duration::from_secs(1)) => panic!("no request deadline wake"),
        result = race => result,
    };
    assert!(matches!(result, Err(AioductError::Timeout)));
    assert!(active.negotiation.is_none());
}

#[tokio::test]
async fn tokio_handshake_failover_skips_a_refused_peer_that_becomes_warm_mid_race() {
    let pool = pool(4, 1, 1);
    let mut key = key();
    key.protocol = ProtocolHint::Http1;
    let (a, b, c) = (member(1, 1), member(2, 2), member(3, 3));
    pool.publish_members(&key.origin, &[a]);
    let mut busy = establish(&pool, &key, a, make_h1_conn().await).await;
    let (mut dials, mut active) = cold(&pool, &key).await;
    pool.publish_members(&key.origin, &[a, b, c]);
    assert!(poll_fn(|cx| busy.poll_ready(cx)).await);
    let sender = Mutex::new(Some(busy));
    let result = dials
        .race_send::<DevPollRuntime, (), _>(
            &mut active,
            deadline(&pool),
            None,
            observe,
            |addr, _| {
                if addr == b.address {
                    // A refused its new dial, then returned a different idle
                    // connection while B was connecting. C is still untried.
                    let conn = sender.lock().unwrap().take().unwrap();
                    assert!(conn.is_ready());
                    pool.checkin(key.clone(), conn);
                }
                ready(if addr == c.address {
                    Ok(())
                } else {
                    Err(io::ErrorKind::ConnectionRefused.into())
                })
            },
            |_, _, _| {},
        )
        .await
        .unwrap();
    assert!(matches!(result, BalancedDial::Connected(_, _, addr) if addr == c.address));
    assert!(sender.lock().unwrap().is_none());
}

#[tokio::test]
async fn tokio_handshake_failover_rejects_terminal_errors_with_transport_causes() {
    let pool = pool(2, 1, 1);
    let key = key();
    let a = member(1, 1);
    pool.publish_members(&key.origin, &[a]);
    for error in [
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            io::Error::from(io::ErrorKind::ConnectionReset),
        ),
        io::Error::new(
            io::ErrorKind::InvalidData,
            io::Error::from(io::ErrorKind::UnexpectedEof),
        ),
        #[cfg(feature = "rustls")]
        io::Error::new(
            io::ErrorKind::ConnectionReset,
            Arc::new(rustls::Error::NoApplicationProtocol),
        ),
    ] {
        let (dials, active) = cold(&pool, &key).await;
        let (candidate, ticket, observation) = dials.start::<DevPollRuntime>().await.unwrap();
        dials.tcp_setup_failed(
            candidate.physical_id(),
            &AioductError::Tls(crate::tls::TlsError::from_handshake_io_error(&error)),
            pool.now(),
        );
        drop((candidate, ticket, active));
        observation.run().await;
        assert!(
            !dials
                .wait_for_failover::<DevPollRuntime>(deadline(&pool))
                .await
                .unwrap()
        );
    }
    assert_eq!(cold(&pool, &key).await.0.member_address(), Some(a.address));
}

#[tokio::test(start_paused = true)]
async fn tokio_handshake_failover_requires_its_own_receipt_and_original_deadline() {
    enum Disposal {
        Confirmed,
        Unconfirmed,
        ConnectTimeout,
        RequestTimeout,
    }

    for outcome in [
        Disposal::Confirmed,
        Disposal::Unconfirmed,
        Disposal::ConnectTimeout,
        Disposal::RequestTimeout,
    ] {
        let pool = pool(2, 1, 1);
        let key = key();
        let (a, b) = (member(1, 1), member(2, 2));
        pool.publish_members(&key.origin, &[a]);
        let (dials, active) = cold(&pool, &key).await;
        pool.publish_members(&key.origin, &[a, b]);
        let (candidate, ticket, observation) = dials.start::<DevPollRuntime>().await.unwrap();
        let (lifetime, returned) = ticket.start().unwrap();
        let limit = Duration::from_secs(1);
        let (connect, request) = match outcome {
            Disposal::RequestTimeout => (None, Some(limit)),
            _ => (Some(limit), None),
        };
        let budget = AttemptTimeouts::with_clock(pool.clock(), connect, request).start_connection();
        advance(Duration::from_millis(900)).await;
        dials.tcp_setup_failed(
            candidate.physical_id(),
            &AioductError::Io(io::ErrorKind::ConnectionReset.into()),
            pool.now(),
        );
        drop((candidate, active));
        let mut released = pin!(dials.wait_for_failover::<DevPollRuntime>(budget));
        // A spare slot and even an unrelated disposal are not A's receipt.
        assert!(poll(&mut released).is_pending());
        drop(cold(&pool, &key).await);
        assert!(poll(&mut released).is_pending());
        assert_eq!(pool.snapshot().in_flight_requests, 0);
        assert_eq!(pool.snapshot().connections, 1);
        assert_eq!(pool.snapshot().waiters, 0);
        if matches!(outcome, Disposal::ConnectTimeout | Disposal::RequestTimeout) {
            advance(Duration::from_millis(100)).await;
            assert!(matches!(
                (&outcome, poll(&mut released)),
                (
                    Disposal::ConnectTimeout,
                    Poll::Ready(Err(AioductError::ConnectTimeout))
                ) | (
                    Disposal::RequestTimeout,
                    Poll::Ready(Err(AioductError::Timeout))
                )
            ));
        }
        returned.send(()).unwrap();
        if matches!(outcome, Disposal::Unconfirmed) {
            lifetime.finish(Err(io::Error::other("disposal failed")));
        } else {
            lifetime.finish(Ok(()));
        }
        observation.run().await;
        match outcome {
            Disposal::Confirmed => assert!(released.await.unwrap()),
            Disposal::Unconfirmed => assert!(!released.await.unwrap()),
            Disposal::ConnectTimeout | Disposal::RequestTimeout => {}
        }
        assert_eq!(
            pool.snapshot().connections,
            usize::from(matches!(outcome, Disposal::Unconfirmed))
        );
    }
}

#[tokio::test]
async fn tokio_handshake_failover_keeps_tried_generations_out_of_fifo_and_warm_reuse() {
    let pool = pool(2, 1, 1);
    let key = key();
    let (a, b) = (member(1, 1), member(2, 2));
    pool.publish_members(&key.origin, &[a, b]);
    let first = establish(&pool, &key, a, make_h2_conn().await).await;
    let second = establish(&pool, &key, b, make_h2_conn().await).await;
    let mut failover = TcpFailover::default();
    failover.tried.record((&a).into(), DialOutcome::Failed);
    let mut budget = deadline(&pool);
    let mut next = pin!(pool.acquire_tcp::<DevPollRuntime>(
        &key,
        TcpReuse::Balanced {
            recovery_peers: Default::default(),
            failover: Some(&mut failover),
            family: AddressFamily::Any,
            reuse: true,
            auto_h1: None,
        },
        &mut budget,
        None,
    ));
    assert!(poll(&mut next).is_pending());
    assert_eq!(pool.snapshot().waiters, 1);
    drop(first);
    assert!(poll(&mut next).is_pending());
    assert_eq!(pool.snapshot().waiters, 1);
    drop(second);
    assert_eq!(address(&next.await.unwrap()), b.address);
    assert_eq!(pool.snapshot().waiters, 0);
}

//= references/rfc/rfc8305.txt#section-5
//= type=test
//# More specifically, a
//# subsequent connection MUST NOT be started within 10 milliseconds of
//# the previous attempt.
#[tokio::test(start_paused = true)]
async fn tokio_handshake_failover_accepts_a_new_generation_but_preserves_dial_spacing() {
    let pool = pool(1, 1, 1);
    let key = key();
    let (a, replacement) = (member(1, 1), member(1, 3));
    let mut failover = TcpFailover::default();
    failover.tried.setup_failed((&a).into(), pool.now());
    let mut budget =
        AttemptTimeouts::with_clock(pool.clock(), Some(Duration::from_millis(5)), None)
            .start_connection();
    pool.publish_members(&key.origin, &[a]);
    pool.publish_members(&key.origin, &[]);
    pool.publish_members(&key.origin, &[replacement]);
    let admission = pool
        .acquire_tcp::<DevPollRuntime>(
            &key,
            TcpReuse::Balanced {
                recovery_peers: Default::default(),
                failover: Some(&mut failover),
                family: AddressFamily::Any,
                reuse: false,
                auto_h1: None,
            },
            &mut budget,
            None,
        )
        .await
        .unwrap();
    let TcpAdmission::Dial(mut dials, mut active) = admission else {
        panic!("expected a new generation");
    };
    assert_eq!(dials.member_generation(), Some(replacement.generation));
    let result = dials
        .race_send::<DevPollRuntime, (), _>(
            &mut active,
            budget,
            None,
            observe,
            |_, _| ready(Ok(())),
            |_, _, _| panic!("no dial should start"),
        )
        .await;
    assert!(matches!(result, Err(AioductError::ConnectTimeout)));
}

async fn reselect(
    pool: &Pool,
    key: &PoolKey,
    failover: &mut TcpFailover,
) -> Result<TcpAdmission<BoxBodySend>, AioductError> {
    pool.acquire_tcp::<DevPollRuntime>(
        key,
        TcpReuse::Balanced {
            recovery_peers: Default::default(),
            failover: Some(failover),
            family: AddressFamily::Any,
            reuse: true,
            auto_h1: None,
        },
        &mut deadline(pool),
        None,
    )
    .await
}

#[tokio::test(start_paused = true)]
async fn tokio_handshake_failover_exhausts_a_redial_dropped_by_another_candidates_withdrawal() {
    let pool = pool(3, 1, 1);
    let key = key();
    let (a, b) = (member(1, 1), member(2, 2));
    pool.publish_members(&key.origin, &[a]);
    let mut failover = TcpFailover::default();
    failover.tried.record((&a).into(), DialOutcome::Cancelled);
    let TcpAdmission::Dial(mut dials, mut active) =
        reselect(&pool, &key, &mut failover).await.unwrap()
    else {
        panic!("expected redial")
    };
    pool.publish_members(&key.origin, &[a, b]);
    let (connector, mut started) = Controlled::new(b.address);
    let outcome = dials
        .race_send::<DevPollRuntime, _, _>(
            &mut active,
            deadline(&pool),
            None,
            observe,
            |addr, ticket| {
                let (connector, pool, key) = (&connector, &pool, &key);
                async move {
                    if addr == a.address {
                        return connect_send::<DevPollRuntime, _>(connector, addr, None, ticket)
                            .await;
                    }
                    // Both leases expire. B observes it first, so the race drops
                    // A without polling its own withdrawal future again.
                    pool.publish_members(&key.origin, &[]);
                    Err(io::ErrorKind::Interrupted.into())
                }
            },
            |_, _, _| panic!("withdrawal is not a passive failure"),
        )
        .await
        .unwrap();
    connector.dispose.notify_one();
    assert_eq!(started.try_recv().unwrap(), a.address);
    assert!(matches!(outcome, BalancedDial::Reroute));
    assert!(!dials.take_tried().unwrap().allows((&a).into()));
}

#[tokio::test]
async fn tokio_handshake_failover_consumes_the_last_dial_even_on_withdrawal() {
    for during_connect in [true, false] {
        let pool = pool(1, 1, 1);
        let key = key();
        let a = member(1, 1);
        pool.publish_members(&key.origin, &[a]);
        let mut failover = TcpFailover::default();
        failover.tried.record((&a).into(), DialOutcome::Cancelled);
        let admission = reselect(&pool, &key, &mut failover).await.unwrap();
        let TcpAdmission::Dial(mut dials, mut active) = admission else {
            panic!("expected redial")
        };
        let outcome = dials
            .race_send::<DevPollRuntime, (), _>(
                &mut active,
                deadline(&pool),
                None,
                observe,
                |_, ticket| {
                    let (lifetime, returned) = ticket.start().unwrap();
                    if during_connect {
                        pool.publish_members(&key.origin, &[]);
                    }
                    lifetime.finish(Ok(()));
                    returned.send(()).unwrap();
                    ready(Ok(()))
                },
                |_, _, _| panic!("withdrawal is not a passive failure"),
            )
            .await
            .unwrap();
        assert_eq!(matches!(outcome, BalancedDial::Reroute), during_connect);
        // A renewal can grant the very same generation after a stale cutoff.
        failover.tried = dials.take_tried().unwrap();
        assert!(!failover.tried.allows((&a).into()));
        drop(outcome);
        drop(active);
        pool.publish_members(&key.origin, &[a]);
        // Withdrawal alone neither isolates A nor yields a socket error.
        assert!(matches!(
            reselect(&pool, &key, &mut failover).await,
            Err(AioductError::Io(error)) if error.kind() == io::ErrorKind::AddrNotAvailable
        ));
    }
}

#[test]
fn only_one_more_dial_is_allowed_after_a_cancelled_tcp_attempt() {
    let a = (&member(1, 1)).into();
    let mut tried = TriedMembers::default();
    tried.record(a, DialOutcome::Cancelled);
    assert!(tried.allows(a));
    tried.record(a, DialOutcome::Cancelled);
    assert!(!tried.allows(a));
}

#[cfg(feature = "rustls")]
#[tokio::test(start_paused = true)]
async fn tokio_wait_for_disposal_tracks_started_candidates_under_cap_one() {
    use crate::error::PoolLimitKind;

    for unconfirmed in [false, true] {
        let pool =
            Pool::for_runtime::<DevPollRuntime>().with_max_active_per_host(NonZeroUsize::new(1));
        let key = key();
        let (dials, active) = pool.reserve_tcp(&key).unwrap();
        let (candidate, ticket, observation) = dials.start::<DevPollRuntime>().await.unwrap();
        let (lifetime, returned) = ticket.start().unwrap();
        drop((candidate, active));

        let mut wait = pin!(dials.wait_for_disposal::<DevPollRuntime>(deadline(&pool)));
        // Must remain pending until `observe.run()` confirms disposal.
        assert!(poll(&mut wait).is_pending());
        assert_eq!(pool.snapshot().connections, 1);

        returned.send(()).unwrap();
        if unconfirmed {
            lifetime.finish(Err(io::Error::other("disposal failed")));
        } else {
            lifetime.finish(Ok(()));
        }
        observation.run().await;

        // Confirmed disposal releases the slot; unconfirmed disposal does not hang
        // `wait_for_disposal` and leaves the slot charged.
        assert!(matches!(poll(&mut wait), Poll::Ready(Ok(()))));
        if unconfirmed {
            assert_eq!(pool.snapshot().connections, 1);
            assert!(matches!(
                pool.reserve_tcp(&key),
                Err(AioductError::PoolLimit {
                    kind: PoolLimitKind::MaxConnectionsPerKey,
                    limit: Some(1),
                })
            ));
        } else {
            assert_eq!(pool.snapshot().connections, 0);
            let _ = pool.reserve_tcp(&key).unwrap();
        }
    }
}

#[cfg(feature = "rustls")]
#[tokio::test(start_paused = true)]
async fn tokio_wait_for_disposal_short_circuits_when_pool_is_unbounded() {
    let pool = Pool::for_runtime::<DevPollRuntime>();
    let key = key();
    let (dials, active) = pool.reserve_tcp(&key).unwrap();
    let (candidate, ticket, observation) = dials.start::<DevPollRuntime>().await.unwrap();
    drop((candidate, ticket, active));

    let mut wait = pin!(dials.wait_for_disposal::<DevPollRuntime>(deadline(&pool)));
    assert!(matches!(poll(&mut wait), Poll::Ready(Ok(()))));
    observation.run().await;
}

#[tokio::test(start_paused = true)]
async fn tokio_local_mode_race_supports_non_send_callbacks_and_reports_refusal() {
    use std::cell::RefCell;
    use std::rc::Rc;

    let pool = pool(2, 1, 2);
    let key = key();
    let (a, b) = (member(1, 1), member(2, 2));
    pool.publish_members(&key.origin, &[a]);
    let (mut dials, mut active) = cold(&pool, &key).await;
    pool.publish_members(&key.origin, &[a, b]);

    // Explicitly exercise `LocalMode` (`dials.race`) with `!Send` `Rc<RefCell<_>>`
    // captures alongside the `SendMode` (`dials.race_send`) suite above.
    let attempts = Rc::new(RefCell::new(Vec::new()));
    let failures = Rc::new(RefCell::new(Vec::new()));
    let result = dials
        .race::<DevPollRuntime, (), _>(
            &mut active,
            deadline(&pool),
            None,
            observe,
            |addr, ticket| {
                let attempts = Rc::clone(&attempts);
                async move {
                    attempts.borrow_mut().push(addr);
                    let (lifetime, returned) = ticket.start().unwrap();
                    let outcome = if addr == a.address {
                        Err(io::ErrorKind::ConnectionRefused.into())
                    } else {
                        Ok(())
                    };
                    lifetime.finish(Ok(()));
                    returned.send(()).unwrap();
                    outcome
                }
            },
            |addr, generation, kind| {
                failures.borrow_mut().push((addr, generation, kind));
            },
        )
        .await
        .unwrap();

    assert!(matches!(result, BalancedDial::Connected((), _, addr) if addr == b.address));
    assert_eq!(*attempts.borrow(), vec![a.address, b.address]);
    assert_eq!(
        *failures.borrow(),
        vec![(a.address, a.generation, io::ErrorKind::ConnectionRefused)]
    );
}
