use std::net::TcpListener;
use std::sync::Mutex;

use tokio::sync::{Notify, mpsc};
use tokio::task::yield_now;

use super::*;
use crate::client::ConnectionDeadline;
use crate::happy_eyeballs::HAPPY_EYEBALLS_DELAY;
use crate::observer::ConnectionObservationOwner;
use crate::pool::scheduler::DialObservation;
use crate::pool::{ActiveReservation, BalancedDial, DialCandidates};
use crate::runtime::ConnectorSend;
use crate::runtime::tokio_rt::TcpConnector;
use crate::runtime::transport::connect_send;

fn deadline() -> ConnectionDeadline {
    AttemptTimeouts::new(Some(Duration::from_secs(5)), None).start_connection()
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
        balanced::<TokioRuntime, _>(pool, key, AddressFamily::Any, true)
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

    let client = crate::TokioClient::new();
    let (mut dials, mut active) = client.core.pool.reserve_tcp(&key()).unwrap();
    let uri = "https://service.test/".parse().unwrap();
    assert_send(client.dial_balanced(&mut dials, &mut active, deadline(), &uri, None));
}

/// Drive the real transport supervisor. A blocked operation deliberately
/// holds its receipt after cancellation until the test permits disposal.
#[derive(Clone)]
struct Controlled {
    started: mpsc::UnboundedSender<SocketAddr>,
    proceed: Arc<Notify>,
    winner: SocketAddr,
    listener: SocketAddr,
    cancelled: Arc<Notify>,
    dispose: Arc<Notify>,
}

impl Controlled {
    fn new(
        winner: SocketAddr,
        server: &TcpListener,
    ) -> (Self, mpsc::UnboundedReceiver<SocketAddr>) {
        let (started, rx) = mpsc::unbounded_channel();
        (
            Self {
                started,
                proceed: Arc::default(),
                winner,
                listener: server.local_addr().unwrap(),
                cancelled: Arc::default(),
                dispose: Arc::default(),
            },
            rx,
        )
    }
}

impl ConnectorSend for Controlled {
    type Stream = <TcpConnector as ConnectorSend>::Stream;

    async fn connect(
        &self,
        addr: SocketAddr,
        mut lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        self.started.send(addr).unwrap();
        if addr == self.winner {
            self.proceed.notified().await;
            TcpConnector.connect(self.listener, lifetime).await
        } else {
            lifetime.close_requested().await;
            self.cancelled.notify_one();
            self.dispose.notified().await;
            lifetime.finish(Ok(()));
            Err(io::ErrorKind::Interrupted.into())
        }
    }
}

#[tokio::test]
async fn tokio_withdrawal_or_a_tcp_winner_releases_only_the_losing_negotiation() {
    for withdraw in [true, false] {
        let pool = pool(2, 1, 2);
        let key = key();
        let (a, b) = (member(1, 1), member(2, 2));
        pool.publish_members(&key.origin, &[a]);
        let (mut dials, mut active) = cold(&pool, &key).await;
        pool.publish_members(&key.origin, &[a, b]);
        let winner = if withdraw { a } else { b };
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let (connector, mut rx) = Controlled::new(winner.address, &server);
        let failures = Mutex::new(Vec::new());
        let physical = pool.inner.lock().unwrap().physical.clone();
        let race = dials.race::<TokioRuntime, _, _>(
            &mut active,
            deadline(),
            None::<&ConnectionObservationOwner>,
            observe,
            |addr, ticket| connect_send::<TokioRuntime, _>(&connector, addr, None, ticket),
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
    dials: &mut DialCandidates<Connection>,
    active: &mut ActiveReservation<BoxBodySend>,
    a: Member,
    c: Member,
    fail: bool,
) -> Box<Connection> {
    assert_eq!(dials.member_address(), Some(c.address));
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let (connector, mut rx) = Controlled::new(a.address, &server);
    let failures = Mutex::new(Vec::new());
    let start = Instant::now();
    let result = dials
        .race::<TokioRuntime, _, _>(
            active,
            deadline(),
            None::<&ConnectionObservationOwner>,
            observe,
            |addr, ticket| {
                let connector = &connector;
                async move {
                    assert_eq!(addr, c.address);
                    if fail {
                        return Err(io::ErrorKind::ConnectionRefused.into());
                    }
                    connect_send::<TokioRuntime, _>(connector, addr, None, ticket).await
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
        assert!(start.elapsed() >= HAPPY_EYEBALLS_DELAY);
        assert_eq!(rx.try_recv().unwrap(), c.address);
        connector.dispose.notify_one();
        io::ErrorKind::TimedOut
    };
    assert!(rx.try_recv().is_err());
    assert_eq!(*failures.lock().unwrap(), [(c.address, c.generation, kind)]);
    sender
}

#[tokio::test]
async fn tokio_warm_fallback_claims_a_sender_only_on_fast_failure_or_stalled_tcp() {
    for fail in [true, false] {
        let pool = pool(2, 1, 2);
        let key = key();
        let (a, c) = (member(1, 1), member(3, 3));
        pool.publish_members(&key.origin, &[a, c]);
        let warm = establish(&pool, &key, a, make_h2_conn().await).await;
        let (mut dials, mut active) = cold(&pool, &key).await;
        let sender = warm_fallback(&mut dials, &mut active, a, c, fail).await;
        assert_eq!(sender.physical_id, warm.physical_id);
        assert_eq!(pool.snapshot().in_flight_requests, 2);
        drop(sender);
        assert_eq!(pool.snapshot().in_flight_requests, 1);
    }
}

#[tokio::test]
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
            family: AddressFamily::PreferIpv6,
            reuse: true,
            auto_h1: Some(&auto),
        };
        let TcpAdmission::Dial(mut dials, mut active) = pool
            .acquire_tcp::<TokioRuntime, SendAttemptObserver>(&h1, lookup, &mut deadline(), None)
            .await
            .unwrap()
        else {
            panic!("expected preferred cold member");
        };
        let sender = warm_fallback(&mut dials, &mut active, a, c, fail).await;
        assert_eq!(sender.physical_id, id);
        assert_eq!(sender.key.as_ref(), Some(&auto));
        assert_eq!(sender.member, Some((&a).into()));
    }
}

#[tokio::test]
async fn tokio_middleware_before_and_after_tcp_cannot_consume_the_syn_interval() {
    let pool = pool(2, 1, 2);
    let key = key();
    let (a, c) = (member(1, 1), member(3, 3));
    pool.publish_members(&key.origin, &[a, c]);
    let _warm = establish(&pool, &key, a, make_h2_conn().await).await;
    let (mut dials, mut active) = cold(&pool, &key).await;
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let (connector, mut rx) = Controlled::new(c.address, &server);
    connector.proceed.notify_one();
    let result = dials
        .race::<TokioRuntime, _, _>(
            &mut active,
            deadline(),
            None::<&ConnectionObservationOwner>,
            observe,
            |addr, ticket| {
                let connector = &connector;
                async move {
                    tokio::time::sleep(HAPPY_EYEBALLS_DELAY).await;
                    let tcp =
                        connect_send::<TokioRuntime, _>(connector, addr, None, ticket).await?;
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
        .race::<TokioRuntime, (), _>(
            &mut active,
            deadline(),
            None::<&ConnectionObservationOwner>,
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

#[tokio::test]
async fn tokio_stale_pre_invocation_ticket_skips_to_the_next_generation_safe_candidate() {
    let pool = pool(2, 1, 2);
    let key = key();
    let (a, b, c) = (member(1, 1), member(2, 2), member(3, 3));
    pool.publish_members(&key.origin, &[a]);
    let (mut dials, mut active) = cold(&pool, &key).await;
    pool.publish_members(&key.origin, &[a, b, c]);
    let retained = Mutex::new(None);
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let (connector, mut rx) = Controlled::new(c.address, &server);
    connector.proceed.notify_one();
    let mut race = Box::pin(dials.race::<TokioRuntime, _, _>(
        &mut active,
        deadline(),
        None::<&ConnectionObservationOwner>,
        observe,
        |addr, ticket| {
            let (retained, connector) = (&retained, &connector);
            async move {
                if addr == a.address {
                    *retained.lock().unwrap() = Some(ticket);
                    return std::future::pending().await;
                }
                assert_eq!(addr, c.address, "B was replaced before it got a slot");
                connect_send::<TokioRuntime, _>(connector, addr, None, ticket).await
            }
        },
        |_, _, _| panic!("revocation is not a failure"),
    ));
    assert!(poll(&mut race).is_pending());
    let replacement = member(2, 4);
    let until = Instant::now() + Duration::from_millis(30);
    pool.member_publisher(&key.origin)
        .publish([(&a, Some(until)), (&replacement, None), (&c, None)].into_iter())
        .run();
    assert!(matches!(race.await.unwrap(),BalancedDial::Connected(_,_,addr) if addr == c.address));
    assert!(Instant::now() >= until);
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
    let _negotiating = acquire::<TokioRuntime, _>(&pool, &key, c).await.unwrap();
    let (mut dials, mut active) = cold(&pool, &key).await;
    let result = dials
        .race::<TokioRuntime, (), _>(
            &mut active,
            deadline(),
            None::<&ConnectionObservationOwner>,
            observe,
            |addr, _| {
                assert_eq!(addr, a.address);
                std::future::ready(Err(io::ErrorKind::ConnectionRefused.into()))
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
            .race::<TokioRuntime, (), _>(
                &mut active,
                deadline(),
                None::<&ConnectionObservationOwner>,
                observe,
                |addr, _| {
                    assert_eq!(Some(addr), first);
                    std::future::ready(Err(error.lock().unwrap().take().unwrap()))
                },
                |_, _, _| panic!("fatal errors must not count as endpoint failures"),
            )
            .await;
        assert!(matches!(result, Err(error) if error.remote_addr() == first));
        assert!(active.negotiation.is_none());
        yield_now().await;
    }
}

#[tokio::test]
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
            AttemptTimeouts::new(Some(Duration::from_secs(2)), Some(short))
        } else {
            AttemptTimeouts::new(Some(short), None)
        }
        .start_connection();
        let failures = Mutex::new(Vec::new());
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let (connector, _rx) = Controlled::new(a.address, &server);
        let result = dials
            .race::<TokioRuntime, _, _>(
                &mut active,
                budget,
                None::<&ConnectionObservationOwner>,
                observe,
                |addr, ticket| connect_send::<TokioRuntime, _>(&connector, addr, None, ticket),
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
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let (connector, mut rx) = Controlled::new(b.address, &server);
    connector.proceed.notify_one();
    let retained = Mutex::new(None);
    let mut race = Box::pin(dials.race::<TokioRuntime, _, _>(
        &mut active,
        deadline(),
        None::<&ConnectionObservationOwner>,
        observe,
        |addr, ticket| {
            let (retained, connector) = (&retained, &connector);
            async move {
                if addr == a.address {
                    *retained.lock().unwrap() = Some(ticket.start().unwrap());
                    return Err(io::ErrorKind::ConnectionRefused.into());
                }
                connect_send::<TokioRuntime, _>(connector, addr, None, ticket).await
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
            balanced::<TokioRuntime, _>(&pool, &key, AddressFamily::Any, reuse)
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
            .race::<TokioRuntime, (), _>(
                &mut active,
                deadline(),
                None::<&ConnectionObservationOwner>,
                observe,
                |addr, _| {
                    calls.lock().unwrap().push(addr);
                    std::future::ready(Err(io::ErrorKind::ConnectionRefused.into()))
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

#[tokio::test]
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
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let (connector, mut rx) = Controlled::new(b.address, &server);
        let mut race = Box::pin(dials.race::<TokioRuntime, _, _>(
            &mut active,
            deadline(),
            None::<&ConnectionObservationOwner>,
            observe,
            |addr, ticket| connect_send::<TokioRuntime, _>(&connector, addr, None, ticket),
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
    let mut race = Box::pin(dials.race::<TokioRuntime, _, _>(
        &mut active,
        deadline(),
        None::<&ConnectionObservationOwner>,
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
async fn tokio_h1_redial_keeps_the_original_negotiation_until_established() {
    let pool = pool(2, 1, 1);
    let key = key();
    let a = member(1, 1);
    pool.publish_members(&key.origin, &[a]);
    let (mut dials, mut active) = cold(&pool, &key).await;
    let physical = pool.inner.lock().unwrap().physical.clone();
    let original = active.negotiation.clone();
    let mut redial = dials.h1_redial();
    for attempt in [&mut dials, &mut redial] {
        let result = attempt
            .race::<TokioRuntime, _, _>(
                &mut active,
                deadline(),
                None::<&ConnectionObservationOwner>,
                observe,
                |addr, _| std::future::ready(Ok(addr)),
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
    let mut race = Box::pin(dials.race::<TokioRuntime, (), _>(
        &mut active,
        deadline(),
        None::<&ConnectionObservationOwner>,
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

#[tokio::test]
async fn tokio_request_deadline_wakes_a_dial_waiting_on_middleware() {
    let pool = pool(1, 1, 1);
    let key = key();
    pool.publish_members(&key.origin, &[member(1, 1)]);
    let (mut dials, mut active) = cold(&pool, &key).await;
    let budget = AttemptTimeouts::new(None, Some(Duration::from_millis(50))).start_connection();
    let race = dials.race::<TokioRuntime, (), _>(
        &mut active,
        budget,
        None::<&ConnectionObservationOwner>,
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
