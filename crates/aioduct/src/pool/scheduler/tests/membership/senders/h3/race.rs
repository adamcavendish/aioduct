//! Two real QUIC peers. Holding an Incoming keeps that handshake pending
//! without relying on packet loss or a particular loopback latency.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use tokio::time::timeout;

use super::*;
use crate::observer::{ConnectAttempt, ConnectAttemptObserver, TransportKind};
use crate::pool::BalancedDial;

struct Pair {
    service: Service,
    b: Member,
    backup: h3_transport::test_peer::TestPeer,
}

impl Pair {
    fn new(cap: usize) -> Self {
        let pair = Self::with_first_member(cap);
        pair.publish_both();
        pair
    }

    fn with_first_member(cap: usize) -> Self {
        let (a, b) = peer_sockets().unwrap();
        let peer = |socket| endpoint_on::<DevPollRuntime>(socket, 16, 2, None);
        let service = Service::with_peer(cap, 2, peer(a));
        let backup = peer(b);
        let b = Member {
            address: backup.local_addr().unwrap(),
            ..member(2, 2)
        };
        Self { service, b, backup }
    }

    fn publish_both(&self) {
        let service = &self.service;
        service
            .pool()
            .publish_members(&service.key.origin, &[service.a, self.b]);
    }

    async fn with_warm_first(
        cap: usize,
    ) -> (Self, Connection, aioduct_test_server::h3::Connection) {
        let pair = Self::with_first_member(cap);
        let (warm, peer) = pair.service.open().await;
        pair.publish_both();
        (pair, warm, peer)
    }

    async fn dial_cold(
        &self,
        endpoints: &Endpoints,
        addrs: &[SocketAddr],
        reuse: bool,
    ) -> Result<Option<H3Acquisition>, AioductError> {
        let service = &self.service;
        let admission =
            balanced::<DevPollRuntime, _>(service.pool(), &service.key, AddressFamily::Any, reuse)
                .await?;
        assert_eq!(address(&admission), self.b.address);
        self.connect(
            admission,
            endpoints,
            addrs,
            DispatchDeadline::none(),
            || true,
            || panic!("unexpected new handshake"),
        )
        .await
    }

    fn endpoints(&self) -> &Endpoints {
        self.service.client.inner.h3_endpoint.as_ref().unwrap()
    }

    async fn connect(
        &self,
        admission: TcpAdmission<BoxBodySend>,
        endpoints: &Endpoints,
        addrs: &[SocketAddr],
        deadline: DispatchDeadline,
        is_current: impl Fn() -> bool + Send + Sync,
        on_quic_complete: impl FnOnce() + Send,
    ) -> Result<Option<H3Acquisition>, AioductError> {
        let TcpAdmission::Dial(mut dials, mut active) = admission else {
            panic!("expected a reserved dial")
        };
        let result = h3_transport::connect_h3_addrs::<DevPollRuntime>(
            endpoints,
            &mut dials,
            &mut active,
            DialTarget {
                deadline,
                addrs,
                server_name: "localhost",
                is_current,
                zero_rtt_key: None,
                allow_zero_rtt: false,
            },
            /* retain_peer_chain */ false,
            None,
            on_quic_complete,
        );
        let mut result = pin!(result).await?;
        if let Some(H3Acquisition::Fresh(conn)) = &mut result {
            self.service
                .pool()
                .attach_active_reservation(conn, &mut active);
        }
        Ok(result)
    }

    async fn race_balanced(&self, admission: TcpAdmission<BoxBodySend>) -> H3Acquisition {
        self.connect(
            admission,
            self.endpoints(),
            &[self.service.a.address, self.b.address],
            DispatchDeadline::none(),
            || true,
            || {},
        )
        .await
        .unwrap()
        .unwrap()
    }

    async fn refuse_first_and_hold_slot(&self) -> impl Future<Output = ()> + use<> {
        let pool = self.service.pool();
        let incoming = self.service.peer.accept().await.unwrap();
        let physical = scheduler(pool);
        let group = {
            let state = physical.lock();
            assert_eq!(state.physical.len(), 1);
            let record = state.physical.values().next().unwrap();
            assert_eq!(record.member, Some((&self.service.a).into()));
            record.group.clone()
        };
        let disposal = group.track(pending()).unwrap();
        incoming.refuse();
        until(|| group.is_closing()).await;
        until(|| {
            physical
                .lock()
                .dial_capacity
                .values()
                .any(|event| event.total_listeners() > 0)
        })
        .await;
        assert_eq!(pool.snapshot().connections, 1);
        assert!(poll(&mut pin!(self.backup.accept())).is_pending());
        disposal
    }

    async fn dial(
        &self,
        endpoints: &Endpoints,
        is_current: impl Fn() -> bool + Send + Sync,
        on_quic_complete: impl FnOnce() + Send,
    ) -> Result<Option<Connection>, AioductError> {
        let service = &self.service;
        let admission =
            acquire::<DevPollRuntime, _>(service.pool(), &service.key, service.a).await?;
        // The selected member leads, independently of resolver order.
        let addresses = [self.b.address, service.a.address];
        Ok(self
            .connect(
                admission,
                endpoints,
                &addresses,
                DispatchDeadline::none(),
                is_current,
                on_quic_complete,
            )
            .await?
            .map(fresh))
    }
}

async fn advance_stagger() {
    tokio::task::yield_now().await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(260)).await;
    tokio::time::resume();
}

#[tokio::test]
async fn tokio_h3_backup_wins_while_first_handshake_is_still_pending() {
    for cap in [0, 2] {
        let pair = Pair::new(cap);
        let service = &pair.service;
        let pool = service.pool();
        let (client, (_held, _peer)) = timeout(
            Duration::from_secs(5),
            join(
                pair.dial(
                    pair.endpoints(),
                    || true,
                    || {
                        // Only the winner may govern the subsequent H3 setup.
                        pool.publish_members(&service.key.origin, &[pair.b]);
                    },
                ),
                async {
                    let held = service.peer.accept().await.unwrap();
                    advance_stagger().await;
                    let backup = pair.backup.accept().await.unwrap();
                    assert_eq!(pool.snapshot().connections, 2);
                    (held, backup.await.unwrap())
                },
            ),
        )
        .await
        .unwrap();
        let winner = client.unwrap().unwrap();
        assert_eq!(winner.member, Some((&pair.b).into()));
        assert_eq!(winner.remote_addr, Some(pair.b.address));
        until(|| pool.snapshot().connections == 1).await;
        let first = publish_sender(pool, &service.key, winner);
        assert_eq!(
            reuse(pool, &service.key, pair.b).await.physical_id,
            first.physical_id
        );
    }
}

#[tokio::test]
async fn tokio_h3_peer_refusal_allows_backup_after_disposal_at_cap_one() {
    let pair = Pair::new(1);
    let service = &pair.service;
    let pool = service.pool();
    let (client, _peer) = timeout(
        Duration::from_secs(5),
        join(pair.dial(pair.endpoints(), || true, || {}), async {
            let disposal = pair.refuse_first_and_hold_slot().await;
            drop(disposal);
            let incoming = pair.backup.accept().await.unwrap();
            assert_eq!(pool.snapshot().connections, 1);
            incoming.await.unwrap()
        }),
    )
    .await
    .unwrap();
    let conn = client.unwrap().unwrap();
    assert_eq!(conn.member, Some((&pair.b).into()));
    assert_eq!(conn.remote_addr, Some(pair.b.address));
}

#[tokio::test]
async fn tokio_h3_replacing_a_pending_backup_preserves_the_first_handshake() {
    for cap in [0, 2] {
        let pair = Pair::new(cap);
        let service = &pair.service;
        let pool = service.pool();
        let (client, _peer) = timeout(
            Duration::from_secs(5),
            join(pair.dial(pair.endpoints(), || true, || {}), async {
                let first = service.peer.accept().await.unwrap();
                advance_stagger().await;
                let _held = pair.backup.accept().await.unwrap();
                let replacement = Member {
                    generation: 3,
                    ..pair.b
                };
                pool.publish_members(&service.key.origin, &[service.a, replacement]);
                // B must actually be cancelled before allowing A to finish.
                until(|| pool.snapshot().connections == 1).await;
                first.await.unwrap()
            }),
        )
        .await
        .unwrap();
        let conn = client.unwrap().unwrap();
        assert_eq!(conn.member, Some((&service.a).into()));
        assert_eq!(conn.remote_addr, Some(service.a.address));
    }
}

// One listener per live handshake or pending capacity admission.
fn both_listening(physical: &Scheduler<Connection>) -> bool {
    physical
        .lock()
        .dial_capacity
        .values()
        .any(|event| event.total_listeners() == 2)
}

#[tokio::test]
async fn tokio_h3_cancelled_fifo_waiter_leaves_the_backup_eligible_at_cap_one() {
    let pair = Pair::with_first_member(1);
    let service = &pair.service;
    let pool = service.pool();
    let physical = scheduler(pool);
    let TcpAdmission::Dial(mut dials, mut active) = next(pool, &service.key).await else {
        panic!("expected a fresh H3 dial")
    };
    pair.publish_both();
    let addresses = [service.a.address, pair.b.address];
    let dial = h3_transport::connect_h3_addrs::<DevPollRuntime>(
        pair.endpoints(),
        &mut dials,
        &mut active,
        DialTarget {
            deadline: DispatchDeadline::none(),
            addrs: &addresses,
            server_name: "localhost",
            is_current: || true,
            zero_rtt_key: None,
            allow_zero_rtt: false,
        },
        /* retain_peer_chain */ false,
        None,
        || {},
    );
    let (result, _peer) = timeout(
        Duration::from_secs(5),
        join(pin!(dial), async {
            let first = service.peer.accept().await.unwrap();
            let mut waiting = balanced_ticket(&physical, &service.key, None);
            assert!(poll(&mut waiting).is_pending());
            advance_stagger().await;
            until(|| both_listening(&physical)).await;
            assert_eq!(pool.snapshot().connections, 1);
            drop(waiting);
            assert_eq!(pool.snapshot().waiters, 0);
            first.refuse();
            pair.backup.accept().await.unwrap().await.unwrap()
        }),
    )
    .await
    .unwrap();
    assert_eq!(
        fresh(result.unwrap().unwrap()).remote_addr,
        Some(pair.b.address)
    );
}

#[tokio::test]
async fn tokio_h3_route_loss_cancels_active_and_waiting_candidates() {
    for cap in [1, 2] {
        let pair = Pair::new(cap);
        let pool = pair.service.pool();
        let physical = scheduler(pool);
        let current = AtomicBool::new(true);
        let mut dial = pin!(pair.dial(
            pair.endpoints(),
            || current.load(Ordering::Relaxed),
            || panic!("unexpected winner")
        ));
        assert!(poll(&mut dial).is_pending());
        timeout(Duration::from_secs(5), async {
            // Wait until the first handshake is accepted on the peer, then advance
            // past the Happy Eyeballs stagger so the second candidate registers.
            let _first = pair.service.peer.accept().await.unwrap();
            assert!(poll(&mut dial).is_pending());
            advance_stagger().await;
            loop {
                assert!(poll(&mut dial).is_pending());
                if both_listening(&physical) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(pool.snapshot().connections, cap);
        current.store(false, Ordering::Relaxed);
        assert!(matches!(poll(&mut dial), Poll::Ready(Ok(None))));
        until(|| pool.snapshot().connections == 0).await;
    }
}

#[tokio::test]
async fn tokio_h3_route_loss_after_quic_prevents_the_first_claim() {
    for cap in [0, 1] {
        let pair = Pair::new(cap);
        let current = AtomicBool::new(true);
        let (result, _peer) = timeout(
            Duration::from_secs(5),
            join(
                pair.dial(
                    pair.endpoints(),
                    || current.load(Ordering::Relaxed),
                    || current.store(false, Ordering::Relaxed),
                ),
                async { pair.service.peer.accept().await.unwrap().await },
            ),
        )
        .await
        .unwrap();
        assert!(!current.load(Ordering::Relaxed));
        assert!(result.unwrap().is_none());
        until(|| pair.service.pool().snapshot().connections == 0).await;
    }
}

#[tokio::test]
async fn tokio_h3_crypto_error_aborts_the_race_with_another_peer_pending() {
    for cap in [0, 2] {
        let pair = Pair::new(cap);
        let service = &pair.service;
        // Use the normal verifier against the self-signed test peer.
        let tls = RustlsConnector::with_webpki_roots();
        let config = Http3Config::new().initial_rtt(Duration::from_millis(10));
        let endpoints = Endpoints::new_with::<DevPollRuntime>(
            crate::clock::LazyMonoClock::for_runtime::<DevPollRuntime>(),
            tls.config().clone(),
            crate::h3_transport::UdpBindOptions::from_local(None),
            cap != 0,
            Some(&config),
            None,
            false,
        )
        .unwrap();
        let (result, _held) = timeout(
            Duration::from_secs(5),
            join(
                pair.dial(&endpoints, || true, || panic!("untrusted peer")),
                async {
                    let first = service.peer.accept().await.unwrap();
                    advance_stagger().await;
                    let held = pair.backup.accept().await.unwrap();
                    // The peer may receive a TLS alert or a connection reset.
                    let _ = first.await;
                    held
                },
            ),
        )
        .await
        .unwrap();
        let Err(error) = result else {
            panic!("expected a certificate failure")
        };
        assert_eq!(error.remote_addr(), Some(service.a.address));
        assert!(
            matches!(
                error.http_protocol(),
                Some(crate::HttpProtocolError::QuicTransport {
                    origin: crate::PeerOrigin::Local,
                    error_code,
                    ..
                }) if (0x100..0x200).contains(error_code)
            ),
            "{error:?}"
        );
        until(|| service.pool().snapshot().connections == 0).await;
    }
}

#[tokio::test]
async fn tokio_h3_queued_backup_cannot_dial_a_new_generation_at_the_same_address() {
    let pair = Pair::new(1);
    let service = &pair.service;
    let pool = service.pool();
    let physical = scheduler(pool);
    let (result, ()) = timeout(
        Duration::from_secs(5),
        join(
            pair.dial(pair.endpoints(), || true, || panic!("unexpected winner")),
            async {
                let first = service.peer.accept().await.unwrap();
                until(|| both_listening(&physical)).await;
                let replacement = Member {
                    generation: 3,
                    ..pair.b
                };
                pool.publish_members(&service.key.origin, &[service.a, replacement]);
                first.refuse();
            },
        ),
    )
    .await
    .unwrap();
    assert!(matches!(result, Err(error) if error.remote_addr() == Some(service.a.address)));
    until(|| pool.snapshot().connections == 0).await;
    assert!(poll(&mut pin!(pair.backup.accept())).is_pending());
}

#[tokio::test]
async fn tokio_h3_incompatible_family_releases_the_only_slot_for_a_compatible_member() {
    let service = Service::new(1, 2, 2);
    let pool = service.pool();
    let key = &service.key;
    let v6 = Member {
        address: (Ipv6Addr::LOCALHOST, service.a.address.port()).into(),
        ..member(2, 2)
    };
    pool.publish_members(&key.origin, &[v6]);
    let TcpAdmission::Dial(mut dials, mut active) = next(pool, key).await else {
        panic!("expected a fresh H3 dial")
    };
    pool.publish_members(&key.origin, &[v6, service.a]);
    let tls = RustlsConnector::danger_accept_invalid_certs();
    let config = Http3Config::new().initial_rtt(Duration::from_millis(10));
    let endpoints = Endpoints::new_with::<DevPollRuntime>(
        crate::clock::LazyMonoClock::for_runtime::<DevPollRuntime>(),
        tls.config().clone(),
        crate::h3_transport::UdpBindOptions::from_local(Some(Ipv4Addr::LOCALHOST.into())),
        /* finite */ true,
        Some(&config),
        None,
        false,
    )
    .unwrap();
    let addrs = [v6.address, service.a.address];
    let dial = h3_transport::connect_h3_addrs::<DevPollRuntime>(
        &endpoints,
        &mut dials,
        &mut active,
        DialTarget {
            deadline: DispatchDeadline::none(),
            addrs: &addrs,
            server_name: "localhost",
            is_current: || true,
            zero_rtt_key: None,
            allow_zero_rtt: false,
        },
        /* retain_peer_chain */ false,
        None,
        || {},
    );
    let (result, _peer) = timeout(
        Duration::from_secs(5),
        join(pin!(dial), async {
            service.peer.accept().await.unwrap().await.unwrap()
        }),
    )
    .await
    .unwrap();
    let mut conn = fresh(result.unwrap().unwrap());
    pool.attach_active_reservation(&mut conn, &mut active);
    assert_eq!(conn.member, Some((&service.a).into()));
    assert_eq!(pool.snapshot().connections, 1);
}

#[tokio::test]
async fn tokio_h3_withdrawal_from_attempt_observer_cancels_before_transport_poll() {
    struct Withdraw<'a> {
        pair: &'a Pair,
        cancelled: AtomicU32,
    }
    impl ConnectAttemptObserver for Withdraw<'_> {
        fn connect_attempt_started(&self, attempt: ConnectAttempt) {
            let service = &self.pair.service;
            assert_eq!(attempt.kind, TransportKind::Quic);
            assert_eq!(attempt.sequence, self.cancelled.load(Ordering::Relaxed));
            if attempt.sequence == 0 {
                assert_eq!(attempt.remote_addr, service.a.address);
                service
                    .pool()
                    .publish_members(&service.key.origin, &[self.pair.b]);
            } else {
                assert_eq!(attempt.remote_addr, self.pair.b.address);
                service.pool().publish_members(&service.key.origin, &[]);
            }
        }

        fn connect_attempt_cancelled(&self, attempt: ConnectAttempt) {
            self.cancelled
                .store(attempt.sequence + 1, Ordering::Relaxed);
        }

        fn connect_attempt_succeeded(&self, _: ConnectAttempt) {
            panic!("withdrawn attempt succeeded")
        }

        fn connect_attempt_failed(&self, _: ConnectAttempt, _: &AioductError) {
            panic!("withdrawal was charged as a failure")
        }
    }

    let pair = Pair::new(1);
    let service = &pair.service;
    let pool = service.pool();
    let TcpAdmission::Dial(mut dials, mut active) =
        acquire::<DevPollRuntime, _>(pool, &service.key, service.a)
            .await
            .unwrap()
    else {
        panic!("expected a fresh H3 dial")
    };
    let observer = Withdraw {
        pair: &pair,
        cancelled: AtomicU32::new(0),
    };
    let result = dials
        .race_quic::<DevPollRuntime, (), _>(
            &mut active,
            &[service.a.address, pair.b.address],
            || true,
            Some(&observer),
            |_, _| async { panic!("withdrawn transport polled") },
            DispatchDeadline::none(),
        )
        .await
        .unwrap();
    assert!(matches!(result, BalancedDial::Reroute));
    assert_eq!(observer.cancelled.load(Ordering::Relaxed), 2);
    until(|| pool.snapshot().connections == 0).await;
}

async fn assert_reroute_after_refusal(pair: &Pair, replacement: &[Member]) {
    let service = &pair.service;
    let pool = service.pool();
    let (result, ()) = timeout(
        Duration::from_secs(5),
        join(
            pair.dial(pair.endpoints(), || true, || panic!("unexpected winner")),
            async {
                let disposal = pair.refuse_first_and_hold_slot().await;
                pool.publish_members(&service.key.origin, replacement);
                drop(disposal);
            },
        ),
    )
    .await
    .unwrap();
    assert!(result.unwrap().is_none());
    until(|| pool.snapshot().connections == 0).await;
    assert!(poll(&mut pin!(pair.backup.accept())).is_pending());
}

#[tokio::test]
async fn tokio_h3_empty_route_while_backup_waits_supersedes_previous_refusal() {
    assert_reroute_after_refusal(&Pair::new(1), &[]).await;
}

#[tokio::test]
async fn tokio_h3_full_generation_replacement_supersedes_previous_refusal() {
    let pair = Pair::new(1);
    let new_a = Member {
        generation: 3,
        ..pair.service.a
    };
    let new_b = Member {
        generation: 4,
        ..pair.b
    };
    assert_reroute_after_refusal(&pair, &[new_a, new_b]).await;
}

#[tokio::test]
async fn tokio_h3_cold_refusal_claims_an_existing_warm_sender() {
    let (pair, warm, _peer) = Pair::with_warm_first(2).await;
    let pool = pair.service.pool();
    let addresses = [pair.service.a.address, pair.b.address];
    let dial = pair.dial_cold(pair.endpoints(), &addresses, /* reuse */ true);
    let (result, ()) = timeout(
        Duration::from_secs(5),
        join(pin!(dial), async {
            pair.backup.accept().await.unwrap().refuse()
        }),
    )
    .await
    .unwrap();
    let H3Acquisition::Reuse(reused) = result.unwrap().unwrap() else {
        panic!("expected warm fallback")
    };
    assert_eq!(reused.physical_id, warm.physical_id);
    assert!(Arc::ptr_eq(
        reused.exchange_budget.as_ref().unwrap(),
        warm.exchange_budget.as_ref().unwrap()
    ));
    assert_eq!(pool.snapshot().in_flight_requests, 2);
    drop(reused);
    assert_eq!(pool.snapshot().in_flight_requests, 1);
    until(|| pool.snapshot().connections == 1).await;
}

#[tokio::test]
async fn tokio_managed_h3_expired_dial_cannot_start_a_backup() {
    let pair = Pair::new(2);
    let service = &pair.service;
    let admission = acquire::<DevPollRuntime, _>(service.pool(), &service.key, service.a)
        .await
        .unwrap();
    let (deadline, expire) = dial_deadline();
    let addresses = [service.a.address, pair.b.address];
    let dial = pair.connect(
        admission,
        pair.endpoints(),
        &addresses,
        deadline,
        || true,
        || panic!("unexpected new handshake"),
    );
    let (result, ()) = timeout(
        Duration::from_secs(5),
        join(pin!(dial), async {
            let incoming = service.peer.accept().await.unwrap();
            expire();
            incoming.refuse();
        }),
    )
    .await
    .unwrap();
    let Err(error) = result else {
        panic!("expired dial must fail")
    };
    assert!(matches!(
        error.inner().unwrap_or(&error),
        AioductError::ConnectTimeout
    ));
    assert!(poll(&mut pin!(pair.backup.accept())).is_pending());
}

#[tokio::test]
async fn tokio_managed_h3_expired_warm_handoff_returns_its_stream_credit() {
    let (pair, warm, _peer) = Pair::with_warm_first(2).await;
    let service = &pair.service;
    let pool = service.pool();
    let admission = next(pool, &service.key).await;
    assert_eq!(address(&admission), pair.b.address);
    // A refusal and the resulting warm handoff can finish in a single poll,
    // after the outer timer last ran.
    let (deadline, expire) = dial_deadline();
    let addresses = [service.a.address, pair.b.address];
    let dial = pair.connect(
        admission,
        pair.endpoints(),
        &addresses,
        deadline,
        || true,
        || panic!("unexpected new handshake"),
    );
    let (result, ()) = timeout(
        Duration::from_secs(5),
        join(pin!(dial), async {
            let incoming = pair.backup.accept().await.unwrap();
            expire();
            incoming.refuse();
        }),
    )
    .await
    .unwrap();
    assert!(matches!(result, Err(AioductError::ConnectTimeout)));
    assert_eq!(pool.snapshot().in_flight_requests, 1);
    assert_eq!(
        reuse(pool, &service.key, service.a).await.physical_id,
        warm.physical_id
    );
    until(|| pool.snapshot().connections == 1).await;
}

#[tokio::test]
async fn tokio_h3_losing_the_warm_alternative_unblocks_a_staggered_cold_backup() {
    for withdraw in [true, false] {
        let (pair, _warm, _peer) = Pair::with_warm_first(0).await;
        let service = &pair.service;
        let pool = service.pool();
        let TcpAdmission::Dial(mut dials, mut active) = next(pool, &service.key).await else {
            panic!("expected a cold dial")
        };
        assert_eq!(dials.member_address(), Some(pair.b.address));
        // A third loopback IP is not portable. Keep the real warm sender and
        // control only the outcomes of the two new transport attempts.
        let c = Member {
            address: ([127, 0, 0, 3], pair.b.address.port()).into(),
            ..member(3, 3)
        };
        pool.publish_members(&service.key.origin, &[service.a, pair.b, c]);
        let addresses = [service.a.address, pair.b.address, c.address];
        let race = dials.race_quic::<DevPollRuntime, (), _>(
            &mut active,
            &addresses,
            || true,
            None,
            |ticket, addr| async move {
                let _ticket = ticket;
                if addr == pair.b.address {
                    pending::<()>().await;
                }
                assert_eq!(addr, c.address);
                Ok(())
            },
            DispatchDeadline::none(),
        );
        let mut race = pin!(race);
        // B must stay alone past the stagger while A has spare credit.
        assert!(poll(&mut race).is_pending());
        tokio::time::pause();
        assert!(
            timeout(Duration::from_millis(350), race.as_mut())
                .await
                .is_err()
        );
        tokio::time::resume();
        let _last_credit = if withdraw {
            pool.publish_members(&service.key.origin, &[pair.b, c]);
            None
        } else {
            Some(reuse(pool, &service.key, service.a).await)
        };
        let winner = timeout(Duration::from_secs(2), race)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(winner, BalancedDial::Connected(_, _, addr) if addr == c.address));
    }
}

#[tokio::test]
async fn tokio_h3_a_formerly_warm_peer_can_be_the_only_backup() {
    for cap in [0, 3] {
        let (pair, warm, _peer) = Pair::with_warm_first(cap).await;
        let service = &pair.service;
        let pool = service.pool();
        let admission = next(pool, &service.key).await;
        assert_eq!(address(&admission), pair.b.address);
        let (result, (_held, _last_credit, _backup)) = timeout(
            Duration::from_secs(5),
            join(pair.race_balanced(admission), async {
                let held = pair.backup.accept().await.unwrap();
                let last_credit = reuse(pool, &service.key, service.a).await;
                assert_eq!(last_credit.physical_id, warm.physical_id);
                advance_stagger().await;
                let backup = service.peer.accept().await.unwrap().await.unwrap();
                (held, last_credit, backup)
            }),
        )
        .await
        .unwrap();
        let winner = fresh(result);
        assert_eq!(winner.member, warm.member);
        assert_ne!(winner.physical_id, warm.physical_id);
        until(|| pool.snapshot().connections == 2).await;
    }
}

#[tokio::test]
async fn tokio_h3_capped_backup_can_reuse_a_new_sender_on_the_refusing_member() {
    let pair = Pair::with_first_member(1);
    let service = &pair.service;
    let pool = service.pool();
    let admission = next(pool, &service.key).await;
    assert_eq!(address(&admission), service.a.address);
    pair.publish_both();
    let (result, (first, _peer)) = timeout(
        Duration::from_secs(5),
        join(pair.race_balanced(admission), async {
            let disposal = pair.refuse_first_and_hold_slot().await;
            // This FIFO ticket for A gets the only slot ahead of B. Hold
            // its first exchange open so B can proceed only via reuse.
            let mut queued = pin!(pair.dial(pair.endpoints(), || true, || {}));
            assert!(poll(&mut queued).is_pending());
            assert_eq!(pool.snapshot().waiters, 1);
            drop(disposal);
            let (conn, peer) = join(queued, async {
                service.peer.accept().await.unwrap().await.unwrap()
            })
            .await;
            let first = publish_sender(pool, &service.key, conn.unwrap().unwrap());
            (first, peer)
        }),
    )
    .await
    .unwrap();
    let H3Acquisition::Reuse(reused) = result else {
        panic!("expected reuse at the physical cap")
    };
    assert_eq!(reused.physical_id, first.physical_id);
    assert_eq!(reused.member, Some((&service.a).into()));
    assert_eq!(pool.snapshot().connections, 1);
    assert_eq!(pool.snapshot().in_flight_requests, 2);
    assert!(poll(&mut pin!(pair.backup.accept())).is_pending());
}

#[tokio::test]
async fn tokio_h3_queued_backup_claims_returned_credit_after_fifo_waiters() {
    let (pair, first, _peer) = Pair::with_warm_first(2).await;
    let service = &pair.service;
    let pool = service.pool();
    let physical = scheduler(pool);
    let second = reuse(pool, &service.key, service.a).await;
    let addresses = [service.a.address, pair.b.address];
    let (result, _held) = timeout(
        Duration::from_secs(5),
        join(
            pair.dial_cold(pair.endpoints(), &addresses, /* reuse */ true),
            async {
                let held = pair.backup.accept().await.unwrap();
                advance_stagger().await;
                until(|| both_listening(&physical)).await;
                let mut older = pin!(next(pool, &service.key));
                assert!(poll(&mut older).is_pending());
                drop(second);
                let TcpAdmission::Reuse(older) = older.await else {
                    panic!("the waiting ticket must receive the first credit")
                };
                assert_eq!(older.physical_id, first.physical_id);
                assert_eq!(pool.snapshot().connections, 2);
                drop(older);
                held
            },
        ),
    )
    .await
    .unwrap();
    let H3Acquisition::Reuse(reused) = result.unwrap().unwrap() else {
        panic!("expected a warm claim while the route was at capacity")
    };
    assert_eq!(reused.physical_id, first.physical_id);
    until(|| pool.snapshot().connections == 1).await;
    assert_eq!(pool.snapshot().in_flight_requests, 2);
}

#[tokio::test]
async fn tokio_h3_cold_failure_cannot_claim_an_unlisted_warm_sender() {
    let (pair, _warm, _peer) = Pair::with_warm_first(2).await;
    let (result, ()) = timeout(
        Duration::from_secs(5),
        join(
            pair.dial_cold(pair.endpoints(), &[pair.b.address], /* reuse */ true),
            async { pair.backup.accept().await.unwrap().refuse() },
        ),
    )
    .await
    .unwrap();
    assert!(matches!(result, Err(error) if error.remote_addr() == Some(pair.b.address)));
    assert_eq!(pair.service.pool().snapshot().in_flight_requests, 1);
}

#[tokio::test]
async fn tokio_h3_cold_failure_cannot_claim_a_replacement_generation() {
    let (pair, original, _peer) = Pair::with_warm_first(0).await;
    let service = &pair.service;
    let pool = service.pool();
    let addresses = [service.a.address, pair.b.address];
    let (result, (new, _new_peer)) = timeout(
        Duration::from_secs(5),
        join(
            pair.dial_cold(pair.endpoints(), &addresses, /* reuse */ true),
            async {
                let pending = pair.backup.accept().await.unwrap();
                let replacement = Member {
                    generation: 3,
                    ..service.a
                };
                pool.publish_members(&service.key.origin, &[replacement, pair.b]);
                let (conn, peer) = service.connect(|| {}).await;
                let new = publish_sender(pool, &service.key, conn.unwrap());
                assert_eq!(new.member, Some((&replacement).into()));
                pending.refuse();
                (new, peer)
            },
        ),
    )
    .await
    .unwrap();
    assert_ne!(original.physical_id, new.physical_id);
    assert!(matches!(result, Err(error) if error.remote_addr() == Some(pair.b.address)));
    assert_eq!(pool.snapshot().in_flight_requests, 2);
}

#[tokio::test]
async fn tokio_h3_certificate_failure_never_falls_back_to_a_warm_sender() {
    let (pair, _warm, _peer) = Pair::with_warm_first(2).await;
    let tls = RustlsConnector::with_webpki_roots();
    let config = Http3Config::new().initial_rtt(Duration::from_millis(10));
    let endpoints = Endpoints::new_with::<DevPollRuntime>(
        crate::clock::LazyMonoClock::for_runtime::<DevPollRuntime>(),
        tls.config().clone(),
        crate::h3_transport::UdpBindOptions::from_local(None),
        /* finite */ true,
        Some(&config),
        None,
        false,
    )
    .unwrap();
    let addresses = [pair.service.a.address, pair.b.address];
    let (result, ()) = timeout(
        Duration::from_secs(5),
        join(
            pair.dial_cold(&endpoints, &addresses, /* reuse */ true),
            async {
                let _ = pair.backup.accept().await.unwrap().await;
            },
        ),
    )
    .await
    .unwrap();
    let Err(error) = result else {
        panic!("expected a certificate error")
    };
    assert_eq!(error.remote_addr(), Some(pair.b.address));
    assert!(matches!(
        error.http_protocol(),
        Some(crate::HttpProtocolError::QuicTransport {
            origin: crate::PeerOrigin::Local,
            error_code,
            ..
        }) if (0x100..0x200).contains(error_code)
    ));
    assert_eq!(pair.service.pool().snapshot().in_flight_requests, 1);
}

#[tokio::test]
async fn tokio_h3_fresh_only_dial_never_borrows_a_warm_stream() {
    let (pair, warm, _peer) = Pair::with_warm_first(2).await;
    let service = &pair.service;
    let addresses = [service.a.address, pair.b.address];
    let (result, ()) = timeout(
        Duration::from_secs(5),
        join(
            pair.dial_cold(pair.endpoints(), &addresses, /* reuse */ false),
            async {
                pair.backup.accept().await.unwrap().refuse();
                service.peer.accept().await.unwrap().refuse();
            },
        ),
    )
    .await
    .unwrap();
    assert!(matches!(result, Err(error) if error.remote_addr() == Some(service.a.address)));
    assert_eq!(
        reuse(service.pool(), &service.key, service.a)
            .await
            .physical_id,
        warm.physical_id
    );
}

#[tokio::test]
async fn tokio_h3_incompatible_first_family_can_still_claim_the_only_warm_sender() {
    let service = Service::new(2, 2, 2);
    let pool = service.pool();
    let (first, _peer) = service.open().await;
    let v6 = Member {
        address: (Ipv6Addr::LOCALHOST, service.a.address.port()).into(),
        ..member(2, 2)
    };
    pool.publish_members(&service.key.origin, &[v6, service.a]);
    let TcpAdmission::Dial(mut dials, mut active) = next(pool, &service.key).await else {
        panic!("expected the idle IPv6 member")
    };
    assert_eq!(dials.member_address(), Some(v6.address));
    let tls = RustlsConnector::danger_accept_invalid_certs();
    let config = Http3Config::new().initial_rtt(Duration::from_millis(10));
    let endpoints = Endpoints::new_with::<DevPollRuntime>(
        crate::clock::LazyMonoClock::for_runtime::<DevPollRuntime>(),
        tls.config().clone(),
        crate::h3_transport::UdpBindOptions::from_local(Some(Ipv4Addr::LOCALHOST.into())),
        /* finite */ true,
        Some(&config),
        None,
        false,
    )
    .unwrap();
    let result = h3_transport::connect_h3_addrs::<DevPollRuntime>(
        &endpoints,
        &mut dials,
        &mut active,
        DialTarget {
            deadline: DispatchDeadline::none(),
            addrs: &[v6.address, service.a.address],
            server_name: "localhost",
            is_current: || true,
            zero_rtt_key: None,
            allow_zero_rtt: false,
        },
        /* retain_peer_chain */ false,
        None,
        || panic!("unexpected new handshake"),
    )
    .await
    .unwrap();
    let Some(H3Acquisition::Reuse(sender)) = result else {
        panic!("expected IPv4 reuse")
    };
    assert_eq!(sender.physical_id, first.physical_id);
    assert_eq!(pool.snapshot().connections, 1);
}
