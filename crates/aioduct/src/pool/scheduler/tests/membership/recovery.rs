//! Exercise real multiplexed senders on each runtime. The peer executor
//! only drives the server side of each connection.

use std::task::Poll;

use aioduct_test_server::{TokioIo, peer_runtime};

use super::*;
use crate::pool::PooledConnection;
use crate::pool::scheduler::{Assignment, Balance, Candidates};

#[cfg(all(
    feature = "http3",
    feature = "rustls",
    any(feature = "tokio", feature = "smol")
))]
mod quic;

async fn recover<R: RuntimeCompletion, B: 'static>(
    pool: &ConnectionPool<B>,
    key: &PoolKey,
    peers: &RecoveryPeers,
    family: AddressFamily,
) -> TcpAdmission<B> {
    balanced_with_peers::<R, _>(pool, key, family, /* reuse */ true, peers.clone())
        .await
        .unwrap()
}

fn scheduler<B>(pool: &ConnectionPool<B>) -> Scheduler<PooledConnection<B>> {
    pool.inner.lock().unwrap().physical.clone()
}

// The runtime-specific caller spawns the exchange watcher before publication.
fn publish<B: 'static>(
    pool: &ConnectionPool<B>,
    key: &PoolKey,
    mut conn: PooledConnection<B>,
) -> PooledConnection<B> {
    let permit = conn.take_active_stream_permit();
    let first = conn.clone_multiplex_sender(permit).unwrap();
    conn.key = None;
    pool.checkin(key.clone(), conn);
    first
}

mod contract {
    macro_rules! runtime_cases {
        (
            $name:ident, $runtime:ident, $body:ident,
            $scheduler:ident, $spawn:ident, $executor:ident
        ) => {
            mod $name {
                mod core {
                    use super::super::super::*;
                    use crate::runtime::executor::$executor;
                    use crate::runtime::task_group::TaskGroup;
                    use crate::runtime::{$runtime as R, $scheduler};

                    type Pool = ConnectionPool<$body>;
                    type Connection = PooledConnection<$body>;

                    fn pool(cap: usize, streams: usize) -> Pool {
                        Pool::new_with_clock(R::now)
                            .with_max_active_per_host(NonZeroUsize::new(cap))
                            .with_max_active_streams_per_connection(NonZeroUsize::new(streams))
                            .with_tcp_wait(Some(Duration::from_secs(5)), 1, 8, |_| {})
                            .unwrap()
                    }

                    async fn make_h2_conn(group: TaskGroup) -> Connection {
                        let (client, server) = ::tokio::io::duplex(65536);
                        peer_runtime().spawn(async move {
                            if let Ok(mut peer) = h2::server::handshake(server).await {
                                // Keep the connection open while the pool assigns streams.
                                let _ = peer.accept().await;
                            }
                        });
                        let (sender, driver) = hyper::client::conn::http2::handshake(
                            $executor::<R>(),
                            TokioIo::new(client),
                        )
                        .await
                        .unwrap();
                        let task = group.track(async move { let _ = driver.await; }).unwrap();
                        R::$spawn(task);
                        let mut conn = Connection::new_h2(sender);
                        conn.task_group = Some(group);
                        conn
                    }

                    async fn finish_dial(
                        pool: &Pool,
                        key: &PoolKey,
                        admission: TcpAdmission<$body>,
                    ) -> Connection {
                        let selected = address(&admission);
                        let TcpAdmission::Dial(dials, mut active) = admission else {
                            panic!("expected a new H2 connection");
                        };
                        let (candidate, _ticket, _receipt) = dials.start::<R>().await.unwrap();
                        let mut conn = make_h2_conn(candidate.group()).await;
                        conn.remote_addr = Some(selected);
                        assert!(candidate.attach(&mut conn));
                        pool.attach_active_reservation(&mut conn, &mut active);
                        R::$spawn(pool.track_exchanges(key, &mut conn, true));
                        let first = publish(pool, key, conn);
                        active.established(&first);
                        first
                    }

                    async fn establish(pool: &Pool, key: &PoolKey, member: Member) -> Connection {
                        let dial = acquire::<R, _>(pool, key, member).await.unwrap();
                        assert_eq!(address(&dial), member.address);
                        finish_dial(pool, key, dial).await
                    }

                    async fn occupied_pair(
                        pool: &Pool,
                        key: &PoolKey,
                        a: Member,
                        b: Member,
                    ) -> (Connection, Connection, RecoveryPeers) {
                        let first = establish(pool, key, a).await;
                        let second = establish(pool, key, b).await;
                        let mut peers = RecoveryPeers::default();
                        peers.record(&first);
                        (first, second, peers)
                    }

                    #[test]
                    fn recovery_can_dial_the_other_family_when_a_preferred_sender_is_full() {
                        R::block_on(async {
                            let (a, c) = (member(1, 1), member(3, 3));
                            let b = Member {
                                address: ([0u16, 0, 0, 0, 0, 0, 0, 1], 443).into(),
                                ..member(2, 2)
                            };
                            for queued in [false, true] {
                                let pool = pool(3, 1);
                                let key = key();
                                pool.publish_members(&key.origin, &[a, b, c]);
                                let (first, _full, peers) = occupied_pair(&pool, &key, a, c).await;
                                let mut waiting = Box::pin(recover::<R, _>(
                                    &pool, &key, &peers, AddressFamily::PreferIpv4,
                                ));
                                if queued {
                                    // Release the last slot before A regains credit.
                                    let spare = balanced::<R, _>(
                                        &pool, &key, AddressFamily::Any, true,
                                    ).await.unwrap();
                                    assert_eq!(address(&spare), b.address);
                                    assert!(poll(&mut waiting).is_pending());
                                    drop(spare);
                                }
                                drop(first);
                                let admission = waiting.await;
                                assert_eq!(address(&admission), b.address);
                                assert!(matches!(admission, TcpAdmission::Dial(..)));
                            }
                        })
                        .unwrap();
                    }

                    #[test]
                    fn recovery_yields_a_reserved_redial_to_new_credit_on_an_untried_peer() {
                        R::block_on(async {
                            let pool = pool(2, 2);
                            let key = key();
                            let (a, b) = (member(1, 1), member(2, 2));
                            pool.publish_members(&key.origin, &[a, b]);
                            let mut peers = RecoveryPeers::default();
                            let mut previous = make_h2_conn(TaskGroup::default()).await;
                            previous.member = Some((&a).into());
                            peers.record(&previous);
                            let first = acquire::<R, _>(&pool, &key, a).await.unwrap();
                            let other = acquire::<R, _>(&pool, &key, b).await.unwrap();
                            let mut waiting = Box::pin(recover::<R, _>(
                                &pool, &key, &peers, AddressFamily::Any,
                            ));
                            assert!(poll(&mut waiting).is_pending());
                            drop(first);
                            {
                                let physical = scheduler(&pool);
                                let state = physical.lock();
                                let waiter = state.waiters.first_key_value().unwrap().1;
                                assert!(matches!(waiter.assignment, Some(Assignment::Dial(_))));
                                assert_eq!(waiter.member, Some((&a).into()));
                            }
                            let sender = finish_dial(&pool, &key, other).await;
                            let TcpAdmission::Reuse(conn) = waiting.await else {
                                panic!("B published a reusable stream before claim");
                            };
                            assert_eq!(conn.physical_id, sender.physical_id);
                            assert_eq!(pool.snapshot().connections, 1);
                        })
                        .unwrap();
                    }

                    #[test]
                    fn recovery_rechecks_an_unclaimed_stream_after_withdrawal() {
                        R::block_on(async {
                            let pool = pool(2, 1);
                            let key = key();
                            let (a, b) = (member(1, 1), member(2, 2));
                            pool.publish_members(&key.origin, &[a, b]);
                            let (first, second, peers) = occupied_pair(&pool, &key, a, b).await;
                            let mut waiting = Box::pin(recover::<R, _>(
                                &pool, &key, &peers, AddressFamily::Any,
                            ));
                            assert!(poll(&mut waiting).is_pending());
                            let physical = scheduler(&pool);
                            let id = *physical.lock().waiters.first_key_value().unwrap().0;
                            let original = first.physical_id.unwrap();
                            drop(first);
                            let mut effects = Default::default();
                            physical.lock().schedule_key(&key, None, &mut effects);
                            effects.run();
                            assert!(matches!(
                                physical.lock().waiters[&id].assignment,
                                Some(Assignment::Stream(stream, _)) if stream == original
                            ));
                            pool.publish_members(&key.origin, &[b]);
                            assert!(poll(&mut waiting).is_pending());
                            assert!(physical.lock().waiters.contains_key(&id));
                            drop(second);
                            let Poll::Ready(TcpAdmission::Reuse(conn)) = poll(&mut waiting) else {
                                panic!("the original ticket must take the remaining member");
                            };
                            assert_eq!(conn.remote_addr, Some(b.address));
                        })
                        .unwrap();
                    }

                    #[test]
                    fn recovery_ranks_untried_backups_before_the_previous_peer() {
                        R::block_on(async {
                            let pool = pool(0, 1);
                            let key = key();
                            let (a, b, c) = (member(1, 1), member(2, 2), member(3, 3));
                            pool.publish_members(&key.origin, &[a, b, c]);
                            let first = establish(&pool, &key, a).await;
                            let mut balance = Balance {
                                family: AddressFamily::Any,
                                tried: Default::default(),
                                recovery_peers: RecoveryPeers::default(),
                            };
                            balance.recovery_peers.record(&first);
                            let (order, _) = scheduler(&pool).lock().dial_order(
                                &key,
                                (&b).into(),
                                Candidates::Fresh,
                                Some(&balance),
                                |_| true,
                            );
                            assert_eq!(order, [(&b).into(), (&c).into(), (&a).into()]);
                        })
                        .unwrap();
                    }

                    #[test]
                    fn recovery_prefers_untried_credit_but_can_take_the_only_available_stream() {
                        R::block_on(async {
                            for release_previous in [false, true] {
                                let pool = pool(2, 1);
                                let key = key();
                                let (a, b) = (member(1, 1), member(2, 2));
                                pool.publish_members(&key.origin, &[a, b]);
                                let (first, second, peers) = occupied_pair(&pool, &key, a, b).await;
                                let mut waiting = Box::pin(recover::<R, _>(
                                    &pool, &key, &peers, AddressFamily::Any,
                                ));
                                assert!(poll(&mut waiting).is_pending());
                                let mut follower = Box::pin(balanced::<R, _>(
                                    &pool, &key, AddressFamily::Any, true,
                                ));
                                assert!(poll(&mut follower).is_pending());
                                let (release, held) = if release_previous {
                                    (first, second)
                                } else {
                                    (second, first)
                                };
                                let id = release.physical_id;
                                drop(release);
                                assert!(poll(&mut follower).is_pending());
                                let Poll::Ready(TcpAdmission::Reuse(conn)) = poll(&mut waiting) else {
                                    panic!("the first ticket should use the only free stream");
                                };
                                assert_eq!(conn.physical_id, id);
                                drop(held);
                                assert!(matches!(follower.await.unwrap(), TcpAdmission::Reuse(_)));
                                assert_eq!(pool.snapshot().waiters, 0);
                            }
                        })
                        .unwrap();
                    }

                    #[test]
                    fn recovery_prefers_a_busy_untried_peer_and_forgets_replaced_generations() {
                        R::block_on(async {
                            let pool = pool(3, 3);
                            let key = key();
                            let (a, b) = (member(1, 1), member(2, 2));
                            pool.publish_members(&key.origin, &[a, b]);
                            let first = establish(&pool, &key, a).await;
                            let held = establish(&pool, &key, b).await;
                            let mut peers = RecoveryPeers::default();
                            peers.record(&first);
                            drop(first);
                            let next = || recover::<R, _>(&pool, &key, &peers, AddressFamily::Any);
                            let TcpAdmission::Reuse(conn) = next().await else {
                                panic!("B has spare credit")
                            };
                            assert_eq!(conn.physical_id, held.physical_id);
                            drop(conn);
                            pool.publish_members(&key.origin, &[b]);
                            pool.publish_members(&key.origin, &[member(1, 3), b]);
                            assert_eq!(address(&next().await), a.address);
                            drop(held);
                        })
                        .unwrap();
                    }
                }
            }
        };
    }

    #[cfg(feature = "tokio")]
    runtime_cases!(
        tokio,
        TokioRuntime,
        BoxBodySend,
        RuntimePoll,
        spawn_send,
        poll_executor
    );
    #[cfg(feature = "smol")]
    runtime_cases!(
        smol,
        SmolRuntime,
        BoxBodySend,
        RuntimePoll,
        spawn_send,
        poll_executor
    );
    #[cfg(feature = "compio")]
    runtime_cases!(
        compio,
        CompioRuntime,
        BoxBodyLocal,
        RuntimeLocal,
        spawn_local,
        completion_executor
    );
}
