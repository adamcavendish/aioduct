//! Exercise the native pool directly. No public request selects a member yet.

use std::io;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Waker};
use std::time::{Duration, Instant};

use http::uri::Scheme;

use super::{Acquire, Acquired, Scheduler, WakeCount, poll, take};
use crate::AioductError;
use crate::body::RequestBodySend;
use crate::client::AttemptTimeouts;
use crate::endpoint_discovery::membership::Member;
use crate::observer::SendAttemptObserver;
use crate::pool::{ConnectionPool, PoolKey, ProtocolHint, TcpAdmission, TcpReuse};
use crate::runtime::RuntimeCompletion;
use crate::timeout::race_deadline;

fn key() -> PoolKey {
    PoolKey::new(Scheme::HTTPS, "service.test".parse().unwrap())
}

fn member(ip: u8, generation: u64) -> Member {
    Member {
        address: ([192, 0, 2, ip], 443).into(),
        generation,
        sources: Default::default(),
    }
}

fn ticket<T>(physical: &Scheduler<T>, key: &PoolKey, selected: &Member) -> Acquire<T> {
    let mut ticket = physical.acquire_tcp(
        key.clone(),
        /* reuse */ true,
        None,
        /* queue */ true,
    );
    ticket.member = Some(selected.into());
    ticket
}

async fn acquire<R: RuntimeCompletion, B: 'static>(
    pool: &ConnectionPool<B>,
    key: &PoolKey,
    selected: Member,
) -> Result<TcpAdmission<B>, AioductError> {
    let mut budget = AttemptTimeouts::new(Some(Duration::from_secs(30)), None).start_connection();
    pool.acquire_tcp::<R, SendAttemptObserver>(
        key,
        TcpReuse::Member {
            selected: &selected,
            reuse: true,
        },
        &mut budget,
        None,
    )
    .await
}

async fn negotiation<R: RuntimeCompletion, B: 'static>(pool: &ConnectionPool<B>) {
    let key = key();
    let mut explicit = key.clone();
    explicit.protocol = ProtocolHint::Http2;
    let (a, b, next) = (member(1, 1), member(2, 2), member(2, 3));
    pool.publish_tcp_members(&key.origin, &[a, b]);
    let TcpAdmission::Dial(first, _owner) = acquire::<R, _>(pool, &key, a).await.unwrap() else {
        panic!()
    };
    let mut follower = Box::pin(acquire::<R, _>(pool, &explicit, a));
    assert!(poll(&mut follower).is_pending());
    let TcpAdmission::Dial(old, old_owner) = acquire::<R, _>(pool, &key, b).await.unwrap() else {
        panic!()
    };
    assert_eq!(first.member_address(), Some(a.address));
    assert_eq!(old.member_address(), Some(b.address));
    assert_eq!(pool.snapshot().connections, 2);
    assert_eq!(pool.snapshot().waiters, 1);
    let mut displaced = Box::pin(acquire::<R, _>(pool, &explicit, b));
    assert!(poll(&mut displaced).is_pending());
    let physical = pool.inner.lock().unwrap().physical.clone();
    let tickets = physical.lock().waiter_deadlines.clone();
    assert_eq!(tickets.len(), 2);
    assert!(pool.wait_for_discovery(key.clone(), None).is_err());

    // Only B changes generation. A's negotiation and both tickets survive.
    pool.publish_tcp_members(&key.origin, &[next, a]);
    assert_eq!(physical.lock().waiter_deadlines, tickets);
    assert!(old.start::<R>().await.is_err());
    assert!(old.h1_redial().start::<R>().await.is_err());
    drop(old_owner);
    assert!(poll(&mut follower).is_pending());
    let TcpAdmission::Dial(replacement, _active) = displaced.await.unwrap() else {
        panic!()
    };
    assert_eq!(replacement.member_address(), Some(next.address));
    assert_eq!(physical.lock().negotiating.len(), 2);
    assert!(acquire::<R, _>(pool, &key, b).await.is_err());
    drop(first);
    drop(follower);
    drop(replacement);
    assert_eq!(pool.snapshot().connections, 0);
    assert!(physical.lock().negotiating.is_empty());
}

async fn disposal<R: RuntimeCompletion, B: 'static>(pool: &ConnectionPool<B>) {
    let key = key();
    let (a, b) = (member(1, 1), member(2, 2));
    pool.publish_tcp_members(&key.origin, &[a, b]);
    let TcpAdmission::Dial(dials, _owner) = acquire::<R, _>(pool, &key, b).await.unwrap() else {
        panic!()
    };
    let (candidate, ticket, receipt) = dials.start::<R>().await.unwrap();
    let (mut lifetime, returned) = ticket.start().unwrap();
    let mut waiting = Box::pin(acquire::<R, _>(pool, &key, a));
    assert!(poll(&mut waiting).is_pending());
    pool.publish_tcp_members(&key.origin, &[a]);
    lifetime.close_requested().await;
    assert_eq!(pool.snapshot().draining_connections, 1);
    drop(candidate);
    assert!(poll(&mut waiting).is_pending());
    lifetime.finish(Ok(()));
    returned.send(()).unwrap();
    receipt.await;
    let TcpAdmission::Dial(next, _active) = waiting.await.unwrap() else {
        panic!()
    };
    assert_eq!(next.member_address(), Some(a.address));
    assert_eq!(pool.snapshot().connections, 1);
    pool.publish_tcp_members(&key.origin, &[]);
    assert!(next.start::<R>().await.is_err());
    assert_eq!(pool.snapshot().connections, 0);
}

async fn expires_while_queued<R: RuntimeCompletion, B: 'static>(pool: &ConnectionPool<B>) {
    let key = key();
    let (a, b) = (member(1, 1), member(2, 2));
    pool.publish_tcp_members(&key.origin, &[a, b]);
    let _held = acquire::<R, _>(pool, &key, a).await.unwrap();
    let mut budget = AttemptTimeouts::default().start_connection();
    let mut waiting = Box::pin(pool.acquire_tcp::<R, SendAttemptObserver>(
        &key,
        TcpReuse::Member {
            selected: &a,
            reuse: true,
        },
        &mut budget,
        None,
    ));
    assert!(poll(&mut waiting).is_pending());
    let physical = pool.inner.lock().unwrap().physical.clone();
    assert!(physical.lock().waiter_deadlines.is_empty());
    let ticket = *physical.lock().waiters.first_key_value().unwrap().0;
    // Shorten the cutoff of A without withdrawing it. There will be no
    // more publications or capacity notifications to unblock this waiter.
    let until = Instant::now() + Duration::from_millis(40);
    pool.tcp_publisher(&key.origin)
        .publish([(&a, Some(until)), (&b, None)].into_iter())
        .run();
    assert!(physical.lock().waiters.contains_key(&ticket));
    let TcpAdmission::Dial(next, _owner) = waiting.await.unwrap() else {
        panic!("expected a dial on the other family");
    };
    assert!(Instant::now() >= until);
    assert_eq!(next.member_address(), Some(b.address));
    assert_eq!(pool.snapshot().waiters, 0);
}

async fn redial_expiry<R: RuntimeCompletion, B: 'static>(pool: &ConnectionPool<B>) {
    let key = key();
    let a = member(1, 1);
    pool.publish_tcp_members(&key.origin, &[a]);
    let TcpAdmission::Dial(held, _owner) = acquire::<R, _>(pool, &key, a).await.unwrap() else {
        panic!("expected a dial");
    };
    let redial = held.h1_redial();
    let mut waiting = Box::pin(redial.start::<R>());
    let wakes = Arc::new(WakeCount::default());
    let waker = Waker::from(wakes.clone());
    assert!(
        waiting
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    let until = Instant::now() + Duration::from_millis(40);
    pool.tcp_publisher(&key.origin)
        .publish([(&a, Some(until))].into_iter())
        .run();
    assert_ne!(wakes.0.load(Ordering::SeqCst), 0, "cutoff shortened");

    // The original dial still owns the only slot. No more events can wake us.
    let result = race_deadline(waiting, R::sleep(Duration::from_secs(3))).await;
    assert!(matches!(result, Some(Err(e)) if e.kind() == io::ErrorKind::AddrNotAvailable));
    assert!(Instant::now() >= until);
    assert_eq!(pool.snapshot().connections, 1);
}

#[test]
fn a_live_renewal_keeps_waiters_asleep_but_shortening_wakes_them() {
    let pool = ConnectionPool::<RequestBodySend>::new()
        .with_max_active_per_host(NonZeroUsize::new(1))
        .with_tcp_wait(None, 1, 2, |_| {})
        .unwrap();
    let key = key();
    let a = member(1, 1);
    let publisher = pool.tcp_publisher(&key.origin);
    let publish = |until| publisher.publish([(&a, until)].into_iter()).run();
    let until = Instant::now() + Duration::from_secs(60);
    publish(Some(until));
    let physical = pool.inner.lock().unwrap().physical.clone();
    let _held = take(&mut ticket(&physical, &key, &a));
    let mut parked = ticket(&physical, &key, &a);
    let wakes = Arc::new(WakeCount::default());
    let waker = Waker::from(wakes.clone());
    assert!(
        Pin::new(&mut parked)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    publish(Some(until + Duration::from_secs(60)));
    publish(None);
    assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
    publish(Some(until));
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
    assert!(poll(&mut parked).is_pending());
    assert_eq!(parked.member_until, Some(until));
}

#[test]
fn a_ticket_parked_across_an_empty_view_keeps_priority_on_readdition() {
    let pool = ConnectionPool::<RequestBodySend>::new()
        .with_max_active_per_host(NonZeroUsize::new(1))
        .with_tcp_wait(None, 1, 2, |_| {})
        .unwrap();
    let key = key();
    let (old, new) = (member(1, 1), member(1, 2));
    pool.publish_tcp_members(&key.origin, &[old]);
    let physical = pool.inner.lock().unwrap().physical.clone();
    let _held = take(&mut ticket(&physical, &key, &old));
    let mut parked = ticket(&physical, &key, &old);
    assert!(poll(&mut parked).is_pending());
    pool.publish_tcp_members(&key.origin, &[]);
    pool.publish_tcp_members(&key.origin, &[new]);
    assert!(
        physical.lock().waiters[&parked.ticket.unwrap()]
            .assignment
            .is_some()
    );
    let mut later = ticket(&physical, &key, &new);
    assert!(poll(&mut later).is_pending());
    let Acquired::Dial(claimed) = take(&mut parked) else {
        panic!("expected a dial for the new generation");
    };
    assert_eq!(claimed.member, Some((&new).into()));
}

mod contract {
    macro_rules! runtime_cases {
        ($name:ident, $runtime:ident, $client:ident, $build:ident) => {
            mod $name {
                mod core {
                    use super::super::super::*;
                    use crate::runtime::$runtime;
                    use crate::$client;

                    #[test]
                    fn expiry_wakes_a_queued_ticket_without_an_additional_dns_answer() {
                        $runtime::block_on(async {
                            let client = $client::builder()
                                .pool_max_connections_per_key(2)
                                .$build()
                                .unwrap();
                            expires_while_queued::<$runtime, _>(&client.core.pool).await;
                        })
                        .unwrap();
                    }

                    #[test]
                    fn a_redial_waiting_for_capacity_observes_a_shortened_cutoff() {
                        $runtime::block_on(async {
                            let client = $client::builder()
                                .pool_max_connections_per_key(1)
                                .$build()
                                .unwrap();
                            redial_expiry::<$runtime, _>(&client.core.pool).await;
                        })
                        .unwrap();
                    }

                    #[test]
                    fn negotiation_is_scoped_to_the_selected_generation() {
                        $runtime::block_on(async {
                            let client = $client::builder()
                                .pool_max_connections_per_key(2)
                                .pool_max_waiters(2)
                                .$build()
                                .unwrap();
                            negotiation::<$runtime, _>(&client.core.pool).await;
                        })
                        .unwrap();
                    }

                    #[test]
                    fn withdrawal_keeps_the_route_charged_through_disposal() {
                        $runtime::block_on(async {
                            let client = $client::builder()
                                .pool_max_connections_per_key(1)
                                .$build()
                                .unwrap();
                            disposal::<$runtime, _>(&client.core.pool).await;
                        })
                        .unwrap();
                    }
                }
            }
        };
    }
    #[cfg(feature = "tokio")]
    runtime_cases!(tokio, TokioRuntime, TokioClient, build);
    #[cfg(feature = "smol")]
    runtime_cases!(smol, SmolRuntime, SmolClient, build);
    #[cfg(feature = "compio")]
    runtime_cases!(compio, CompioRuntime, CompioClient, build_local);
}

#[cfg(feature = "tokio")]
mod senders;
