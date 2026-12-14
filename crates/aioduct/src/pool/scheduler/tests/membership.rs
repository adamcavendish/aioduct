//! Exercise the native pool directly. No public request selects a member yet.

use std::time::Duration;

use http::uri::Scheme;

use super::poll;
use crate::AioductError;
use crate::client::AttemptTimeouts;
use crate::endpoint_discovery::membership::Member;
use crate::observer::SendAttemptObserver;
use crate::pool::{ConnectionPool, PoolKey, ProtocolHint, TcpAdmission, TcpReuse};
use crate::runtime::RuntimeCompletion;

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
    assert!(old.start().await.is_err());
    assert!(old.h1_redial().start().await.is_err());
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
    let (candidate, ticket, receipt) = dials.start().await.unwrap();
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
    assert!(next.start().await.is_err());
    assert_eq!(pool.snapshot().connections, 0);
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
