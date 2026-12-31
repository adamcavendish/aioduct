//! Exercise admission and receipt retention through the public client.

use super::{Scheduler, charged, hyper};
use crate::pool::ConnectionPool;
use crate::runtime::{ConnectorLocal, ConnectorSend, RuntimeCompletion, TransportLifetime};
use futures_channel::oneshot;
use std::io::{self, Read};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

mod body;
#[cfg(feature = "rustls")]
mod churn;
mod fifo;
mod h2_admission;
#[cfg(feature = "rustls")]
mod mixed;
mod peer_credit;
mod persistence;
mod upgrade;

const URL: &str = "http://pool.test/";
type Cleanup = (TcpStream, TransportLifetime);

#[derive(Clone)]
struct DelayedFailure<C> {
    inner: C,
    first: SocketAddr,
    wait_for_cancel: bool,
    calls: Arc<AtomicUsize>,
    cleanup: Arc<Mutex<Option<oneshot::Sender<Cleanup>>>>,
}

impl<C> DelayedFailure<C> {
    async fn route(
        &self,
        addr: SocketAddr,
        mut lifetime: TransportLifetime,
    ) -> io::Result<TransportLifetime> {
        let previous = self.calls.fetch_add(1, Ordering::SeqCst);
        if addr != self.first || previous != 0 {
            return Ok(lifetime);
        }
        let socket = TcpStream::connect(addr).unwrap();
        if self.wait_for_cancel {
            lifetime.close_requested().await;
        }
        let send = self.cleanup.lock().unwrap().take().unwrap();
        assert!(send.send((socket, lifetime)).is_ok());
        Err(io::Error::other("failed dial retaining its socket"))
    }
}

impl<C: ConnectorSend> ConnectorSend for DelayedFailure<C> {
    type Stream = C::Stream;

    async fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<C::Stream> {
        self.inner
            .connect(addr, self.route(addr, lifetime).await?)
            .await
    }
}

impl<C: ConnectorLocal> ConnectorLocal for DelayedFailure<C> {
    type Stream = C::Stream;

    async fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<C::Stream> {
        self.inner
            .connect(addr, self.route(addr, lifetime).await?)
            .await
    }
}

fn finish((socket, lifetime): Cleanup, listener: &TcpListener) {
    let (mut peer, _) = listener.accept().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    drop(socket);
    lifetime.finish(Ok(()));
    assert_eq!(peer.read(&mut [0]).unwrap(), 0);
}

async fn until<R: RuntimeCompletion>(ready: impl Fn() -> bool) {
    let mut yields = 0u8;
    while !ready() {
        if yields < 4 {
            yields += 1;
            let mut yielded = false;
            std::future::poll_fn(|cx| {
                if yielded {
                    std::task::Poll::Ready(())
                } else {
                    yielded = true;
                    cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                }
            })
            .await;
        } else {
            R::sleep(Duration::from_millis(1)).await;
        }
    }
}

fn wake_reaper<T>(physical: &Scheduler<T>, effects: &mut super::Effects<T>) {
    #[cfg(feature = "rustls")]
    physical.wake_reaper(effects);
    #[cfg(not(feature = "rustls"))]
    {
        let state = physical.0.lock().unwrap_or_else(|e| e.into_inner());
        effects.extend_notify(state.deadline_changed.iter().cloned());
    }
}

/// Bring every queued waiter's deadline forward to `now` and wake the real
/// reaper so tests exercise reaper-driven `PoolWaitTimeout` without sleeping.
pub(super) fn make_waiters_due<T>(physical: &Scheduler<T>) {
    {
        let mut state = physical.0.lock().unwrap();
        assert_eq!(state.waiter_deadlines.len(), state.waiters.len());
        let now = physical.now();
        for (deadline, id) in std::mem::take(&mut state.waiter_deadlines) {
            let waiter = state.waiters.get_mut(&id).unwrap();
            assert_eq!(waiter.deadline, Some(deadline));
            waiter.deadline = Some(now);
            state.waiter_deadlines.insert((now, id));
        }
    }
    let mut effects = super::Effects::default();
    wake_reaper(physical, &mut effects);
    effects.run();
}

/// Backdate physical and cached creation timestamps past `pool_max_lifetime`
/// and wake the real reaper so lifetime eviction runs immediately.
pub(super) fn expire_lifetime_now<B: 'static>(pool: &ConnectionPool<B>) {
    let mut effects = super::Effects::default();
    {
        let mut inner = pool.inner.lock().unwrap();
        let now = inner.now();
        let lifetime = inner
            .max_lifetime
            .expect("expire_lifetime_now requires pool_max_lifetime");
        let past = now.minus(lifetime).minus(Duration::from_secs(1));
        {
            let mut state = inner.physical.0.lock().unwrap();
            for record in state.physical.values_mut() {
                record.created = past;
            }
            for queue in state.cached.values_mut() {
                for entry in queue.iter_mut() {
                    entry.connection.created_at = past;
                }
            }
        }
        inner.next_expiry = Some(now);
        wake_reaper(&inner.physical, &mut effects);
    }
    effects.run();
}

/// Backdate H1 physical/cached `idle_since` timestamps past `pool_idle_timeout`
/// and wake the real reaper so idle eviction runs immediately.
#[cfg(feature = "tokio")]
pub(super) fn expire_idle_now<B: 'static>(pool: &ConnectionPool<B>) {
    let mut effects = super::Effects::default();
    {
        let mut inner = pool.inner.lock().unwrap();
        let now = inner.now();
        let past = now.minus(inner.idle_timeout).minus(Duration::from_secs(1));
        {
            let mut state = inner.physical.0.lock().unwrap();
            for record in state.physical.values_mut() {
                record.idle_since = past;
            }
            for queue in state.cached.values_mut() {
                for entry in queue.iter_mut() {
                    entry.idle_since = past;
                }
            }
        }
        inner.next_expiry = Some(now);
        wake_reaper(&inner.physical, &mut effects);
    }
    effects.run();
}

async fn exercise<R: RuntimeCompletion, B: 'static>(
    pool: &ConnectionPool<B>,
    limit: usize,
    calls: &AtomicUsize,
    listener: TcpListener,
    cleanup: oneshot::Receiver<Cleanup>,
    request: impl AsyncFn() -> Result<String, crate::AioductError>,
) {
    let physical = pool.inner.lock().unwrap().physical.clone();
    let mut held = None;
    if limit == 1 {
        let (response, ()) = futures_util::future::join(request(), async {
            let failed = cleanup.await.unwrap();
            until::<R>(|| !physical.0.lock().unwrap().dial_capacity.is_empty()).await;
            assert_eq!(charged(&physical), 1);
            let stats = pool.snapshot();
            assert_eq!(
                (
                    stats.connections,
                    stats.draining_connections,
                    stats.in_flight_requests
                ),
                (1, 1, 0)
            );
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            let refused = request().await.unwrap_err();
            assert_eq!(refused.pool_limit_value(), Some(1));
            finish(failed, &listener);
        })
        .await;
        assert_eq!(response.unwrap(), "ok");
    } else {
        // The winning response is delivered before the losing socket closes.
        assert_eq!(request().await.unwrap(), "ok");
        held = Some(cleanup.await.unwrap());
    }

    until::<R>(|| !pool.inner.lock().unwrap().physical.lock().cached.is_empty()).await;
    let (key, winner) = {
        let inner = pool.inner.lock().unwrap();
        let cache = inner.physical.lock();
        let (key, entries) = cache.cached.iter().next().unwrap();
        (key.clone(), entries[0].connection.physical_id.unwrap())
    };
    assert_eq!(charged(&physical), limit);
    assert!(physical.0.lock().unwrap().physical.contains_key(&winner));
    assert_eq!(request().await.unwrap(), "ok");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "H1 reused the winner at capacity"
    );

    if let Some(failed) = held {
        finish(failed, &listener);
    }
    until::<R>(|| {
        charged(&physical) == 1 && !pool.inner.lock().unwrap().physical.lock().cached.is_empty()
    })
    .await;
    assert_eq!(
        pool.inner.lock().unwrap().physical.lock().cached[&key][0]
            .connection
            .physical_id,
        Some(winner)
    );
    let group = physical.0.lock().unwrap().physical[&winner].group.clone();
    pool.evict(&key);
    assert!(
        group.is_closing(),
        "evicting an idle H1 driver must request close"
    );
    until::<R>(|| charged(&physical) == 0).await;
}

macro_rules! public_client_case {
    ($test:ident, $module:ident, $runtime:ident, $client:ident, $build:ident, $get:ident) => {
        #[test]
        fn $test() {
            use crate::runtime::{$module::TcpConnector, $runtime};
            $runtime::block_on(async {
                for limit in [1, 2] {
                    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                    let first = listener.local_addr().unwrap();
                    let (second, server) = hyper::peer(&[hyper::OK, hyper::OK]);
                    let (send, cleanup) = oneshot::channel();
                    let calls = Arc::new(AtomicUsize::new(0));
                    let connector = DelayedFailure {
                        inner: TcpConnector,
                        first,
                        wait_for_cancel: limit == 2,
                        calls: calls.clone(),
                        cleanup: Arc::new(Mutex::new(Some(send))),
                    };
                    let client =
                        crate::client::$client::<$runtime, _>::builder_with_connector(connector)
                            .resolve_to_addrs("pool.test", &[first, second])
                            .pool_max_connections_per_key(limit)
                            .$build()
                            .unwrap();
                    let test = exercise::<$runtime, _>(
                        &client.inner.core.pool,
                        limit,
                        &calls,
                        listener,
                        cleanup,
                        async || client.$get(URL)?.send().await?.text().await,
                    );
                    crate::timeout::race_deadline(test, $runtime::sleep(Duration::from_secs(8)))
                        .await
                        .expect("candidate admission or disposal stalled");
                    server.join().unwrap();
                }
            })
            .unwrap();
        }
    };
}

#[cfg(feature = "tokio")]
public_client_case!(
    tokio_candidate_disposal_and_reuse,
    tokio_rt,
    TokioRuntime,
    HttpEngineSend,
    build,
    get
);
#[cfg(feature = "smol")]
public_client_case!(
    smol_candidate_disposal_and_reuse,
    smol_rt,
    SmolRuntime,
    HttpEngineSend,
    build,
    get
);
#[cfg(feature = "compio")]
public_client_case!(
    compio_candidate_disposal_and_reuse,
    compio_rt,
    CompioRuntime,
    HttpEngineLocal,
    build,
    get
);

#[cfg(feature = "tokio")]
async fn check_delayed_h1_disposal(upgrade: bool) {
    use crate::runtime::TokioRuntime;
    use crate::runtime::tokio_rt::TokioIo;

    #[derive(Clone)]
    struct RetainSocket(Arc<Mutex<Option<oneshot::Sender<Cleanup>>>>);

    impl ConnectorSend for RetainSocket {
        type Stream = TokioIo<tokio::net::TcpStream>;

        async fn connect(
            &self,
            addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<Self::Stream> {
            let socket = tokio::net::TcpStream::connect(addr).await?.into_std()?;
            let retained = socket.try_clone()?;
            let stream = tokio::net::TcpStream::from_std(socket)?;
            let send = self.0.lock().unwrap().take().expect("only one dial");
            assert!(send.send((retained, lifetime)).is_ok());
            Ok(TokioIo::new(stream))
        }
    }

    tokio::time::timeout(Duration::from_secs(5), async {
        let (address, server) = hyper::peer(if upgrade {
            &[upgrade::SWITCHING]
        } else {
            &[hyper::OK]
        });
        let (send, cleanup) = oneshot::channel();
        let client = crate::HttpEngine::<TokioRuntime, _>::builder_with_connector(RetainSocket(
            Arc::new(Mutex::new(Some(send))),
        ))
        .resolve_to_addrs("pool.test", &[address])
        .pool_max_connections_per_key(1)
        .build()
        .unwrap();
        let pool = &client.inner.core.pool;
        let request = client.get(URL).unwrap();
        let retained = if upgrade {
            let response = request.upgrade().send().await.unwrap();
            Some(response.upgrade().await.unwrap().into_inner())
        } else {
            assert_eq!(request.send().await.unwrap().text().await.unwrap(), "ok");
            until::<TokioRuntime>(|| !pool.inner.lock().unwrap().physical.lock().cached.is_empty())
                .await;
            None
        };
        let (socket, mut lifetime) = cleanup.await.unwrap();
        let physical = pool.inner.lock().unwrap().physical.clone();
        let (id, key, group) = {
            let state = physical.0.lock().unwrap();
            let (&id, record) = state.physical.iter().next().unwrap();
            (id, record.lookup.clone(), record.group.clone())
        };
        if upgrade {
            physical.retire(id);
        } else {
            pool.evict(&key);
        }
        lifetime.close_requested().await;
        group.drained().await;
        assert_eq!(
            physical.0.lock().unwrap().physical[&id].phase,
            super::Phase::Closing
        );
        let refused = client.get(URL).unwrap().send().await.unwrap_err();
        assert_eq!(refused.pool_limit_value(), Some(1));

        drop(socket);
        server.join().unwrap(); // The peer observed EOF, but the receipt is still outstanding.
        assert_eq!(charged(&physical), 1);
        lifetime.finish(Ok(()));
        until::<TokioRuntime>(|| charged(&physical) == 0).await;
        assert!(pool.reserve_tcp(&key).is_ok());
        drop(retained);
    })
    .await
    .expect("H1 retirement stalled");
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn idle_eviction_keeps_the_slot_until_the_connector_confirms_disposal() {
    check_delayed_h1_disposal(false).await;
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn retained_h1_upgrade_waits_for_connector_disposal_after_peer_eof() {
    check_delayed_h1_disposal(true).await;
}
