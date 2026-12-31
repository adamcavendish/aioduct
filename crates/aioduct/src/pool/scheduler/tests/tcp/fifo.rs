use super::super::poll;
use super::*;
use crate::error::PoolLimitKind;
use crate::pool::scheduler::Assignment;
use std::future::Future;
use std::io::Write;

// One accepted socket. Unexpected dials cannot satisfy any of these responses.
// Echo the request path so the client also verifies the handoff order on wire.
fn peer(expected: &'static [&'static str]) -> (SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let thread = std::thread::spawn(move || {
        use std::io::{BufRead, BufReader};
        let (socket, _) = listener.accept().unwrap();
        drop(listener);
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(socket);
        for path in expected {
            let mut request = String::new();
            reader.read_line(&mut request).unwrap();
            assert_eq!(request, format!("GET /{path} HTTP/1.1\r\n"));
            loop {
                request.clear();
                assert_ne!(reader.read_line(&mut request).unwrap(), 0);
                if request == "\r\n" {
                    break;
                }
            }
            write!(
                reader.get_mut(),
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{path}",
                path.len()
            )
            .unwrap();
        }
        assert_eq!(reader.read(&mut [0]).unwrap(), 0);
    });
    (addr, thread)
}

#[derive(Clone, Copy, PartialEq)]
enum AfterAssignment {
    Claim,
    Cancel,
    CancelToIdle,
    Timeout,
    NoWaiters,
}

async fn handoff<R: RuntimeCompletion, B: 'static>(
    pool: &ConnectionPool<B>,
    finish_first: impl Future<Output = Result<String, crate::AioductError>>,
    request: impl AsyncFn(&str) -> Result<String, crate::AioductError>,
    mode: AfterAssignment,
) {
    let physical = pool.inner.lock().unwrap().physical.clone();
    let id = *physical.0.lock().unwrap().physical.keys().next().unwrap();
    if mode == AfterAssignment::NoWaiters {
        let error = request("over-budget").await.unwrap_err();
        assert_eq!(
            (error.pool_limit_kind(), error.pool_limit_value()),
            (Some(PoolLimitKind::MaxWaiters), Some(0))
        );
        assert!(physical.0.lock().unwrap().waiters.is_empty());
        assert_eq!(finish_first.await.unwrap(), "a");
        until::<R>(|| charged(&physical) == 0).await;
        return;
    }
    let mut b = Box::pin(request("b"));
    assert!(poll(&mut b).is_pending());
    let mut c = Box::pin(request("c"));
    if matches!(mode, AfterAssignment::Claim | AfterAssignment::Cancel) {
        assert!(poll(&mut c).is_pending());
        let full = request("over-budget").await.unwrap_err();
        assert_eq!(full.pool_limit_kind(), Some(PoolLimitKind::MaxWaiters));
        assert_eq!(full.pool_limit_value(), Some(2));
    }
    assert_eq!(finish_first.await.unwrap(), "a");
    until::<R>(|| {
        physical
            .0
            .lock()
            .unwrap()
            .waiters
            .values()
            .next()
            .is_some_and(|w| matches!(w.assignment, Some(Assignment::Reuse(owner)) if owner == id))
    })
    .await;
    assert_eq!(pool.snapshot().reusable_connections, 0);
    match mode {
        AfterAssignment::NoWaiters => unreachable!(),
        AfterAssignment::Claim => {
            assert!(poll(&mut c).is_pending(), "younger waiter overtook B");
            assert_eq!(b.await.unwrap(), "b");
        }
        AfterAssignment::Cancel => {
            assert!(poll(&mut c).is_pending());
            drop(b);
        }
        AfterAssignment::CancelToIdle => {
            drop(b);
            assert_eq!(pool.snapshot().reusable_connections, 1);
        }
        AfterAssignment::Timeout => {
            // Leave B assigned without polling it, then bring its deadline due.
            // The reaper or B's own poll must release the same sender once.
            make_waiters_due(&physical);
            until::<R>(|| physical.0.lock().unwrap().waiters.is_empty()).await;
            let error = b.await.unwrap_err();
            assert!(matches!(
                error.inner().unwrap_or(&error),
                crate::AioductError::PoolWaitTimeout
            ));
            assert!(error.is_timeout());
        }
    }
    assert_eq!(c.await.unwrap(), "c");
    if mode == AfterAssignment::CancelToIdle || mode == AfterAssignment::Timeout {
        until::<R>(|| pool.snapshot().reusable_connections == 1).await;
        let key = physical.0.lock().unwrap().physical[&id].lookup.clone();
        pool.evict(&key);
    }
    until::<R>(|| charged(&physical) == 0).await;
    let stats = pool.snapshot();
    assert_eq!(stats.checkout_misses, 1);
    assert_eq!(
        stats.checkout_hits,
        if mode == AfterAssignment::Claim { 2 } else { 1 }
    );
    assert_eq!(stats.in_flight_requests, 0);
    assert!(physical.0.lock().unwrap().waiters.is_empty());
}

fn disposal_peer() -> (
    SocketAddr,
    oneshot::Receiver<TcpStream>,
    std::thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (send, recv) = oneshot::channel();
    let server = std::thread::spawn(move || {
        let (first, _) = listener.accept().unwrap();
        first
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        send.send(first).unwrap();
        let (mut second, _) = listener.accept().unwrap();
        second
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            second.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        second.write_all(hyper::OK).unwrap();
        assert_eq!(second.read(&mut [0]).unwrap(), 0);
    });
    (addr, recv, server)
}

async fn disposal<R: RuntimeCompletion, B: 'static>(
    pool: &ConnectionPool<B>,
    calls: &AtomicUsize,
    failed: oneshot::Receiver<Cleanup>,
    peer: oneshot::Receiver<TcpStream>,
    request: impl AsyncFn(Duration) -> Result<String, crate::AioductError>,
) {
    let long = Duration::from_secs(4);
    assert!(request(long).await.is_err());
    let (socket, lifetime) = failed.await.unwrap();
    let physical = pool.inner.lock().unwrap().physical.clone();
    let short = Duration::from_millis(60);
    let started = std::time::Instant::now();
    let mut expired = Box::pin(request(short));
    assert!(poll(&mut expired).is_pending());
    let mut waiting = Box::pin(request(long));
    assert!(poll(&mut waiting).is_pending());
    drop(socket);
    assert_eq!(peer.await.unwrap().read(&mut [0]).unwrap(), 0);
    assert!(poll(&mut waiting).is_pending());
    assert_eq!(charged(&physical), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    lifetime.finish(Ok(()));
    until::<R>(|| {
        let state = physical.0.lock().unwrap();
        state
            .waiters
            .first_key_value()
            .is_some_and(|(_, waiter)| matches!(waiter.assignment, Some(Assignment::Dial(_))))
    })
    .await;
    assert_eq!(pool.snapshot().waiters, 2);
    assert!(poll(&mut waiting).is_pending());
    assert!(
        started.elapsed() < short,
        "successor must park before expiry"
    );
    assert_eq!(waiting.await.unwrap(), "ok");
    assert_eq!(pool.snapshot().waiters, 0);
    let expired = expired.await.unwrap_err();
    assert!(matches!(
        expired.inner().unwrap_or(&expired),
        crate::AioductError::Timeout
    ));
    until::<R>(|| charged(&physical) == 0).await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[cfg(feature = "rustls")]
pub(super) fn tls_peer(
    h2: bool,
) -> (
    SocketAddr,
    crate::tls::RustlsConnector,
    aioduct_test_server::ConnectionCounter,
    oneshot::Sender<()>,
    std::thread::JoinHandle<()>,
) {
    let (send, recv) = std::sync::mpsc::sync_channel(1);
    let (stop, stopped) = oneshot::channel();
    let server = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (addr, cert, counter) = if h2 {
                aioduct_test_server::tls::tls_h2_server().await
            } else {
                aioduct_test_server::tls::tls_h1_server(&[b"http/1.1"]).await
            };
            let tls = crate::tls::RustlsConnector::new(
                aioduct_test_server::tls::make_client_config(&cert),
            );
            send.send((addr, tls, counter)).unwrap();
            let _ = stopped.await;
        });
    });
    let (addr, tls, counter) = recv.recv().unwrap();
    (addr, tls, counter, stop, server)
}

macro_rules! client_fifo {
    ($test:ident, $disposal:ident, $deadlines:ident, $tls:ident, $module:ident, $rt:ident, $client:ident, $build:ident, $get:ident, $forward:ident) => {
        #[test]
        fn $test() {
            use crate::runtime::{$module::TcpConnector, $rt};
            $rt::block_on(async {
                for mode in [
                    AfterAssignment::Claim,
                    AfterAssignment::Cancel,
                    AfterAssignment::CancelToIdle,
                    AfterAssignment::Timeout,
                    AfterAssignment::NoWaiters,
                ] {
                    let expected: &[_] = if mode == AfterAssignment::NoWaiters {
                        &["a"]
                    } else if mode == AfterAssignment::Claim {
                        &["a", "b", "c"]
                    } else {
                        &["a", "c"]
                    };
                    let (addr, server) = peer(expected);
                    let retain_idle = matches!(
                        mode,
                        AfterAssignment::CancelToIdle | AfterAssignment::Timeout
                    );
                    let client = crate::client::$client::<$rt, TcpConnector>::builder()
                        .pool_max_connections_per_key(1)
                        .pool_max_idle_connections_per_key(usize::from(retain_idle))
                        .pool_connection_wait_timeout(Duration::from_secs(2))
                        .pool_max_waiters(if mode == AfterAssignment::NoWaiters {
                            0
                        } else {
                            2
                        })
                        .$build()
                        .unwrap();
                    let url = |path: &str| format!("http://{addr}/{path}");
                    let first = client.$get(&url("a")).unwrap().send().await.unwrap();
                    let work = handoff::<$rt, _>(
                        &client.inner.core.pool,
                        first.text(),
                        async |path| client.$get(&url(path))?.send().await?.text().await,
                        mode,
                    );
                    crate::timeout::race_deadline(work, $rt::sleep(Duration::from_secs(5)))
                        .await
                        .expect("FIFO handoff stalled");
                    server.join().unwrap();
                }
            })
            .unwrap();
        }

        #[cfg(feature = "rustls")]
        #[test]
        fn $tls() {
            use crate::runtime::{$module::TcpConnector, $rt};
            for (h2, force_h1) in [(false, false), (true, false), (false, true)] {
                let (addr, tls, counter, stop, server) = tls_peer(h2);
                $rt::block_on(async {
                    let builder = crate::client::$client::<$rt, TcpConnector>::builder()
                        .resolve_to_addrs("localhost", &[addr])
                        .tls(tls)
                        .pool_max_connections_per_key(1)
                        .pool_max_idle_connections_per_key(usize::from(h2))
                        .pool_max_in_flight_requests_per_connection(1)
                        .pool_connection_wait_timeout(Duration::from_secs(2))
                        .pool_max_waiters(2);
                    let builder = if force_h1 {
                        builder.auto_tune(
                            crate::auto_tune::AutoTuneConfig::new().large_body_threshold(0),
                        )
                    } else {
                        builder
                    };
                    let client = builder.$build().unwrap();
                    let url = format!("https://localhost:{}/", addr.port());
                    let get = || client.$get(&url).unwrap().send();
                    let first = get().await.unwrap();
                    assert_eq!(
                        first.version(),
                        if h2 {
                            http::Version::HTTP_2
                        } else {
                            http::Version::HTTP_11
                        }
                    );
                    let second = client.$get(&url).unwrap();
                    let second = if !h2 && !force_h1 {
                        second.version(http::Version::HTTP_11)
                    } else {
                        second
                    };
                    let mut b = Box::pin(second.send());
                    assert!(
                        poll(&mut b).is_pending(),
                        "first waiter did not queue (H2={h2}, explicit H1={force_h1})"
                    );
                    let mut c = Box::pin(get());
                    assert!(poll(&mut c).is_pending());
                    assert_eq!(first.text().await.unwrap(), "hello tls");
                    let physical = client.inner.core.pool.inner.lock().unwrap().physical.clone();
                    crate::timeout::race_deadline(
                        until::<$rt>(|| {
                            physical
                                .0
                                .lock()
                                .unwrap()
                                .waiters
                                .values()
                                .next()
                                .is_some_and(|waiter| waiter.assignment.is_some())
                        }),
                        $rt::sleep(Duration::from_secs(3)),
                    )
                    .await
                    .expect("missing FIFO assignment");
                    drop(b);
                    assert_eq!(c.await.unwrap().text().await.unwrap(), "hello tls");
                    assert_eq!(counter.connections(), 1);
                    assert_eq!(counter.requests(), 2);
                })
                .unwrap();
                stop.send(()).unwrap();
                server.join().unwrap();
            }
        }

        #[test]
        fn $disposal() {
            use crate::runtime::{$module::TcpConnector, $rt};
            $rt::block_on(async {
                let (addr, peer, server) = disposal_peer();
                let (send, failed) = oneshot::channel();
                let calls = Arc::new(AtomicUsize::new(0));
                let client = crate::client::$client::<$rt, _>::builder_with_connector(DelayedFailure {
                    inner: TcpConnector,
                    first: addr,
                    wait_for_cancel: false,
                    calls: calls.clone(),
                    cleanup: Arc::new(Mutex::new(Some(send))),
                })
                .resolve_to_addrs("pool.test", &[addr])
                .no_connection_reuse()
                .pool_max_connections_per_key(1)
                .pool_connection_wait_timeout(Duration::from_secs(2))
                .pool_max_waiters(2)
                .$build()
                .unwrap();
                let work =
                    disposal::<$rt, _>(&client.inner.core.pool, &calls, failed, peer, async |timeout| {
                        client.$get(URL)?.timeout(timeout).send().await?.text().await
                    });
                crate::timeout::race_deadline(work, $rt::sleep(Duration::from_secs(5)))
                    .await
                    .expect("queued dial missed the disposal receipt");
                server.join().unwrap();
            })
            .unwrap();
        }

        #[test]
        fn $deadlines() {
            use crate::runtime::{$module::TcpConnector, $rt};
            $rt::block_on(async {
                let (addr, server) = peer(&["a"]);
                let url = format!("http://{addr}/a");
                let client = crate::client::$client::<$rt, TcpConnector>::builder()
                    .pool_max_connections_per_key(1)
                    .pool_max_idle_connections_per_key(0)
                    .pool_connection_wait_timeout(Duration::from_secs(4))
                    .pool_max_waiters(2)
                    .$build()
                    .unwrap();
                let first = client.$get(&url).unwrap().send().await.unwrap();
                let physical = client.inner.core.pool.inner.lock().unwrap().physical.clone();
                for connect in [true, false] {
                    let deadline = Duration::from_millis(25);
                    let req = client.$get(&url).unwrap();
                    let err = if connect {
                        req.connect_timeout(deadline)
                    } else {
                        req.timeout(deadline)
                    }
                    .send()
                    .await
                    .unwrap_err();
                    assert!(err.is_timeout(), "{err:?}");
                    assert!(!err.is_pool(), "{err:?}");
                    assert_eq!(err.is_connect(), connect, "{err:?}");
                    assert!(physical.0.lock().unwrap().waiters.is_empty());
                }
                drop(first);
                until::<$rt>(|| charged(&physical) == 0).await;
                server.join().unwrap();

                for forwarded in [false, true] {
                    let (addr, server) = peer(&["a", "next"]);
                    let origin = format!("http://{addr}");
                    // The direct request has a stale response available if a transport
                    // operation fails. Its overall deadline must still reach the caller.
                    let cache = crate::HttpCache::for_runtime::<$rt>();
                    let cached_uri = format!("{origin}/expired").parse().unwrap();
                    let mut headers = http::HeaderMap::new();
                    headers.insert(
                        http::header::CACHE_CONTROL,
                        "max-age=0, stale-if-error=60".parse().unwrap(),
                    );
                    headers.insert(http::header::ETAG, "\"cached\"".parse().unwrap());
                    cache.store(
                        &http::Method::GET,
                        &cached_uri,
                        http::StatusCode::OK,
                        &headers,
                        &bytes::Bytes::from_static(b"stale"),
                        &http::HeaderMap::new(),
                    );
                    let client = crate::client::$client::<$rt, TcpConnector>::builder()
                        .cache(cache)
                        .pool_max_connections_per_key(1)
                        .pool_max_idle_connections_per_key(0)
                        .pool_connection_wait_timeout(Duration::from_secs(4))
                        .pool_max_waiters(1)
                        .$build()
                        .unwrap();
                    let a = client.$get(&format!("{origin}/a")).unwrap().send().await.unwrap();
                    let short = Duration::from_millis(35);
                    let mut expired = Box::pin(async {
                        if forwarded {
                            let incoming = http::Request::post("/expired")
                                .header(http::header::HOST, "downstream.example")
                                .body(http_body_util::Empty::<bytes::Bytes>::new()).unwrap();
                            client.$forward(incoming).upstream(&origin).timeout(short).send().await
                        } else {
                            let request = client.$get(&format!("{origin}/expired")).unwrap();
                            Ok(request.timeout(short).send().await?)
                        }
                    });
                    assert!(poll(&mut expired).is_pending());
                    assert_eq!(client.pool_stats().waiters, 1);
                    // The caller keeps this future but does not poll it again until after handoff.
                    $rt::sleep(short + Duration::from_millis(15)).await;
                    let mut next = Box::pin(client.$get(&format!("{origin}/next")).unwrap().send());
                    assert!(
                        poll(&mut next).is_pending(),
                        "expired request still occupies the only FIFO ticket (forwarded={forwarded})",
                    );
                    assert_eq!(client.pool_stats().waiters, 1);
                    assert_eq!(a.text().await.unwrap(), "a");
                    assert_eq!(next.await.unwrap().text().await.unwrap(), "next");
                    let error = expired.await.unwrap_err();
                    assert!(matches!(error.inner().unwrap_or(&error), crate::AioductError::Timeout), "{error:?}");
                    assert_eq!(client.pool_stats().waiters, 0);
                    crate::timeout::race_deadline(
                        until::<$rt>(|| client.pool_stats().connections == 0),
                        $rt::sleep(Duration::from_secs(2)),
                    )
                    .await
                    .expect("last response did not release the physical connection");
                    server.join().unwrap();
                }
            })
            .unwrap();
        }
    };
}

#[cfg(feature = "tokio")]
client_fifo!(
    tokio_public_h1_fifo,
    tokio_public_h1_fifo_disposal,
    tokio_public_h1_fifo_deadlines,
    tokio_public_h1_fifo_tls,
    tokio_rt,
    TokioRuntime,
    HttpEngineSend,
    build,
    get,
    forward
);
#[cfg(feature = "smol")]
client_fifo!(
    smol_public_h1_fifo,
    smol_public_h1_fifo_disposal,
    smol_public_h1_fifo_deadlines,
    smol_public_h1_fifo_tls,
    smol_rt,
    SmolRuntime,
    HttpEngineSend,
    build,
    get,
    forward
);
#[cfg(feature = "compio")]
client_fifo!(
    compio_public_h1_fifo,
    compio_public_h1_fifo_disposal,
    compio_public_h1_fifo_deadlines,
    compio_public_h1_fifo_tls,
    compio_rt,
    CompioRuntime,
    HttpEngineLocal,
    build,
    get,
    forward
);

#[cfg(feature = "tokio")]
#[tokio::test]
async fn reaper_expires_an_assigned_h1_while_its_waiter_is_parked() {
    use crate::runtime::TokioRuntime;

    let (addr, server) = peer(&["a"]);
    let client = crate::TokioClient::builder()
        .pool_max_connections_per_key(1)
        .pool_idle_timeout(Duration::from_secs(60))
        .pool_connection_wait_timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let url = format!("http://{addr}/a");
    let first = client.get(&url).unwrap().send().await.unwrap();
    let mut waiter = Box::pin(client.get(&url).unwrap().send());
    assert!(poll(&mut waiter).is_pending());
    assert_eq!(first.text().await.unwrap(), "a");
    let registry = client
        .inner
        .core
        .pool
        .inner
        .lock()
        .unwrap()
        .physical
        .clone();
    let assignment = || {
        registry
            .0
            .lock()
            .unwrap()
            .waiters
            .values()
            .next()
            .map(|w| match &w.assignment {
                Some(Assignment::Reuse(_)) => "reuse",
                Some(Assignment::Dial(_)) => "dial",
                _ => "pending",
            })
    };
    tokio::time::timeout(
        Duration::from_secs(2),
        until::<TokioRuntime>(|| assignment() == Some("reuse")),
    )
    .await
    .unwrap();
    expire_idle_now(&client.inner.core.pool);
    // No checkout or waiter poll drives eviction. The peer observes EOF and
    // disposal hands the still-pending ticket a replacement dialing slot.
    tokio::task::spawn_blocking(move || server.join().unwrap())
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(2),
        until::<TokioRuntime>(|| assignment() == Some("dial")),
    )
    .await
    .unwrap();
    assert_eq!(client.pool_stats().waiters, 1);
    drop(waiter);
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn cached_h1_goes_to_the_oldest_waiter_after_its_assignment_expires() {
    use crate::runtime::{TokioRuntime, tokio_rt::TcpConnector};

    for younger_polls_first in [false, true] {
        for disposal_completed in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                while let Ok((socket, remote)) = listener.accept().await {
                    tokio::spawn(async move {
                        let service = ::hyper::service::service_fn(move |_| async move {
                            Ok::<_, std::convert::Infallible>(http::Response::new(
                                http_body_util::Full::new(bytes::Bytes::from(remote.to_string())),
                            ))
                        });
                        let _ = ::hyper::server::conn::http1::Builder::new()
                            .serve_connection(
                                crate::runtime::tokio_rt::TokioIo::new(socket),
                                service,
                            )
                            .await;
                    });
                }
            });
            let client = crate::HttpEngine::<TokioRuntime, TcpConnector>::builder()
                .pool_max_connections_per_key(2)
                .pool_idle_timeout(Duration::from_secs(60))
                .pool_connection_wait_timeout(Duration::from_secs(3))
                .build()
                .unwrap();
            let url = format!("http://{addr}/");
            let get = || client.get(&url).unwrap().send();
            let pool = &client.inner.core.pool;
            let physical = pool.inner.lock().unwrap().physical.clone();
            let first = get().await.unwrap();
            let spare = get().await.unwrap();
            let mut oldest = Box::pin(get());
            assert!(poll(&mut oldest).is_pending());
            first.bytes().await.unwrap();
            let (id, group) = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    {
                        let state = physical.0.lock().unwrap();
                        if let Some(Assignment::Reuse(id)) = state
                            .waiters
                            .values()
                            .next()
                            .and_then(|w| w.assignment.as_ref())
                        {
                            break (*id, state.physical[id].group.clone());
                        }
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            let held = group.track(std::future::pending::<()>()).unwrap();
            let spare_id = spare.text().await.unwrap();
            tokio::time::timeout(
                Duration::from_secs(2),
                until::<TokioRuntime>(|| pool.snapshot().reusable_connections == 1),
            )
            .await
            .unwrap();
            physical
                .0
                .lock()
                .unwrap()
                .physical
                .get_mut(&id)
                .unwrap()
                .idle_since = physical.now().minus(Duration::from_secs(61));
            if disposal_completed {
                physical.retire(id);
                drop(held);
                tokio::time::timeout(
                    Duration::from_secs(2),
                    until::<TokioRuntime>(|| {
                        !physical.0.lock().unwrap().physical.contains_key(&id)
                    }),
                )
                .await
                .unwrap();
            }
            let mut younger = Box::pin(get());
            if younger_polls_first {
                assert!(poll(&mut younger).is_pending());
            }
            let response = oldest.await.unwrap();
            assert_eq!(response.status(), 200);
            assert_eq!(
                response.text().await.unwrap(),
                spare_id,
                "the oldest ticket should receive the spare"
            );
            assert_eq!(younger.await.unwrap().status(), 200);
            server.abort();
        }
    }
}
