//! Keep the engine and listener alive while an entire burst of origins expires.
use std::mem;
use std::time::Instant;

use bytes::Bytes;
use futures_util::future::join_all;

use super::super::{Effects, Scheduler, poll};
use super::*;

const HOSTS: usize = 48;
const TEST_TIMEOUT: Duration = Duration::from_secs(15);

async fn peer() -> (
    SocketAddr,
    crate::tls::RustlsConnector,
    tokio::sync::watch::Sender<bool>,
    Arc<AtomicUsize>,
) {
    let cert = aioduct_test_server::tls::generate_self_signed(&["*.churn.test"]);
    let tls = crate::tls::RustlsConnector::with_extra_roots(&[crate::tls::Certificate::from_der(
        cert.cert_der.to_vec(),
    )]);
    let mut config =
        rustls::ServerConfig::builder_with_provider(aioduct_test_server::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert_der], cert.key_der)
            .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let accept = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let closed = Arc::new(AtomicUsize::new(0));
    let closures = closed.clone();
    let (release, released) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let accept = accept.clone();
            let released = released.clone();
            let closures = closures.clone();
            tokio::spawn(async move {
                let mut connection = h2::server::handshake(accept.accept(tcp).await.unwrap())
                    .await
                    .unwrap();
                while let Some(Ok((_, mut respond))) = connection.accept().await {
                    let mut body = respond
                        .send_response(http::Response::new(()), false)
                        .unwrap();
                    let mut released = released.clone();
                    tokio::spawn(async move {
                        if released.wait_for(|&ready| ready).await.is_ok() {
                            let _ = body.send_data(Bytes::from_static(b"done"), true);
                        }
                    });
                }
                drop(connection);
                closures.fetch_add(1, Ordering::Release);
            });
        }
    });
    (addr, tls, release, closed)
}

// Process-wide samples are comparable when running one test in its own process.
// Assertions below use only this listener and this client's pool.
fn sample(_phase: &str) {
    #[cfg(target_os = "linux")]
    {
        let sockets = std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .flatten()
            .filter_map(|fd| fd.path().read_link().ok())
            .filter(|name| name.as_os_str().as_encoded_bytes().starts_with(b"socket:["))
            .count();
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        eprintln!(
            "{_phase} sockets={sockets} {}",
            status.lines().find(|l| l.starts_with("VmRSS:")).unwrap()
        );
    }
}

// Registering 48 requests can take longer than a short pool wait timeout.
// Once the queue assertions are complete, bring the remaining deadlines
// forward together. The real reaper must remove the tickets without help
// from the parked callers.
fn make_waiters_due<T>(physical: &Scheduler<T>) {
    {
        let mut state = physical.0.lock().unwrap();
        assert_eq!(state.waiter_deadlines.len(), state.waiters.len());
        let now = Instant::now();
        for (deadline, id) in mem::take(&mut state.waiter_deadlines) {
            let waiter = state.waiters.get_mut(&id).unwrap();
            assert_eq!(waiter.deadline, Some(deadline));
            waiter.deadline = Some(now);
            state.waiter_deadlines.insert((now, id));
        }
    }
    let mut effects = Effects::default();
    physical.wake_reaper(&mut effects);
    effects.run();
}

async fn burst<R, B, T, E>(
    pool: &ConnectionPool<B>,
    send: impl AsyncFn(usize) -> Result<crate::Response<T>, E>,
    release: tokio::sync::watch::Sender<bool>,
    closed: &AtomicUsize,
    coalescing: bool,
) where
    R: RuntimeCompletion,
    B: 'static,
    T: http_body::Body<Data = Bytes, Error = crate::AioductError>,
    E: Into<crate::AioductError> + std::fmt::Debug,
{
    sample("baseline");
    let held = join_all((0..HOSTS).map(|host| send(host))).await;
    let held: Vec<_> = held.into_iter().collect::<Result<_, _>>().unwrap();
    let physical = {
        let inner = pool.inner.lock().unwrap();
        assert_eq!(inner.idle.len(), HOSTS);
        if coalescing {
            assert_eq!(inner.san_index["*.churn.test"].len(), HOSTS);
        }
        inner.physical.clone()
    };
    let mut waiters: Vec<_> = (0..HOSTS).map(|host| Box::pin(send(host))).collect();
    for request in &mut waiters {
        assert!(poll(request).is_pending());
    }
    assert_eq!(physical.0.lock().unwrap().waiters.len(), HOSTS);
    let stats = pool.snapshot();
    assert_eq!(
        (stats.connections, stats.in_flight_requests, stats.waiters),
        (HOSTS, HOSTS, HOSTS)
    );
    assert_eq!(
        (stats.reusable_connections, stats.draining_connections),
        (0, 0)
    );
    assert!(
        stats
            .hosts
            .iter()
            .all(|h| (h.connections, h.in_flight_requests, h.waiters) == (1, 1, 1))
    );
    sample("saturated");
    let full: crate::AioductError = send(0).await.unwrap_err().into();
    assert_eq!(
        full.pool_limit_kind(),
        Some(crate::PoolLimitKind::MaxWaiters)
    );
    assert_eq!(full.pool_limit_value(), Some(HOSTS));
    waiters.truncate(HOSTS / 2);
    assert_eq!(physical.0.lock().unwrap().waiters.len(), HOSTS / 2);
    make_waiters_due(&physical);
    until::<R>(|| physical.0.lock().unwrap().waiters.is_empty()).await;
    assert_eq!(pool.snapshot().in_flight_requests, HOSTS);
    for result in join_all(waiters).await {
        let error: crate::AioductError = result.unwrap_err().into();
        assert!(matches!(
            error.inner().unwrap_or(&error),
            crate::AioductError::PoolWaitTimeout
        ));
    }
    release.send(true).unwrap();
    for response in held {
        assert_eq!(response.bytes().await.unwrap(), "done");
    }
    until::<R>(|| charged(&physical) == 0 && closed.load(Ordering::Acquire) == HOSTS).await;
    {
        let inner = pool.inner.lock().unwrap();
        assert!(inner.active.is_empty() && inner.idle.is_empty() && inner.san_index.is_empty());
        assert!(inner.connecting_h2.is_empty());
        let state = physical.0.lock().unwrap();
        assert!(state.counts.is_empty() && state.waiting.is_empty() && state.waiters.is_empty());
        assert!(state.waiter_deadlines.is_empty());
        assert!(
            state.idle.is_empty() && state.multiplex.is_empty() && state.negotiating.is_empty()
        );
        assert!(state.dial_capacity.is_empty());
        assert!(state.aliases.is_empty());
    }
    assert!(pool.snapshot().hosts.is_empty());
    sample("reaped");
}

macro_rules! churn_case {
    ($test:ident, $rt:ident, $module:ident, $client:ident, $build:ident, $get:ident, $coalescing:expr) => {
        #[test]
        fn $test() {
            use crate::runtime::{$module::TcpConnector, $rt};
            let server = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap();
            let (addr, tls, release, closed) = server.block_on(peer());
            $rt::block_on(async {
                let mut builder = crate::$client::<$rt, TcpConnector>::builder()
                    .tls(tls)
                    .pool_max_connections_per_key(1)
                    .pool_max_in_flight_requests_per_connection(std::num::NonZeroUsize::MIN)
                    .pool_max_waiters(HOSTS)
                    .pool_connection_wait_timeout(TEST_TIMEOUT)
                    .pool_idle_timeout(Duration::from_millis(80));
                for host in 0..HOSTS {
                    builder = builder.resolve_to_addrs(&format!("h{host}.churn.test"), &[addr]);
                }
                let client = builder.$build().unwrap();
                let send = async |host| {
                    client
                        .$get(&format!("https://h{host}.churn.test:{}/", addr.port()))
                        .unwrap()
                        .send()
                        .await
                };
                crate::timeout::race_deadline(
                    burst::<$rt, _, _, _>(&client.core.pool, send, release, &closed, $coalescing),
                    $rt::sleep(TEST_TIMEOUT),
                )
                .await
                .expect("timed out waiting for pool or peer retirement");
            })
            .unwrap();
        }
    };
}
#[cfg(feature = "tokio")]
churn_case!(
    tokio_many_hosts,
    TokioRuntime,
    tokio_rt,
    HttpEngineSend,
    build,
    get,
    true
);
#[cfg(feature = "smol")]
churn_case!(
    smol_many_hosts,
    SmolRuntime,
    smol_rt,
    HttpEngineSend,
    build,
    get,
    true
);
#[cfg(feature = "compio")]
churn_case!(
    compio_many_hosts,
    CompioRuntime,
    compio_rt,
    HttpEngineLocal,
    build_local,
    get_local,
    false
);
