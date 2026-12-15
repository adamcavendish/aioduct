use std::net::SocketAddr;
use std::time::Duration;

use http::uri::{Authority, Scheme};

use crate::body::StreamingBody;
use crate::pool::{ConnectionPool, PoolKey, PooledConnection};
use crate::runtime::TokioRuntime;

pub struct BenchPool(ConnectionPool<StreamingBody>);
pub struct BenchConn(PooledConnection<StreamingBody>);
pub struct BenchKey(PoolKey);

pub fn new_pool(max_idle: usize, timeout: Duration) -> BenchPool {
    BenchPool(
        ConnectionPool::new()
            .without_reaper()
            .with_max_idle_per_host(max_idle)
            .with_idle_timeout(timeout),
    )
}

pub async fn make_h2_conn() -> BenchConn {
    use crate::runtime::tokio_rt::TokioIo;
    let (client_io, server_io) = tokio::io::duplex(65536);

    tokio::spawn(async move {
        use hyper::server::conn::http2::Builder;
        use hyper::service::service_fn;
        let io = TokioIo::new(server_io);
        let _ = Builder::new(crate::runtime::executor::poll_executor::<TokioRuntime>())
            .serve_connection(
                io,
                service_fn(|_req| async {
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(
                        http_body_util::Empty::<bytes::Bytes>::new(),
                    ))
                }),
            )
            .await;
    });

    let conn = crate::TokioClient::new()
        .connect_h2_prior_knowledge_with_observation(
            TokioIo::new(client_io),
            None,
            Default::default(),
        )
        .await
        .expect("h2 handshake");
    BenchConn(conn)
}

pub fn pool_key(host: &str) -> BenchKey {
    BenchKey(PoolKey::new(
        Scheme::HTTPS,
        host.parse::<Authority>().unwrap(),
    ))
}

pub fn set_sans(conn: &mut BenchConn, sans: Vec<String>) {
    conn.0.sans = std::sync::Arc::from(sans);
}

pub fn set_remote_addr(conn: &mut BenchConn, addr: SocketAddr) {
    conn.0.remote_addr = Some(addr);
}

pub fn checkin(pool: &BenchPool, key: BenchKey, mut conn: BenchConn) {
    tokio::spawn(pool.0.track_exchanges(&key.0, &mut conn.0, true));
    let first = conn
        .0
        .take_active_stream_permit()
        .expect("registered H2 exchange");
    pool.0.checkin(key.0, conn.0);
    drop(first);
}

pub fn checkout_coalesced(pool: &BenchPool, target_host: &str, resolved_addr: SocketAddr) -> bool {
    pool.0
        .checkout_coalesced(target_host, resolved_addr, &crate::pool::ProxyRoute::DIRECT)
        .is_some()
}

pub fn checkout(pool: &BenchPool, key: &BenchKey) -> Option<BenchConn> {
    pool.0.checkout(&key.0).map(BenchConn)
}

pub fn wrap_read_timeout_body(
    body: crate::body::StreamingBody,
    duration: Duration,
) -> crate::body::StreamingBody {
    use http_body_util::BodyExt;
    crate::timeout::ReadTimeoutBody::<_, TokioRuntime>::new(body, duration)
        .map_err(|e| e)
        .boxed_unsync()
}

pub fn wrap_bandwidth_body(
    body: crate::body::StreamingBody,
    limiter: crate::bandwidth::BandwidthLimiter,
) -> crate::body::StreamingBody {
    use http_body_util::BodyExt;
    crate::bandwidth::BandwidthBody::<_, TokioRuntime>::new(body, limiter).boxed_unsync()
}

pub fn make_full_body(total_size: usize) -> crate::body::StreamingBody {
    use http_body_util::BodyExt;
    http_body_util::Full::new(bytes::Bytes::from(vec![b'X'; total_size]))
        .map_err(|never| match never {})
        .boxed_unsync()
}
