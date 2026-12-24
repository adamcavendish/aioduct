use std::net::SocketAddr;
use std::time::Duration;

use http::uri::{Authority, Scheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::body::{BoxBodySend, StreamingBody};
use crate::pool::{ConnectionPool, PoolKey, PooledConnection};
use crate::runtime::tokio_rt::TokioIo;
use crate::runtime::{RuntimeCompletion, TokioRuntime};

pub struct BenchPool(ConnectionPool<BoxBodySend>);
pub struct BenchConn(PooledConnection<BoxBodySend>);
pub struct BenchKey(PoolKey);

pub fn new_pool(max_idle: usize, timeout: Duration) -> BenchPool {
    BenchPool(
        ConnectionPool::new_with_clock(TokioRuntime::now)
            .without_reaper()
            .with_max_idle_per_host(max_idle)
            .with_idle_timeout(timeout),
    )
}

pub async fn make_h2_conn() -> BenchConn {
    let (client_io, mut server_io) = tokio::io::duplex(65536);

    tokio::spawn(async move {
        let mut preface = [0u8; 24];
        if server_io.read_exact(&mut preface).await.is_err() {
            return;
        }
        // Empty server SETTINGS frame to complete the client HTTP/2 preface.
        if server_io
            .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
            .await
            .is_err()
        {
            return;
        }
        let mut header = [0u8; 9];
        while server_io.read_exact(&mut header).await.is_ok() {
            let len = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
            let mut payload = vec![0u8; len];
            if server_io.read_exact(&mut payload).await.is_err() {
                break;
            }
            if header[3] == 0x04 && (header[4] & 0x01) == 0 {
                let _ = server_io.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await;
            }
        }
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
    StreamingBody::new(crate::timeout::ReadTimeoutBody::<_, TokioRuntime>::new(
        body, duration,
    ))
}

pub fn wrap_bandwidth_body(
    body: crate::body::StreamingBody,
    limiter: crate::bandwidth::BandwidthLimiter,
) -> crate::body::StreamingBody {
    StreamingBody::new(crate::bandwidth::BandwidthBody::<_, TokioRuntime>::new(
        body, limiter,
    ))
}

pub fn make_full_body(total_size: usize) -> crate::body::StreamingBody {
    StreamingBody::new(http_body_util::Full::new(bytes::Bytes::from(vec![
        b'X';
        total_size
    ])))
}
