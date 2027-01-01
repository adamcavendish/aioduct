use std::io::ErrorKind;
use std::net::{SocketAddr, TcpListener};
use std::time::Duration;

use aioduct_test_server::h1::h1_echo_server;
use aioduct_test_server::peer_runtime;
use bytes::Bytes;
use http::uri::Scheme;
use http_body_util::Full;

use super::*;
#[cfg(feature = "compio")]
use crate::CompioClient;
#[cfg(feature = "smol")]
use crate::SmolClient;
#[cfg(feature = "tokio")]
use crate::TokioClient;
use crate::body::StreamingBody;
use crate::client::AttemptTimeouts;
use crate::pool::{ConnectionPool, TcpAdmission, TcpReuse};
#[cfg(feature = "compio")]
use crate::runtime::CompioRuntime;
#[cfg(feature = "smol")]
use crate::runtime::SmolRuntime;
#[cfg(feature = "tokio")]
use crate::runtime::TokioRuntime;
use crate::{AddressFamily, RuntimeCompletion};

async fn cache_sender<R: RuntimeCompletion, B: 'static>(
    pool: &ConnectionPool<B>,
    key: PoolKey,
    mut pooled: PooledConnection<B>,
    previous: SocketAddr,
) {
    let TcpAdmission::Dial(dials, mut active) = pool
        .acquire_tcp::<R>(
            &key,
            TcpReuse::Balanced {
                recovery_peers: Default::default(),
                failover: None,
                family: AddressFamily::PreferIpv6,
                reuse: true,
                auto_h1: None,
            },
            &mut AttemptTimeouts::with_clock(pool.clock(), None, None).start_connection(),
            None,
        )
        .await
        .unwrap()
    else {
        panic!("expected initial dial")
    };
    let (candidate, _ticket, _receipt) = dials.start::<R>().await.unwrap();
    pooled.remote_addr = Some(previous);
    pooled.task_group = Some(candidate.group());
    assert!(candidate.attach(&mut pooled));
    pool.attach_active_reservation(&mut pooled, &mut active);
    active.established(&pooled);
    pool.checkin(key, pooled);
}

// Use a real pool reservation for A, then drop its ready Hyper driver
// exactly at checkout. The upload must reach only B, with its body intact.
macro_rules! recovery {
    ($module:ident, $runtime:ident, $client:ident, $fixture:ident) => {
        mod $module {
            mod core {
                use super::super::*;

                #[test]
                fn managed_h1_return_preserves_upload_on_another_member() {
                    let a = TcpListener::bind("[::1]:0").unwrap();
                    a.set_nonblocking(true).unwrap();
                    let previous = a.local_addr().unwrap();
                    let server = peer_runtime();
                    let (b, peer) = server.block_on(h1_echo_server());
                    $runtime::block_on(async {
                        let (pooled, observer, _guard) = $fixture().await;
                        let engine = $client::builder()
                            .observer(observer)
                            .client_side_load_balancing(Default::default())
                            .resolve_to_addrs("jobs.test", &[previous, b])
                            .address_family(AddressFamily::PreferIpv6)
                            .timeout(Duration::from_secs(3))
                            .build()
                            .unwrap();
                        let url = "http://jobs.test/upload";
                        let uri: Uri = url.parse().unwrap();
                        let key = PoolKey::new(Scheme::HTTP, uri.authority().unwrap().clone());
                        let timeouts = AttemptTimeouts::with_clock(
                            engine.inner.core.clock.clock_for_runtime::<$runtime>(),
                            None,
                            None,
                        );
                        let _activity = engine
                            .inner
                            .discover(&uri, timeouts.request_deadline())
                            .await
                            .unwrap();
                        cache_sender::<$runtime, _>(&engine.inner.core.pool, key, pooled, previous)
                            .await;
                        let response = engine
                            .post(url)
                            .unwrap()
                            .body_stream(StreamingBody::new(Full::new(Bytes::from_static(
                                b"one shot",
                            ))))
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.remote_addr(), Some(b));
                        assert!(response.text().await.unwrap().ends_with("body=one shot"));
                        assert_eq!(engine.pool_stats().stale_reuse_retries, 1);
                    })
                    .unwrap();
                    assert_eq!(peer.requests(), 1);
                    assert_eq!(a.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
                }
            }
        }
    };
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn send_fixture() -> (
    PooledConnection<BoxBodySend>,
    impl Observer<Context = ()>,
    (),
) {
    let (conn, observer) = h1_closed_after_checkout().await;
    (conn, observer, ())
}

#[cfg(feature = "tokio")]
recovery!(tokio, TokioRuntime, TokioClient, send_fixture);
#[cfg(feature = "smol")]
recovery!(smol, SmolRuntime, SmolClient, send_fixture);
#[cfg(feature = "compio")]
recovery!(
    compio,
    CompioRuntime,
    CompioClient,
    h1_closed_after_checkout_local
);
