use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aioduct::runtime::tokio_rt::TokioIo;
use aioduct::runtime::{ConnectorSend, TokioRuntime};
use aioduct::{AioductError, HttpEngine};
use tokio::net::TcpStream;

fn assert_connect_timeout(error: &AioductError) {
    assert!(
        matches!(error.inner().unwrap_or(error), AioductError::ConnectTimeout),
        "expected ConnectTimeout, got: {error:?}"
    );
}

#[derive(Clone, Default)]
struct PendingConnector {
    attempts: Arc<AtomicUsize>,
}

impl PendingConnector {
    fn attempts(&self) -> usize {
        self.attempts.load(Ordering::SeqCst)
    }
}

impl ConnectorSend for PendingConnector {
    type Stream = TokioIo<TcpStream>;

    fn connect(
        &self,
        _addr: SocketAddr,
        mut lifetime: aioduct::runtime::TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let attempts = Arc::clone(&self.attempts);
        async move {
            attempts.fetch_add(1, Ordering::SeqCst);
            lifetime.close_requested().await;
            lifetime.finish(Ok(()));
            Err(io::ErrorKind::Interrupted.into())
        }
    }
}

#[tokio::test(start_paused = true)]
async fn cancelling_the_leader_promotes_only_the_oldest_with_its_remaining_budget() {
    tokio::time::timeout(Duration::from_secs(4), check_leader_promotion())
        .await
        .expect("followers did not take over the cancelled negotiation");
}

async fn check_leader_promotion() {
    let connector = PendingConnector::default();
    let client = HttpEngine::<TokioRuntime, _>::builder_with_connector(connector.clone())
        .pool_http2_expand_to(4)
        .build()
        .unwrap();
    let send = |limit| {
        let client = client.clone();
        tokio::spawn(async move {
            client
                .get("http://127.0.0.1:9/")
                .unwrap()
                .h2c_prior_knowledge()
                .connect_timeout(limit)
                .send()
                .await
        })
    };
    let leader = send(Duration::from_secs(10));
    while connector.attempts() == 0 {
        tokio::task::yield_now().await;
    }
    let next = send(Duration::from_millis(800));
    while client.pool_stats().waiters != 1 {
        tokio::task::yield_now().await;
    }
    let last = send(Duration::from_secs(5));
    while client.pool_stats().waiters != 2 {
        tokio::task::yield_now().await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(connector.attempts(), 1);
    leader.abort();
    assert!(leader.await.unwrap_err().is_cancelled());
    while connector.attempts() == 1 {
        tokio::task::yield_now().await;
    }
    assert_eq!(connector.attempts(), 2);
    assert_eq!(client.pool_stats().waiters, 1);
    let error = tokio::time::timeout(Duration::from_millis(600), next)
        .await
        .expect("promotion reset the original connection deadline")
        .unwrap()
        .unwrap_err();
    assert_connect_timeout(&error);
    while connector.attempts() == 2 {
        tokio::task::yield_now().await;
    }
    assert_eq!(connector.attempts(), 3);
    assert_eq!(client.pool_stats().waiters, 0);
    last.abort();
    assert!(last.await.unwrap_err().is_cancelled());
}
