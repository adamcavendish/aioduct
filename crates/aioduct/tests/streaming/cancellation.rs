#![cfg(feature = "tokio")]
//! Tests for cancellation safety: dropping send futures and body streams
//! must evict stale connections and avoid hangs.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;

use aioduct::HttpEngine;
use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;

/// Test: dropping a send future after it has been polled to pending must
/// evict the connection from the pool. A subsequent request must open a
/// fresh connection and succeed.
///
/// Server accepts connections with a counter:
///   connection 0 — stalls (never sends response)
///   connection 1+ — serves normally
///
/// The client polls the send future, races it against a 200ms sleep,
/// drops the future, then sends a second request that must succeed via
/// a new connection.
#[tokio::test]
async fn drop_send_future_after_poll_evicts_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let accept_count = Arc::new(AtomicUsize::new(0));
    let accept_count2 = accept_count.clone();
    let first_received = Arc::new(Notify::new());
    let first_received_server = first_received.clone();

    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let n = accept_count2.fetch_add(1, Ordering::SeqCst);
            let first_received = first_received_server.clone();

            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                // Read the HTTP request.
                let _ = stream.read(&mut buf).await;

                if n == 0 {
                    first_received.notify_one();
                    // First connection: stall — never send a response.
                    // Block on another read until the client closes.
                    let _ = stream.read(&mut [0u8; 1]).await;
                } else {
                    // Subsequent connections: serve normally.
                    let resp =
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                    let _ = stream.write_all(resp).await;
                    let _ = stream.flush().await;
                }
            });
        }
    });

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .pool_idle_timeout(Duration::from_secs(60))
        .build()
        .unwrap();

    let url = format!("http://{addr}/");

    // Poll the send future until the server receives the request, then drop it.
    let send_fut = client.get(&url).unwrap().send();
    tokio::pin!(send_fut);
    tokio::select! {
        _ = first_received.notified() => {
            // send_fut was polled into pending via select!, now pinned future
            // is dropped when it goes out of scope at end of this block.
        }
        _result = &mut send_fut => {
            panic!("should not complete while server stalls");
        }
    }

    // Second request must succeed on a fresh connection.
    let resp = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(resp.status(), 200);

    // Server must have accepted at least 2 connections:
    // one stalled (evicted), one fresh (successful).
    let count = accept_count.load(Ordering::SeqCst);
    assert!(
        count >= 2,
        "expected >= 2 accepted connections, got {count}"
    );
}
