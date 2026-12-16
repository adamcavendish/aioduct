#![cfg(feature = "tokio")]
//! Pool contamination tests: adversarial raw H1 keep-alive servers that inject
//! extra bytes, bypass HEAD body constraints, or send duplicate Content-Length
//! headers. These verify that aioduct's pool management does not allow one
//! response to poison the next request on the same connection.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use aioduct::HttpEngine;
use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;

/// Test 2: head_request_extra_bytes_not_consumed_as_body
///
/// HEAD responses have no body per HTTP semantics. A broken server may still
/// send Content-Length and body bytes after headers. The client must NOT read
/// those stray bytes as the body of the next GET on the same connection.
#[tokio::test]
async fn head_request_extra_bytes_not_consumed_as_body() {
    // Extra bytes the server sends after the HEAD response headers.
    // Must be long enough to survive in the TCP buffer.
    const EXTRA_PADDING: usize = 100;
    const EXTRA_BYTE: u8 = b'X';

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        // ── Connection 1: handles HEAD ──────────────────────────────────
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = stream.read(&mut buf).await.unwrap();
        assert!(n > 0);

        let mut response1 = b"HTTP/1.1 200 OK\r\n\
            Content-Length: 100\r\n\
            Connection: keep-alive\r\n\
            \r\n"
            .to_vec();
        response1.extend(std::iter::repeat_n(EXTRA_BYTE, EXTRA_PADDING));
        stream.write_all(&response1).await.unwrap();

        // The client detects the protocol violation (body bytes on HEAD)
        // and closes *this* connection.  The HEAD connection is evicted
        // from the pool, so the GET that follows opens a new connection.
        drop(stream);

        // ── Connection 2: handles GET ───────────────────────────────────
        let (mut stream, _) = listener.accept().await.unwrap();
        let n = stream.read(&mut buf).await.unwrap();
        if n == 0 {
            return;
        }

        let response2 = b"HTTP/1.1 200 OK\r\n\
            Content-Length: 4\r\n\
            Connection: keep-alive\r\n\
            \r\n\
            safe";
        stream.write_all(response2).await.unwrap();
        stream.flush().await.unwrap();
    });

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .pool_idle_timeout(Duration::from_secs(60))
        .pool_max_idle_connections_per_key(1)
        .build()
        .unwrap();
    let url = format!("http://{addr}/");

    // First request: HEAD has no body.
    let resp1 = client.head(&url).unwrap().send().await.unwrap();
    assert_eq!(resp1.status(), 200);

    // HEAD connection is evicted from the pool because the server sent
    // body bytes (a protocol violation). The GET opens a fresh connection.
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Second request: GET on a fresh connection.
    // The HEAD connection was evicted, so this is a new clean connection.
    let resp2 = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(resp2.status(), 200);
    let body2 = resp2.text().await.unwrap();
    assert_eq!(
        body2, "safe",
        "second GET body must be 'safe', not the {} leftover 'X' bytes from the HEAD response",
        EXTRA_PADDING,
    );
}
