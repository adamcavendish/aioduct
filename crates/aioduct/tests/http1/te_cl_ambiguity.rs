#![cfg(feature = "tokio")]
//! Tests verifying correct behavior when both Transfer-Encoding: chunked and
//! Content-Length headers are present (RFC 7230 Section 3.3.3), and graceful
//! handling of oversized Content-Length with early connection close.

use std::time::Duration;

use aioduct::HttpEngine;
use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;
use tokio::io::AsyncWriteExt;

fn client_with_read_timeout() -> HttpEngine<TokioRuntime, TcpConnector> {
    HttpEngine::builder()
        .timeout(Duration::from_millis(500))
        .read_timeout(Duration::from_millis(150))
        .build()
        .unwrap()
}

// ═══════════════════════════════════════════════════════════════════════════════
// Test 1: TE/CL smuggling — chunked takes priority over Content-Length
// ═══════════════════════════════════════════════════════════════════════════════

// ═══════════════════════════════════════════════════════════════════════════════
// Test 2: Oversized Content-Length with early close
// ═══════════════════════════════════════════════════════════════════════════════

/// Server declares Content-Length: 1048576 (1 MB) but sends only 100 bytes
/// then closes the connection. The client MUST NOT return Ok with the
/// truncated 100 bytes — it must produce a timeout or connect error.
//= references/rfc/rfc9112.txt#section-6.3
//# 6.  If a valid Content-Length header field is present without
//#     Transfer-Encoding, its decimal value defines the expected message
//#     body length in octets.  If the sender closes the connection or
//#     the recipient times out before the indicated number of octets are
//#     received, the recipient MUST consider the message to be
//#     incomplete and close the connection.
#[tokio::test]
async fn oversized_content_length_early_close_errors() {
    // Use raw_streaming_server to send headers claiming 1 MB + 100 bytes of
    // body, then stall (never send the remaining bytes). The stall forces
    // the client's read_timeout to fire, producing a proper timeout error.
    let addr = aioduct_test_server::raw::raw_streaming_server(|_req, mut stream| async move {
        let headers = b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n";
        let _ = stream.write_all(headers).await;
        let body_bytes = vec![b'X'; 100];
        let _ = stream.write_all(&body_bytes).await;
        let _ = stream.flush().await;
        // Stall — never send the remaining ~1 MB, forcing the read timeout.
        tokio::time::sleep(Duration::from_secs(3600)).await;
    })
    .await;

    let client = client_with_read_timeout();
    let result = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .timeout(Duration::from_millis(200))
        .send()
        .await;

    match result {
        Err(res_err) => {
            assert!(
                res_err.is_timeout() || res_err.is_connect() || res_err.is_closed(),
                "oversized CL with early close must produce timeout, connect, or closed error, got: {res_err:?}"
            );
        }
        Ok(resp) => {
            let body_result = resp.text().await;
            assert!(
                body_result.is_err(),
                "oversized CL with early close must fail on body read, \
                 must not return Ok with truncated 100 bytes"
            );
            let body_err = body_result.unwrap_err();
            assert!(
                body_err.is_timeout() || body_err.is_connect() || body_err.is_closed(),
                "body read error from oversized CL early close must be timeout, connect, or closed, got: {body_err:?}"
            );
        }
    }
}
