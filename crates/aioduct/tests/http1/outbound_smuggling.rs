#![cfg(feature = "tokio")]

use std::convert::Infallible;

use bytes::Bytes;
use http_body_util::Full;
use hyper::Response;

use aioduct::HttpEngine;
use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;

use aioduct_test_server::h1::h1_server_with;

/// Test 3: oversized header value is either rejected at build time or sent
/// correctly without truncation.
///
/// The user sets a very large (~100KB) header value via `header_str`. It
/// must either be rejected (Http::Error at build time) or sent correctly to
/// the server. The key assertion: it must not silently truncate the header.
#[tokio::test]
async fn oversized_header_value_rejected() {
    let large_value = "X".repeat(100 * 1024);

    // We use a custom handler that echoes back the received x-large-header
    // value so we can verify it wasn't truncated.
    let large_value_clone = large_value.clone();
    let (addr, _counter) = h1_server_with(move |req| {
        let large_value = large_value_clone.clone();
        async move {
            // Check whether the server received the large header
            let received = req
                .headers()
                .get("x-large-header")
                .map(|v| v.as_bytes().to_vec());

            match received {
                Some(received_bytes) => {
                    let received_len = received_bytes.len();
                    let matches = received_bytes == large_value.as_bytes();
                    let body = format!("received=true len={received_len} matches={matches}");
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
                }
                None => {
                    // The header was not received at all — it was silently
                    // dropped.
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("received=false"))))
                }
            }
        }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();

    // Try to set the large header
    let result = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .header_str("x-large-header", &large_value);

    match result {
        Ok(builder) => {
            // The header was accepted at build time. Now send the request
            // and verify the server received the header correctly (not
            // truncated).
            let resp = builder.send().await.unwrap();
            let body = resp.text().await.unwrap();
            // The header must either be received in full or rejected at
            // build time. Silently dropping it is a bug.
            assert!(
                body.contains("received=true") && body.contains("matches=true"),
                "oversized header was silently dropped or truncated.\n\
                 response body: {body}\n\
                 expected header len: {}",
                large_value.len(),
            );
        }
        Err(e) => {
            // The header was rejected at build time — this is acceptable
            // behavior as long as it was not silently truncated.
            let err_str = format!("{e:?}");
            assert!(
                err_str.contains("Http")
                    || err_str.contains("header")
                    || err_str.contains("InvalidHeader")
                    || err_str.contains("invalid"),
                "oversized header was rejected but with unexpected error: {err_str}"
            );
        }
    }
}
