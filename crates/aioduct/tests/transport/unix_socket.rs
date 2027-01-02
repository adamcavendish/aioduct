//! Unix domain socket transport tests covering the SendMode runtimes (`tokio` and `smol`).
//! Compio's `LocalMode` builder does not expose `.unix_socket(...)`, so these live outside
//! the three-runtime `contract::` symmetry namespace while still executing on both `tokio`
//! and `smol`.

use std::path::PathBuf;
use std::time::Duration;

use aioduct::RuntimeCompletion;
use aioduct_test_server::TokioIo;
use aioduct_test_server::h1::hello;
use aioduct_test_support::LoopbackThread;
use http::StatusCode;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

fn spawn_unix_h1_server(sock_path: PathBuf) -> LoopbackThread {
    let (server, ()) = LoopbackThread::spawn(async move {
        let listener = UnixListener::bind(&sock_path).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let io = TokioIo::new(stream);
                tokio::spawn(async move {
                    let _ = server_http1::Builder::new()
                        .serve_connection(io, service_fn(hello))
                        .await;
                });
            }
        });
    });
    server
}

fn spawn_unix_raw_timeout_server(sock_path: PathBuf) -> LoopbackThread {
    let (server, ()) = LoopbackThread::spawn(async move {
        let listener = UnixListener::bind(&sock_path).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\nunix w/timeout";
                    let _ = stream.write_all(response).await;
                    let _ = stream.flush().await;
                });
            }
        });
    });
    server
}

#[test]
fn test_unix_socket_connection() {
    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("test.sock");
    let _server = spawn_unix_h1_server(sock_path.clone());

    #[cfg(feature = "tokio")]
    {
        aioduct::runtime::TokioRuntime::block_on(async {
            let client = aioduct::TokioClient::builder()
                .unix_socket(&sock_path)
                .build()
                .unwrap();

            let resp = client
                .get("http://localhost/")
                .unwrap()
                .send()
                .await
                .unwrap();

            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.text().await.unwrap(), "hello aioduct");
        })
        .unwrap();
    }

    #[cfg(feature = "smol")]
    {
        aioduct::runtime::SmolRuntime::block_on(async {
            let client = aioduct::SmolClient::builder()
                .unix_socket(&sock_path)
                .build()
                .unwrap();

            let resp = client
                .get("http://localhost/")
                .unwrap()
                .send()
                .await
                .unwrap();

            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.text().await.unwrap(), "hello aioduct");
        })
        .unwrap();
    }
}

#[test]
fn unix_socket_with_connect_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("unix_timeout.sock");
    let _server = spawn_unix_raw_timeout_server(sock_path.clone());

    #[cfg(feature = "tokio")]
    {
        aioduct::runtime::TokioRuntime::block_on(async {
            let client = aioduct::TokioClient::builder()
                .unix_socket(&sock_path)
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();

            let resp = client
                .get("http://localhost/timeout-test")
                .unwrap()
                .send()
                .await
                .unwrap();

            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.text().await.unwrap(), "unix w/timeout");
        })
        .unwrap();
    }

    #[cfg(feature = "smol")]
    {
        aioduct::runtime::SmolRuntime::block_on(async {
            let client = aioduct::SmolClient::builder()
                .unix_socket(&sock_path)
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();

            let resp = client
                .get("http://localhost/timeout-test")
                .unwrap()
                .send()
                .await
                .unwrap();

            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.text().await.unwrap(), "unix w/timeout");
        })
        .unwrap();
    }
}
