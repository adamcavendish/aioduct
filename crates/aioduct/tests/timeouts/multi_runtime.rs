use std::future::{Future, pending};
use std::net::SocketAddr;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use aioduct::{AioductError, HttpClient, RequestBuilderExt, ResponseExt, RuntimeCompletion};
use aioduct_test_server::h1::H1Server;
use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::Full;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

fn spawn_delayed_server(delay: Duration, body: &'static str) -> H1Server {
    H1Server::spawn(move |_req| async move {
        tokio::time::sleep(delay).await;
        Ok(Response::new(Full::new(Bytes::from_static(
            body.as_bytes(),
        ))))
    })
}

/// A raw loopback HTTP/1.1 peer whose Tokio context stays on a dedicated thread.
/// Dropping the handle cancels active tasks and joins the thread immediately.
struct RawH1Server {
    addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl RawH1Server {
    fn spawn<F, Fut>(handler: F) -> Self
    where
        F: FnOnce(TcpStream) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let (ready, started) = mpsc::channel();
        let (stop, stopped) = oneshot::channel();
        let thread = thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = listener.local_addr().unwrap();
                    ready.send(addr).unwrap();
                    tokio::spawn(async move {
                        if let Ok((stream, _)) = listener.accept().await {
                            stream.set_nodelay(true).unwrap();
                            handler(stream).await;
                        }
                    });
                    let _ = stopped.await;
                });
        });
        let addr = started.recv().unwrap();
        Self {
            addr,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    fn spawn_stalled_body() -> Self {
        Self::spawn(|mut stream| async move {
            read_request_headers(&mut stream).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello")
                .await;
            let _ = stream.flush().await;
            pending::<()>().await;
        })
    }

    fn spawn_steady_chunked(chunk_gap: Duration) -> Self {
        Self::spawn(move |mut stream| async move {
            read_request_headers(&mut stream).await;
            if stream
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await
                .is_err()
            {
                return;
            }
            let _ = stream.flush().await;
            for digit in 0..3 {
                tokio::time::sleep(chunk_gap).await;
                let chunk = format!("1\r\n{digit}\r\n");
                if stream.write_all(chunk.as_bytes()).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
            let _ = stream.flush().await;
        })
    }

    fn url(&self) -> String {
        format!("http://{}/", self.addr)
    }
}

impl Drop for RawH1Server {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

async fn read_request_headers(stream: &mut TcpStream) {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    while !buf.windows(4).any(|window| window == b"\r\n\r\n") {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

fn assert_request_timeout(error: &AioductError) {
    assert!(error.is_timeout(), "expected timeout error, got: {error:?}");
    assert!(
        matches!(error.inner().unwrap_or(error), AioductError::Timeout),
        "expected inner AioductError::Timeout, got: {error:?}"
    );
}

fn assert_read_timeout(error: &AioductError) {
    assert!(
        error.is_timeout(),
        "expected read timeout error, got: {error:?}"
    );
    assert!(
        matches!(error.inner().unwrap_or(error), AioductError::ReadTimeout),
        "expected inner AioductError::ReadTimeout, got: {error:?}"
    );
}

async fn per_request_timeout_fires_on_slow_server(client: impl HttpClient) {
    let server = spawn_delayed_server(Duration::from_millis(500), "slow");
    let Err(error) = client
        .get(&format!("http://{}/", server.addr))
        .unwrap()
        .timeout(Duration::from_millis(80))
        .send()
        .await
    else {
        panic!("expected timeout error");
    };
    assert_request_timeout(&error);
}

async fn assert_stalled_body_read_timeout(response: impl ResponseExt) {
    assert_eq!(response.status(), StatusCode::OK);
    let error = response.text().await.unwrap_err();
    assert_read_timeout(&error);
}

#[cfg(any(feature = "tokio", feature = "smol"))]
macro_rules! send_timeout_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod core {
                use std::time::Duration;

                use aioduct::$client as Client;
                use aioduct::runtime::$runtime;
                use http::StatusCode;

                use super::super::super::{
                    RawH1Server,
                    RuntimeCompletion,
                    assert_request_timeout,
                    assert_stalled_body_read_timeout,
                    spawn_delayed_server,
                };

                aioduct_test_support::native_client_cases!(
                    $runtime,
                    $client;
                    per_request_timeout_fires_on_slow_server,
                );

                #[test]
                fn client_default_timeout_fires_on_slow_server() {
                    $runtime::block_on(async {
                        let server = spawn_delayed_server(Duration::from_millis(500), "slow");
                        let client = Client::builder()
                            .timeout(Duration::from_millis(80))
                            .build()
                            .unwrap();
                        let error = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert_request_timeout(&error);
                    })
                    .unwrap();
                }

                #[test]
                fn per_request_timeout_overrides_client_default() {
                    $runtime::block_on(async {
                        let server = spawn_delayed_server(Duration::from_millis(120), "delayed");
                        let client = Client::builder()
                            .timeout(Duration::from_millis(30))
                            .build()
                            .unwrap();
                        let response = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .timeout(Duration::from_secs(2))
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "delayed");
                    })
                    .unwrap();
                }

                #[test]
                fn no_timeout_bypasses_client_default() {
                    $runtime::block_on(async {
                        let server = spawn_delayed_server(Duration::from_millis(120), "unbounded");
                        let client = Client::builder()
                            .timeout(Duration::from_millis(30))
                            .build()
                            .unwrap();
                        let response = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .no_timeout()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "unbounded");
                    })
                    .unwrap();
                }

                #[test]
                fn read_timeout_fires_on_stalled_body() {
                    $runtime::block_on(async {
                        let server = RawH1Server::spawn_stalled_body();
                        let client = Client::builder()
                            .read_timeout(Duration::from_millis(80))
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();
                        let response = client.get(&server.url()).unwrap().send().await.unwrap();
                        assert_stalled_body_read_timeout(response).await;
                    })
                    .unwrap();
                }

                #[test]
                fn read_timeout_does_not_apply_to_headers() {
                    $runtime::block_on(async {
                        let server =
                            spawn_delayed_server(Duration::from_millis(120), "slow headers");
                        let client = Client::builder()
                            .read_timeout(Duration::from_millis(40))
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();
                        let response = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "slow headers");
                    })
                    .unwrap();
                }

                #[test]
                fn per_request_read_timeout_overrides_client_default() {
                    $runtime::block_on(async {
                        let server = RawH1Server::spawn_steady_chunked(Duration::from_millis(60));
                        let client = Client::builder()
                            .read_timeout(Duration::from_millis(20))
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();
                        let response = client
                            .get(&server.url())
                            .unwrap()
                            .read_timeout(Duration::from_millis(500))
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "012");
                    })
                    .unwrap();
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    send_timeout_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    send_timeout_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    mod compio {
        mod core {
            use std::time::Duration;

            use aioduct::CompioClient as Client;
            use aioduct::runtime::CompioRuntime;
            use http::StatusCode;

            use super::super::super::{
                RawH1Server, RuntimeCompletion, assert_request_timeout,
                assert_stalled_body_read_timeout, spawn_delayed_server,
            };

            aioduct_test_support::native_client_cases!(
                CompioRuntime,
                CompioClient;
                per_request_timeout_fires_on_slow_server,
            );

            #[test]
            fn client_default_timeout_fires_on_slow_server() {
                CompioRuntime::block_on(async {
                    let server = spawn_delayed_server(Duration::from_millis(500), "slow");
                    let client = Client::builder()
                        .timeout(Duration::from_millis(80))
                        .build_local()
                        .unwrap();
                    let error = client
                        .get_local(&format!("http://{}/", server.addr))
                        .unwrap()
                        .send()
                        .await
                        .unwrap_err();
                    assert_request_timeout(&error);
                })
                .unwrap();
            }

            #[test]
            fn per_request_timeout_overrides_client_default() {
                CompioRuntime::block_on(async {
                    let server = spawn_delayed_server(Duration::from_millis(120), "delayed");
                    let client = Client::builder()
                        .timeout(Duration::from_millis(30))
                        .build_local()
                        .unwrap();
                    let response = client
                        .get_local(&format!("http://{}/", server.addr))
                        .unwrap()
                        .timeout(Duration::from_secs(2))
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(response.status(), StatusCode::OK);
                    assert_eq!(response.text().await.unwrap(), "delayed");
                })
                .unwrap();
            }

            #[test]
            fn no_timeout_bypasses_client_default() {
                CompioRuntime::block_on(async {
                    let server = spawn_delayed_server(Duration::from_millis(120), "unbounded");
                    let client = Client::builder()
                        .timeout(Duration::from_millis(30))
                        .build_local()
                        .unwrap();
                    let response = client
                        .get_local(&format!("http://{}/", server.addr))
                        .unwrap()
                        .no_timeout()
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(response.status(), StatusCode::OK);
                    assert_eq!(response.text().await.unwrap(), "unbounded");
                })
                .unwrap();
            }

            #[test]
            fn read_timeout_fires_on_stalled_body() {
                CompioRuntime::block_on(async {
                    let server = RawH1Server::spawn_stalled_body();
                    let client = Client::builder()
                        .read_timeout(Duration::from_millis(80))
                        .timeout(Duration::from_secs(2))
                        .build_local()
                        .unwrap();
                    let response = client
                        .get_local(&server.url())
                        .unwrap()
                        .send()
                        .await
                        .unwrap();
                    assert_stalled_body_read_timeout(response).await;
                })
                .unwrap();
            }

            #[test]
            fn read_timeout_does_not_apply_to_headers() {
                CompioRuntime::block_on(async {
                    let server = spawn_delayed_server(Duration::from_millis(120), "slow headers");
                    let client = Client::builder()
                        .read_timeout(Duration::from_millis(40))
                        .timeout(Duration::from_secs(2))
                        .build_local()
                        .unwrap();
                    let response = client
                        .get_local(&format!("http://{}/", server.addr))
                        .unwrap()
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(response.status(), StatusCode::OK);
                    assert_eq!(response.text().await.unwrap(), "slow headers");
                })
                .unwrap();
            }

            #[test]
            fn per_request_read_timeout_overrides_client_default() {
                CompioRuntime::block_on(async {
                    let server = RawH1Server::spawn_steady_chunked(Duration::from_millis(60));
                    let client = Client::builder()
                        .read_timeout(Duration::from_millis(20))
                        .timeout(Duration::from_secs(2))
                        .build_local()
                        .unwrap();
                    let response = client
                        .get_local(&server.url())
                        .unwrap()
                        .read_timeout(Duration::from_millis(500))
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(response.status(), StatusCode::OK);
                    assert_eq!(response.text().await.unwrap(), "012");
                })
                .unwrap();
            }
        }
    }
}
