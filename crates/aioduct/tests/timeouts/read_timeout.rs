use std::convert::Infallible;

use aioduct_test_server::h1::H1Server;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Response;

fn spawn_upload_counter_server() -> H1Server {
    H1Server::spawn(|req| async {
        let body = req.into_body().collect().await.unwrap().to_bytes();
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
            "uploaded={} bytes",
            body.len()
        )))))
    })
}

fn spawn_fixed_content_length_server() -> H1Server {
    H1Server::spawn(|_req| async {
        Ok::<_, Infallible>(
            Response::builder()
                .header("content-length", "5")
                .body(Full::new(Bytes::from("hello")))
                .unwrap(),
        )
    })
}

#[cfg(feature = "gzip")]
fn spawn_stalled_gzip_server() -> (aioduct_test_support::LoopbackThread, std::net::SocketAddr) {
    use std::future::pending;
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder
        .write_all(b"compressed response body that will stall before the gzip stream finishes")
        .unwrap();
    let compressed = encoder.finish().unwrap();
    let first_fragment_len = compressed.len() / 2;

    aioduct_test_support::LoopbackThread::spawn(async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).await;

            let headers = format!(
                "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
                compressed.len()
            );
            if stream.write_all(headers.as_bytes()).await.is_err() {
                return;
            }
            if stream
                .write_all(&compressed[..first_fragment_len])
                .await
                .is_err()
            {
                return;
            }
            let _ = stream.flush().await;
            pending::<()>().await;
        });
        addr
    })
}

macro_rules! read_timeout_contract {
    ($name:ident, $runtime:ty, $client:ident) => {
        pub mod $name {
            pub mod core {
                use std::time::Duration;

                use aioduct::runtime::RuntimeCompletion;
                use aioduct::$client as Client;
                use bytes::Bytes;

                use super::super::super::{
                    spawn_fixed_content_length_server, spawn_upload_counter_server,
                };

                #[test]
                fn read_timeout_waits_until_slow_upload_finishes() {
                    let server = spawn_upload_counter_server();
                    let addr = server.addr;
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let chunks = vec![
                            Bytes::from_static(b"slow-"),
                            Bytes::from_static(b"request-"),
                            Bytes::from_static(b"body"),
                        ];
                        let stream =
                            futures_util::stream::unfold((0, chunks), |(idx, chunks)| async move {
                                if idx == chunks.len() {
                                    None
                                } else {
                                    <$runtime as RuntimeCompletion>::sleep(Duration::from_millis(
                                        75,
                                    ))
                                    .await;
                                    let frame = hyper::body::Frame::data(chunks[idx].clone());
                                    Some((
                                        Ok::<_, aioduct::AioductError>(frame),
                                        (idx + 1, chunks),
                                    ))
                                }
                            });

                        let stream_body =
                            aioduct::body::StreamingBody::new(http_body_util::StreamBody::new(
                                stream,
                            ));

                        let client = Client::builder()
                            .read_timeout(Duration::from_millis(50))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let resp = client
                            .post(&format!("http://{addr}/upload"))
                            .unwrap()
                            .body_stream(stream_body)
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(resp.status(), http::StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "uploaded=17 bytes");
                    })
                    .unwrap();
                }

                #[test]
                fn test_content_length_preserved_through_timeout() {
                    let server = spawn_fixed_content_length_server();
                    let addr = server.addr;
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        let resp = client
                            .get(&format!("http://{addr}/"))
                            .unwrap()
                            .timeout(Duration::from_secs(1))
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(resp.content_length(), Some(5));
                    })
                    .unwrap();
                }
            }

            #[cfg(feature = "gzip")]
            pub mod gzip {
                use std::time::Duration;

                use aioduct::runtime::RuntimeCompletion;
                use aioduct::$client as Client;

                use super::super::super::spawn_stalled_gzip_server;

                #[test]
                fn compressed_body_read_timeout_is_not_reported_as_decode_error() {
                    let (_server, addr) = spawn_stalled_gzip_server();
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .read_timeout(Duration::from_millis(100))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&format!("http://{addr}/compressed"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();

                        let err = resp.bytes().await.unwrap_err();
                        assert!(
                            matches!(err, aioduct::AioductError::ReadTimeout),
                            "stalled compressed body should be ReadTimeout, not a decode error: {err:?}"
                        );
                    })
                    .unwrap();
                }
            }
        }
    };
}

pub mod contract {
    #[cfg(feature = "tokio")]
    read_timeout_contract!(tokio, aioduct::runtime::TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    read_timeout_contract!(smol, aioduct::runtime::SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    read_timeout_contract!(compio, aioduct::runtime::CompioRuntime, CompioClient);
}
