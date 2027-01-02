#![cfg(all(
    not(target_arch = "wasm32"),
    any(feature = "tokio", feature = "smol", feature = "compio")
))]

use aioduct::runtime::RuntimeCompletion;
use aioduct::{HttpClient, RequestBuilderExt};
use hyper::rt::{Read, ReadBuf, Write};
use smol::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use smol::net::{TcpListener, TcpStream};
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::time::Duration;

const CONNECT_LINE: &str = "CONNECT target.example:443 HTTP/1.1\r\n";

fn connect_request() -> http::Request<http_body_util::Empty<bytes::Bytes>> {
    http::Request::connect("target.example:443")
        .header(http::header::HOST, "target.example:443")
        .body(http_body_util::Empty::new())
        .unwrap()
}

async fn accept_request(
    listener: &TcpListener,
    expected_line: &str,
) -> io::Result<BufReader<TcpStream>> {
    let (socket, _) = listener.accept().await?;
    let mut socket = BufReader::new(socket);
    let mut line = String::new();
    socket.read_line(&mut line).await?;
    assert_eq!(line, expected_line);
    loop {
        line.clear();
        if socket.read_line(&mut line).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if line == "\r\n" {
            break;
        }
    }

    Ok(socket)
}

async fn serve(listener: TcpListener, status: u16, greeting: bool) -> io::Result<()> {
    let mut socket = accept_request(&listener, CONNECT_LINE).await?;
    // One write lets the client's HTTP parser read tunnel data with the headers.
    let first = if greeting { "x" } else { "" };
    let head = format!("HTTP/1.1 {status} Tunnel\r\n\r\n{first}");
    socket.get_mut().write_all(head.as_bytes()).await?;
    let mut ping = [0];
    socket.read_exact(&mut ping).await?;
    assert_eq!(&ping, b"q");
    socket.get_mut().write_all(b"y").await
}

async fn exchange<I: Read + Write + Unpin>(mut tunnel: I, greeting: bool) -> io::Result<()> {
    let mut io = Pin::new(&mut tunnel);
    assert_eq!(poll_fn(|cx| io.as_mut().poll_write(cx, b"q")).await?, 1);
    poll_fn(|cx| io.as_mut().poll_flush(cx)).await?;
    let expected: &[u8] = if greeting { b"xy" } else { b"y" };
    let mut bytes = [0; 2];
    let mut buf = ReadBuf::new(&mut bytes[..expected.len()]);
    while buf.filled().len() < expected.len() {
        let before = buf.filled().len();
        poll_fn(|cx| io.as_mut().poll_read(cx, buf.unfilled())).await?;
        if before == buf.filled().len() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    assert_eq!(buf.filled(), expected);
    Ok(())
}

async fn check<I: Read + Write + Unpin>(
    statuses: &[u16],
    open: impl AsyncFn(http::Uri, u16) -> Result<I, aioduct::AioductError>,
) {
    let mut failures = Vec::new();
    for &status in statuses {
        for greeting in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream = format!("http://{}", listener.local_addr().unwrap())
                .parse()
                .unwrap();
            let client = async {
                let tunnel = open(upstream, status).await.map_err(io::Error::other)?;
                exchange(tunnel, greeting).await
            };
            let test = futures_util::future::try_join(client, serve(listener, status, greeting));
            let timeout = async {
                smol::Timer::after(Duration::from_secs(5)).await;
                Err(io::ErrorKind::TimedOut.into())
            };
            if let Err(error) = smol::future::or(test, timeout).await {
                failures.push(format!("CONNECT {status}, greeting={greeting}: {error}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

async fn serve_after_204(listener: TcpListener, greeting: bool) -> io::Result<()> {
    let mut tunnel = accept_request(&listener, CONNECT_LINE).await?;
    let head = if greeting {
        b"HTTP/1.1 204 Tunnel\r\n\r\nx".as_slice()
    } else {
        b"HTTP/1.1 204 Tunnel\r\n\r\n"
    };
    tunnel.get_mut().write_all(head).await?;
    // Closing without consuming the greeting can reset the socket.
    match tunnel.read(&mut [0; 1]).await {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        other => panic!("expected the abandoned tunnel to close, got {other:?}"),
    }
    let mut next = accept_request(&listener, "GET /next HTTP/1.1\r\n").await?;
    next.get_mut()
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        .await
}

macro_rules! connect_cases {
    ($runtime_mod:ident, $runtime:ident, $client:ident, $build:ident, $forward:ident) => {
        mod $runtime_mod {
            mod core {
                use super::super::super::{
                    Duration, HttpClient, RequestBuilderExt, RuntimeCompletion, TcpListener, check,
                    connect_request, serve_after_204,
                };

                #[test]
                fn successful_connect() {
                    aioduct::runtime::$runtime::block_on(async {
                        let client = aioduct::$client::new();
                        check(&[201, 299], async |upstream, status| {
                            let response = client
                                .$forward(connect_request())
                                .upstream(upstream)
                                .send()
                                .await?;
                            assert_eq!(response.status().as_u16(), status);
                            response.upgrade().await
                        })
                        .await
                    })
                    .unwrap();
                }

                #[test]
                fn abandoned_connect_204_releases_its_physical_slot() {
                    aioduct::runtime::$runtime::block_on(async {
                        for greeting in [false, true] {
                            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                            let upstream = format!("http://{}", listener.local_addr().unwrap());
                            let client = aioduct::$client::builder()
                                .pool_max_connections_per_key(1)
                                .pool_connection_wait_timeout(Duration::from_secs(2))
                                .timeout(Duration::from_secs(3))
                                .$build()
                                .unwrap();
                            let request = async {
                                let response = client
                                    .$forward(connect_request())
                                    .upstream(upstream.as_str())
                                    .send()
                                    .await
                                    .unwrap();
                                assert_eq!(response.status(), http::StatusCode::NO_CONTENT);
                                // Hyper may reject this upgrade. In either case, giving up
                                // the handoff must free the sole physical slot for the GET.
                                drop(response.upgrade().await);
                                let next = HttpClient::get(&client, &format!("{upstream}/next"))
                                    .unwrap()
                                    .send()
                                    .await
                                    .unwrap();
                                assert_eq!(next.text().await.unwrap(), "ok");
                                assert_eq!(client.pool_stats().waiters, 0);
                            };
                            let ((), served) = futures_util::future::join(
                                request,
                                serve_after_204(listener, greeting),
                            )
                            .await;
                            served.unwrap();
                        }
                    })
                    .unwrap();
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    connect_cases!(tokio, TokioRuntime, TokioClient, build, forward);
    #[cfg(feature = "smol")]
    connect_cases!(smol, SmolRuntime, SmolClient, build, forward);
    #[cfg(feature = "compio")]
    connect_cases!(compio, CompioRuntime, CompioClient, build, forward);
}

macro_rules! ignored_connect_204_case {
    ($fn_name:ident, $runtime:ident, $client:ident, $forward:ident) => {
        #[test]
        #[ignore = "Hyper 1.13.0 classifies 204 before checking the CONNECT method"]
        fn $fn_name() {
            aioduct::runtime::$runtime::block_on(async {
                let client = aioduct::$client::new();
                check(&[204], async |upstream, status| {
                    let response = client
                        .$forward(connect_request())
                        .upstream(upstream)
                        .send()
                        .await?;
                    assert_eq!(response.status().as_u16(), status);
                    response.upgrade().await
                })
                .await
            })
            .unwrap();
        }
    };
}

#[cfg(feature = "tokio")]
ignored_connect_204_case!(tokio_connect_204, TokioRuntime, TokioClient, forward);
#[cfg(feature = "smol")]
ignored_connect_204_case!(smol_connect_204, SmolRuntime, SmolClient, forward);
#[cfg(feature = "compio")]
ignored_connect_204_case!(compio_connect_204, CompioRuntime, CompioClient, forward);
