use aioduct_test_server::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

async fn upgraded_from_handshake() -> (Upgraded, tokio::io::DuplexStream) {
    let (client_io, server_io) = tokio::io::duplex(1024);
    let io = TokioIo::new(client_io);

    let (mut sender, conn) =
        hyper::client::conn::http1::handshake::<_, http_body_util::Empty<bytes::Bytes>>(io)
            .await
            .unwrap();

    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    let server_handle = tokio::spawn(async move {
        let mut server = server_io;
        let mut buf = [0u8; 4096];
        let _ = AsyncReadExt::read(&mut server, &mut buf).await;
        let resp =
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: raw\r\nConnection: Upgrade\r\n\r\n";
        AsyncWriteExt::write_all(&mut server, resp).await.unwrap();
        server
    });

    let req = http::Request::builder()
        .uri("http://localhost/up")
        .header("connection", "upgrade")
        .header("upgrade", "raw")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .unwrap();

    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), http::StatusCode::SWITCHING_PROTOCOLS);

    let hyper_upgraded = hyper::upgrade::on(resp).await.unwrap();
    let server = server_handle.await.unwrap();
    (Upgraded::new(hyper_upgraded), server)
}

#[tokio::test]
async fn debug_format() {
    let (upgraded, _server) = upgraded_from_handshake().await;
    let dbg = format!("{upgraded:?}");
    assert!(dbg.contains("Upgraded"));
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn async_read_write_round_trip() {
    let (mut upgraded, mut server) = upgraded_from_handshake().await;

    upgraded.write_all(b"ping").await.unwrap();
    upgraded.flush().await.unwrap();

    let mut buf = [0u8; 4];
    server.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");

    server.write_all(b"pong").await.unwrap();
    server.flush().await.unwrap();

    let mut buf = [0u8; 4];
    upgraded.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong");
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn shutdown_closes_write_side() {
    let (mut upgraded, mut server) = upgraded_from_handshake().await;
    upgraded.shutdown().await.unwrap();
    let mut buf = [0u8; 1];
    let n = server.read(&mut buf).await.unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn hyper_read_write_round_trip() {
    use std::future::poll_fn;
    use std::pin::Pin;

    let (mut upgraded, mut server) = upgraded_from_handshake().await;

    let data = b"hyper-test";
    let n = poll_fn(|cx| hyper::rt::Write::poll_write(Pin::new(&mut upgraded), cx, data))
        .await
        .unwrap();
    assert_eq!(n, data.len());

    poll_fn(|cx| hyper::rt::Write::poll_flush(Pin::new(&mut upgraded), cx))
        .await
        .unwrap();

    let mut buf = [0u8; 10];
    server.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, data);

    server.write_all(b"back").await.unwrap();
    server.flush().await.unwrap();

    let mut read_buf = vec![0u8; 4];
    poll_fn(|cx| {
        let mut hbuf = hyper::rt::ReadBuf::new(&mut read_buf);
        match hyper::rt::Read::poll_read(Pin::new(&mut upgraded), cx, hbuf.unfilled()) {
            std::task::Poll::Ready(Ok(())) => std::task::Poll::Ready(Ok(hbuf.filled().len())),
            std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn hyper_write_shutdown() {
    use std::future::poll_fn;
    use std::pin::Pin;

    let (mut upgraded, mut server) = upgraded_from_handshake().await;
    poll_fn(|cx| hyper::rt::Write::poll_shutdown(Pin::new(&mut upgraded), cx))
        .await
        .unwrap();
    let mut buf = [0u8; 1];
    let n = server.read(&mut buf).await.unwrap();
    assert_eq!(n, 0);
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_async_read_returns_data_correctly() {
    let (mut upgraded, mut server) = upgraded_from_handshake().await;

    server.write_all(b"test-data").await.unwrap();
    server.flush().await.unwrap();

    let mut buf = vec![0u8; 64];
    let n = upgraded.read(&mut buf).await.unwrap();
    assert!(n > 0, "should read some bytes");
    assert_eq!(&buf[..n], b"test-data");
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_async_read_eof_after_server_close() {
    let (mut upgraded, server) = upgraded_from_handshake().await;

    drop(server);

    let mut buf = vec![0u8; 64];
    let n = upgraded.read(&mut buf).await.unwrap();
    assert_eq!(n, 0, "should get EOF after server closes");
}
