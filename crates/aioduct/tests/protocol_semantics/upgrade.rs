use std::convert::Infallible;

use bytes::Bytes;
use http_body_util::Full;
use hyper::Request;
use hyper::Response;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use tokio::net::TcpListener;

use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;
use aioduct::{
    HttpEngine, Interest, NoopConnectionObservation, NoopRequestObservation, Observer, RequestInfo,
};

struct LifecycleObserver;

impl Observer for LifecycleObserver {
    type Context = ();
    type Observation = NoopRequestObservation;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
        (Interest::EMPTY, NoopRequestObservation)
    }

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::CONNECTION_LIFECYCLE, NoopConnectionObservation)
    }
}

//= references/rfc/rfc9110.txt#section-15.2.2
//# The 101 (Switching Protocols) status code indicates that the server
//# understands and is willing to comply with the client's request, via
//# the Upgrade header field (Section 7.8), for a change in the
//# application protocol being used on this connection.  The server MUST
//# generate an Upgrade header field in the response that indicates which
//# protocol(s) will be in effect after this response.
#[tokio::test]
async fn test_upgrade_websocket() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let io = aioduct::runtime::tokio_rt::TokioIo::new(stream);

        let conn = hyper::server::conn::http1::Builder::new()
            .serve_connection(
                io,
                hyper::service::service_fn(
                    |mut req: hyper::Request<hyper::body::Incoming>| async move {
                        if req.headers().get("upgrade").map(|v| v.as_bytes()) == Some(b"websocket")
                        {
                            tokio::spawn(async move {
                                if let Ok(upgraded) = hyper::upgrade::on(&mut req).await {
                                    let mut upgraded = aioduct::Upgraded::from(upgraded);
                                    let mut buf = vec![0u8; 64];
                                    let n =
                                        AsyncReadExt::read(&mut upgraded, &mut buf).await.unwrap();
                                    AsyncWriteExt::write_all(&mut upgraded, &buf[..n])
                                        .await
                                        .unwrap();
                                }
                            });

                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(101)
                                    .header("connection", "Upgrade")
                                    .header("upgrade", "websocket")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            )
                        } else {
                            Ok(Response::new(Full::new(Bytes::from("not an upgrade"))))
                        }
                    },
                ),
            )
            .with_upgrades();

        conn.await.unwrap();
    });

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .upgrade()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::SWITCHING_PROTOCOLS);

    let mut upgraded = resp.upgrade().await.unwrap();

    AsyncWriteExt::write_all(&mut upgraded, b"hello upgrade")
        .await
        .unwrap();

    let mut buf = vec![0u8; 64];
    let n = AsyncReadExt::read(&mut upgraded, &mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"hello upgrade");
}
#[tokio::test]
async fn test_upgrade_flush_and_shutdown() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let io = aioduct::runtime::tokio_rt::TokioIo::new(stream);
        let _ = server_http1::Builder::new()
            .serve_connection(
                io,
                service_fn(|mut req: Request<hyper::body::Incoming>| async move {
                    if req.headers().get("upgrade").map(|v| v.as_bytes()) == Some(b"websocket") {
                        tokio::spawn(async move {
                            if let Ok(upgraded) = hyper::upgrade::on(&mut req).await {
                                let mut upgraded = aioduct::Upgraded::from(upgraded);
                                let mut buf = vec![0u8; 1024];
                                if let Ok(n) = AsyncReadExt::read(&mut upgraded, &mut buf).await {
                                    let _ =
                                        AsyncWriteExt::write_all(&mut upgraded, &buf[..n]).await;
                                    let _ = AsyncWriteExt::flush(&mut upgraded).await;
                                    let _ = AsyncWriteExt::shutdown(&mut upgraded).await;
                                }
                            }
                        });
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(101)
                                .header("upgrade", "websocket")
                                .header("connection", "upgrade")
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        )
                    } else {
                        Ok(Response::new(Full::new(Bytes::from("not an upgrade"))))
                    }
                }),
            )
            .with_upgrades()
            .await;
    });

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();
    let resp = client
        .get(&format!("http://{addr}/ws"))
        .unwrap()
        .upgrade()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::SWITCHING_PROTOCOLS);
    let mut upgraded = resp.upgrade().await.unwrap();
    let dbg = format!("{upgraded:?}");
    assert!(dbg.contains("Upgraded"));
    AsyncWriteExt::write_all(&mut upgraded, b"ping")
        .await
        .unwrap();
    AsyncWriteExt::flush(&mut upgraded).await.unwrap();

    let mut buf = vec![0u8; 1024];
    let n = AsyncReadExt::read(&mut upgraded, &mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"ping");

    let _inner = upgraded.into_inner();
}

#[tokio::test]
async fn upgrade_into_inner_preserves_buffered_io_with_lifecycle_observation() {
    use std::{future::poll_fn, pin::Pin};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = BufReader::new(socket);
        let mut line = String::new();
        loop {
            line.clear();
            assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
        }
        socket.get_mut().write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\na"
        ).await.unwrap();
        assert_eq!(socket.read_u8().await.unwrap(), b'b');
    });

    let client = HttpEngine::<TokioRuntime, TcpConnector, _>::builder()
        .observer(LifecycleObserver)
        .build()
        .unwrap();
    let response = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .upgrade()
        .send()
        .await
        .unwrap();
    assert!(
        response
            .extensions()
            .get::<hyper::upgrade::OnUpgrade>()
            .is_none()
    );
    let mut raw = response.upgrade().await.unwrap().into_inner();
    let mut byte = [0];
    let mut buf = hyper::rt::ReadBuf::new(&mut byte);
    poll_fn(|cx| hyper::rt::Read::poll_read(Pin::new(&mut raw), cx, buf.unfilled()))
        .await
        .unwrap();
    assert_eq!(buf.filled(), b"a");
    assert_eq!(
        poll_fn(|cx| hyper::rt::Write::poll_write(Pin::new(&mut raw), cx, b"b"))
            .await
            .unwrap(),
        1
    );
    poll_fn(|cx| hyper::rt::Write::poll_flush(Pin::new(&mut raw), cx))
        .await
        .unwrap();
    peer.await.unwrap();
}
