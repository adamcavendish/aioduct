use super::*;
use std::io::{BufRead, BufReader, Write};
use std::sync::mpsc;

fn read_request(peer: &mut BufReader<TcpStream>) {
    let mut line = String::new();
    loop {
        line.clear();
        assert_ne!(peer.read_line(&mut line).unwrap(), 0, "expected a request");
        if line == "\r\n" {
            return;
        }
    }
}

/// Both responses use one socket. Only the test can finish the first response.
fn streaming_peer() -> (SocketAddr, mpsc::Sender<()>, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (resume, next_event) = mpsc::channel();
    let server = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut peer = BufReader::new(socket);
        read_request(&mut peer);
        peer.get_mut().write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 18\r\n\r\ndata: a\n\n").unwrap();
        next_event.recv_timeout(Duration::from_secs(5)).unwrap();
        peer.get_mut().write_all(b"data: b\n\n").unwrap();
        read_request(&mut peer);
        peer.get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\nx")
            .unwrap();
        assert_eq!(
            peer.read(&mut [0]).unwrap(),
            0,
            "abandoning an incomplete body must close the socket"
        );
    });
    (addr, resume, server)
}

async fn check_retained_timeout<R: RuntimeCompletion, B: 'static>(
    pool: &ConnectionPool<B>,
    mut body: impl crate::traits::ByteStreamExt,
    server: std::thread::JoinHandle<()>,
) {
    let physical = pool.inner.lock().unwrap().physical.clone();
    let group = physical
        .0
        .lock()
        .unwrap()
        .physical
        .values()
        .next()
        .unwrap()
        .group
        .clone();
    assert_eq!(&body.next().await.unwrap().unwrap()[..], b"x");
    assert!(matches!(
        body.next().await,
        Some(Err(crate::AioductError::ReadTimeout))
    ));
    assert!(
        group.is_closing(),
        "a terminal byte stream retained the H1 driver"
    );
    until::<R>(|| charged(&physical) == 0).await;
    server.join().unwrap();
    assert!(body.next().await.is_none());
}

macro_rules! streaming_case {
    ($test:ident, $timeout:ident, $module:ident, $runtime:ident, $client:ident, $build:ident, $get:ident) => {
        #[test]
        fn $test() {
            use crate::runtime::{$module::TcpConnector, $runtime};
            $runtime::block_on(async {
                let work = async {
                    let (addr, resume, server) = streaming_peer();
                    let client = crate::client::$client::<$runtime, TcpConnector>::builder()
                        .pool_max_connections_per_key(1)
                        .pool_idle_timeout(Duration::from_millis(20))
                        .read_timeout(Duration::from_secs(3))
                        .$build().unwrap();
                    let pool = &client.inner.core.pool;
                    let url = format!("http://{addr}/");
                    let response = client.$get(&url).unwrap().send().await.unwrap();
                    let mut events = response.into_sse_stream();
                    assert!(matches!(events.next().await, Some(Ok(crate::sse::SseEvent::Message(m))) if m.data == "a"));
                    assert!(super::super::poll(&mut events.next()).is_pending());
                    $runtime::sleep(Duration::from_millis(45)).await;
                    assert_eq!(pool.snapshot().in_flight_requests, 1, "live SSE lost its H1 lease at the idle timeout");
                    assert_eq!(pool.snapshot().reusable_connections, 0);
                    let physical = pool.inner.lock().unwrap().physical.clone();
                    let group = physical.0.lock().unwrap().physical.values().next().unwrap().group.clone();
                    resume.send(()).unwrap();
                    assert!(matches!(events.next().await, Some(Ok(crate::sse::SseEvent::Message(m))) if m.data == "b"));
                    assert!(events.next().await.is_none());
                    // SSE EOF can precede Hyper readiness. Keep the stream alive
                    // until its connection has been checked in and reused.
                    until::<$runtime>(|| pool.snapshot().reusable_connections == 1).await;
                    let response = client.$get(&url).unwrap().send().await.unwrap();
                    assert_eq!(pool.snapshot().checkout_hits, 1);
                    let body = response.into_http_response().into_body();
                    drop(events);
                    assert!(!group.is_closing(), "completed SSE closed its successor");
                    drop(body);
                    assert!(group.is_closing(), "incomplete body did not request close");
                    until::<$runtime>(|| charged(&physical) == 0).await;
                    server.join().unwrap();
                };
                crate::timeout::race_deadline(work, $runtime::sleep(Duration::from_secs(5)))
                    .await.expect("H1 streaming exchange stalled");
            }).unwrap();
        }

        #[test]
        fn $timeout() {
            use crate::runtime::{$module::TcpConnector, $runtime};
            $runtime::block_on(async {
                let work = async {
                    let (addr, server) = hyper::peer(&[b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nx"]);
                    let client = crate::client::$client::<$runtime, TcpConnector>::builder()
                        .pool_max_connections_per_key(1)
                        .read_timeout(Duration::from_millis(35))
                        .$build().unwrap();
                    let url = format!("http://{addr}/");
                    let response = client.$get(&url).unwrap().send().await.unwrap();
                    check_retained_timeout::<$runtime, _>(
                        &client.inner.core.pool, response.into_bytes_stream(), server,
                    ).await;
                };
                crate::timeout::race_deadline(work, $runtime::sleep(Duration::from_secs(5)))
                    .await.expect("timed-out body kept the physical slot");
            }).unwrap();
        }
    };
}

#[cfg(feature = "tokio")]
streaming_case!(
    tokio_h1_live_body,
    tokio_retained_byte_stream_timeout,
    tokio_rt,
    TokioRuntime,
    HttpEngineSend,
    build,
    get
);
#[cfg(feature = "smol")]
streaming_case!(
    smol_h1_live_body,
    smol_retained_byte_stream_timeout,
    smol_rt,
    SmolRuntime,
    HttpEngineSend,
    build,
    get
);
#[cfg(feature = "compio")]
streaming_case!(
    compio_h1_live_body,
    compio_retained_byte_stream_timeout,
    compio_rt,
    CompioRuntime,
    HttpEngineLocal,
    build,
    get
);
