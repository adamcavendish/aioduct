use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Waker};
use std::time::Duration;

use aioduct_test_server::TokioIo;
use bytes::Bytes;
use futures_channel::mpsc;
use http_body_util::{BodyExt, Full, StreamBody};

use super::{AfterResponse, H1Return, LocalH1Returns, SendH1Returns};
use crate::body::{BoxBodyLocal, BoxBodySend};
use crate::pool::{ConnectionPool, PoolKey, PooledConnection};
use crate::response::{Response, ResponseBody};
use crate::runtime::task_group::TaskGroup;
use crate::runtime::test_runtime::{DevPollRuntime, DevTcpConnector};
use crate::runtime::{MonoTime, RuntimeCompletion, RuntimeLocal, RuntimePoll};

type BoxSendTask = Pin<Box<dyn Future<Output = ()> + Send>>;
type BoxLocalTask = Pin<Box<dyn Future<Output = ()>>>;

static SEND_SPAWNS: AtomicUsize = AtomicUsize::new(0);
static SEND_TASKS: Mutex<Vec<BoxSendTask>> = Mutex::new(Vec::new());

thread_local! {
    static LOCAL_SPAWNS: RefCell<usize> = const { RefCell::new(0) };
    static LOCAL_TASKS: RefCell<Vec<BoxLocalTask>> = const { RefCell::new(Vec::new()) };
}

struct CountingRuntime;

impl RuntimeCompletion for CountingRuntime {
    type Mode = crate::mode::SendMode;
    type Sleep = <crate::runtime::resolve_plan::TestRuntime as RuntimeCompletion>::Sleep;

    fn now() -> MonoTime {
        crate::runtime::resolve_plan::TestRuntime::now()
    }

    fn system_time() -> std::time::SystemTime {
        crate::runtime::resolve_plan::TestRuntime::system_time()
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        crate::runtime::resolve_plan::TestRuntime::sleep(duration)
    }

    fn sleep_until(deadline: MonoTime) -> Self::Sleep {
        crate::runtime::resolve_plan::TestRuntime::sleep_until(deadline)
    }

    fn block_on<F: Future>(_future: F) -> Result<F::Output, crate::AioductError> {
        unreachable!("tests drive spawned tasks directly")
    }
}

impl RuntimePoll for CountingRuntime {
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
        SEND_SPAWNS.fetch_add(1, Ordering::SeqCst);
        SEND_TASKS.lock().unwrap().push(Box::pin(future));
    }
}

impl RuntimeLocal for CountingRuntime {
    fn spawn_local<F: Future<Output = ()> + 'static>(future: F) {
        LOCAL_SPAWNS.with(|count| *count.borrow_mut() += 1);
        LOCAL_TASKS.with(|tasks| tasks.borrow_mut().push(Box::pin(future)));
    }
}

fn non_empty_response(payload: &'static [u8]) -> Response {
    let body: BoxBodySend = crate::body::box_send_body(
        Full::new(Bytes::from_static(payload)).map_err(|never| match never {}),
    );
    let inner = http::Response::new(ResponseBody::from_boxed(body));
    Response::new(inner, "http://example.com/".parse().unwrap())
}

#[test]
fn send_h1_returns_reuses_single_worker_and_stops_on_drop() {
    SEND_SPAWNS.store(0, Ordering::SeqCst);
    SEND_TASKS.lock().unwrap().clear();

    let returns = SendH1Returns::default();
    let first = returns.sender::<CountingRuntime>();
    let second = returns.sender::<CountingRuntime>();
    let third = returns.sender::<CountingRuntime>();

    assert_eq!(
        SEND_SPAWNS.load(Ordering::SeqCst),
        1,
        "SendH1Returns must spawn at most one shared worker task"
    );

    let mut worker = SEND_TASKS.lock().unwrap().pop().unwrap();
    assert!(SEND_TASKS.lock().unwrap().is_empty());

    let mut cx = Context::from_waker(Waker::noop());
    assert!(worker.as_mut().poll(&mut cx).is_pending());

    drop(first);
    drop(second);
    assert!(worker.as_mut().poll(&mut cx).is_pending());

    drop(returns);
    assert!(
        worker.as_mut().poll(&mut cx).is_pending(),
        "an outstanding response sender keeps the worker alive"
    );

    drop(third);
    assert!(
        worker.as_mut().poll(&mut cx).is_ready(),
        "worker must exit once the engine and all response senders drop"
    );
}

#[tokio::test]
async fn send_h1_response_finishes_outside_establishing_runtime_when_upload_lags() {
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let server = tokio::spawn(async move {
        let mut io = server_io;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut buf = [0u8; 4096];
        let _ = io.read(&mut buf).await.unwrap();
        // Reply immediately before reading the rest of the streaming request body.
        io.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\ndone")
            .await
            .unwrap();
        io.flush().await.unwrap();
        // Drain the trailing upload bytes so Hyper marks the H1 connection ready.
        while let Ok(n) = io.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    });

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
        .await
        .expect("h1 handshake");
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });

    let (body_tx, body_rx) =
        mpsc::unbounded::<Result<http_body::Frame<Bytes>, crate::AioductError>>();
    let request_body: BoxBodySend = crate::body::box_send_body(StreamBody::new(body_rx));
    let request = http::Request::post("/upload")
        .header(http::header::HOST, "example.com")
        .header(http::header::TRANSFER_ENCODING, "chunked")
        .body(request_body)
        .unwrap();

    let raw = sender.send_request(request).await.unwrap();
    let resp: Response = Response::new(
        raw.map(ResponseBody::from_incoming),
        "http://example.com/upload".parse().unwrap(),
    );

    let pool = ConnectionPool::<BoxBodySend>::new();
    let key = PoolKey::new(http::uri::Scheme::HTTP, "example.com:80".parse().unwrap());
    let exchange = H1Return {
        pool: pool.clone(),
        after_response: AfterResponse::Reuse(key.clone()),
        connection: PooledConnection::new_h1(sender),
    };
    assert!(
        !exchange.ready_to_finish(),
        "upload is still open so exchange is not ready yet"
    );

    let returns = SendH1Returns::default();
    let deferred = returns.sender::<DevPollRuntime>();
    let resp = exchange.attach_body(resp, Some(deferred), false);

    // Consume the response body on an OS thread with NO Tokio runtime context.
    let bytes = std::thread::spawn(move || smol::block_on(resp.bytes()))
        .join()
        .unwrap()
        .unwrap();
    assert_eq!(bytes, Bytes::from_static(b"done"));

    // Connection must not be checked in while the request upload is still open.
    tokio::task::yield_now().await;
    assert!(pool.checkout(&key).is_none());

    // Finish the request upload; the shared worker must check the connection in.
    body_tx
        .unbounded_send(Ok(http_body::Frame::data(Bytes::from_static(b"tail"))))
        .unwrap();
    drop(body_tx);

    let mut checked_in = false;
    for _ in 0..50 {
        if pool.checkout(&key).is_some() {
            checked_in = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        checked_in,
        "deferred H1 connection must be checked into the pool after upload finishes"
    );

    drop(returns);
    drop(pool);
    driver.abort();
    server.abort();
}

//= references/rfc/rfc9112.txt#section-9.3
//= type=test
//# Likewise, a
//# client MUST read the entire response message body if it intends to
//# reuse the same connection for a subsequent request.
#[tokio::test]
async fn early_h1_body_drop_closes_task_group_without_checkin() {
    let (client_io, _server_io) = tokio::io::duplex(4096);
    let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
        .await
        .expect("h1 handshake");
    let group = TaskGroup::default();
    let tracked = group.track(async move {
        let _ = conn.await;
    });
    if let Some(task) = tracked {
        tokio::spawn(task);
    }

    let pool = ConnectionPool::<BoxBodySend>::new();
    let key = PoolKey::new(http::uri::Scheme::HTTP, "example.com:80".parse().unwrap());
    let mut pooled = PooledConnection::new_h1(sender);
    pooled.task_group = Some(group.clone());

    let exchange = H1Return {
        pool: pool.clone(),
        after_response: AfterResponse::Reuse(key.clone()),
        connection: pooled,
    };
    let resp = exchange.attach_body(non_empty_response(b"partial"), None, true);

    drop(resp);
    assert!(group.is_closing());
    assert!(pool.checkout(&key).is_none());
}

#[tokio::test]
async fn local_h1_returns_reuses_single_worker_across_sequential_responses() {
    LOCAL_SPAWNS.with(|count| *count.borrow_mut() = 0);
    LOCAL_TASKS.with(|tasks| tasks.borrow_mut().clear());

    let returns = LocalH1Returns::default();
    let pool = ConnectionPool::<BoxBodyLocal>::new();

    for _ in 0..3 {
        let (client_io, _server_io) = tokio::io::duplex(4096);
        let (sender, _conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
            .await
            .expect("h1 handshake");
        let exchange = H1Return {
            pool: pool.clone(),
            after_response: AfterResponse::Close,
            connection: PooledConnection::new_h1(sender),
        };
        let deferred = returns.sender::<CountingRuntime>();
        let body: BoxBodyLocal =
            Box::pin(Full::new(Bytes::from_static(b"ok")).map_err(|never| match never {}));
        let local_resp = Response::new(
            http::Response::new(ResponseBody::<crate::mode::LocalMode>::from_boxed(body)),
            "http://example.com/".parse().unwrap(),
        );
        let resp = exchange.attach_body(local_resp, Some(deferred), true);
        assert_eq!(resp.bytes().await.unwrap(), Bytes::from_static(b"ok"));
    }

    assert_eq!(
        LOCAL_SPAWNS.with(|count| *count.borrow()),
        1,
        "LocalH1Returns must reuse one worker across sequential H1 responses"
    );

    let mut worker = LOCAL_TASKS.with(|tasks| tasks.borrow_mut().pop().unwrap());
    assert!(LOCAL_TASKS.with(|tasks| tasks.borrow().is_empty()));

    let mut cx = Context::from_waker(Waker::noop());
    assert!(worker.as_mut().poll(&mut cx).is_pending());

    drop(returns);
    assert!(
        worker.as_mut().poll(&mut cx).is_ready(),
        "local return worker must exit once LocalH1Returns and all responses drop"
    );
}

async fn setup_gated_h1_exchange(
    response_bytes: &'static [u8],
) -> (
    Response,
    H1Return<BoxBodySend>,
    ConnectionPool<BoxBodySend>,
    PoolKey,
    TaskGroup,
    mpsc::UnboundedSender<Result<http_body::Frame<Bytes>, crate::AioductError>>,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
) {
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let server = tokio::spawn(async move {
        let mut io = server_io;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut buf = [0u8; 4096];
        let _ = io.read(&mut buf).await.unwrap();
        io.write_all(response_bytes).await.unwrap();
        io.flush().await.unwrap();
        while let Ok(n) = io.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    });

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
        .await
        .expect("h1 handshake");
    let group = TaskGroup::default();
    let tracked = group.track(async move {
        let _ = conn.await;
    });
    let driver = tokio::spawn(async move {
        if let Some(task) = tracked {
            task.await;
        }
    });

    let (body_tx, body_rx) =
        mpsc::unbounded::<Result<http_body::Frame<Bytes>, crate::AioductError>>();
    let request_body: BoxBodySend = crate::body::box_send_body(StreamBody::new(body_rx));
    let request = http::Request::post("/gated")
        .header(http::header::HOST, "example.com")
        .header(http::header::TRANSFER_ENCODING, "chunked")
        .body(request_body)
        .unwrap();

    let raw = sender.send_request(request).await.unwrap();
    let resp = Response::new(
        raw.map(ResponseBody::from_incoming),
        "http://example.com/gated".parse().unwrap(),
    );

    let pool = ConnectionPool::<BoxBodySend>::new();
    let key = PoolKey::new(http::uri::Scheme::HTTP, "example.com:80".parse().unwrap());
    let mut pooled = PooledConnection::new_h1(sender);
    pooled.task_group = Some(group.clone());
    let exchange = H1Return {
        pool: pool.clone(),
        after_response: AfterResponse::Reuse(key.clone()),
        connection: pooled,
    };
    assert!(
        !exchange.ready_to_finish(),
        "gated exchange must remain not-ready until driver readiness is released"
    );

    (resp, exchange, pool, key, group, body_tx, driver, server)
}

#[tokio::test]
async fn send_h1_body_waits_for_driver_ready_before_eof_when_enabled() {
    use http_body::Body as _;

    let (resp, exchange, pool, key, group, body_tx, driver, server) = setup_gated_h1_exchange(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\ndone",
    )
    .await;

    let mut body = exchange.attach_body(resp, None, true).into_body();
    let frame = body.frame().await.unwrap().unwrap();
    assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"done"));
    assert!(
        !body.is_end_stream(),
        "body must stay non-EOF while awaiting H1 driver readiness"
    );
    assert!(
        !group.is_closing(),
        "completed body must disarm CloseOnDrop even while awaiting readiness"
    );
    assert!(pool.checkout(&key).is_none());

    let mut eof = Box::pin(body.frame());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        eof.as_mut().poll(&mut cx).is_pending(),
        "EOF poll must wait until Hyper marks the H1 connection ready"
    );

    drop(body_tx);
    assert!(
        eof.await.is_none(),
        "EOF poll must yield None once the H1 driver becomes ready"
    );
    assert!(
        body.is_end_stream(),
        "body must report end-of-stream after readiness checkin completes"
    );
    assert!(
        pool.checkout(&key).is_some(),
        "H1 connection must already be checked into the pool when EOF returns"
    );

    drop(pool);
    driver.abort();
    server.abort();
}

#[tokio::test]
async fn send_h1_chunked_body_waits_for_driver_ready_on_eof_none() {
    let (resp, exchange, pool, key, _group, body_tx, driver, server) = setup_gated_h1_exchange(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n4\r\ndone\r\n0\r\n\r\n",
    )
    .await;

    let mut body = exchange.attach_body(resp, None, true).into_body();
    let frame = body.frame().await.unwrap().unwrap();
    assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"done"));
    assert!(pool.checkout(&key).is_none());

    let mut eof = Box::pin(body.frame());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        eof.as_mut().poll(&mut cx).is_pending(),
        "chunked EOF None must wait until Hyper marks the H1 connection ready"
    );

    drop(body_tx);
    assert!(eof.await.is_none());
    assert!(
        pool.checkout(&key).is_some(),
        "chunked H1 connection must be checked in synchronously before EOF returns"
    );

    drop(pool);
    driver.abort();
    server.abort();
}

#[tokio::test]
async fn send_h1_body_drop_after_final_frame_defers_pending_checkin() {
    let (resp, exchange, pool, key, group, body_tx, driver, server) = setup_gated_h1_exchange(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\ndone",
    )
    .await;

    let returns = SendH1Returns::default();
    let deferred = returns.sender::<DevPollRuntime>();
    let mut body = exchange.attach_body(resp, Some(deferred), true).into_body();
    let frame = body.frame().await.unwrap().unwrap();
    assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"done"));

    // Caller stops after receiving Content-Length bytes without polling for None.
    drop(body);
    assert!(
        !group.is_closing(),
        "dropping after the final frame must not close the connection"
    );
    drop(body_tx);

    let mut checked_in = false;
    for _ in 0..50 {
        if pool.checkout(&key).is_some() {
            checked_in = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        checked_in,
        "dropping a completed body in AwaitingReady must still check the connection in via deferred worker"
    );

    drop(returns);
    drop(pool);
    driver.abort();
    server.abort();
}

//= references/rfc/rfc9112.txt#section-9.6
//= type=test
//# A client that sends a "close" connection option MUST NOT send further
//# requests on that connection (after the one containing the "close")
//# and MUST close the connection after reading the final response
//# message corresponding to this request.
#[tokio::test]
async fn h1_request_close_closes_without_checkin_even_when_response_says_keep_alive() {
    let client = crate::HttpEngine::<DevPollRuntime, DevTcpConnector>::new();
    let (resp, exchange, _pool, key, _group, _body_tx, driver, server) = setup_gated_h1_exchange(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\ndone",
    )
    .await;

    let mut conn = exchange.connection;
    conn.h1_request_close = true;
    let exchange = client
        .inner
        .core
        .response_return(key.clone(), conn, &resp, &http::Method::POST)
        .expect("H1 response should produce H1Return");
    assert!(
        matches!(exchange.after_response, AfterResponse::Close),
        "request Connection: close must select AfterResponse::Close"
    );
    assert!(
        exchange.ready_to_finish(),
        "AfterResponse::Close must close immediately after response without waiting on upload"
    );

    let resp = exchange.attach_body(resp, None, false);
    assert_eq!(resp.bytes().await.unwrap(), Bytes::from_static(b"done"));
    assert!(
        client.inner.core.pool.checkout(&key).is_none(),
        "connection with request Connection: close must not be checked back into the pool"
    );

    driver.abort();
    server.abort();
}

//= references/rfc/rfc9112.txt#section-9.6
//= type=test
//# A client that receives a "close" connection option MUST cease sending
//# requests on that connection and close the connection after reading
//# the response message containing the "close" connection option; if
//# additional pipelined requests had been sent on the connection, the
//# client SHOULD NOT assume that they will be processed by the server.
#[tokio::test]
async fn h1_response_close_closes_without_checkin_even_when_upload_is_unfinished() {
    let client = crate::HttpEngine::<DevPollRuntime, DevTcpConnector>::new();
    let (resp, exchange, _pool, key, _group, _body_tx, driver, server) = setup_gated_h1_exchange(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone",
    )
    .await;

    let exchange = client
        .inner
        .core
        .response_return(key.clone(), exchange.connection, &resp, &http::Method::POST)
        .expect("H1 response should produce H1Return");
    assert!(
        matches!(exchange.after_response, AfterResponse::Close),
        "response Connection: close must select AfterResponse::Close"
    );
    assert!(
        exchange.ready_to_finish(),
        "AfterResponse::Close must close immediately after response without waiting on upload"
    );

    let resp = exchange.attach_body(resp, None, false);
    assert_eq!(resp.bytes().await.unwrap(), Bytes::from_static(b"done"));
    assert!(
        client.inner.core.pool.checkout(&key).is_none(),
        "connection with response Connection: close must not be checked back into the pool"
    );

    driver.abort();
    server.abort();
}

#[tokio::test]
async fn local_h1_body_waits_for_driver_ready_before_eof_and_checks_in_incoming() {
    use http_body::Body as _;

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (client_io, server_io) = tokio::io::duplex(16 * 1024);
            let server = tokio::task::spawn_local(async move {
                let mut io = server_io;
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 4096];
                let _ = io.read(&mut buf).await.unwrap();
                io.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\ndone",
                )
                .await
                .unwrap();
                io.flush().await.unwrap();
                while let Ok(n) = io.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                }
            });

            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
                .await
                .expect("h1 handshake");
            let group = TaskGroup::default();
            let tracked = group.track(async move {
                let _ = conn.await;
            });
            let driver = tokio::task::spawn_local(async move {
                if let Some(task) = tracked {
                    task.await;
                }
            });

            let (body_tx, body_rx) =
                mpsc::unbounded::<Result<http_body::Frame<Bytes>, crate::AioductError>>();
            let request_body: BoxBodyLocal = Box::pin(StreamBody::new(body_rx));
            let request = http::Request::post("/local-gated")
                .header(http::header::HOST, "example.com")
                .header(http::header::TRANSFER_ENCODING, "chunked")
                .body(request_body)
                .unwrap();

            let raw = sender.send_request(request).await.unwrap();
            let resp: Response<ResponseBody<crate::mode::LocalMode>> = Response::new(
                raw.map(ResponseBody::<crate::mode::LocalMode>::from_incoming),
                "http://example.com/local-gated".parse().unwrap(),
            );

            let pool = ConnectionPool::<BoxBodyLocal>::new();
            let key = PoolKey::new(http::uri::Scheme::HTTP, "example.com:80".parse().unwrap());
            let mut pooled = PooledConnection::new_h1(sender);
            pooled.task_group = Some(group.clone());
            let exchange = H1Return {
                pool: pool.clone(),
                after_response: AfterResponse::Reuse(key.clone()),
                connection: pooled,
            };
            assert!(!exchange.ready_to_finish());

            let mut body = exchange.attach_body(resp, None, true).into_body();
            let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
            assert_eq!(first, Bytes::from_static(b"done"));
            assert!(
                !body.is_end_stream(),
                "LocalMode H1Body must defer EOF while awaiting driver readiness"
            );

            let release = tokio::task::spawn_local(async move {
                tokio::time::sleep(Duration::from_millis(15)).await;
                body_tx
                    .unbounded_send(Ok(http_body::Frame::data(Bytes::from_static(b"tail"))))
                    .unwrap();
                drop(body_tx);
            });

            assert!(body.frame().await.is_none());
            release.await.unwrap();
            let checked_out = pool.checkout(&key);
            assert!(
                checked_out.is_some(),
                "LocalMode H1 connection must be checked into pool before EOF returns"
            );
            assert!(!group.is_closing());
            drop(checked_out);

            driver.abort();
            server.abort();
        })
        .await;
}
