#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::future::Future;
use std::net::UdpSocket;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use futures_channel::oneshot;
use http_body_util::BodyExt;

use crate::body::BoxBodySend;
use crate::h3_transport::endpoint::{ClientEndpoint, Connection as ObservedConnection};
use crate::h3_transport::test_peer::endpoint;
use crate::h3_transport::{connect_h3, send_on_h3};
use crate::pool::HttpConnection;
use crate::runtime::{RuntimeCompletion, RuntimePoll, TokioRuntime};

struct PendingBody(Arc<AtomicBool>);

impl http_body::Body for PendingBody {
    type Data = Bytes;
    type Error = crate::AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, crate::AioductError>>> {
        Poll::Pending
    }
}

impl Drop for PendingBody {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

mod recovery;
mod rfc9114;
mod transport;

async fn pair(
    runtime: Arc<dyn quinn::Runtime>,
    uni_credit: u32,
) -> (ClientEndpoint, ObservedConnection, quinn::Connection) {
    let endpoint = endpoint(runtime, uni_credit, 16);
    let (client, peer) = connect_pair(&endpoint).await;
    (endpoint, client, peer)
}

async fn connect_pair(endpoint: &ClientEndpoint) -> (ObservedConnection, quinn::Connection) {
    let (client, peer) = futures_util::future::join(
        endpoint
            .connect(endpoint.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { endpoint.accept().await.unwrap().await },
    )
    .await;
    (client.unwrap(), peer.unwrap())
}

async fn within<R: RuntimePoll, F: Future>(future: F) -> F::Output {
    crate::timeout::race_deadline(future, R::sleep(Duration::from_secs(5)))
        .await
        .expect("H3 lifecycle operation did not complete")
}

async fn completed_response_survives_driver_close<R: RuntimePoll>(
    runtime: Arc<dyn quinn::Runtime>,
    wait_for_headers: bool,
) {
    let (_endpoint, connection, peer) = pair(runtime, 16).await;
    let (acked, response_acked) = oneshot::channel();
    let (close, closing) = oneshot::channel();
    let (request_received, received) = oneshot::channel();
    let (respond, responding) = oneshot::channel();
    R::spawn_send(async move {
        let mut control = peer.open_uni().await.unwrap();
        // Control stream type, SETTINGS frame, zero-length settings payload.
        control.write_all(&[0, 4, 0]).await.unwrap();
        let (mut send, mut recv) = peer.accept_bi().await.unwrap();
        assert!(recv.read_chunk(4096, true).await.unwrap().is_some());
        request_received.send(()).unwrap();
        responding.await.unwrap();
        // HEADERS with QPACK's literal static :status=200, then DATA and FIN.
        send.write_all(&[1, 3, 0, 0, 0xd9, 0, 8]).await.unwrap();
        send.write_all(b"complete").await.unwrap();
        send.finish().unwrap();
        assert_eq!(send.stopped().await.unwrap(), None);
        acked.send(()).unwrap();
        closing.await.unwrap();
        peer.close(quinn::VarInt::from_u32(0x100), b"response complete");
        drop(control);
    });
    let mut pooled = connect_h3::<R>(connection, None).await.unwrap();
    let group = pooled.task_group.clone().unwrap();
    let dropped = Arc::new(AtomicBool::new(false));
    let body = crate::body::box_send_body(PendingBody(dropped.clone()));
    let uri: http::Uri = "https://localhost/response".parse().unwrap();
    let request = http::Request::post(uri.clone()).body(body).unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };
    let responses = sender.lifecycle.responses.clone();
    let mut received = Box::pin(received);
    let mut sending = Box::pin(send_on_h3::<R>(sender, request, uri, None, None));
    within::<R, _>(futures_util::future::poll_fn(|cx| {
        assert!(sending.as_mut().poll(cx).is_pending());
        received.as_mut().poll(cx)
    }))
    .await
    .unwrap();
    respond.send(()).unwrap();
    let response = if wait_for_headers {
        Some(within::<R, _>(sending.as_mut()).await.unwrap())
    } else {
        None
    };
    // FIN is ACKed, but the application has not read any response DATA yet.
    within::<R, _>(response_acked).await.unwrap();
    assert!(!dropped.load(Ordering::SeqCst));
    close.send(()).unwrap();
    within::<R, _>(group.drained()).await;
    assert!(dropped.load(Ordering::SeqCst));
    assert_eq!(responses.active(), 0);
    let response = match response {
        Some(response) => response,
        None => within::<R, _>(sending.as_mut()).await.unwrap(),
    };
    drop(sending);
    assert!(!pooled.is_ready());
    assert_eq!(within::<R, _>(response.text()).await.unwrap(), "complete");
}

#[tokio::test]
async fn tokio_close_disposes_upload_and_preserves_unread_complete_response() {
    completed_response_survives_driver_close::<TokioRuntime>(Arc::new(quinn::TokioRuntime), true)
        .await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_close_disposes_upload_and_preserves_unread_complete_response() {
    smol::block_on(completed_response_survives_driver_close::<
        crate::runtime::SmolRuntime,
    >(Arc::new(quinn::SmolRuntime), true));
}

#[tokio::test]
async fn tokio_close_detaches_unpolled_header_wait_and_preserves_complete_response() {
    completed_response_survives_driver_close::<TokioRuntime>(Arc::new(quinn::TokioRuntime), false)
        .await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_close_detaches_unpolled_header_wait_and_preserves_complete_response() {
    smol::block_on(completed_response_survives_driver_close::<
        crate::runtime::SmolRuntime,
    >(Arc::new(quinn::SmolRuntime), false));
}

#[tokio::test]
async fn cancelled_handshake_closes_quic_with_a_retained_handle() {
    let (_endpoint, connection, peer) = pair(Arc::new(quinn::TokioRuntime), 0).await;
    let retained = connection.clone();
    let mut handshake = Box::pin(connect_h3::<TokioRuntime>(connection, None));
    assert!(
        handshake
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    drop(handshake);
    assert!(matches!(
        retained.close_reason(),
        Some(quinn::ConnectionError::LocallyClosed)
    ));
    assert!(matches!(
        within::<TokioRuntime, _>(peer.closed()).await,
        quinn::ConnectionError::ApplicationClosed(_)
    ));
}

#[tokio::test]
async fn never_polled_handshake_explicitly_closes_quic() {
    let (_endpoint, connection, peer) = pair(Arc::new(quinn::TokioRuntime), 16).await;
    let retained = connection.clone();
    drop(connect_h3::<TokioRuntime>(connection, None));
    assert!(matches!(
        retained.close_reason(),
        Some(quinn::ConnectionError::LocallyClosed)
    ));
    assert!(matches!(
        within::<TokioRuntime, _>(peer.closed()).await,
        quinn::ConnectionError::ApplicationClosed(_)
    ));
}

#[tokio::test]
async fn abandoned_handshake_preserves_existing_remote_close_cause() {
    let (_endpoint, connection, peer) = pair(Arc::new(quinn::TokioRuntime), 0).await;
    let retained = connection.clone();
    peer.close(quinn::VarInt::from_u32(0x102), b"peer failure");
    within::<TokioRuntime, _>(connection.closed()).await;
    drop(connect_h3::<TokioRuntime>(connection, None));
    assert!(
        matches!(retained.close_reason(), Some(quinn::ConnectionError::ApplicationClosed(close))
        if close.error_code.into_inner() == 0x102)
    );
}

struct DiscardTasks;

type ParkedTask = Pin<Box<dyn Future<Output = ()> + Send>>;

thread_local! {
    static CAPTURE_TASK: std::cell::RefCell<Option<oneshot::Sender<tokio::task::AbortHandle>>> = const { std::cell::RefCell::new(None) };
    static PARKED_DRIVER: std::cell::RefCell<Option<ParkedTask>> = const { std::cell::RefCell::new(None) };
}

struct DiscardUploadRuntime;

impl RuntimeCompletion for DiscardUploadRuntime {
    type Mode = crate::mode::SendMode;
    type Sleep = <TokioRuntime as RuntimeCompletion>::Sleep;

    fn now() -> std::time::Instant {
        TokioRuntime::now()
    }
    fn system_time() -> std::time::SystemTime {
        TokioRuntime::system_time()
    }
    fn sleep(duration: Duration) -> Self::Sleep {
        TokioRuntime::sleep(duration)
    }
    fn sleep_until(deadline: std::time::Instant) -> Self::Sleep {
        TokioRuntime::sleep_until(deadline)
    }
    fn block_on<F: Future>(future: F) -> Result<F::Output, crate::AioductError> {
        TokioRuntime::block_on(future)
    }
}

impl RuntimePoll for DiscardUploadRuntime {
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
        if PARKED_DRIVER.with(|slot| slot.borrow().is_none()) {
            PARKED_DRIVER.with(|slot| *slot.borrow_mut() = Some(Box::pin(future)));
        } else {
            drop(future);
        }
    }
}

#[tokio::test]
async fn lost_upload_waits_for_driver_outcome_instead_of_inventing_internal_error() {
    let (_endpoint, connection, _peer) = pair(Arc::new(quinn::TokioRuntime), 16).await;
    let mut pooled = connect_h3::<DiscardUploadRuntime>(connection, None)
        .await
        .unwrap();
    let group = pooled.task_group.clone().unwrap();
    let dropped = Arc::new(AtomicBool::new(false));
    let request = http::Request::post("https://localhost/pending")
        .body(crate::body::box_send_body(PendingBody(dropped.clone())))
        .unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };
    let lifecycle = sender.lifecycle.clone();
    let mut sending = Box::pin(send_on_h3::<DiscardUploadRuntime>(
        sender,
        request,
        "https://localhost/pending".parse().unwrap(),
        None,
        None,
    ));
    within::<TokioRuntime, _>(futures_util::future::poll_fn(|cx| {
        assert!(sending.as_mut().poll(cx).is_pending());
        if group.is_closing() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }))
    .await;
    assert!(dropped.load(Ordering::SeqCst));
    assert!(lifecycle.cause().is_none());
    let driver = PARKED_DRIVER.with(|slot| slot.borrow_mut().take());
    drop(driver);
    within::<TokioRuntime, _>(group.drained()).await;
    let error = within::<TokioRuntime, _>(sending).await.unwrap_err();
    assert!(error.to_string().contains("driver stopped"), "{error}");
    assert_eq!(lifecycle.responses.active(), 0);
}

struct CapturedRuntime;

impl RuntimeCompletion for CapturedRuntime {
    type Mode = crate::mode::SendMode;
    type Sleep = <TokioRuntime as RuntimeCompletion>::Sleep;

    fn now() -> std::time::Instant {
        TokioRuntime::now()
    }
    fn system_time() -> std::time::SystemTime {
        TokioRuntime::system_time()
    }
    fn sleep(duration: Duration) -> Self::Sleep {
        TokioRuntime::sleep(duration)
    }
    fn sleep_until(deadline: std::time::Instant) -> Self::Sleep {
        TokioRuntime::sleep_until(deadline)
    }
    fn block_on<F: Future>(future: F) -> Result<F::Output, crate::AioductError> {
        TokioRuntime::block_on(future)
    }
}

impl RuntimePoll for CapturedRuntime {
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
        let task = tokio::spawn(future);
        CAPTURE_TASK.with(|slot| {
            if let Some(capture) = slot.borrow_mut().take() {
                capture.send(task.abort_handle()).unwrap();
            }
        });
    }
}

#[tokio::test]
async fn lost_h3_driver_detaches_retained_sse_and_pending_upload() {
    let (_endpoint, connection, peer) = pair(Arc::new(quinn::TokioRuntime), 16).await;
    let retained = connection.clone();
    let server = tokio::spawn(async move {
        let mut control = peer.open_uni().await.unwrap();
        control.write_all(&[0, 4, 0]).await.unwrap();
        let (mut send, mut recv) = peer.accept_bi().await.unwrap();
        assert!(recv.read_chunk(4096, true).await.unwrap().is_some());
        send.write_all(&[1, 3, 0, 0, 0xd9, 0, 11]).await.unwrap();
        send.write_all(b"data: one\n\n").await.unwrap();
        // Retain the stream without FIN: the second SSE read must remain live.
        peer.closed().await;
        drop((send, recv, control));
    });
    let (capture, captured) = oneshot::channel();
    CAPTURE_TASK.with(|slot| *slot.borrow_mut() = Some(capture));
    let mut pooled = connect_h3::<CapturedRuntime>(connection, None)
        .await
        .unwrap();
    let driver = captured.await.unwrap();
    let group = pooled.task_group.clone().unwrap();
    let dropped = Arc::new(AtomicBool::new(false));
    let request = http::Request::post("https://localhost/events")
        .body(crate::body::box_send_body(PendingBody(dropped.clone())))
        .unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };
    let lifecycle = sender.lifecycle.clone();
    let response = within::<TokioRuntime, _>(send_on_h3::<CapturedRuntime>(
        sender,
        request,
        "https://localhost/events".parse().unwrap(),
        None,
        None,
    ))
    .await
    .unwrap();
    let mut sse = response.into_sse_stream();
    let crate::sse::SseEvent::Message(first) = within::<TokioRuntime, _>(sse.next())
        .await
        .unwrap()
        .unwrap()
    else {
        unreachable!()
    };
    assert_eq!(first.data, "one");
    let mut next = Box::pin(sse.next());
    assert!(
        next.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    driver.abort();
    within::<TokioRuntime, _>(group.drained()).await;
    assert!(dropped.load(Ordering::SeqCst));
    assert_eq!(lifecycle.responses.active(), 0);
    assert!(matches!(
        retained.close_reason(),
        Some(quinn::ConnectionError::LocallyClosed)
    ));
    let error = within::<TokioRuntime, _>(next).await.unwrap().unwrap_err();
    assert!(error.to_string().contains("driver stopped"), "{error}");
    assert!(sse.next().await.is_none());
    within::<TokioRuntime, _>(server).await.unwrap();
}

impl RuntimeCompletion for DiscardTasks {
    type Mode = crate::mode::SendMode;
    type Sleep = <TokioRuntime as RuntimeCompletion>::Sleep;

    fn now() -> std::time::Instant {
        TokioRuntime::now()
    }
    fn system_time() -> std::time::SystemTime {
        TokioRuntime::system_time()
    }
    fn sleep(duration: Duration) -> Self::Sleep {
        TokioRuntime::sleep(duration)
    }
    fn sleep_until(deadline: std::time::Instant) -> Self::Sleep {
        TokioRuntime::sleep_until(deadline)
    }
    fn block_on<F: Future>(future: F) -> Result<F::Output, crate::AioductError> {
        TokioRuntime::block_on(future)
    }
}

impl RuntimePoll for DiscardTasks {
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
        drop(future);
    }
}

#[tokio::test]
async fn unpolled_driver_loss_is_persistent_and_explicitly_closes_quic() {
    let (_endpoint, connection, _peer) = pair(Arc::new(quinn::TokioRuntime), 16).await;
    let retained = connection.clone();
    let pooled: crate::pool::PooledConnection<BoxBodySend> =
        connect_h3::<DiscardTasks>(connection, None).await.unwrap();
    let group = pooled.task_group.as_ref().unwrap();
    within::<TokioRuntime, _>(group.drained()).await;
    assert!(!pooled.is_ready());
    assert!(matches!(
        retained.close_reason(),
        Some(quinn::ConnectionError::LocallyClosed)
    ));
    let HttpConnection::H3(sender) = &pooled.conn else {
        unreachable!()
    };
    let cause = sender.lifecycle.cause().unwrap();
    assert!(!cause.is_h3_no_error_equivalent());
    assert!(cause.to_string().contains("driver stopped"));
}
