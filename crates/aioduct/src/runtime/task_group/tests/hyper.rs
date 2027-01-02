use super::*;
#[cfg(feature = "compio")]
use crate::client::HttpEngineLocal;
#[cfg(any(feature = "tokio", feature = "smol"))]
use crate::client::HttpEngineSend;
use crate::pool::HttpConnection;
#[cfg(any(feature = "tokio", feature = "smol"))]
use crate::runtime::{ConnectorSend, RuntimePoll};
use aioduct_test_server::TokioIo;
use std::io;

struct DropIo {
    io: Option<TokioIo<tokio::io::DuplexStream>>,
    disposed: Arc<AtomicUsize>,
    on_dispose: Option<oneshot::Sender<()>>,
}

impl Drop for DropIo {
    fn drop(&mut self) {
        drop(self.io.take());
        self.disposed.fetch_add(1, Ordering::SeqCst);
        if let Some(sender) = self.on_dispose.take() {
            let _ = sender.send(());
        }
    }
}

impl ::hyper::rt::Read for DropIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: ::hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self.io.as_mut().unwrap()).poll_read(cx, buf)
    }
}

impl ::hyper::rt::Write for DropIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.io.as_mut().unwrap()).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.io.as_mut().unwrap()).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.io.as_mut().unwrap()).poll_shutdown(cx)
    }
}

struct PendingBody {
    _payload: Dropped,
}

impl http_body::Body for PendingBody {
    type Data = bytes::Bytes;
    type Error = crate::AioductError;
    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        Poll::Pending
    }
}

fn io_pair() -> (DropIo, tokio::io::DuplexStream, Arc<AtomicUsize>) {
    let (client, server) = tokio::io::duplex(65536);
    let disposed = Arc::new(AtomicUsize::new(0));
    (
        DropIo {
            io: Some(TokioIo::new(client)),
            disposed: disposed.clone(),
            on_dispose: None,
        },
        server,
        disposed,
    )
}

async fn peer_with_no_stream_credit(io: tokio::io::DuplexStream, done: oneshot::Sender<()>) {
    let mut peer = h2::server::Builder::new()
        .max_concurrent_streams(0)
        .handshake::<_, bytes::Bytes>(io)
        .await
        .unwrap();
    while let Some(request) = peer.accept().await {
        assert!(
            request.is_err(),
            "client opened a stream without peer credit"
        );
    }
    let _ = done.send(());
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn explicit_h2_close<R, C>()
where
    R: RuntimePoll,
    C: ConnectorSend + Default,
{
    let engine = HttpEngineSend::<R, C>::new();
    let (client, server, io_disposed) = io_pair();
    let (done, peer_done) = oneshot::channel();
    R::spawn_send(peer_with_no_stream_credit(server, done));
    let mut pooled = engine
        .inner
        .connect_h2_prior_knowledge_confirmed_with_observation(client, None, Default::default())
        .await
        .unwrap();
    let group = pooled.task_group.as_ref().unwrap().clone();
    let escaped = pooled.clone_for_multiplex().unwrap();
    let bodies_disposed = Arc::new(AtomicUsize::new(0));
    let HttpConnection::H2(sender) = &mut pooled.conn else {
        unreachable!()
    };
    let mut responses = Vec::with_capacity(16);
    for _ in 0..16 {
        let body = crate::body::box_send_body(PendingBody {
            _payload: Dropped(bodies_disposed.clone()),
        });
        let request = http::Request::post("https://localhost/upload")
            .body(crate::pool::H2Body::untracked(body))
            .unwrap();
        responses.push(sender.send_request(request));
    }
    assert_eq!(bodies_disposed.load(Ordering::SeqCst), 0);
    group.close();
    assert!(
        crate::timeout::race_deadline(group.drained(), R::sleep(std::time::Duration::from_secs(5)))
            .await
            .is_some()
    );
    assert_eq!(bodies_disposed.load(Ordering::SeqCst), 16);
    assert_eq!(io_disposed.load(Ordering::SeqCst), 1);
    assert!(!pooled.is_ready());
    assert!(!escaped.is_ready());
    assert!(pooled.clone_for_multiplex().is_none());
    for response in responses {
        assert!(response.await.is_err());
    }
    assert!(
        crate::timeout::race_deadline(peer_done, R::sleep(std::time::Duration::from_secs(5)))
            .await
            .unwrap()
            .is_ok()
    );
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn explicit_h1_close<R, C>()
where
    R: RuntimePoll,
    C: ConnectorSend + Default,
{
    let engine = HttpEngineSend::<R, C>::new();
    let (client, _peer, io_disposed) = io_pair();
    let pooled = engine.inner.connect_h1(client).await.unwrap();
    let group = pooled.task_group.as_ref().unwrap();
    group.close();
    assert!(
        crate::timeout::race_deadline(group.drained(), R::sleep(std::time::Duration::from_secs(5)))
            .await
            .is_some()
    );
    assert_eq!(io_disposed.load(Ordering::SeqCst), 1);
    assert!(!pooled.is_ready());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_h1_close_disposes_io_with_a_retained_sender() {
    explicit_h1_close::<crate::runtime::TokioRuntime, crate::runtime::tokio_rt::TcpConnector>()
        .await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_h1_close_disposes_io_with_a_retained_sender() {
    smol::block_on(explicit_h1_close::<
        crate::runtime::SmolRuntime,
        crate::runtime::smol_rt::TcpConnector,
    >());
}

#[cfg(feature = "compio")]
#[test]
fn compio_h1_close_disposes_io_with_a_retained_sender() {
    use crate::runtime::RuntimeCompletion;
    compio_runtime::Runtime::new().unwrap().block_on(async {
        type R = crate::runtime::CompioRuntime;
        let engine = HttpEngineLocal::<R, crate::runtime::compio_rt::TcpConnector>::new();
        let (client, _peer, io_disposed) = io_pair();
        let pooled = engine
            .inner
            .connect_h1_with_observation(client, None, Default::default())
            .await
            .unwrap();
        let group = pooled.task_group.as_ref().unwrap();
        group.close();
        assert!(
            crate::timeout::race_deadline(
                group.drained(),
                R::sleep(std::time::Duration::from_secs(5))
            )
            .await
            .is_some()
        );
        assert_eq!(io_disposed.load(Ordering::SeqCst), 1);
        assert!(!pooled.is_ready());
    });
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_h2_close_disposes_queued_bodies_and_io_with_live_sender_clones() {
    explicit_h2_close::<crate::runtime::TokioRuntime, crate::runtime::tokio_rt::TcpConnector>()
        .await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_h2_close_disposes_queued_bodies_and_io_with_live_sender_clones() {
    smol::block_on(explicit_h2_close::<
        crate::runtime::SmolRuntime,
        crate::runtime::smol_rt::TcpConnector,
    >());
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn cancelled_handshake<R, C>()
where
    R: RuntimePoll,
    C: ConnectorSend + Default,
{
    let engine = HttpEngineSend::<R, C>::new();
    let (mut client, _silent_peer, io_disposed) = io_pair();
    let (disposed, disposed_rx) = oneshot::channel();
    client.on_dispose = Some(disposed);
    let mut handshake = Box::pin(
        engine
            .inner
            .connect_h2_prior_knowledge_confirmed_with_observation(
                client,
                None,
                Default::default(),
            ),
    );
    assert!(poll_once(handshake.as_mut()).is_pending());
    drop(handshake);
    assert!(
        crate::timeout::race_deadline(disposed_rx, R::sleep(std::time::Duration::from_secs(5)))
            .await
            .unwrap()
            .is_ok()
    );
    assert_eq!(io_disposed.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_cancelled_handshake_disposes_hypers_background_io() {
    cancelled_handshake::<crate::runtime::TokioRuntime, crate::runtime::tokio_rt::TcpConnector>()
        .await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_cancelled_handshake_disposes_hypers_background_io() {
    smol::block_on(cancelled_handshake::<
        crate::runtime::SmolRuntime,
        crate::runtime::smol_rt::TcpConnector,
    >());
}

#[cfg(feature = "compio")]
#[test]
fn compio_cancelled_handshake_disposes_hypers_background_io() {
    use crate::runtime::RuntimeCompletion;
    compio_runtime::Runtime::new().unwrap().block_on(async {
        type R = crate::runtime::CompioRuntime;
        let engine = HttpEngineLocal::<R, crate::runtime::compio_rt::TcpConnector>::new();
        let (mut client, _silent_peer, io_disposed) = io_pair();
        let (disposed, disposed_rx) = oneshot::channel();
        client.on_dispose = Some(disposed);
        let mut handshake = Box::pin(
            engine
                .inner
                .connect_h2_prior_knowledge_confirmed_with_observation(
                    client,
                    None,
                    Default::default(),
                ),
        );
        assert!(poll_once(handshake.as_mut()).is_pending());
        drop(handshake);
        assert!(
            crate::timeout::race_deadline(disposed_rx, R::sleep(std::time::Duration::from_secs(5)))
                .await
                .unwrap()
                .is_ok()
        );
        assert_eq!(io_disposed.load(Ordering::SeqCst), 1);
    });
}

#[cfg(feature = "compio")]
#[test]
fn compio_h2_close_disposes_local_bodies_and_io_with_live_sender_clones() {
    use crate::runtime::{RuntimeCompletion, RuntimeLocal};
    compio_runtime::Runtime::new().unwrap().block_on(async {
        type R = crate::runtime::CompioRuntime;
        let engine = HttpEngineLocal::<R, crate::runtime::compio_rt::TcpConnector>::new();
        let (client, server, io_disposed) = io_pair();
        let (done, peer_done) = oneshot::channel();
        R::spawn_local(peer_with_no_stream_credit(server, done));
        let mut pooled = engine
            .inner
            .connect_h2_prior_knowledge_confirmed_with_observation(client, None, Default::default())
            .await
            .unwrap();
        let group = pooled.task_group.as_ref().unwrap().clone();
        let escaped = pooled.clone_for_multiplex().unwrap();
        let bodies_disposed = Arc::new(AtomicUsize::new(0));
        let HttpConnection::H2(sender) = &mut pooled.conn else {
            unreachable!()
        };
        let mut responses = Vec::with_capacity(16);
        for _ in 0..16 {
            let body: crate::body::BoxBodyLocal = Box::pin(PendingBody {
                _payload: Dropped(bodies_disposed.clone()),
            });
            responses.push(
                sender.send_request(
                    http::Request::post("https://localhost/upload")
                        .body(crate::pool::H2Body::untracked(body))
                        .unwrap(),
                ),
            );
        }
        assert_eq!(bodies_disposed.load(Ordering::SeqCst), 0);
        group.close();
        assert!(
            crate::timeout::race_deadline(
                group.drained(),
                R::sleep(std::time::Duration::from_secs(5))
            )
            .await
            .is_some()
        );
        assert_eq!(bodies_disposed.load(Ordering::SeqCst), 16);
        assert_eq!(io_disposed.load(Ordering::SeqCst), 1);
        assert!(!escaped.is_ready());
        for response in responses {
            assert!(response.await.is_err());
        }
        assert!(
            crate::timeout::race_deadline(peer_done, R::sleep(std::time::Duration::from_secs(5)))
                .await
                .unwrap()
                .is_ok()
        );
    });
}
