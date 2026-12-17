use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use aioduct::runtime::{ConnectorSend, RuntimeCompletion, RuntimePoll};
use bytes::Bytes;
use futures_channel::oneshot;
use http::Request;
use http_body_util::{BodyExt as _, StreamBody, combinators::UnsyncBoxBody};
use tokio::sync::Notify;

type Upload = Request<UnsyncBoxBody<Bytes, Infallible>>;
const FIRST_BYTE: Duration = Duration::from_millis(50);
const OVERALL: Duration = Duration::from_secs(2);

struct UploadGate {
    started: oneshot::Receiver<()>,
    release: oneshot::Sender<()>,
    peer_eof: Arc<Notify>,
    park_caller: bool,
}

impl UploadGate {
    async fn check<R: RuntimeCompletion, T: std::fmt::Debug>(
        self,
        post: impl Future<Output = Result<T, aioduct::AioductError>>,
    ) {
        let mut post = std::pin::pin!(post);
        tokio::select! {
            result = &mut post => panic!("POST finished before upload: {result:?}"),
            result = self.started => result.unwrap(),
        }
        let error = if self.park_caller {
            self.release.send(()).unwrap();
            tokio::select! {
                () = self.peer_eof.notified() => {}
                () = R::sleep(OVERALL) => panic!("peer did not receive upload EOF"),
            }
            R::sleep(FIRST_BYTE + Duration::from_millis(10)).await;
            let std::task::Poll::Ready(result) = futures_util::poll!(&mut post) else {
                panic!("parked caller received a new header budget after upload EOF")
            };
            result.unwrap_err()
        } else {
            // Keep polling with a stalled upload, then let the driver wake
            // the caller when it consumes EOF.
            tokio::select! {
                result = &mut post => panic!("POST timed out during upload: {result:?}"),
                () = R::sleep(FIRST_BYTE + Duration::from_millis(30)) => {}
            }
            self.release.send(()).unwrap();
            post.await.unwrap_err()
        };
        assert!(
            matches!(error, aioduct::AioductError::ReadTimeout),
            "{error:?}"
        );
    }
}

async fn check_timeout(h2: bool, run: impl AsyncFn(String, Upload, UploadGate)) {
    let one = async |park_caller: bool| {
        let received = Arc::new(Notify::new());
        let handler = {
            let received = received.clone();
            move |request: Request<hyper::body::Incoming>| {
                let received = received.clone();
                async move {
                    assert_eq!(request.collect().await.unwrap().to_bytes(), "upload");
                    received.notify_one();
                    std::future::pending().await
                }
            }
        };
        let (address, counter) = if h2 {
            aioduct_test_server::h2::h2_server_with(handler).await
        } else {
            aioduct_test_server::h1::h1_server_with(handler).await
        };
        let (started, start) = oneshot::channel();
        let (release, gate) = oneshot::channel();
        let body = StreamBody::new(futures_util::stream::once(async move {
            started.send(()).unwrap();
            gate.await.unwrap();
            Ok(http_body::Frame::data(Bytes::from_static(b"upload")))
        }));
        let request = Request::post("/upload")
            .header(http::header::HOST, "downstream.example")
            .body(body.boxed_unsync())
            .unwrap();
        let upload = UploadGate {
            started: start,
            release,
            peer_eof: received.clone(),
            park_caller,
        };
        run(format!("http://{address}"), request, upload).await;
        if !park_caller {
            tokio::time::timeout(OVERALL, received.notified())
                .await
                .unwrap();
        }
        assert_eq!(counter.requests(), 1);
    };
    tokio::join!(one(false), one(true));
}

async fn check_send<R: RuntimePoll, C: ConnectorSend + Default>(h2: bool) {
    check_timeout(h2, async |origin, request, gate| {
        let (done, checked) = oneshot::channel();
        R::spawn_send(async move {
            let client = aioduct::HttpEngine::<R, C>::new();
            let post = client
                .forward(request)
                .upstream(origin)
                .first_byte_timeout(FIRST_BYTE)
                .timeout(OVERALL);
            let post = if h2 { post.h2c() } else { post };
            gate.check::<R, _>(post.send()).await;
            done.send(()).unwrap();
        });
        checked.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn tokio_first_byte_timeout_after_upload() {
    use aioduct::runtime::tokio_rt::{TcpConnector, TokioRuntime};
    tokio::join!(
        check_send::<TokioRuntime, TcpConnector>(false),
        check_send::<TokioRuntime, TcpConnector>(true),
    );
}

#[cfg(feature = "smol")]
#[tokio::test]
async fn smol_first_byte_timeout_after_upload() {
    use aioduct::runtime::smol_rt::{SmolRuntime, TcpConnector};
    tokio::join!(
        check_send::<SmolRuntime, TcpConnector>(false),
        check_send::<SmolRuntime, TcpConnector>(true),
    );
}

#[cfg(feature = "compio")]
async fn check_compio(h2: bool) {
    use aioduct::runtime::CompioRuntime;
    check_timeout(h2, async |origin, request, gate| {
        tokio::task::spawn_blocking(move || {
            compio_runtime::Runtime::new().unwrap().block_on(async {
                // Exercise wakeups in a scheduled Local task.
                compio_runtime::spawn(async move {
                    let client = aioduct::CompioClient::new();
                    let post = client
                        .forward(request)
                        .upstream(origin)
                        .first_byte_timeout(FIRST_BYTE)
                        .timeout(OVERALL);
                    let post = if h2 { post.h2c() } else { post };
                    gate.check::<CompioRuntime, _>(post.send()).await;
                })
                .await
                .unwrap()
            })
        })
        .await
        .unwrap()
    })
    .await;
}

#[cfg(feature = "compio")]
#[tokio::test]
async fn compio_h1_first_byte_timeout_after_upload() {
    check_compio(false).await;
}

#[cfg(feature = "compio")]
#[tokio::test]
async fn compio_h2_first_byte_timeout_after_upload() {
    check_compio(true).await;
}
