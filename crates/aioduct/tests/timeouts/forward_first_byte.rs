use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::pin;
use std::time::Duration;

use aioduct::runtime::RuntimeCompletion;
use aioduct_test_server::ConnectionCounter;
use aioduct_test_support::LoopbackThread;
use bytes::Bytes;
use futures_channel::oneshot;
use futures_util::future::{Either, select};
use http::Request;
use http_body_util::{BodyExt as _, StreamBody, combinators::UnsyncBoxBody};

type Upload = Request<UnsyncBoxBody<Bytes, Infallible>>;
const FIRST_BYTE: Duration = Duration::from_millis(50);
const OVERALL: Duration = Duration::from_secs(2);

struct UploadGate {
    started: oneshot::Receiver<()>,
    release: oneshot::Sender<()>,
    peer_eof: smol::channel::Receiver<()>,
    park_caller: bool,
}

impl UploadGate {
    async fn check<R: RuntimeCompletion, T: std::fmt::Debug>(
        self,
        post: impl Future<Output = Result<T, aioduct::AioductError>>,
    ) {
        let mut post = pin!(post);
        match select(post.as_mut(), self.started).await {
            Either::Left((result, _)) => panic!("POST finished before upload: {result:?}"),
            Either::Right((result, _)) => result.unwrap(),
        }
        let error = if self.park_caller {
            self.release.send(()).unwrap();
            match select(pin!(self.peer_eof.recv()), pin!(R::sleep(OVERALL))).await {
                Either::Left((result, _)) => result.unwrap(),
                Either::Right(((), _)) => panic!("peer did not receive upload EOF"),
            }
            R::sleep(FIRST_BYTE + Duration::from_millis(25)).await;
            let std::task::Poll::Ready(result) = futures_util::poll!(&mut post) else {
                panic!("parked caller received a new header budget after upload EOF")
            };
            result.unwrap_err()
        } else {
            // Keep polling with a stalled upload, then let the driver wake
            // the caller when it consumes EOF.
            match select(
                post.as_mut(),
                pin!(R::sleep(FIRST_BYTE + Duration::from_millis(30))),
            )
            .await
            {
                Either::Left((result, _)) => panic!("POST timed out during upload: {result:?}"),
                Either::Right(((), _)) => {}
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

struct UploadCase {
    origin: String,
    counter: ConnectionCounter,
    request: Upload,
    gate: UploadGate,
    peer_eof: smol::channel::Receiver<()>,
    park_caller: bool,
}

fn spawn_upload_case(h2: bool, park_caller: bool) -> (LoopbackThread, UploadCase) {
    let (eof_tx, eof_rx) = smol::channel::bounded::<()>(1);
    let (server, (address, counter)): (LoopbackThread, (SocketAddr, ConnectionCounter)) =
        LoopbackThread::spawn(async move {
            let handler = move |request: Request<hyper::body::Incoming>| {
                let eof_tx = eof_tx.clone();
                async move {
                    assert_eq!(request.collect().await.unwrap().to_bytes(), "upload");
                    let _ = eof_tx.send(()).await;
                    std::future::pending().await
                }
            };
            if h2 {
                aioduct_test_server::h2::h2_server_with(handler).await
            } else {
                aioduct_test_server::h1::h1_server_with(handler).await
            }
        });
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
    (
        server,
        UploadCase {
            origin: format!("http://{address}"),
            counter,
            request,
            gate: UploadGate {
                started: start,
                release,
                peer_eof: eof_rx.clone(),
                park_caller,
            },
            peer_eof: eof_rx,
            park_caller,
        },
    )
}

macro_rules! forward_first_byte_contract {
    ($name:ident, $runtime:ty, $client:ident, $spawn:expr) => {
        pub mod $name {
            pub mod core {
                use std::pin::pin;

                use aioduct::runtime::RuntimeCompletion;
                use aioduct::$client as Client;
                use futures_channel::oneshot;
                use futures_util::future::{Either, join, select};

                use super::super::super::{FIRST_BYTE, OVERALL, UploadCase, spawn_upload_case};

                async fn run_case(h2: bool, case: UploadCase) {
                    let (done, checked) = oneshot::channel();
                    let origin = case.origin;
                    let request = case.request;
                    let gate = case.gate;
                    $spawn(async move {
                        let client = Client::new();
                        let post = client
                            .forward(request)
                            .upstream(origin)
                            .first_byte_timeout(FIRST_BYTE)
                            .timeout(OVERALL);
                        let post = if h2 { post.h2c() } else { post };
                        gate.check::<$runtime, _>(post.send()).await;
                        done.send(()).unwrap();
                    });
                    checked.await.unwrap();
                    if !case.park_caller {
                        match select(
                            pin!(case.peer_eof.recv()),
                            pin!(<$runtime as RuntimeCompletion>::sleep(OVERALL)),
                        )
                        .await
                        {
                            Either::Left((result, _)) => result.unwrap(),
                            Either::Right(((), _)) => {
                                panic!("peer did not receive upload EOF")
                            }
                        }
                    }
                    assert_eq!(case.counter.requests(), 1);
                }

                #[test]
                fn forward_h1_first_byte_timeout_after_upload() {
                    let (_active_server, active) = spawn_upload_case(false, false);
                    let (_parked_server, parked) = spawn_upload_case(false, true);
                    <$runtime as RuntimeCompletion>::block_on(async {
                        join(run_case(false, active), run_case(false, parked)).await;
                    })
                    .unwrap();
                }

                #[test]
                fn forward_h2_first_byte_timeout_after_upload() {
                    let (_active_server, active) = spawn_upload_case(true, false);
                    let (_parked_server, parked) = spawn_upload_case(true, true);
                    <$runtime as RuntimeCompletion>::block_on(async {
                        join(run_case(true, active), run_case(true, parked)).await;
                    })
                    .unwrap();
                }
            }
        }
    };
}

pub mod contract {
    #[cfg(feature = "tokio")]
    forward_first_byte_contract!(
        tokio,
        aioduct::runtime::TokioRuntime,
        TokioClient,
        <aioduct::runtime::TokioRuntime as aioduct::runtime::RuntimePoll>::spawn_send
    );

    #[cfg(feature = "smol")]
    forward_first_byte_contract!(
        smol,
        aioduct::runtime::SmolRuntime,
        SmolClient,
        <aioduct::runtime::SmolRuntime as aioduct::runtime::RuntimePoll>::spawn_send
    );

    #[cfg(feature = "compio")]
    forward_first_byte_contract!(
        compio,
        aioduct::runtime::CompioRuntime,
        CompioClient,
        <aioduct::runtime::CompioRuntime as aioduct::runtime::RuntimeLocal>::spawn_local
    );
}
