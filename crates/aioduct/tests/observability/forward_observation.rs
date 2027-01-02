#![cfg(all(not(target_arch = "wasm32"), feature = "tokio"))]

use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioduct::runtime::tokio_rt::{TcpConnector, TokioRuntime};
use aioduct::{
    HttpEngine, Interest, NoopConnectionObservation, Observer, RequestFinish, RequestFinishReason,
    RequestInfo, RequestObservation, ResponseBodyEvent, ResponseHeaders,
};
use aioduct_test_server::TokioIo;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Default)]
struct Records {
    events: Mutex<Vec<&'static str>>,
    request_bodies: Mutex<Vec<(u64, Option<u64>)>>,
    request_body_failures: Mutex<Vec<u64>>,
    response_body_read_timeouts: AtomicUsize,
    request_finish_read_timeouts: AtomicUsize,
}

struct Recorder {
    records: Arc<Records>,
    interest: Interest,
}

struct Observation(Arc<Records>);

impl Observer for Recorder {
    type Context = ();
    type Observation = Observation;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }

    fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
        (self.interest, Observation(self.records.clone()))
    }
}

impl RequestObservation for Observation {
    fn on_request_body(&self, event: &aioduct::RequestBodyEvent<'_>) {
        if let aioduct::RequestBodyEvent::Ended { attempt, bytes, .. } = event {
            self.0
                .request_bodies
                .lock()
                .unwrap()
                .push((*attempt, *bytes));
        } else if let aioduct::RequestBodyEvent::Failed { attempt, error, .. } = event
            && matches!(error, aioduct::AioductError::WriteTimeout)
        {
            self.0.request_body_failures.lock().unwrap().push(*attempt);
        }
        self.0.events.lock().unwrap().push("request-body");
    }

    fn on_response_headers(&self, _: &ResponseHeaders) {
        self.0.events.lock().unwrap().push("headers");
    }

    fn on_response_body(&self, event: &ResponseBodyEvent<'_>) {
        let label = match event {
            ResponseBodyEvent::Ended { .. } => "body-ended",
            ResponseBodyEvent::Abandoned { .. } => "body-abandoned",
            ResponseBodyEvent::Failed { error, .. } => {
                if matches!(error, aioduct::AioductError::ReadTimeout) {
                    self.0
                        .response_body_read_timeouts
                        .fetch_add(1, Ordering::Relaxed);
                }
                "body-failed"
            }
            ResponseBodyEvent::HandedOff { .. } => "body-handed-off",
            _ => panic!("unexpected forward response body event: {event:?}"),
        };
        self.0.events.lock().unwrap().push(label);
    }

    fn on_request_finish(&self, event: &RequestFinish<'_>) {
        let event_name = match &event.reason {
            RequestFinishReason::Ended => "ended",
            RequestFinishReason::Failed { error } => {
                if matches!(error, aioduct::AioductError::ReadTimeout) {
                    self.0
                        .request_finish_read_timeouts
                        .fetch_add(1, Ordering::Relaxed);
                }
                "failed"
            }
            _ => panic!("unexpected forward finish reason: {:?}", event.reason),
        };
        self.0.events.lock().unwrap().push(event_name);
    }
}

async fn upstream(body: &'static [u8]) -> http::Uri {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        http1::Builder::new()
            .serve_connection(
                TokioIo::new(stream),
                service_fn(move |_: Request<hyper::body::Incoming>| async move {
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(body))))
                }),
            )
            .await
            .unwrap();
    });
    format!("http://{address}/").parse().unwrap()
}

async fn upstream_with_request_body() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        http1::Builder::new()
            .serve_connection(
                TokioIo::new(stream),
                service_fn(|request: Request<hyper::body::Incoming>| async move {
                    let _ = request.into_body().collect().await.unwrap();
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                }),
            )
            .await
            .unwrap();
    });
    format!("http://{address}/")
}

async fn upstream_with_request_body_retry(counter: Arc<AtomicUsize>) -> String {
    // An unread intermediate HTTP/1 body can retire its connection. Both
    // wire attempts must reach the same service on either connection.
    let (address, _) = aioduct_test_server::h1::h1_server_with(move |request| {
        let counter = counter.clone();
        async move {
            let _ = request.into_body().collect().await.unwrap();
            let status = if counter.fetch_add(1, Ordering::Relaxed) == 0 {
                http::StatusCode::INTERNAL_SERVER_ERROR
            } else {
                http::StatusCode::OK
            };
            Ok::<_, Infallible>(
                Response::builder()
                    .status(status)
                    .body(Full::new(Bytes::from_static(b"ok")))
                    .unwrap(),
            )
        }
    })
    .await;
    format!("http://{address}/")
}

fn incoming_request() -> http::Request<Full<Bytes>> {
    http::Request::builder()
        .method("GET")
        .uri("/forwarded")
        .header(http::header::HOST, "downstream.test")
        .body(Full::new(Bytes::new()))
        .unwrap()
}

fn incoming_request_with_body() -> http::Request<Full<Bytes>> {
    http::Request::builder()
        .method("POST")
        .uri("/forwarded")
        .header(http::header::HOST, "downstream.test")
        .body(Full::new(Bytes::from_static(b"payload")))
        .unwrap()
}

#[tokio::test]
async fn forward_reports_headers_before_successful_body_completion() {
    let records = Arc::new(Records::default());
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .observer(Recorder {
            records: records.clone(),
            interest: Interest::RESPONSE_HEADERS | Interest::REQUEST_FINISH,
        })
        .build()
        .unwrap();
    let response = client
        .forward(incoming_request())
        .upstream(upstream(b"forwarded").await)
        .send()
        .await
        .unwrap();

    assert_eq!(response.text().await.unwrap(), "forwarded");
    assert_eq!(*records.events.lock().unwrap(), vec!["headers", "ended"]);
}

#[tokio::test]
async fn forward_processing_failure_keeps_headers_and_finishes_failed() {
    let records = Arc::new(Records::default());
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .observer(Recorder {
            records: records.clone(),
            interest: Interest::RESPONSE_HEADERS | Interest::REQUEST_FINISH,
        })
        .build()
        .unwrap();

    let error = client
        .forward(incoming_request())
        .upstream(upstream(b"forwarded").await)
        .response_content_digest(1)
        .send()
        .await
        .unwrap_err();
    assert!(matches!(error, aioduct::AioductError::Unsupported(_)));
    assert_eq!(*records.events.lock().unwrap(), vec!["headers", "failed"]);
}

#[tokio::test]
async fn forward_reports_request_body_source_completion_without_frame_callbacks() {
    let records = Arc::new(Records::default());
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .observer(Recorder {
            records: records.clone(),
            interest: Interest::REQUEST_BODY | Interest::REQUEST_FINISH,
        })
        .build()
        .unwrap();

    let response = client
        .forward(incoming_request_with_body())
        .upstream(upstream(b"ok").await)
        .send()
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), "ok");

    let events = records.events.lock().unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|event| **event == "request-body")
            .count(),
        1
    );
    assert_eq!(events.iter().filter(|event| **event == "ended").count(), 1);
}

#[tokio::test]
async fn direct_buffered_request_reports_source_completion_with_attempt() {
    let records = Arc::new(Records::default());
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .observer(Recorder {
            records: records.clone(),
            interest: Interest::REQUEST_BODY | Interest::REQUEST_FINISH,
        })
        .build()
        .unwrap();

    let response = client
        .post(&upstream_with_request_body().await)
        .unwrap()
        .body(Bytes::from_static(b"payload"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), "ok");
    assert_eq!(*records.request_bodies.lock().unwrap(), vec![(1, Some(7))]);
}

#[tokio::test]
async fn direct_streaming_request_reports_source_completion_once() {
    let records = Arc::new(Records::default());
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .observer(Recorder {
            records: records.clone(),
            interest: Interest::REQUEST_BODY | Interest::REQUEST_FINISH,
        })
        .build()
        .unwrap();

    let body = aioduct::body::StreamingBody::new(Full::new(Bytes::from_static(b"streamed")));
    let response = client
        .post(&upstream_with_request_body().await)
        .unwrap()
        .body_stream(body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), "ok");
    assert_eq!(*records.request_bodies.lock().unwrap(), vec![(1, Some(8))]);
}

#[tokio::test]
async fn direct_retried_request_attributes_source_completion_to_each_attempt() {
    let records = Arc::new(Records::default());
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .observer(Recorder {
            records: records.clone(),
            interest: Interest::REQUEST_BODY | Interest::REQUEST_FINISH,
        })
        .retry(
            aioduct::RetryConfig::default()
                .max_retries(1)
                .initial_backoff(Duration::ZERO),
        )
        .build()
        .unwrap();

    let response = client
        .put(&upstream_with_request_body_retry(Arc::new(AtomicUsize::new(0))).await)
        .unwrap()
        .body(Bytes::from_static(b"payload"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), "ok");
    assert_eq!(
        *records.request_bodies.lock().unwrap(),
        vec![(1, Some(7)), (2, Some(7))]
    );
}

#[tokio::test]
async fn direct_request_write_timeout_reports_source_failure_with_attempt() {
    struct PendingBody;
    impl http_body::Body for PendingBody {
        type Data = Bytes;
        type Error = aioduct::AioductError;

        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            std::task::Poll::Pending
        }

        fn is_end_stream(&self) -> bool {
            false
        }
    }

    let records = Arc::new(Records::default());
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .observer(Recorder {
            records: records.clone(),
            interest: Interest::REQUEST_BODY | Interest::REQUEST_FINISH,
        })
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let body = aioduct::body::StreamingBody::new(PendingBody);

    let error = client
        .post(&upstream_with_request_body().await)
        .unwrap()
        .body_stream(body)
        .write_timeout(Duration::from_millis(1))
        .send()
        .await
        .unwrap_err();
    assert!(error.is_write_timeout(), "{error:?}");
    assert_eq!(*records.request_body_failures.lock().unwrap(), vec![1]);
}

#[tokio::test]
async fn forward_on_response_replacing_with_observed_response_completes_both_observers() {
    let replacement_records = Arc::new(Records::default());
    let forward_records = Arc::new(Records::default());
    let interest = Interest::RESPONSE_HEADERS | Interest::RESPONSE_BODY | Interest::REQUEST_FINISH;

    let replacement_client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .observer(Recorder {
            records: replacement_records.clone(),
            interest,
        })
        .build()
        .unwrap();
    let forward_client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .observer(Recorder {
            records: forward_records.clone(),
            interest,
        })
        .build()
        .unwrap();

    let replacement_uri = upstream(b"replacement-send-body").await;
    let upstream_uri = upstream(b"original-send-body").await;

    let replacement = replacement_client
        .get(&replacement_uri.to_string())
        .unwrap()
        .send()
        .await
        .unwrap();

    let incoming = Request::builder()
        .uri("/forwarded")
        .header(http::header::HOST, "example.com")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = forward_client
        .forward(incoming)
        .upstream(upstream_uri)
        .on_response(move |resp| *resp = replacement)
        .send()
        .await
        .unwrap();

    assert_eq!(response.text().await.unwrap(), "replacement-send-body");
    assert_eq!(
        *replacement_records.events.lock().unwrap(),
        vec!["headers", "body-ended", "ended"]
    );
    assert_eq!(
        *forward_records.events.lock().unwrap(),
        vec!["headers", "body-ended", "ended"]
    );
}

async fn spawn_stalled_response_peer() -> (
    std::net::SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.set_nodelay(true).unwrap();
        let mut request = Vec::new();
        let mut chunk = [0u8; 256];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let n = stream.read(&mut chunk).await.unwrap();
            assert!(n > 0, "unexpected EOF while reading forwarded request");
            request.extend_from_slice(&chunk[..n]);
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello")
            .await
            .unwrap();
        stream.flush().await.unwrap();
        let _ = done_rx.await;
    });
    (address, done_tx, server)
}

#[tokio::test]
async fn forward_read_timeout_reports_body_and_request_failure() {
    let (address, done_tx, server) = spawn_stalled_response_peer().await;

    let records = Arc::new(Records::default());
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .observer(Recorder {
            records: records.clone(),
            interest: Interest::RESPONSE_HEADERS
                | Interest::RESPONSE_BODY
                | Interest::REQUEST_FINISH,
        })
        .build()
        .unwrap();

    let incoming = Request::builder()
        .uri("/stalled")
        .header(http::header::HOST, "example.com")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = client
        .forward(incoming)
        .upstream(format!("http://{address}/"))
        .read_timeout(Duration::from_millis(40))
        .send()
        .await
        .unwrap();

    let error = tokio::time::timeout(Duration::from_secs(5), response.bytes())
        .await
        .expect("read_timeout did not fire within test guard")
        .unwrap_err();
    assert!(
        matches!(error, aioduct::AioductError::ReadTimeout),
        "expected ReadTimeout, got {error:?}"
    );
    let _ = done_tx.send(());
    server.await.unwrap();

    assert_eq!(
        *records.events.lock().unwrap(),
        vec!["headers", "body-failed", "failed"]
    );
    assert_eq!(
        records.response_body_read_timeouts.load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        records.request_finish_read_timeouts.load(Ordering::Relaxed),
        1
    );
}

#[tokio::test]
async fn forward_response_content_digest_read_timeout_reports_body_and_request_failure() {
    let (address, done_tx, server) = spawn_stalled_response_peer().await;

    let records = Arc::new(Records::default());
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .observer(Recorder {
            records: records.clone(),
            interest: Interest::RESPONSE_HEADERS
                | Interest::RESPONSE_BODY
                | Interest::REQUEST_FINISH,
        })
        .build()
        .unwrap();

    let incoming = Request::builder()
        .uri("/stalled-digest")
        .header(http::header::HOST, "example.com")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let error = tokio::time::timeout(
        Duration::from_secs(5),
        client
            .forward(incoming)
            .upstream(format!("http://{address}/"))
            .read_timeout(Duration::from_millis(40))
            .response_content_digest(1024)
            .send(),
    )
    .await
    .expect("read_timeout during Content-Digest buffering did not fire within test guard")
    .unwrap_err();
    assert!(
        matches!(error, aioduct::AioductError::ReadTimeout),
        "expected ReadTimeout, got {error:?}"
    );
    let _ = done_tx.send(());
    server.await.unwrap();

    assert_eq!(
        *records.events.lock().unwrap(),
        vec!["headers", "body-failed", "failed"]
    );
    assert_eq!(
        records.response_body_read_timeouts.load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        records.request_finish_read_timeouts.load(Ordering::Relaxed),
        1
    );
}
