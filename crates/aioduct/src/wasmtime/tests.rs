use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
#[cfg(any(feature = "tokio", feature = "compio"))]
use std::time::Instant;

use ::wasmtime_wasi::p2::{InputStream, Pollable, StreamError};
use ::wasmtime_wasi_http::p2::body::HostIncomingBody;
use ::wasmtime_wasi_http::p2::body::{HyperIncomingBody, HyperOutgoingBody};
use ::wasmtime_wasi_http::p2::types::IncomingResponse;
use ::wasmtime_wasi_http::{Error as ErrorCode, RequestOptions, WasiHttpHooks};
use bytes::Bytes;
use http::header::{AUTHORIZATION, FORWARDED, HeaderName};
use http::{HeaderMap, HeaderValue};
use http_body::{Body, Frame};
use http_body_util::{BodyExt, Empty, Full, StreamBody};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[cfg(any(feature = "tokio", feature = "compio"))]
use super::sealed::Sealed as _;
use super::transport::{BoxFuture, HostForwardOptions, HostResponse};
use super::*;
use crate::clock::MonoClock;
use crate::core::time::MonoTime;

fn config() -> RequestOptions {
    RequestOptions {
        connect_timeout: Some(Duration::from_secs(5)),
        first_byte_timeout: Some(Duration::from_secs(5)),
        between_bytes_timeout: Some(Duration::from_secs(5)),
    }
}

fn empty_body() -> HyperOutgoingBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn full_body(bytes: &'static [u8]) -> HyperOutgoingBody {
    Full::new(Bytes::from_static(bytes))
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn request_trailers_body(headers: HeaderMap) -> HyperOutgoingBody {
    StreamBody::new(futures_util::stream::once(async move {
        Ok::<Frame<Bytes>, ErrorCode>(Frame::trailers(headers))
    }))
    .boxed_unsync()
}

fn native_trailers_body(headers: HeaderMap) -> crate::body::BoxBodySend {
    crate::body::box_send_body(StreamBody::new(futures_util::stream::once(async move {
        Ok::<Frame<Bytes>, crate::AioductError>(Frame::trailers(headers))
    })))
}

fn failing_body(code: ErrorCode) -> HyperOutgoingBody {
    StreamBody::new(futures_util::stream::once(async move {
        Err::<Frame<Bytes>, ErrorCode>(code)
    }))
    .boxed_unsync()
}

fn pending_body() -> HyperOutgoingBody {
    PendingBody::<ErrorCode>(PhantomData).boxed_unsync()
}

fn pending_incoming_body() -> HyperIncomingBody {
    PendingBody::<ErrorCode>(PhantomData).boxed_unsync()
}

fn pending_native_body() -> crate::body::BoxBodySend {
    crate::body::box_send_body(PendingBody::<crate::AioductError>(PhantomData))
}

struct PendingBody<E>(PhantomData<fn() -> E>);

impl<E> Body for PendingBody<E> {
    type Data = Bytes;
    type Error = E;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Pending
    }

    fn is_end_stream(&self) -> bool {
        false
    }
}

fn test_transport_clock() -> MonoClock {
    static CLOCK: std::sync::OnceLock<MonoClock> = std::sync::OnceLock::new();
    *CLOCK.get_or_init(MonoClock::for_runtime::<crate::runtime::resolve_plan::TestRuntime>)
}

fn test_transport_apply_response_deadline(
    body: HyperIncomingBody,
    deadline: MonoTime,
    rejection_observer: Option<RejectionObserver>,
) -> HyperIncomingBody {
    DeadlineBody::<_, crate::runtime::resolve_plan::TestRuntime>::new(
        body,
        test_transport_clock(),
        deadline,
        rejection_observer,
    )
    .boxed_unsync()
}

#[derive(Clone, Copy)]
struct PendingResponseTransport;

impl sealed::Sealed for PendingResponseTransport {
    fn forward_wasi_http(
        &self,
        _request: http::Request<crate::body::BoxBodySend>,
        _options: HostForwardOptions,
    ) -> BoxFuture<Result<HostResponse, crate::AioductError>> {
        Box::pin(async {
            Ok(HostResponse::new(
                http::Response::builder()
                    .status(http::StatusCode::OK)
                    .body(pending_native_body())
                    .expect("response should build"),
            ))
        })
    }

    fn clock(&self) -> MonoClock {
        test_transport_clock()
    }

    fn apply_response_deadline(
        &self,
        body: HyperIncomingBody,
        deadline: MonoTime,
        rejection_observer: Option<RejectionObserver>,
    ) -> HyperIncomingBody {
        test_transport_apply_response_deadline(body, deadline, rejection_observer)
    }
}

impl WasiHostTransport for PendingResponseTransport {}

#[derive(Clone, Copy)]
struct CollectingTransport;

impl sealed::Sealed for CollectingTransport {
    fn forward_wasi_http(
        &self,
        request: http::Request<crate::body::BoxBodySend>,
        _options: HostForwardOptions,
    ) -> BoxFuture<Result<HostResponse, crate::AioductError>> {
        Box::pin(async move {
            request.into_body().collect().await?;
            Ok(HostResponse::new(
                http::Response::builder()
                    .status(http::StatusCode::OK)
                    .body(crate::body::box_send_body(
                        Empty::<Bytes>::new().map_err(|never| match never {}),
                    ))
                    .expect("response should build"),
            ))
        })
    }

    fn clock(&self) -> MonoClock {
        test_transport_clock()
    }

    fn apply_response_deadline(
        &self,
        body: HyperIncomingBody,
        deadline: MonoTime,
        rejection_observer: Option<RejectionObserver>,
    ) -> HyperIncomingBody {
        test_transport_apply_response_deadline(body, deadline, rejection_observer)
    }
}

impl WasiHostTransport for CollectingTransport {}

#[derive(Clone, Copy)]
struct PanickingTransport;

impl sealed::Sealed for PanickingTransport {
    fn forward_wasi_http(
        &self,
        _request: http::Request<crate::body::BoxBodySend>,
        _options: HostForwardOptions,
    ) -> BoxFuture<Result<HostResponse, crate::AioductError>> {
        panic!("denied request must not reach transport")
    }

    fn clock(&self) -> MonoClock {
        test_transport_clock()
    }

    fn apply_response_deadline(
        &self,
        body: HyperIncomingBody,
        deadline: MonoTime,
        rejection_observer: Option<RejectionObserver>,
    ) -> HyperIncomingBody {
        test_transport_apply_response_deadline(body, deadline, rejection_observer)
    }
}

impl WasiHostTransport for PanickingTransport {}

#[derive(Clone)]
struct TrailerResponseTransport {
    trailers: HeaderMap,
}

impl sealed::Sealed for TrailerResponseTransport {
    fn forward_wasi_http(
        &self,
        _request: http::Request<crate::body::BoxBodySend>,
        _options: HostForwardOptions,
    ) -> BoxFuture<Result<HostResponse, crate::AioductError>> {
        let trailers = self.trailers.clone();
        Box::pin(async move {
            Ok(HostResponse::new(
                http::Response::builder()
                    .status(http::StatusCode::OK)
                    .body(native_trailers_body(trailers))
                    .expect("response should build"),
            ))
        })
    }

    fn clock(&self) -> MonoClock {
        test_transport_clock()
    }

    fn apply_response_deadline(
        &self,
        body: HyperIncomingBody,
        deadline: MonoTime,
        rejection_observer: Option<RejectionObserver>,
    ) -> HyperIncomingBody {
        test_transport_apply_response_deadline(body, deadline, rejection_observer)
    }
}

impl WasiHostTransport for TrailerResponseTransport {}

fn request(uri: String) -> hyper::Request<HyperOutgoingBody> {
    hyper::Request::builder()
        .uri(uri)
        .body(empty_body())
        .expect("request should build")
}

async fn raw_server(
    response: &'static [u8],
) -> (std::net::SocketAddr, tokio::sync::oneshot::Receiver<String>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener should bind");
    let addr = listener.local_addr().expect("listener should have address");
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buf = vec![0_u8; 4096];
        let n = match stream.read(&mut buf).await {
            Ok(n) => n,
            Err(_) => return,
        };
        let text = String::from_utf8_lossy(&buf[..n]).into_owned();
        let _ = tx.send(text);
        let _ = stream.write_all(response).await;
    });
    (addr, rx)
}

fn test_host(policy: ExactOriginPolicy) -> WasiHttpHost {
    let builder = WasiHttpHost::builder().policy(policy);
    #[cfg(feature = "tokio")]
    {
        builder.build().expect("host should build")
    }
    #[cfg(all(not(feature = "tokio"), feature = "smol"))]
    {
        let transport = crate::SmolClient::builder()
            .build()
            .expect("smol transport should build");
        builder
            .transport(transport)
            .build()
            .expect("host should build")
    }
    #[cfg(all(not(feature = "tokio"), not(feature = "smol"), feature = "compio"))]
    {
        let transport = CompioHostTransport::new().expect("compio host transport should start");
        builder
            .transport(transport)
            .build()
            .expect("host should build")
    }
    #[cfg(all(not(feature = "tokio"), not(feature = "smol"), not(feature = "compio")))]
    {
        let _ = builder;
        panic!("tests require a tokio, smol, or compio transport feature")
    }
}

fn record_rejections(
    policy: ExactOriginPolicy,
) -> (ExactOriginPolicy, Arc<Mutex<Vec<RejectionReason>>>) {
    let reasons = Arc::new(Mutex::new(Vec::new()));
    let observed = reasons.clone();
    let policy = policy.on_rejection(move |reason| {
        observed.lock().expect("observer lock").push(reason);
    });
    (policy, reasons)
}

mod body;
mod hooks;
mod limits;
mod policy;
mod transport;

#[test]
fn debug_formats_wasmtime_host_policy_and_transports_without_leaking_secrets() {
    let policy = ExactOriginPolicy::new("https://api.example.test:8443")
        .expect("policy should parse")
        .lifetime(Duration::from_secs(5))
        .inject_header(
            http::header::AUTHORIZATION,
            http::HeaderValue::from_static("Bearer wasmtime-secret"),
        );
    let policy_dbg = format!("{policy:?}");
    assert!(policy_dbg.contains("ExactOriginPolicy"), "{policy_dbg}");
    assert!(policy_dbg.contains("lifetime: Some(5s)"), "{policy_dbg}");
    assert!(
        policy_dbg.contains("injected_header_count: 1"),
        "{policy_dbg}"
    );
    assert!(!policy_dbg.contains("wasmtime-secret"), "{policy_dbg}");

    let builder = WasiHttpHost::builder().policy(policy);
    let builder_dbg = format!("{builder:?}");
    assert!(builder_dbg.contains("WasiHttpHostBuilder"), "{builder_dbg}");
    assert!(!builder_dbg.contains("wasmtime-secret"), "{builder_dbg}");

    let host = builder
        .transport(PendingResponseTransport)
        .build()
        .expect("host should build");
    let host_dbg = format!("{host:?}");
    assert!(host_dbg.contains("WasiHttpHost"), "{host_dbg}");
    assert!(!host_dbg.contains("wasmtime-secret"), "{host_dbg}");

    #[cfg(feature = "compio")]
    {
        let compio_transport =
            CompioHostTransport::new().expect("compio host transport should start");
        assert!(format!("{compio_transport:?}").contains("CompioHostTransport"));
    }
}
