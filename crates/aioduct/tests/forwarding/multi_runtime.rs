use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use aioduct::RuntimeCompletion;
use aioduct::forwarded::{ForwardedElement, format_forwarded, parse_forwarded};
use aioduct::{
    CONTENT_DIGEST, MessageSignatureBase, MessageSignatureComponent, MessageSignatureConfig,
    sha256_content_digest_value,
};
use aioduct_test_server::h1::{H1Server, hello};
use aioduct_test_support::random_password;
use bytes::Bytes;
use futures_util::stream;
use http::header::{
    AUTHORIZATION, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, FORWARDED, HOST, HeaderMap,
    HeaderName, HeaderValue, LOCATION, RETRY_AFTER, SET_COOKIE, TE, TRAILER, UPGRADE, VIA,
};
use http::{Method, Request, Response, StatusCode, Uri, Version};
use http_body::Frame;
use http_body_util::{BodyExt, Full, StreamBody};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::forwarding::common::{LoopbackThread, valid_forward_request};

const STALLED_UPLOAD_LENGTH: u64 = 65_536;
const FIRST_CHUNK: &[u8] = b"first-chunk";

async fn read_http_head(stream: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 512];
    while !buf.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..read]);
        if buf.len() > 16_384 {
            return None;
        }
    }
    String::from_utf8(buf).ok()
}

type HeaderPairs = Vec<(String, String)>;

fn parse_raw_headers(head: &str) -> HeaderPairs {
    head.lines()
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            Some((name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        })
        .collect()
}

/// Raw HTTP/1.1 peer that records inbound request headers and responds with a
/// canned HTTP/1.1 wire payload.
struct RawHttpPeer {
    addr: SocketAddr,
    recorded_headers: Arc<Mutex<Vec<HeaderPairs>>>,
    _thread: LoopbackThread,
}

impl RawHttpPeer {
    fn spawn(raw_response: &'static [u8]) -> Self {
        let recorded_headers = Arc::new(Mutex::new(Vec::new()));
        let server_recorded = Arc::clone(&recorded_headers);

        let (thread, addr) = LoopbackThread::spawn(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    stream.set_nodelay(true).unwrap();
                    let recorded = Arc::clone(&server_recorded);
                    tokio::spawn(async move {
                        let Some(head) = read_http_head(&mut stream).await else {
                            return;
                        };
                        recorded.lock().unwrap().push(parse_raw_headers(&head));
                        if stream.write_all(raw_response).await.is_err() {
                            return;
                        }
                        let _ = stream.flush().await;
                        let _ = stream.shutdown().await;
                    });
                }
            });
            addr
        });

        Self {
            addr,
            recorded_headers,
            _thread: thread,
        }
    }

    fn upstream_uri(&self) -> Uri {
        format!("http://{}", self.addr).parse().unwrap()
    }

    fn take_first_request_headers(&self) -> HeaderPairs {
        let recorded = self.recorded_headers.lock().unwrap();
        assert!(
            !recorded.is_empty(),
            "raw peer did not observe any forwarded request"
        );
        recorded[0].clone()
    }
}

struct StalledUploadBody {
    first: Option<Bytes>,
}

impl http_body::Body for StalledUploadBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut().first.take() {
            Some(first) => Poll::Ready(Some(Ok(Frame::data(first)))),
            None => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        false
    }

    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(STALLED_UPLOAD_LENGTH)
    }
}

fn spawn_echo_upstream() -> H1Server {
    H1Server::spawn(|req: Request<hyper::body::Incoming>| async move {
        let method = req.method().as_str().to_owned();
        let target = req
            .uri()
            .path_and_query()
            .map(http::uri::PathAndQuery::as_str)
            .unwrap_or("/")
            .to_owned();
        let custom = req
            .headers()
            .get("x-custom-req")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let body = req.into_body().collect().await.unwrap().to_bytes();
        let body_text = String::from_utf8(body.to_vec()).unwrap();

        Ok(Response::builder()
            .status(StatusCode::OK)
            .header("x-custom-resp", "echoed-back")
            .body(Full::new(Bytes::from(format!(
                "{method}|{target}|{custom}|{body_text}"
            ))))
            .unwrap())
    })
}

fn spawn_forwarded_via_upstream() -> H1Server {
    H1Server::spawn(|req: Request<hyper::body::Incoming>| async move {
        let forwarded = req
            .headers()
            .get_all(FORWARDED)
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect::<Vec<_>>()
            .join(", ");
        let via = req
            .headers()
            .get_all(VIA)
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect::<Vec<_>>()
            .join(", ");
        let gateway_hop = req
            .headers()
            .get("x-gateway-hop")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();

        Ok(Response::builder()
            .status(StatusCode::OK)
            .header(VIA, "1.1 upstream-origin")
            .body(Full::new(Bytes::from(format!(
                "forwarded={forwarded}\nvia={via}\nhop={gateway_hop}"
            ))))
            .unwrap())
    })
}

fn spawn_status_passthrough_upstream() -> H1Server {
    H1Server::spawn(|req: Request<hyper::body::Incoming>| async move {
        match req.uri().path() {
            "/missing" => Ok(Response::builder()
                .status(StatusCode::NOT_FOUND)
                .header("x-upstream-error", "not-found")
                .body(Full::new(Bytes::from_static(b"resource missing")))
                .unwrap()),
            "/unavailable" => Ok(Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .header(RETRY_AFTER, "30")
                .body(Full::new(Bytes::from_static(b"backend overloaded")))
                .unwrap()),
            "/redirect" => Ok(Response::builder()
                .status(StatusCode::FOUND)
                .header(LOCATION, "http://elsewhere.test/next")
                .body(Full::new(Bytes::from_static(b"redirect body")))
                .unwrap()),
            other => Ok(Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Full::new(Bytes::from(format!("unexpected:{other}"))))
                .unwrap()),
        }
    })
}

fn spawn_routing_upstream() -> H1Server {
    H1Server::spawn(|req: Request<hyper::body::Incoming>| async move {
        let host = req
            .headers()
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let target = req
            .uri()
            .path_and_query()
            .map(http::uri::PathAndQuery::as_str)
            .unwrap_or("/")
            .to_owned();
        let auth = req
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("none")
            .to_owned();
        let has_cookie = req.headers().contains_key(COOKIE);
        let keep = req
            .headers()
            .get("x-keep")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();

        Ok(Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from(format!(
                "host={host}|target={target}|auth={auth}|cookie={has_cookie}|keep={keep}"
            ))))
            .unwrap())
    })
}

async fn await_with_timeout<R, F>(future: F, description: &str) -> F::Output
where
    R: RuntimeCompletion,
    F: Future,
{
    let future = std::pin::pin!(future);
    let sleep = std::pin::pin!(R::sleep(Duration::from_secs(5)));
    match futures_util::future::select(future, sleep).await {
        futures_util::future::Either::Left((output, _)) => output,
        futures_util::future::Either::Right((_, _)) => {
            panic!("timed out waiting for {description}");
        }
    }
}

struct StalledPeer {
    addr: SocketAddr,
    _thread: LoopbackThread,
}

impl StalledPeer {
    fn spawn(partial_response: Option<&'static [u8]>) -> Self {
        let (thread, addr) = LoopbackThread::spawn(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    stream.set_nodelay(true).unwrap();
                    tokio::spawn(async move {
                        let Some(_head) = read_http_head(&mut stream).await else {
                            return;
                        };
                        if let Some(payload) = partial_response {
                            if stream.write_all(payload).await.is_err() {
                                return;
                            }
                            let _ = stream.flush().await;
                        }
                        tokio::time::sleep(Duration::from_secs(60)).await;
                    });
                }
            });
            addr
        });

        Self {
            addr,
            _thread: thread,
        }
    }

    fn upstream_uri(&self) -> Uri {
        format!("http://{}", self.addr).parse().unwrap()
    }
}

struct ForwardObserverRecorder {
    events: Arc<Mutex<Vec<&'static str>>>,
}

struct ForwardObserverObs(Arc<Mutex<Vec<&'static str>>>);

impl aioduct::Observer for ForwardObserverRecorder {
    type Context = ();
    type Observation = ForwardObserverObs;
    type ConnectionObservation = aioduct::NoopConnectionObservation;

    fn begin_connection(&self) -> (aioduct::Interest, Self::ConnectionObservation) {
        (aioduct::Interest::EMPTY, aioduct::NoopConnectionObservation)
    }

    fn begin(
        &self,
        _: aioduct::RequestInfo<'_>,
        _: Option<()>,
    ) -> (aioduct::Interest, Self::Observation) {
        (
            aioduct::Interest::RESPONSE_HEADERS
                | aioduct::Interest::RESPONSE_BODY
                | aioduct::Interest::REQUEST_FINISH,
            ForwardObserverObs(Arc::clone(&self.events)),
        )
    }
}

impl aioduct::RequestObservation for ForwardObserverObs {
    fn on_response_headers(&self, _: &aioduct::ResponseHeaders) {
        self.0.lock().unwrap().push("headers");
    }

    fn on_response_body(&self, event: &aioduct::ResponseBodyEvent<'_>) {
        let label = match event {
            aioduct::ResponseBodyEvent::Ended { .. } => "body-ended",
            aioduct::ResponseBodyEvent::Abandoned { .. } => "body-abandoned",
            aioduct::ResponseBodyEvent::Failed {
                error: aioduct::AioductError::ReadTimeout,
                ..
            } => "body-failed-read-timeout",
            aioduct::ResponseBodyEvent::Failed { .. } => "body-failed",
            aioduct::ResponseBodyEvent::HandedOff { .. } => "body-handed-off",
            _ => panic!("unexpected forward response body event: {event:?}"),
        };
        self.0.lock().unwrap().push(label);
    }

    fn on_request_finish(&self, event: &aioduct::RequestFinish<'_>) {
        let label = match event.reason {
            aioduct::RequestFinishReason::Ended => "ended",
            aioduct::RequestFinishReason::ConsumerAbandoned => "abandoned",
            aioduct::RequestFinishReason::ExecutionAbandoned => "execution-abandoned",
            aioduct::RequestFinishReason::HandedOff => "handed-off",
            aioduct::RequestFinishReason::Failed {
                error: aioduct::AioductError::ReadTimeout,
            } => "failed-read-timeout",
            aioduct::RequestFinishReason::Failed { .. } => "failed",
            _ => panic!("unexpected forward finish reason: {:?}", event.reason),
        };
        self.0.lock().unwrap().push(label);
    }
}

fn spawn_streaming_and_early_reject_upstream() -> H1Server {
    H1Server::spawn(|req: Request<hyper::body::Incoming>| async move {
        match req.uri().path() {
            "/upload-stream" => {
                let body = req.into_body().collect().await.unwrap().to_bytes();
                let text = String::from_utf8(body.to_vec()).unwrap();
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from(format!(
                        "streamed:{}:{}",
                        text.len(),
                        text
                    ))))
                    .unwrap())
            }
            "/early-reject" => {
                let mut body = req.into_body();
                let mut received = Vec::new();
                while !received
                    .windows(FIRST_CHUNK.len())
                    .any(|window| window == FIRST_CHUNK)
                {
                    let frame = body
                        .frame()
                        .await
                        .expect("forwarded upload ended before initial chunk")
                        .expect("forwarded upload failed before initial chunk");
                    let data = frame
                        .into_data()
                        .expect("expected data frame for initial upload chunk");
                    received.extend_from_slice(&data);
                }

                tokio::spawn(async move {
                    while let Some(frame) = body.frame().await {
                        if frame.is_err() {
                            break;
                        }
                    }
                });

                Ok(Response::builder()
                    .status(StatusCode::PAYLOAD_TOO_LARGE)
                    .body(Full::new(Bytes::from_static(b"too large")))
                    .unwrap())
            }
            other => Ok(Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::from(format!("unknown:{other}"))))
                .unwrap()),
        }
    })
}

fn append_comma_header(headers: &mut http::HeaderMap, name: HeaderName, appended: &str) {
    let mut parts: Vec<String> = headers
        .get_all(&name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .collect();
    parts.push(appended.to_owned());
    headers.insert(name, HeaderValue::from_str(&parts.join(", ")).unwrap());
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
macro_rules! forwarding_contract {
    ($name:ident, $runtime:ident, $client:ident, $module:ident, $connector:ident, $mode:ident $(, $capability:ident)?) => {
        mod $name {
            mod core {
                use std::io;
                use std::net::SocketAddr;
                use std::pin::pin;

                use aioduct::$client as Client;
                use aioduct::runtime::$module::TcpConnector;
                use aioduct::runtime::{TransportLifetime, $connector, $runtime};
                use aioduct::{AioductError, HttpEngine, NoopObserver, $mode};
                use aioduct_test_server::h2::preface::delayed_settings_peer;
                use futures_util::future::join;
                use futures_util::poll;

                use super::super::super::{
                    AUTHORIZATION, Arc, AtomicUsize, BodyExt, Bytes, CONNECTION, CONTENT_DIGEST,
                    CONTENT_LENGTH, CONTENT_TYPE, COOKIE, Duration, FIRST_CHUNK, FORWARDED,
                    ForwardObserverRecorder, ForwardedElement, Frame, Full, H1Server, HOST,
                    HeaderMap, HeaderName, HeaderValue, Infallible, LOCATION, MessageSignatureBase,
                    MessageSignatureComponent, MessageSignatureConfig, Method, Mutex, Ordering,
                    RETRY_AFTER, RawHttpPeer, Request, Response, RuntimeCompletion, SET_COOKIE,
                    STALLED_UPLOAD_LENGTH, StalledPeer, StalledUploadBody, StatusCode, StreamBody,
                    TE, TRAILER, UPGRADE, Uri, VIA, Version, append_comma_header,
                    await_with_timeout, format_forwarded, hello, parse_forwarded, random_password,
                    sha256_content_digest_value, spawn_echo_upstream, spawn_forwarded_via_upstream,
                    spawn_routing_upstream, spawn_status_passthrough_upstream,
                    spawn_streaming_and_early_reject_upstream, stream, valid_forward_request,
                };

                #[test]
                fn basic_get_and_post_echo_method_target_headers_and_bodies() {
                    let server = spawn_echo_upstream();
                    let upstream: Uri = format!("http://{}", server.addr).parse().unwrap();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let get_req = Request::builder()
                            .method(Method::GET)
                            .uri("/items/42?sort=asc&limit=10")
                            .header("x-custom-req", "alpha")
                            .body(Full::new(Bytes::new()))
                            .unwrap();

                        let get_resp = client
                            .forward(valid_forward_request(get_req))
                            .upstream(upstream.clone())
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(get_resp.status(), StatusCode::OK);
                        assert_eq!(
                            get_resp.headers().get("x-custom-resp").unwrap(),
                            "echoed-back"
                        );
                        assert_eq!(
                            get_resp.text().await.unwrap(),
                            "GET|/items/42?sort=asc&limit=10|alpha|"
                        );

                        let post_req = Request::builder()
                            .method(Method::POST)
                            .uri("/submit?mode=fast")
                            .header(CONTENT_TYPE, "text/plain")
                            .header("x-custom-req", "beta")
                            .body(Full::new(Bytes::from_static(b"payload-12345")))
                            .unwrap();

                        let post_resp = client
                            .forward(valid_forward_request(post_req))
                            .upstream(upstream)
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(post_resp.status(), StatusCode::OK);
                        assert_eq!(
                            post_resp.headers().get("x-custom-resp").unwrap(),
                            "echoed-back"
                        );
                        assert_eq!(
                            post_resp.text().await.unwrap(),
                            "POST|/submit?mode=fast|beta|payload-12345"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn hop_by_hop_headers_stripped_on_request_and_response() {
                    const RAW_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\n\
                        Connection: keep-alive, x-resp-hop\r\n\
                        Keep-Alive: timeout=5, max=100\r\n\
                        Proxy-Connection: keep-alive\r\n\
                        X-Resp-Hop: upstream-hop-secret\r\n\
                        X-End-To-End-Resp: kept-response-value\r\n\
                        Content-Length: 2\r\n\
                        \r\n\
                        ok";

                    let peer = RawHttpPeer::spawn(RAW_RESPONSE);
                    let upstream = peer.upstream_uri();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let mut req = Request::builder()
                            .method(Method::GET)
                            .uri("/hop-test")
                            .header(CONNECTION, "keep-alive, x-req-hop")
                            .header("x-req-hop", "downstream-hop-secret")
                            .header("x-second-hop", "downstream-second-secret")
                            .header("keep-alive", "timeout=5")
                            .header("proxy-connection", "keep-alive")
                            .header(UPGRADE, "h2c")
                            .header(TE, "trailers")
                            .header("x-end-to-end-req", "kept-request-value")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        req.headers_mut().append(
                            CONNECTION,
                            HeaderValue::from_static("x-SECOND-hop, bad token"),
                        );

                        let resp = client
                            .forward(valid_forward_request(req))
                            .upstream(upstream)
                            .on_response(|response| {
                                response.headers_mut().append(
                                    CONNECTION,
                                    HeaderValue::from_static("x-hook-hop"),
                                );
                                response.headers_mut().insert(
                                    "x-hook-hop",
                                    HeaderValue::from_static("hook-secret"),
                                );
                            })
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(resp.status(), StatusCode::OK);
                        assert!(
                            !resp.headers().contains_key(CONNECTION),
                            "Connection must be stripped from forwarded response"
                        );
                        assert!(
                            !resp.headers().contains_key("x-resp-hop"),
                            "Connection-nominated response header must be stripped"
                        );
                        assert!(
                            !resp.headers().contains_key("x-hook-hop"),
                            "on_response Connection-nominated header must be stripped"
                        );
                        assert!(
                            !resp.headers().contains_key("keep-alive"),
                            "Keep-Alive must be stripped from forwarded response"
                        );
                        assert!(
                            !resp.headers().contains_key("proxy-connection"),
                            "Proxy-Connection must be stripped from forwarded response"
                        );
                        assert_eq!(
                            resp.headers().get("x-end-to-end-resp").unwrap(),
                            "kept-response-value"
                        );
                        assert_eq!(resp.text().await.unwrap(), "ok");
                    })
                    .unwrap();

                    let req_headers = peer.take_first_request_headers();
                    let has_header = |target: &str| {
                        req_headers.iter().any(|(name, _)| name == target)
                    };
                    let header_value = |target: &str| {
                        req_headers
                            .iter()
                            .find(|(name, _)| name == target)
                            .map(|(_, value)| value.as_str())
                    };

                    assert!(
                        !has_header("connection"),
                        "Connection must be stripped from forwarded request: {req_headers:?}"
                    );
                    assert!(
                        !has_header("x-req-hop"),
                        "Connection-nominated request header must be stripped: {req_headers:?}"
                    );
                    assert!(
                        !has_header("x-second-hop"),
                        "repeated Connection-nominated request header must be stripped: {req_headers:?}"
                    );
                    assert!(
                        !has_header("upgrade"),
                        "orphan Upgrade without Connection: upgrade must be stripped: {req_headers:?}"
                    );
                    assert!(
                        !has_header("keep-alive"),
                        "Keep-Alive must be stripped from forwarded request: {req_headers:?}"
                    );
                    assert!(
                        !has_header("proxy-connection"),
                        "Proxy-Connection must be stripped from forwarded request: {req_headers:?}"
                    );
                    assert!(
                        !has_header("te"),
                        "TE must be stripped on H1 forward when not nominated in Connection: {req_headers:?}"
                    );
                    assert_eq!(header_value("x-end-to-end-req"), Some("kept-request-value"));
                }

                #[test]
                fn forwarded_and_via_headers_appended_and_injected_consistently() {
                    let server = spawn_forwarded_via_upstream();
                    let upstream: Uri = format!("http://{}", server.addr).parse().unwrap();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let req = Request::builder()
                            .method(Method::GET)
                            .uri("/trace")
                            .header(FORWARDED, "for=192.0.2.43;proto=https")
                            .header(VIA, "1.1 edge-ingress")
                            .body(Full::new(Bytes::new()))
                            .unwrap();

                        let resp = client
                            .forward(valid_forward_request(req))
                            .upstream(upstream)
                            .header(
                                HeaderName::from_static("x-gateway-hop"),
                                HeaderValue::from_static("hop-2"),
                            )
                            .on_request(|parts| {
                                let existing = parts
                                    .headers
                                    .get_all(FORWARDED)
                                    .iter()
                                    .filter_map(|v| v.to_str().ok())
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                let mut elements = parse_forwarded(&existing);
                                elements.push(
                                    ForwardedElement::new()
                                        .by("proxy.internal")
                                        .forwarded_for("198.51.100.17")
                                        .host("public.example.test")
                                        .proto("http"),
                                );
                                parts.headers.insert(
                                    FORWARDED,
                                    HeaderValue::from_str(&format_forwarded(&elements)).unwrap(),
                                );
                                append_comma_header(&mut parts.headers, VIA, "1.1 aioduct-gateway");
                            })
                            .on_response(|resp| {
                                append_comma_header(
                                    resp.headers_mut(),
                                    VIA,
                                    "1.1 aioduct-gateway",
                                );
                            })
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(
                            resp.headers().get(VIA).unwrap(),
                            "1.1 upstream-origin, 1.1 aioduct-gateway"
                        );

                        let body = resp.text().await.unwrap();
                        let expected_forwarded =
                            "for=192.0.2.43;proto=https, by=proxy.internal;for=198.51.100.17;host=public.example.test;proto=http";
                        assert_eq!(
                            body,
                            format!(
                                "forwarded={expected_forwarded}\nvia=1.1 edge-ingress, 1.1 aioduct-gateway\nhop=hop-2"
                            )
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn upstream_4xx_and_5xx_responses_forwarded_transparently() {
                    let server = spawn_status_passthrough_upstream();
                    let upstream: Uri = format!("http://{}", server.addr).parse().unwrap();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let req_404 = Request::builder()
                            .method(Method::GET)
                            .uri("/missing")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let resp_404 = client
                            .forward(valid_forward_request(req_404))
                            .upstream(upstream.clone())
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp_404.status(), StatusCode::NOT_FOUND);
                        assert_eq!(
                            resp_404.headers().get("x-upstream-error").unwrap(),
                            "not-found"
                        );
                        assert_eq!(resp_404.text().await.unwrap(), "resource missing");

                        let req_503 = Request::builder()
                            .method(Method::GET)
                            .uri("/unavailable")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let resp_503 = client
                            .forward(valid_forward_request(req_503))
                            .upstream(upstream.clone())
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp_503.status(), StatusCode::SERVICE_UNAVAILABLE);
                        assert_eq!(resp_503.headers().get(RETRY_AFTER).unwrap(), "30");
                        assert_eq!(resp_503.text().await.unwrap(), "backend overloaded");

                        let req_302 = Request::builder()
                            .method(Method::GET)
                            .uri("/redirect")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let resp_302 = client
                            .forward(valid_forward_request(req_302))
                            .upstream(upstream)
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp_302.status(), StatusCode::FOUND);
                        assert_eq!(
                            resp_302.headers().get(LOCATION).unwrap(),
                            "http://elsewhere.test/next"
                        );
                        assert_eq!(resp_302.text().await.unwrap(), "redirect body");
                    })
                    .unwrap();
                }

                #[test]
                fn chunked_response_trailers_preserved_and_sanitized() {
                    const CHUNKED_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\n\
                        Transfer-Encoding: chunked\r\n\
                        Connection: x-hop-secret\r\n\
                        X-Hop-Secret: header-secret\r\n\
                        Trailer: X-Result-Checksum, X-Hop-Secret, Set-Cookie, Content-Type\r\n\
                        \r\n\
                        d\r\n\
                        upstream-body\r\n\
                        0\r\n\
                        X-Hop-Secret: must-not-forward\r\n\
                        Set-Cookie: must-not-forward=true\r\n\
                        Content-Type: application/must-not-forward\r\n\
                        X-Result-Checksum: sha256:response\r\n\
                        \r\n";

                    let peer = RawHttpPeer::spawn(CHUNKED_RESPONSE);
                    let upstream = peer.upstream_uri();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let req = Request::builder()
                            .method(Method::GET)
                            .uri("/result")
                            .header(CONNECTION, "te")
                            .header(TE, "trailers")
                            .body(Full::new(Bytes::new()))
                            .unwrap();

                        let resp = client
                            .forward(valid_forward_request(req))
                            .upstream(upstream)
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(resp.status(), StatusCode::OK);
                        assert!(
                            resp.headers()
                                .get(TRAILER)
                                .unwrap()
                                .to_str()
                                .unwrap()
                                .eq_ignore_ascii_case("x-result-checksum")
                        );
                        assert!(!resp.headers().contains_key("x-hop-secret"));

                        let collected = resp.into_body().collect().await.unwrap();
                        let trailers = collected
                            .trailers()
                            .expect("chunked upstream trailers must be preserved");
                        assert!(!trailers.contains_key(CONNECTION));
                        assert!(!trailers.contains_key("x-hop-secret"));
                        assert!(!trailers.contains_key(SET_COOKIE));
                        assert!(!trailers.contains_key(CONTENT_TYPE));
                        assert_eq!(
                            trailers.get("x-result-checksum").unwrap(),
                            "sha256:response"
                        );
                        assert_eq!(collected.to_bytes(), Bytes::from_static(b"upstream-body"));
                    })
                    .unwrap();

                    let req_headers = peer.take_first_request_headers();
                    assert!(
                        req_headers.iter().any(|(name, value)| {
                            name == "connection" && value.eq_ignore_ascii_case("te")
                        }),
                        "outbound H1 forward must advertise Connection: TE when downstream accepts trailers: {req_headers:?}"
                    );
                    assert!(
                        req_headers.iter().any(|(name, value)| {
                            name == "te" && value.eq_ignore_ascii_case("trailers")
                        }),
                        "outbound H1 forward must advertise TE: trailers when downstream accepts trailers: {req_headers:?}"
                    );
                }

                #[test]
                fn host_rewriting_preserve_host_and_prefix_path_composition() {
                    let server = spawn_routing_upstream();
                    let upstream_host = server.addr.to_string();
                    let upstream_base: Uri =
                        format!("http://{upstream_host}/v2").parse().unwrap();
                    let upstream_root: Uri = format!("http://{upstream_host}").parse().unwrap();
                    let bearer_header = format!("Bearer {}", random_password());

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        // Default behavior rewrites Host to upstream authority, strips prefix,
                        // prepends upstream base path, and honors remove_header().
                        let rewrite_req = Request::builder()
                            .method(Method::GET)
                            .uri("/api/users?active=true")
                            .header(HOST, "downstream.example.test")
                            .header(AUTHORIZATION, &bearer_header)
                            .header("x-keep", "yes")
                            .body(Full::new(Bytes::new()))
                            .unwrap();

                        let rewrite_resp = client
                            .forward(valid_forward_request(rewrite_req))
                            .upstream(upstream_base.clone())
                            .strip_prefix("/api")
                            .remove_header(AUTHORIZATION)
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(rewrite_resp.status(), StatusCode::OK);
                        assert_eq!(
                            rewrite_resp.text().await.unwrap(),
                            format!(
                                "host={upstream_host}|target=/v2/users?active=true|auth=none|cookie=false|keep=yes"
                            )
                        );

                        // preserve_host() keeps the original Host header intact and composes with upstream base path.
                        let preserve_req = Request::builder()
                            .method(Method::GET)
                            .uri("/users/123")
                            .header(HOST, "downstream.example.test")
                            .header(AUTHORIZATION, &bearer_header)
                            .header(COOKIE, "session=strip-me")
                            .header("x-keep", "still-yes")
                            .body(Full::new(Bytes::new()))
                            .unwrap();

                        let preserve_resp = client
                            .forward(valid_forward_request(preserve_req))
                            .upstream(upstream_base)
                            .preserve_host()
                            .forward_header(AUTHORIZATION)
                            .remove_header(COOKIE)
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(preserve_resp.status(), StatusCode::OK);
                        assert_eq!(
                            preserve_resp.text().await.unwrap(),
                            format!(
                                "host=downstream.example.test|target=/v2/users/123|auth={bearer_header}|cookie=false|keep=still-yes"
                            )
                        );

                        // preserve_host() on root upstream also keeps original Host intact.
                        let preserve_root_req = Request::builder()
                            .method(Method::GET)
                            .uri("/status")
                            .header(HOST, "downstream.example.test")
                            .header("x-keep", "root-yes")
                            .body(Full::new(Bytes::new()))
                            .unwrap();

                        let preserve_root_resp = client
                            .forward(valid_forward_request(preserve_root_req))
                            .upstream(upstream_root)
                            .preserve_host()
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(preserve_root_resp.status(), StatusCode::OK);
                        assert_eq!(
                            preserve_root_resp.text().await.unwrap(),
                            "host=downstream.example.test|target=/status|auth=none|cookie=false|keep=root-yes"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn streaming_request_body_and_early_error_response() {
                    let server = spawn_streaming_and_early_reject_upstream();
                    let upstream: Uri = format!("http://{}", server.addr).parse().unwrap();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        // Multi-chunk streaming request body forwards without buffering.
                        let stream_body = StreamBody::new(stream::iter([
                            Ok::<_, Infallible>(Frame::data(Bytes::from_static(b"chunk-one-"))),
                            Ok(Frame::data(Bytes::from_static(b"chunk-two-"))),
                            Ok(Frame::data(Bytes::from_static(b"chunk-three"))),
                        ]));
                        let stream_req = Request::builder()
                            .method(Method::POST)
                            .uri("/upload-stream")
                            .body(stream_body)
                            .unwrap();

                        let stream_resp = client
                            .forward(valid_forward_request(stream_req))
                            .upstream(upstream.clone())
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(stream_resp.status(), StatusCode::OK);
                        assert_eq!(
                            stream_resp.text().await.unwrap(),
                            "streamed:31:chunk-one-chunk-two-chunk-three"
                        );

                        // Upstream early 413 response returns promptly even while upload stalls.
                        let early_req = Request::builder()
                            .method(Method::POST)
                            .uri("/early-reject")
                            .header(CONTENT_LENGTH, STALLED_UPLOAD_LENGTH)
                            .body(StalledUploadBody {
                                first: Some(Bytes::from_static(FIRST_CHUNK)),
                            })
                            .unwrap();

                        let early_resp = client
                            .forward(valid_forward_request(early_req))
                            .upstream(upstream)
                            .write_timeout(Duration::from_secs(2))
                            .timeout(Duration::from_secs(3))
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(early_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
                        assert_eq!(early_resp.text().await.unwrap(), "too large");
                    })
                    .unwrap();
                }

                #[test]
                fn forward_inherits_and_overrides_client_connect_timeout() {
                    #[derive(Clone)]
                    struct DelayedConnector(Duration);

                    impl $connector for DelayedConnector {
                        type Stream = <TcpConnector as $connector>::Stream;

                        async fn connect(
                            &self,
                            addr: SocketAddr,
                            lifetime: TransportLifetime,
                        ) -> io::Result<Self::Stream> {
                            $runtime::sleep(self.0).await;
                            TcpConnector.connect(addr, lifetime).await
                        }
                    }

                    let server = H1Server::spawn(hello);
                    let upstream = format!("http://{}", server.addr);

                    $runtime::block_on(async {
                        let client =
                            HttpEngine::<$runtime, DelayedConnector, NoopObserver, $mode>::builder_with_connector(
                                DelayedConnector(Duration::from_millis(220)),
                            )
                            .connect_timeout(Duration::from_millis(80))
                            .timeout(Duration::from_secs(4))
                            .no_connection_reuse()
                            .build()
                            .unwrap();

                        // Ordinary (non-adaptive) forward inherits the client's connect_timeout.
                        let inherited_req = Request::builder()
                            .method(Method::GET)
                            .uri("/inherited")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let err = client
                            .forward(valid_forward_request(inherited_req))
                            .upstream(&upstream)
                            .send()
                            .await
                            .unwrap_err();
                        assert_eq!(err, AioductError::ConnectTimeout, "{err:?}");

                        // Explicit per-forward connect_timeout overrides the client default.
                        let override_req = Request::builder()
                            .method(Method::GET)
                            .uri("/override")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let resp = client
                            .forward(valid_forward_request(override_req))
                            .upstream(&upstream)
                            .connect_timeout(Duration::from_secs(2))
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                    })
                    .unwrap();
                }

                #[test]
                fn adaptive_h2c_forward_inherits_and_overrides_the_connect_timeout() {
                    let (addr, gate, peer) = delayed_settings_peer(None);
                    let url = format!("http://{addr}/");
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .connect_timeout(Duration::from_millis(100))
                            .timeout(Duration::from_secs(4))
                            .pool_max_connections_per_key(1)
                            .build()
                            .unwrap();
                        let prior = client.get(&url).unwrap().h2c_prior_knowledge()
                            .connect_timeout(Duration::from_secs(2)).send();
                        let forwards = async {
                            gate.ready.await.unwrap();
                            let built = client.get(&url).unwrap().adaptive_h2c(true)
                                .build().unwrap().map(|_| Full::new(Bytes::new()));
                            let error = client.forward(valid_forward_request(built))
                                .upstream(&url)
                                .timeout(Duration::from_millis(500))
                                .send().await.unwrap_err();
                            assert_eq!(error, AioductError::ConnectTimeout);

                            // Only the forward with a longer budget may open stream 3.
                            let incoming = Request::new(Full::new(Bytes::new()));
                            let mut next = pin!(client.forward(valid_forward_request(incoming))
                                .upstream(&url)
                                .adaptive_h2c()
                                .connect_timeout(Duration::from_secs(2))
                                .send());
                            assert!(poll!(&mut next).is_pending());
                            assert_eq!(client.pool_stats().checkout_hits, 2);
                            gate.release.send(()).unwrap();
                            assert_eq!(next.await.unwrap().status(), StatusCode::OK);
                        };
                        let (first, ()) = join(prior, forwards).await;
                        assert_eq!(first.unwrap().status(), StatusCode::OK);
                    })
                    .unwrap();
                    peer.join().unwrap();
                }

                #[test]
                fn adaptive_h2c_caches_direct_h1_endpoint_without_pool_reuse() {
                    let server = H1Server::spawn(hello);
                    let upstream = format!("http://{}", server.addr);

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .no_connection_reuse()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        for path in ["/probe", "/cached"] {
                            let request = Request::builder()
                                .uri(path)
                                .header(HOST, "downstream.test")
                                .body(Full::new(Bytes::new()))
                                .unwrap();
                            let response = client
                                .forward(valid_forward_request(request))
                                .upstream(&upstream)
                                .adaptive_h2c()
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(response.text().await.unwrap(), "hello aioduct");
                        }
                    })
                    .unwrap();

                    assert_eq!(
                        server.counter.connections(),
                        3,
                        "one H2 probe, one H1 fallback, and one cached fresh H1 connection are expected"
                    );
                }

                #[test]
                fn preserve_host_uses_uri_authority_without_host() {
                    let server = H1Server::spawn(|req: Request<hyper::body::Incoming>| async move {
                        let host = req
                            .headers()
                            .get(HOST)
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .to_owned();
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(host))))
                    });
                    let upstream = format!("http://{}", server.addr);

                    $runtime::block_on(async {
                        let client = Client::new();
                        let incoming = Request::builder()
                            .method(Method::GET)
                            .uri("http://original.example.com/resource")
                            .version(Version::HTTP_2)
                            .body(Full::new(Bytes::new()))
                            .unwrap();

                        let response = client
                            .forward(valid_forward_request(incoming))
                            .upstream(&upstream)
                            .preserve_host()
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(response.text().await.unwrap(), "original.example.com");
                    })
                    .unwrap();
                }

                #[test]
                fn invalid_te_is_protocol_dependent() {
                    let server = H1Server::spawn(|req: Request<hyper::body::Incoming>| async move {
                        assert!(!req.headers().contains_key(TE));
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                    });
                    let upstream = format!("http://{}", server.addr);

                    $runtime::block_on(async {
                        let client = Client::new();
                        let incoming = Request::builder()
                            .uri("/resource")
                            .header(TE, "gzip")
                            .body(Full::new(Bytes::new()))
                            .unwrap();

                        let response = client
                            .forward(valid_forward_request(incoming))
                            .upstream(&upstream)
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(response.text().await.unwrap(), "ok");
                    })
                    .unwrap();
                }

                #[test]
                fn strips_hop_by_hop_request_trailers() {
                    let server = H1Server::spawn(|req: Request<hyper::body::Incoming>| async move {
                        let collected = req.into_body().collect().await.unwrap();
                        let trailers = collected.trailers().unwrap();
                        assert!(!trailers.contains_key(CONNECTION));
                        assert!(!trailers.contains_key("x-hop-secret"));
                        assert!(!trailers.contains_key(AUTHORIZATION));
                        assert!(!trailers.contains_key(CONTENT_TYPE));
                        let checksum = trailers
                            .get("x-checksum")
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .to_owned();
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(checksum))))
                    });
                    let upstream = format!("http://{}", server.addr);

                    $runtime::block_on(async {
                        let client = Client::new();
                        let mut trailers = HeaderMap::new();
                        trailers.insert("x-checksum", HeaderValue::from_static("preserved"));
                        trailers.insert("x-hop-secret", HeaderValue::from_static("remove"));
                        trailers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer secret"));
                        trailers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
                        let body = StreamBody::new(stream::iter([
                            Ok::<_, Infallible>(Frame::data(Bytes::from_static(b"body"))),
                            Ok(Frame::trailers(trailers)),
                        ]));
                        let incoming = Request::builder()
                            .method(Method::POST)
                            .uri("/upload")
                            .header(CONTENT_LENGTH, "4")
                            .header(CONNECTION, "x-hop-secret")
                            .header(
                                TRAILER,
                                "x-checksum, x-hop-secret, Authorization, Content-Type",
                            )
                            .body(body)
                            .unwrap();

                        let response = client
                            .forward(valid_forward_request(incoming))
                            .upstream(&upstream)
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.text().await.unwrap(), "preserved");
                    })
                    .unwrap();
                }

                #[test]
                fn unknown_length_get_body_uses_h11_framing() {
                    let server = H1Server::spawn(|req: Request<hyper::body::Incoming>| async move {
                        assert_eq!(req.method(), Method::GET);
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        Ok::<_, Infallible>(Response::new(Full::new(body)))
                    });
                    let upstream = format!("http://{}", server.addr);

                    $runtime::block_on(async {
                        let client = Client::new();
                        let body = StreamBody::new(stream::iter([Ok::<_, Infallible>(
                            Frame::data(Bytes::from_static(b"get-body")),
                        )]));
                        let incoming = Request::builder()
                            .method(Method::GET)
                            .uri("/stream")
                            .body(body)
                            .unwrap();

                        let response = client
                            .forward(valid_forward_request(incoming))
                            .upstream(&upstream)
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(response.text().await.unwrap(), "get-body");
                    })
                    .unwrap();
                }

                #[test]
                fn strips_hop_by_hop_response_trailers_via_bytes_stream() {
                    const RAW_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\n\
                        Transfer-Encoding: chunked\r\n\
                        Trailer: X-Checksum\r\n\
                        \r\n\
                        4\r\n\
                        body\r\n\
                        0\r\n\
                        Connection: x-hop-secret\r\n\
                        X-Hop-Secret: remove\r\n\
                        X-Checksum: preserved\r\n\
                        \r\n";

                    let peer = RawHttpPeer::spawn(RAW_RESPONSE);
                    let upstream = peer.upstream_uri();

                    $runtime::block_on(async {
                        let client = Client::new();
                        let incoming = Request::builder()
                            .uri("/response-trailers")
                            .header(CONNECTION, "te")
                            .header(TE, "trailers")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let response = client
                            .forward(valid_forward_request(incoming))
                            .upstream(upstream)
                            .send()
                            .await
                            .unwrap();

                        let mut body = Vec::new();
                        let mut bytes_stream = response.into_bytes_stream();
                        while let Some(chunk) = bytes_stream.next().await {
                            body.extend_from_slice(&chunk.unwrap());
                        }
                        let trailers = bytes_stream.trailers().unwrap();
                        assert!(!trailers.contains_key(CONNECTION));
                        assert!(!trailers.contains_key("x-hop-secret"));
                        assert_eq!(trailers.get("x-checksum").unwrap(), "preserved");
                        assert_eq!(body, b"body");
                    })
                    .unwrap();
                }

                #[test]
                fn forward_timeout_and_client_default_timeout() {
                    let peer = StalledPeer::spawn(None);
                    let upstream = peer.upstream_uri();

                    $runtime::block_on(async {
                        // Per-request forward timeout fires on stalled upstream.
                        let default_client = Client::new();
                        let req = Request::builder()
                            .method(Method::GET)
                            .uri("/slow")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let err = default_client
                            .forward(valid_forward_request(req))
                            .upstream(upstream.clone())
                            .timeout(Duration::from_millis(50))
                            .send()
                            .await
                            .unwrap_err();
                        assert!(err.is_timeout(), "expected timeout, got {err:?}");

                        // Client-level default timeout fires when forward sets no override.
                        let timed_client = Client::builder()
                            .timeout(Duration::from_millis(80))
                            .build()
                            .unwrap();
                        let req = Request::builder()
                            .method(Method::GET)
                            .uri("/slow-default")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let err = timed_client
                            .forward(valid_forward_request(req))
                            .upstream(upstream)
                            .send()
                            .await
                            .unwrap_err();
                        assert!(err.is_timeout(), "expected client timeout, got {err:?}");
                    })
                    .unwrap();
                }

                #[test]
                fn missing_upstream_errors() {
                    $runtime::block_on(async {
                        let client = Client::new();
                        let incoming = Request::builder()
                            .method(Method::GET)
                            .uri("/")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let result = client.forward(valid_forward_request(incoming)).send().await;
                        assert!(result.is_err(), "forward without upstream must fail");
                    })
                    .unwrap();
                }

                #[test]
                fn on_request_uri_and_ingress_version_canonicalize_before_send() {
                    let server = H1Server::spawn(|req: Request<hyper::body::Incoming>| async move {
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                            "{:?} {}",
                            req.version(),
                            req.uri()
                        )))))
                    });
                    let upstream: Uri = format!("http://{}/base", server.addr).parse().unwrap();

                    $runtime::block_on(async {
                        let client = Client::new();
                        let incoming = Request::builder()
                            .method(Method::GET)
                            .uri("/ingress")
                            .version(Version::HTTP_3)
                            .body(Full::new(Bytes::new()))
                            .unwrap();

                        let resp = client
                            .forward(valid_forward_request(incoming))
                            .upstream(upstream)
                            .on_request(|parts| {
                                parts.uri = "/hooked?q=contract".parse().unwrap();
                            })
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(resp.text().await.unwrap(), "HTTP/1.1 /hooked?q=contract");
                    })
                    .unwrap();
                }

                #[test]
                fn connection_nominated_host_restored_to_canonical_upstream_host() {
                    let server = H1Server::spawn(|req: Request<hyper::body::Incoming>| async move {
                        let host = req
                            .headers()
                            .get(HOST)
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or("missing");
                        let connection = req
                            .headers()
                            .get(CONNECTION)
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or("missing");
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                            "host={host};connection={connection}"
                        )))))
                    });
                    let addr = server.addr;
                    let upstream: Uri = format!("http://{addr}").parse().unwrap();

                    $runtime::block_on(async {
                        let req = Request::builder()
                            .method(Method::GET)
                            .uri("/chat")
                            .version(Version::HTTP_11)
                            .header(HOST, "broker.test")
                            .header(CONNECTION, "upgrade, host")
                            .header(UPGRADE, "websocket")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let resp = Client::new()
                            .forward(req)
                            .upstream(upstream)
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(
                            resp.text().await.unwrap(),
                            format!("host={addr};connection=upgrade")
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn connect_host_without_port_rejected_and_on_response_cannot_promote_failed_connect()
                {
                    // 1. CONNECT Host missing port must fail before any upstream I/O.
                    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                    listener.set_nonblocking(true).unwrap();
                    let unused_addr = listener.local_addr().unwrap();

                    // 2. Failed 407 CONNECT must not be promoted to 200 via on_response.
                    let server = H1Server::spawn(|req: Request<hyper::body::Incoming>| async move {
                        let status = if req.method() == Method::CONNECT {
                            StatusCode::PROXY_AUTHENTICATION_REQUIRED
                        } else {
                            assert_eq!(req.uri().path(), "/replacement");
                            StatusCode::OK
                        };
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(status)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        )
                    });
                    let upstream_addr = server.addr;

                    $runtime::block_on(async {
                        let missing_port_req = Request::builder()
                            .method(Method::CONNECT)
                            .uri("target.example:443")
                            .version(Version::HTTP_11)
                            .header(HOST, "target.example")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let error = Client::new()
                            .forward(missing_port_req)
                            .upstream(format!("http://{unused_addr}").parse::<Uri>().unwrap())
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            matches!(error, aioduct::AioductError::InvalidHeader(_)),
                            "{error}"
                        );

                        let replacement = Client::new()
                            .get(&format!("http://{upstream_addr}/replacement"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        let connect_req = Request::builder()
                            .method(Method::CONNECT)
                            .uri("target.example:443")
                            .version(Version::HTTP_11)
                            .header(HOST, "target.example:443")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let error = Client::new()
                            .forward(connect_req)
                            .upstream(format!("http://{upstream_addr}").parse::<Uri>().unwrap())
                            .on_response(move |response| *response = replacement)
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            matches!(error, aioduct::AioductError::InvalidHeader(ref message) if message.contains("establishes a tunnel")),
                            "{error}"
                        );
                    })
                    .unwrap();

                    assert_eq!(
                        listener.accept().unwrap_err().kind(),
                        std::io::ErrorKind::WouldBlock
                    );
                }

                #[test]
                fn automatic_request_and_response_message_signatures_with_content_digest() {
                    let existing_digest = sha256_content_digest_value(b"existing-digest-body");
                    let existing_digest_for_server = existing_digest.clone();
                    let server = H1Server::spawn(move |req: Request<hyper::body::Incoming>| {
                        let existing_digest_for_server = existing_digest_for_server.clone();
                        async move {
                            let resp = match req.uri().path() {
                                "/req-sign" => {
                                    let sig_in = req
                                        .headers()
                                        .get("signature-input")
                                        .and_then(|v| v.to_str().ok())
                                        .unwrap_or("");
                                    let sig = req
                                        .headers()
                                        .get("signature")
                                        .and_then(|v| v.to_str().ok())
                                        .unwrap_or("");
                                    Response::new(Full::new(Bytes::from(format!(
                                        "{sig_in}\n{sig}"
                                    ))))
                                }
                                "/resp-sign" => Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONNECTION, "x-upstream-hop")
                                    .header("x-upstream-hop", "remove-me")
                                    .body(Full::new(Bytes::from_static(b"signed-body")))
                                    .unwrap(),
                                "/existing-digest" => Response::builder()
                                    .header(CONTENT_DIGEST, existing_digest_for_server)
                                    .body(Full::new(Bytes::from_static(b"existing-digest-body")))
                                    .unwrap(),
                                "/not-modified" => Response::builder()
                                    .status(StatusCode::NOT_MODIFIED)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                                "/no-content" => Response::builder()
                                    .status(StatusCode::NO_CONTENT)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                                other => panic!("unexpected path: {other}"),
                            };
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let upstream: Uri = format!("http://{}", server.addr).parse().unwrap();

                    $runtime::block_on(async {
                        // 1. Automatic request message signature on forwarded request.
                        let req_sig_config = MessageSignatureConfig::new("sig1")
                            .unwrap()
                            .component(MessageSignatureComponent::method())
                            .component(MessageSignatureComponent::request_target());
                        let signing_client = Client::builder()
                            .message_signature(req_sig_config, |_: &[u8]| {
                                Ok(b"contract-req".to_vec())
                            })
                            .build()
                            .unwrap();
                        let req = Request::builder()
                            .method(Method::GET)
                            .uri("/req-sign")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let body = signing_client
                            .forward(valid_forward_request(req))
                            .upstream(upstream.clone())
                            .send()
                            .await
                            .unwrap()
                            .text()
                            .await
                            .unwrap();
                        assert!(body.contains("sig1="), "{body}");
                        assert!(body.contains("sig1=:Y29udHJhY3QtcmVx:"), "{body}");

                        // 2. Response Content-Digest generation + response message signature after
                        // hop-by-hop cleanup and on_response, alongside read_timeout.
                        let bases = Arc::new(Mutex::new(Vec::new()));
                        let signer_bases = Arc::clone(&bases);
                        let resp_sig_config = MessageSignatureConfig::new("sig1")
                            .unwrap()
                            .component(MessageSignatureComponent::status())
                            .component(MessageSignatureComponent::header(HeaderName::from_static(
                                "x-hook",
                            )))
                            .component(MessageSignatureComponent::header(HeaderName::from_static(
                                CONTENT_DIGEST,
                            )));
                        let client = Client::new();
                        let req = Request::builder()
                            .method(Method::GET)
                            .uri("/resp-sign")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let resp = client
                            .forward(valid_forward_request(req))
                            .upstream(upstream.clone())
                            .read_timeout(Duration::from_secs(5))
                            .on_response(|resp| {
                                resp.headers_mut()
                                    .insert("x-hook", HeaderValue::from_static("hooked"));
                            })
                            .response_content_digest(1024)
                            .response_message_signature(resp_sig_config, move |base: &[u8]| {
                                signer_bases
                                    .lock()
                                    .unwrap()
                                    .push(std::str::from_utf8(base).unwrap().to_owned());
                                Ok(b"contract-resp".to_vec())
                            })
                            .send()
                            .await
                            .unwrap();
                        let expected_digest = sha256_content_digest_value(b"signed-body");
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert!(!resp.headers().contains_key(CONNECTION));
                        assert!(!resp.headers().contains_key("x-upstream-hop"));
                        assert_eq!(resp.headers().get(CONTENT_DIGEST).unwrap(), &expected_digest);
                        assert_eq!(
                            resp.headers().get("signature").unwrap().to_str().unwrap(),
                            "sig1=:Y29udHJhY3QtcmVzcA==:"
                        );
                        assert_eq!(resp.text().await.unwrap(), "signed-body");
                        {
                            let recorded = bases.lock().unwrap();
                            assert_eq!(recorded.len(), 1);
                            assert!(recorded[0].contains(r#""@status": 200"#));
                            assert!(recorded[0].contains(r#""x-hook": hooked"#));
                            assert!(recorded[0].contains(&format!(
                                r#""content-digest": {}"#,
                                expected_digest.to_str().unwrap()
                            )));
                        }

                        // 3. Existing Content-Digest preserved untouched with read_timeout.
                        let req = Request::builder()
                            .method(Method::GET)
                            .uri("/existing-digest")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let resp = client
                            .forward(valid_forward_request(req))
                            .upstream(upstream.clone())
                            .read_timeout(Duration::from_secs(5))
                            .response_content_digest(1024)
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(
                            resp.headers().get(CONTENT_DIGEST).unwrap(),
                            &existing_digest
                        );
                        assert_eq!(resp.text().await.unwrap(), "existing-digest-body");

                        // 4. Bodyless 304 and 204 skip synthesized Content-Digest (including with read_timeout).
                        for (path, expected_status) in [
                            ("/not-modified", StatusCode::NOT_MODIFIED),
                            ("/no-content", StatusCode::NO_CONTENT),
                        ] {
                            let req = Request::builder()
                                .method(Method::GET)
                                .uri(path)
                                .body(Full::new(Bytes::new()))
                                .unwrap();
                            let resp = client
                                .forward(valid_forward_request(req))
                                .upstream(upstream.clone())
                                .read_timeout(Duration::from_secs(5))
                                .response_content_digest(0)
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(resp.status(), expected_status);
                            assert!(!resp.headers().contains_key(CONTENT_DIGEST));
                            assert!(resp.bytes().await.unwrap().is_empty());
                        }
                    })
                    .unwrap();
                }

                #[test]
                fn async_request_and_response_signing_honors_forward_timeout() {
                    let req_attempts = Arc::new(AtomicUsize::new(0));
                    let server_attempts = Arc::clone(&req_attempts);
                    let server = H1Server::spawn(move |req: Request<hyper::body::Incoming>| {
                        let server_attempts = Arc::clone(&server_attempts);
                        async move {
                            if req.uri().path() == "/slow-req-sign" {
                                server_attempts.fetch_add(1, Ordering::SeqCst);
                            }
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
                        }
                    });
                    let upstream: Uri = format!("http://{}", server.addr).parse().unwrap();

                    $runtime::block_on(async {
                        // 1. Pending async request signer is bounded by forward timeout before dialing.
                        let req_config = MessageSignatureConfig::new("sig1")
                            .unwrap()
                            .component(MessageSignatureComponent::method())
                            .component(MessageSignatureComponent::request_target());
                        let req_client = Client::builder()
                            .message_signature_async(req_config, |_base: MessageSignatureBase| async move {
                                std::future::pending::<Result<Vec<u8>, aioduct::AioductError>>()
                                    .await
                            })
                            .build()
                            .unwrap();
                        let req = Request::builder()
                            .method(Method::GET)
                            .uri("/slow-req-sign")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let result = await_with_timeout::<$runtime, _>(
                            req_client
                                .forward(valid_forward_request(req))
                                .upstream(upstream.clone())
                                .timeout(Duration::from_millis(30))
                                .send(),
                            "async request signing timeout",
                        )
                        .await;
                        assert!(result.unwrap_err().is_timeout());
                        assert_eq!(req_attempts.load(Ordering::SeqCst), 0);

                        // 2. Pending async response signer is bounded by forward timeout.
                        let resp_calls = Arc::new(AtomicUsize::new(0));
                        let signer_calls = Arc::clone(&resp_calls);
                        let resp_config = MessageSignatureConfig::new("sig1")
                            .unwrap()
                            .component(MessageSignatureComponent::status());
                        let req = Request::builder()
                            .method(Method::GET)
                            .uri("/slow-resp-sign")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let result = await_with_timeout::<$runtime, _>(
                            Client::new()
                                .forward(valid_forward_request(req))
                                .upstream(upstream)
                                .response_message_signature_async(
                                    resp_config,
                                    move |_base: MessageSignatureBase| {
                                        let calls = Arc::clone(&signer_calls);
                                        async move {
                                            calls.fetch_add(1, Ordering::SeqCst);
                                            std::future::pending::<
                                                Result<Vec<u8>, aioduct::AioductError>,
                                            >()
                                            .await
                                        }
                                    },
                                )
                                .timeout(Duration::from_millis(100))
                                .send(),
                            "async response signing timeout",
                        )
                        .await;
                        assert!(
                            matches!(result, Err(aioduct::AioductError::Timeout)),
                            "{result:?}"
                        );
                        assert_eq!(
                            resp_calls.load(Ordering::SeqCst),
                            1,
                            "timeout preceded response signing"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn observer_tracks_replaced_response_and_read_timeout_failure() {
                    let server = H1Server::spawn(|req: Request<hyper::body::Incoming>| async move {
                        let body = if req.uri().path() == "/replacement" {
                            "replacement-body"
                        } else {
                            "original-body"
                        };
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
                    });
                    let addr = server.addr;
                    let partial_peer = StalledPeer::spawn(Some(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello",
                    ));

                    $runtime::block_on(async {
                        // 1. Replacing forwarded response with another observed response completes both observers.
                        let replacement_events = Arc::new(Mutex::new(Vec::new()));
                        let forward_events = Arc::new(Mutex::new(Vec::new()));
                        let replacement_client = Client::builder()
                            .observer(ForwardObserverRecorder {
                                events: Arc::clone(&replacement_events),
                            })
                            .build()
                            .unwrap();
                        let forward_client = Client::builder()
                            .observer(ForwardObserverRecorder {
                                events: Arc::clone(&forward_events),
                            })
                            .build()
                            .unwrap();

                        let replacement = replacement_client
                            .get(&format!("http://{addr}/replacement"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        let incoming = Request::builder()
                            .uri("/forwarded")
                            .header(HOST, "example.com")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let response = forward_client
                            .forward(incoming)
                            .upstream(format!("http://{addr}").parse::<Uri>().unwrap())
                            .on_response(move |resp| *resp = replacement)
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.text().await.unwrap(), "replacement-body");
                        assert_eq!(
                            *replacement_events.lock().unwrap(),
                            vec!["headers", "body-ended", "ended"]
                        );
                        assert_eq!(
                            *forward_events.lock().unwrap(),
                            vec!["headers", "body-ended", "ended"]
                        );

                        // 2. Stalled forward body read_timeout reports body + request ReadTimeout failure.
                        let timeout_events = Arc::new(Mutex::new(Vec::new()));
                        let timeout_client = Client::builder()
                            .observer(ForwardObserverRecorder {
                                events: Arc::clone(&timeout_events),
                            })
                            .build()
                            .unwrap();
                        let incoming = Request::builder()
                            .uri("/stalled")
                            .header(HOST, "example.com")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let response = timeout_client
                            .forward(incoming)
                            .upstream(partial_peer.upstream_uri())
                            .read_timeout(Duration::from_millis(40))
                            .send()
                            .await
                            .unwrap();
                        let error = await_with_timeout::<$runtime, _>(
                            response.bytes(),
                            "forward read_timeout failure",
                        )
                        .await
                        .unwrap_err();
                        assert!(
                            matches!(error, aioduct::AioductError::ReadTimeout),
                            "expected ReadTimeout, got {error:?}"
                        );
                        assert_eq!(
                            *timeout_events.lock().unwrap(),
                            vec!["headers", "body-failed-read-timeout", "failed-read-timeout"]
                        );
                    })
                    .unwrap();
                }
            }

            $(
                #[cfg(all(feature = "http3", feature = "rustls"))]
                mod $capability {
                    use aioduct::runtime::$runtime;
                    use aioduct::tls::RustlsConnector;
                    use aioduct::{$client as Client, RuntimeCompletion};
                    use aioduct_test_server::h3::h3_server;
                    use aioduct_test_server::tls::make_client_config;

                    use super::super::super::{
                        Bytes, Duration, Full, LoopbackThread, Request, StatusCode,
                        valid_forward_request,
                    };

                    #[test]
                    fn adaptive_h2c_preserves_automatic_http3_on_https_forwards() {
                        let (_server, (addr, cert, peer)) = LoopbackThread::spawn(h3_server());
                        $runtime::block_on(async {
                            let client = Client::builder()
                                .tls(RustlsConnector::new(make_client_config(&cert)))
                                .http3(true)
                                .unwrap()
                                .resolve("localhost", addr)
                                .timeout(Duration::from_secs(5))
                                .build()
                                .unwrap();
                            let upstream = format!("https://localhost:{}", addr.port());
                            let built = client
                                .get("http://downstream.test/path")
                                .unwrap()
                                .adaptive_h2c(true)
                                .build()
                                .unwrap()
                                .map(|_| Full::new(Bytes::new()));
                            let incoming = Request::new(Full::new(Bytes::new()));
                            for forward in [
                                client.forward(valid_forward_request(built)),
                                client.forward(valid_forward_request(incoming)).adaptive_h2c(),
                            ] {
                                let response = forward.upstream(&upstream).send().await.unwrap();
                                assert_eq!(response.status(), StatusCode::OK);
                            }
                        })
                        .unwrap();
                        assert_eq!(peer.requests(), 2);
                    }
                }
            )?
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    forwarding_contract!(
        tokio,
        TokioRuntime,
        TokioClient,
        tokio_rt,
        ConnectorSend,
        SendMode,
        http3
    );

    #[cfg(feature = "smol")]
    forwarding_contract!(
        smol,
        SmolRuntime,
        SmolClient,
        smol_rt,
        ConnectorSend,
        SendMode,
        http3
    );

    #[cfg(feature = "compio")]
    forwarding_contract!(
        compio,
        CompioRuntime,
        CompioClient,
        compio_rt,
        ConnectorLocal,
        LocalMode
    );
}
