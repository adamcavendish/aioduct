use std::collections::VecDeque;
use std::marker::PhantomData;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use aioduct::__fuzz::forward::is_forward_awaiting_handoff;
use aioduct::client::HttpEngineBuilder;
use aioduct::message_signatures::MessageSignatureBase;
use aioduct::mode::{LocalMode, SendMode};
use aioduct::observer::NoopObserver;
use aioduct::runtime::RuntimeCompletion;
use bytes::Bytes;
use http::header::{CONNECTION, HOST, HeaderName, HeaderValue, TE, UPGRADE};
use http::{Method, Request, Uri};
use http_body::Body;

use crate::runtime_mock::*;

// ── Tracks 2 & 3: forward/driver.rs end-to-end (SendMode & LocalMode) ───────

/// Mock upstream response profile for end-to-end `ForwardBuilder::send()` fuzzing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FuzzDriverResponseKind {
    /// `200 OK` with `Content-Length` body.
    OkFixed,
    /// `200 OK` with chunked transfer encoding and trailing headers.
    OkChunkedTrailers,
    /// `204 No Content`.
    NoContent,
    /// `304 Not Modified`.
    NotModified,
    /// `200 OK` for `HEAD` (no body).
    HeadOk,
    /// `101 Switching Protocols` upgrade handoff.
    SwitchingProtocols,
    /// `200 Connection Established` for `CONNECT`.
    ConnectOk,
    /// Malformed HTTP/1.1 bytes.
    MalformedWire,
    /// Never responds after headers (triggers timeout / first_byte_timeout).
    StalledHeaders,
    /// Sends headers then stalls mid-body (triggers read_timeout).
    StalledBody,
    /// Immediate EOF before sending headers.
    ImmediateEof,
    /// Connector returns `ConnectionRefused`.
    ConnectRefused,
    /// Stream read returns `ConnectionReset`.
    ReadReset,
}

/// Structured scenario for end-to-end `forward/driver.rs` fuzzing.
#[derive(Clone, Debug)]
pub struct FuzzDriverScenario {
    pub method: Method,
    pub path_and_query: String,
    pub response_kind: FuzzDriverResponseKind,
    pub response_body: Bytes,
    pub request_body: Bytes,
    pub oneshot_request_body: bool,
    pub chunk_limit: usize,
    pub strip_prefix: Option<String>,
    pub preserve_host: bool,
    pub disable_observation: bool,
    pub without_message_signature: bool,
    pub client_message_signature: bool,
    pub response_content_digest: Option<usize>,
    pub response_sig_sync: bool,
    pub response_sig_async: bool,
    pub on_request_hook: u8,
    pub on_response_hook: u8,
    pub timeout_ms: Option<u64>,
    pub connect_timeout_ms: Option<u64>,
    pub first_byte_timeout_ms: Option<u64>,
    pub write_timeout_ms: Option<u64>,
    pub read_timeout_ms: Option<u64>,
    pub is_upgrade: bool,
}

fn build_stub_plan(kind: FuzzDriverResponseKind, body: &Bytes) -> ForwardStubPlan {
    match kind {
        FuzzDriverResponseKind::ConnectRefused => ForwardStubPlan {
            steps: VecDeque::new(),
            connect_fail: true,
        },
        FuzzDriverResponseKind::ImmediateEof => ForwardStubPlan {
            steps: VecDeque::from([StubStep::WaitHeaders]),
            connect_fail: false,
        },
        FuzzDriverResponseKind::ReadReset => ForwardStubPlan {
            steps: VecDeque::from([StubStep::WaitHeaders, StubStep::Error]),
            connect_fail: false,
        },
        FuzzDriverResponseKind::StalledHeaders => ForwardStubPlan {
            steps: VecDeque::from([StubStep::WaitHeaders, StubStep::Pending]),
            connect_fail: false,
        },
        FuzzDriverResponseKind::StalledBody => {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len().max(10)
            );
            ForwardStubPlan {
                steps: VecDeque::from([
                    StubStep::WaitHeaders,
                    StubStep::Bytes(Bytes::from(head)),
                    StubStep::Pending,
                ]),
                connect_fail: false,
            }
        }
        FuzzDriverResponseKind::MalformedWire => ForwardStubPlan {
            steps: VecDeque::from([
                StubStep::WaitHeaders,
                StubStep::Bytes(Bytes::from_static(b"NOT-HTTP/9.9 GARBAGE\r\n\r\n")),
            ]),
            connect_fail: false,
        },
        FuzzDriverResponseKind::NoContent => ForwardStubPlan {
            steps: VecDeque::from([
                StubStep::WaitHeaders,
                StubStep::Bytes(Bytes::from_static(
                    b"HTTP/1.1 204 No Content\r\nX-Upstream: yes\r\nConnection: close\r\n\r\n",
                )),
            ]),
            connect_fail: false,
        },
        FuzzDriverResponseKind::NotModified => ForwardStubPlan {
            steps: VecDeque::from([
                StubStep::WaitHeaders,
                StubStep::Bytes(Bytes::from_static(
                    b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",
                )),
            ]),
            connect_fail: false,
        },
        FuzzDriverResponseKind::HeadOk => ForwardStubPlan {
            steps: VecDeque::from([
                StubStep::WaitHeaders,
                StubStep::Bytes(Bytes::from_static(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\nConnection: close\r\n\r\n",
                )),
            ]),
            connect_fail: false,
        },
        FuzzDriverResponseKind::SwitchingProtocols => ForwardStubPlan {
            steps: VecDeque::from([
                StubStep::WaitHeaders,
                StubStep::Bytes(Bytes::from_static(
                    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                )),
                StubStep::Pending,
            ]),
            connect_fail: false,
        },
        FuzzDriverResponseKind::ConnectOk => ForwardStubPlan {
            steps: VecDeque::from([
                StubStep::WaitHeaders,
                StubStep::Bytes(Bytes::from_static(
                    b"HTTP/1.1 200 Connection Established\r\n\r\n",
                )),
                StubStep::Pending,
            ]),
            connect_fail: false,
        },
        FuzzDriverResponseKind::OkChunkedTrailers => {
            let mut raw = Vec::new();
            raw.extend_from_slice(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: x-checksum\r\nConnection: close\r\n\r\n",
            );
            if !body.is_empty() {
                raw.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
                raw.extend_from_slice(body);
                raw.extend_from_slice(b"\r\n");
            }
            raw.extend_from_slice(b"0\r\nx-checksum: abc\r\nconnection: evil\r\n\r\n");
            ForwardStubPlan {
                steps: VecDeque::from([StubStep::WaitHeaders, StubStep::Bytes(Bytes::from(raw))]),
                connect_fail: false,
            }
        }
        FuzzDriverResponseKind::OkFixed => {
            let mut raw = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Upstream: ok\r\nConnection: keep-alive, x-hop\r\nX-Hop: drop\r\n\r\n",
                body.len()
            )
            .into_bytes();
            raw.extend_from_slice(body);
            ForwardStubPlan {
                steps: VecDeque::from([StubStep::WaitHeaders, StubStep::Bytes(Bytes::from(raw))]),
                connect_fail: false,
            }
        }
    }
}

fn build_driver_request<B>(scenario: &FuzzDriverScenario, body: B) -> Option<Request<B>> {
    let uri = if scenario.method == Method::CONNECT {
        "target.example:443".to_owned()
    } else if scenario.path_and_query.starts_with('/') {
        scenario.path_and_query.clone()
    } else {
        format!("/{}", scenario.path_and_query)
    };
    let mut b = Request::builder()
        .method(scenario.method.clone())
        .uri(uri)
        .header(HOST, "downstream.test")
        .header(HeaderName::from_static("x-keep"), "yes")
        .header(HeaderName::from_static("x-drop"), "no");
    if scenario.is_upgrade {
        b = b.header(CONNECTION, "Upgrade").header(UPGRADE, "websocket");
    } else {
        b = b.header(TE, "trailers");
    }
    b.body(body).ok()
}

fn check_observer_invariants(
    observer: &ForwardFuzzObserver,
    disable_observation: bool,
    was_ok_handoff: bool,
) {
    let Ok(state) = observer.0.lock() else {
        return;
    };
    if disable_observation {
        assert_eq!(state.begins, 0, "disabled observation must not begin");
        assert!(
            state.finishes.is_empty(),
            "disabled observation must not finish"
        );
        return;
    }
    assert!(
        state.begins <= 1,
        "forward request must begin observation at most once, got {}",
        state.begins
    );
    assert!(
        state.finishes.len() <= 1,
        "forward request must deliver at most one finish event, got {:?}",
        state.finishes
    );
    if was_ok_handoff && let Some(&kind) = state.finishes.first() {
        assert_eq!(
            kind,
            RequestFinishReasonKind::HandedOff,
            "completed 101/CONNECT-200 upgrade handoff must finish with HandedOff, got {kind:?}"
        );
    }
}

/// Exercise `forward/driver.rs` end-to-end on `SendMode` with a deterministic
/// single-threaded `RuntimePoll` and in-memory HTTP/1.1 `ConnectorSend`.
pub fn check_forward_driver_send(scenario: FuzzDriverScenario) {
    let clock = ClockGuard::enter();
    let plan = build_stub_plan(scenario.response_kind, &scenario.response_body);
    let connector = ForwardStubConnector {
        plan,
        chunk_limit: scenario.chunk_limit,
    };
    let observer = ForwardFuzzObserver::default();
    let mut engine_builder =
        HttpEngineBuilder::<FuzzPollRuntime, ForwardStubConnector, NoopObserver, SendMode>::new(
            connector,
        )
        .observer(observer.clone());
    if scenario.client_message_signature
        && let Some(cfg) = deterministic_sig_config("cli-req", 0)
    {
        engine_builder = engine_builder.message_signature(cfg, DeterministicHmacSigner);
    }
    let Ok(engine) = engine_builder.build() else {
        return;
    };

    let req_body = OneShotSendBody {
        chunks: if scenario.request_body.is_empty() {
            VecDeque::new()
        } else {
            VecDeque::from([scenario.request_body.clone()])
        },
        stalled: scenario.oneshot_request_body,
        woken: false,
    };
    let Some(req) = build_driver_request(&scenario, req_body) else {
        return;
    };

    let mut fb = engine.forward(req).upstream("http://127.0.0.1:8080");
    if let Some(prefix) = &scenario.strip_prefix {
        fb = fb.strip_prefix(prefix.clone());
    }
    if scenario.preserve_host {
        fb = fb.preserve_host();
    }
    if scenario.disable_observation {
        fb = fb.disable_observation();
    } else {
        fb = fb.observation_context(42);
    }
    if scenario.without_message_signature {
        fb = fb.without_message_signature();
    }
    if scenario.is_upgrade {
        fb = fb.upgrade();
    }
    if let Some(ms) = scenario.timeout_ms {
        fb = fb.timeout(Duration::from_millis(ms.max(1)));
    }
    if let Some(ms) = scenario.connect_timeout_ms {
        fb = fb.connect_timeout(Duration::from_millis(ms.max(1)));
    }
    if let Some(ms) = scenario.first_byte_timeout_ms {
        fb = fb.first_byte_timeout(Duration::from_millis(ms.max(1)));
    }
    if let Some(ms) = scenario.write_timeout_ms {
        fb = fb.write_timeout(Duration::from_millis(ms.max(1)));
    }
    if let Some(ms) = scenario.read_timeout_ms {
        fb = fb.read_timeout(Duration::from_millis(ms.max(1)));
    }
    fb = fb
        .header(
            HeaderName::from_static("x-extra"),
            HeaderValue::from_static("v"),
        )
        .forward_header(HeaderName::from_static("x-keep"))
        .remove_header(HeaderName::from_static("x-drop"));
    if let Some(max_bytes) = scenario.response_content_digest {
        fb = fb.response_content_digest(max_bytes);
    }
    if scenario.response_sig_sync
        && let Some(cfg) = deterministic_sig_config("r-sync", 1)
    {
        fb = fb.response_message_signature(cfg, DeterministicHmacSigner);
    } else if scenario.response_sig_async
        && let Some(cfg) = deterministic_sig_config("r-async", 1)
    {
        fb = fb.response_message_signature_async(
            cfg,
            move |base: MessageSignatureBase| async move {
                FuzzPollRuntime::sleep(Duration::from_millis(1)).await;
                Ok(hmac_sha256(FUZZ_HMAC_KEY, base.as_bytes()).to_vec())
            },
        );
    }
    match scenario.on_request_hook % 3 {
        1 => {
            fb = fb.on_request(|parts| {
                parts.headers.insert(
                    HeaderName::from_static("x-req-hook"),
                    HeaderValue::from_static("applied"),
                );
            });
        }
        2 => {
            fb = fb.on_request(|parts| {
                parts.uri = Uri::from_static("/hooked");
            });
        }
        _ => {}
    }
    if scenario.on_response_hook % 2 == 1 {
        fb = fb.on_response(|resp| {
            resp.headers_mut().insert(
                HeaderName::from_static("x-resp-hook"),
                HeaderValue::from_static("applied"),
            );
        });
    }

    let mut handed_off = false;
    if let Some(Ok(resp)) = clock.drive(fb.send()) {
        let awaiting_handoff = is_forward_awaiting_handoff(&scenario.method, resp.status());
        assert!(
            !resp.headers().contains_key("x-hop"),
            "Connection-nominated x-hop leaked through SendMode forward"
        );
        if awaiting_handoff {
            if let Some(Ok(upgraded)) = clock.drive(resp.upgrade()) {
                handed_off = true;
                drop(upgraded);
            }
        } else {
            let mut body = resp.into_http_response().into_body();
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..MAX_DRAIN_FRAMES {
                match Pin::new(&mut body).poll_frame(&mut cx) {
                    Poll::Ready(Some(Ok(_))) => {}
                    Poll::Ready(Some(Err(_)) | None) => break,
                    Poll::Pending => {
                        clock.poll_tasks_once();
                        if let Some(d) = clock.next_deadline_ns() {
                            clock.advance_to(d);
                        } else {
                            break;
                        }
                    }
                }
            }
            drop(body);
        }
    }
    drop(engine);
    clock.drain_tasks();
    check_observer_invariants(&observer, scenario.disable_observation, handed_off);
}

/// Exercise `forward/driver.rs` end-to-end on `LocalMode` with a deterministic
/// single-threaded `RuntimeLocal` and `!Send` in-memory HTTP/1.1 `ConnectorLocal`.
pub fn check_forward_driver_local(scenario: FuzzDriverScenario) {
    let clock = ClockGuard::enter();
    let plan = build_stub_plan(scenario.response_kind, &scenario.response_body);
    let connector = LocalForwardStubConnector {
        plan,
        chunk_limit: scenario.chunk_limit,
        _local: Rc::new(()),
    };
    let observer = ForwardFuzzObserver::default();
    let mut engine_builder = HttpEngineBuilder::<
        FuzzLocalRuntime,
        LocalForwardStubConnector,
        NoopObserver,
        LocalMode,
    >::new(connector)
    .observer(observer.clone());
    if scenario.client_message_signature
        && let Some(cfg) = deterministic_sig_config("cli-local-req", 0)
    {
        engine_builder = engine_builder.message_signature(cfg, DeterministicHmacSigner);
    }
    let Ok(engine) = engine_builder.build() else {
        return;
    };

    let req_body = LocalBody {
        inner: FullBody::new(scenario.request_body.clone()),
        _local: PhantomData,
    };
    let Some(req) = build_driver_request(&scenario, req_body) else {
        return;
    };

    let mut fb = engine.forward(req).upstream("http://127.0.0.1:8080");
    if let Some(prefix) = &scenario.strip_prefix {
        fb = fb.strip_prefix(prefix.clone());
    }
    if scenario.preserve_host {
        fb = fb.preserve_host();
    }
    if scenario.disable_observation {
        fb = fb.disable_observation();
    } else {
        fb = fb.observation_context(99);
    }
    if scenario.without_message_signature {
        fb = fb.without_message_signature();
    }
    if scenario.is_upgrade {
        fb = fb.upgrade();
    }
    if let Some(ms) = scenario.timeout_ms {
        fb = fb.timeout(Duration::from_millis(ms.max(1)));
    }
    if let Some(ms) = scenario.connect_timeout_ms {
        fb = fb.connect_timeout(Duration::from_millis(ms.max(1)));
    }
    if let Some(ms) = scenario.first_byte_timeout_ms {
        fb = fb.first_byte_timeout(Duration::from_millis(ms.max(1)));
    }
    if let Some(ms) = scenario.write_timeout_ms {
        fb = fb.write_timeout(Duration::from_millis(ms.max(1)));
    }
    if let Some(ms) = scenario.read_timeout_ms {
        fb = fb.read_timeout(Duration::from_millis(ms.max(1)));
    }
    fb = fb
        .header(
            HeaderName::from_static("x-extra"),
            HeaderValue::from_static("v"),
        )
        .forward_header(HeaderName::from_static("x-keep"))
        .remove_header(HeaderName::from_static("x-drop"));
    if let Some(max_bytes) = scenario.response_content_digest {
        fb = fb.response_content_digest(max_bytes);
    }
    if scenario.response_sig_sync
        && let Some(cfg) = deterministic_sig_config("r-local-sync", 1)
    {
        fb = fb.response_message_signature(cfg, DeterministicHmacSigner);
    } else if scenario.response_sig_async
        && let Some(cfg) = deterministic_sig_config("r-local-async", 1)
    {
        fb = fb.response_message_signature_async(cfg, move |base: MessageSignatureBase| {
            let local_token = Rc::new(());
            async move {
                let _keep = local_token;
                FuzzLocalRuntime::sleep(Duration::from_millis(1)).await;
                Ok(hmac_sha256(FUZZ_HMAC_KEY, base.as_bytes()).to_vec())
            }
        });
    }
    match scenario.on_request_hook % 3 {
        1 => {
            fb = fb.on_request(|parts| {
                parts.headers.insert(
                    HeaderName::from_static("x-req-hook"),
                    HeaderValue::from_static("applied"),
                );
            });
        }
        2 => {
            fb = fb.on_request(|parts| {
                parts.uri = Uri::from_static("/hooked-local");
            });
        }
        _ => {}
    }
    if scenario.on_response_hook % 2 == 1 {
        fb = fb.on_response(|resp| {
            resp.headers_mut().insert(
                HeaderName::from_static("x-resp-hook"),
                HeaderValue::from_static("applied"),
            );
        });
    }

    let mut handed_off = false;
    if let Some(Ok(resp)) = clock.drive(fb.send()) {
        let awaiting_handoff = is_forward_awaiting_handoff(&scenario.method, resp.status());
        assert!(
            !resp.headers().contains_key("x-hop"),
            "Connection-nominated x-hop leaked through LocalMode forward"
        );
        if awaiting_handoff {
            if let Some(Ok(upgraded)) = clock.drive(resp.upgrade()) {
                handed_off = true;
                drop(upgraded);
            }
        } else {
            let mut body = resp.into_http_response().into_body();
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..MAX_DRAIN_FRAMES {
                match Pin::new(&mut body).poll_frame(&mut cx) {
                    Poll::Ready(Some(Ok(_))) => {}
                    Poll::Ready(Some(Err(_)) | None) => break,
                    Poll::Pending => {
                        clock.poll_tasks_once();
                        if let Some(d) = clock.next_deadline_ns() {
                            clock.advance_to(d);
                        } else {
                            break;
                        }
                    }
                }
            }
            drop(body);
        }
    }
    drop(engine);
    clock.drain_tasks();
    check_observer_invariants(&observer, scenario.disable_observation, handed_off);
}
