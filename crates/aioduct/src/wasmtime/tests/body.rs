use super::*;

#[tokio::test]
async fn response_body_limit_notifies_rejection() {
    let reasons = Arc::new(Mutex::new(Vec::new()));
    let observed = reasons.clone();
    let observer: RejectionObserver = Arc::new(move |reason| {
        observed.lock().expect("observer lock").push(reason);
    });
    let body: HyperIncomingBody = Full::new(Bytes::from_static(b"abcd"))
        .map_err(|never| match never {})
        .boxed_unsync();
    let err = ResponseLimitBody::new_policy(body, Some(2), None, Some(observer))
        .collect()
        .await
        .expect_err("response body should exceed limit");
    assert!(matches!(err, ErrorCode::HttpResponseBodySize(Some(2))));
    let captured = reasons.lock().expect("observer lock");
    assert_eq!(captured.as_slice(), &[RejectionReason::BodyLimit]);
}

#[tokio::test]
async fn deadline_body_notifies_rejection() {
    let reasons = Arc::new(Mutex::new(Vec::new()));
    let observed = reasons.clone();
    let observer: RejectionObserver = Arc::new(move |reason| {
        observed.lock().expect("observer lock").push(reason);
    });
    let body: HyperIncomingBody = Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed_unsync();
    let clock = test_transport_clock();
    let err = DeadlineBody::<_, crate::runtime::resolve_plan::TestRuntime>::new(
        body,
        clock,
        clock.now().minus(Duration::from_millis(1)),
        Some(observer),
    )
    .collect()
    .await
    .expect_err("deadline should expire");
    assert!(matches!(err, ErrorCode::HttpResponseTimeout));
    let captured = reasons.lock().expect("observer lock");
    assert_eq!(captured.as_slice(), &[RejectionReason::Deadline]);
}

#[tokio::test]
async fn deadline_body_wakes_pending_body() {
    let reasons = Arc::new(Mutex::new(Vec::new()));
    let observed = reasons.clone();
    let observer: RejectionObserver = Arc::new(move |reason| {
        observed.lock().expect("observer lock").push(reason);
    });
    let clock = test_transport_clock();
    let err = DeadlineBody::<_, crate::runtime::resolve_plan::TestRuntime>::new(
        pending_incoming_body(),
        clock,
        clock.now().plus(Duration::from_millis(10)),
        Some(observer),
    )
    .collect()
    .await
    .expect_err("deadline should wake stalled response body");
    assert!(matches!(err, ErrorCode::HttpResponseTimeout));
    let captured = reasons.lock().expect("observer lock");
    assert_eq!(captured.as_slice(), &[RejectionReason::Deadline]);
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn paused_tokio_deadline_body_tracks_virtual_time() {
    use crate::runtime::TokioRuntime;

    let reasons = Arc::new(Mutex::new(Vec::new()));
    let observed = reasons.clone();
    let observer: RejectionObserver = Arc::new(move |reason| {
        observed.lock().expect("observer lock").push(reason);
    });

    // Advance virtual time ahead of wall clock so any wall-clock read would diverge.
    tokio::time::advance(Duration::from_secs(30)).await;
    let clock = MonoClock::for_runtime::<TokioRuntime>();
    let deadline = clock.now().plus(Duration::from_millis(20));
    let mut body = std::pin::pin!(DeadlineBody::<_, TokioRuntime>::new(
        pending_incoming_body(),
        clock,
        deadline,
        Some(observer),
    ));

    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(body.as_mut().poll_frame(&mut cx).is_pending());

    // Even if real wall time elapses past 20ms, paused virtual time has not
    // reached the deadline so the body must remain pending without rejecting.
    std::thread::sleep(Duration::from_millis(30));
    assert!(body.as_mut().poll_frame(&mut cx).is_pending());
    assert!(reasons.lock().expect("observer lock").is_empty());

    tokio::time::advance(Duration::from_millis(19)).await;
    assert!(body.as_mut().poll_frame(&mut cx).is_pending());
    assert!(reasons.lock().expect("observer lock").is_empty());

    tokio::time::advance(Duration::from_millis(1)).await;
    let poll = body.as_mut().poll_frame(&mut cx);
    assert!(matches!(
        poll,
        Poll::Ready(Some(Err(ErrorCode::HttpResponseTimeout)))
    ));
    let captured = reasons.lock().expect("observer lock");
    assert_eq!(captured.as_slice(), &[RejectionReason::Deadline]);
}

#[test]
fn deadline_body_clears_timer_on_eof_and_inner_error_before_deadline() {
    use std::collections::VecDeque;

    use crate::runtime::fake::FakeRuntime;

    type ScriptedPoll = Poll<Option<Result<Frame<Bytes>, ErrorCode>>>;

    struct ScriptedBody(VecDeque<ScriptedPoll>);

    impl Body for ScriptedBody {
        type Data = Bytes;
        type Error = ErrorCode;

        fn poll_frame(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> ScriptedPoll {
            self.0.pop_front().unwrap_or(Poll::Ready(None))
        }
    }

    FakeRuntime::enter(|rt| {
        rt.advance(Duration::from_secs(60));
        let clock = MonoClock::for_runtime::<FakeRuntime>();
        let deadline = clock.now().plus(Duration::from_secs(10));
        let reasons = Arc::new(Mutex::new(Vec::new()));
        let observed = reasons.clone();
        let observer: RejectionObserver = Arc::new(move |reason| {
            observed.lock().expect("observer lock").push(reason);
        });
        let mut cx = Context::from_waker(std::task::Waker::noop());

        // Pending -> data frame -> clean EOF before deadline disarms the timer.
        let inner = ScriptedBody(VecDeque::from([
            Poll::Pending,
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"chunk"))))),
            Poll::Ready(None),
        ]));
        let mut body = std::pin::pin!(DeadlineBody::<_, FakeRuntime>::new(
            inner,
            clock,
            deadline,
            Some(observer.clone()),
        ));
        assert!(!body.as_ref().is_end_stream());
        assert_eq!(body.as_ref().size_hint().lower(), 0);
        assert!(body.as_mut().poll_frame(&mut cx).is_pending());
        assert_eq!(rt.pending_timers(), 1);

        match body.as_mut().poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(frame))) => {
                assert_eq!(frame.into_data().ok(), Some(Bytes::from_static(b"chunk")));
            }
            other => panic!("expected data frame before deadline, got {other:?}"),
        }
        assert_eq!(rt.pending_timers(), 1);

        assert!(matches!(
            body.as_mut().poll_frame(&mut cx),
            Poll::Ready(None)
        ));
        assert_eq!(rt.pending_timers(), 0);
        assert!(reasons.lock().expect("observer lock").is_empty());

        // Pending -> inner error before deadline propagates the error and disarms the timer.
        let failing = ScriptedBody(VecDeque::from([
            Poll::Pending,
            Poll::Ready(Some(Err(ErrorCode::ConnectionReadTimeout))),
        ]));
        let mut failing_body = std::pin::pin!(DeadlineBody::<_, FakeRuntime>::new(
            failing,
            clock,
            deadline,
            Some(observer),
        ));
        assert!(failing_body.as_mut().poll_frame(&mut cx).is_pending());
        assert_eq!(rt.pending_timers(), 1);

        assert!(matches!(
            failing_body.as_mut().poll_frame(&mut cx),
            Poll::Ready(Some(Err(ErrorCode::ConnectionReadTimeout)))
        ));
        assert_eq!(rt.pending_timers(), 0);
        assert!(reasons.lock().expect("observer lock").is_empty());
    });
}

#[test]
fn deadline_body_terminal_latch_and_early_timer_disarm() {
    use std::collections::VecDeque;

    use crate::runtime::fake::FakeRuntime;

    type ScriptedPoll = Poll<Option<Result<Frame<Bytes>, ErrorCode>>>;

    struct ScriptedEndStreamBody(VecDeque<ScriptedPoll>);

    impl Body for ScriptedEndStreamBody {
        type Data = Bytes;
        type Error = ErrorCode;

        fn poll_frame(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> ScriptedPoll {
            self.0.pop_front().unwrap_or(Poll::Ready(None))
        }

        fn is_end_stream(&self) -> bool {
            self.0.is_empty()
        }
    }

    FakeRuntime::enter(|rt| {
        let clock = MonoClock::for_runtime::<FakeRuntime>();
        let mut cx = Context::from_waker(std::task::Waker::noop());

        // 1. Re-poll after clean EOF past deadline stays None with zero rejections.
        let eof_reasons = Arc::new(Mutex::new(Vec::new()));
        let observed = eof_reasons.clone();
        let eof_observer: RejectionObserver = Arc::new(move |reason| {
            observed.lock().expect("observer lock").push(reason);
        });
        let mut eof_body = std::pin::pin!(DeadlineBody::<_, FakeRuntime>::new(
            ScriptedEndStreamBody(VecDeque::from([Poll::Ready(None)])),
            clock,
            clock.now().plus(Duration::from_secs(5)),
            Some(eof_observer),
        ));
        assert!(matches!(
            eof_body.as_mut().poll_frame(&mut cx),
            Poll::Ready(None)
        ));
        assert!(eof_body.as_ref().is_end_stream());
        rt.advance(Duration::from_secs(10));
        assert!(matches!(
            eof_body.as_mut().poll_frame(&mut cx),
            Poll::Ready(None)
        ));
        assert!(eof_reasons.lock().expect("observer lock").is_empty());

        // 2. Re-poll after non-deadline error past deadline stays None with zero rejections.
        let err_reasons = Arc::new(Mutex::new(Vec::new()));
        let observed = err_reasons.clone();
        let err_observer: RejectionObserver = Arc::new(move |reason| {
            observed.lock().expect("observer lock").push(reason);
        });
        let mut err_body = std::pin::pin!(DeadlineBody::<_, FakeRuntime>::new(
            ScriptedEndStreamBody(VecDeque::from([Poll::Ready(Some(Err(
                ErrorCode::HttpProtocolError
            )))])),
            clock,
            clock.now().plus(Duration::from_secs(5)),
            Some(err_observer),
        ));
        assert!(matches!(
            err_body.as_mut().poll_frame(&mut cx),
            Poll::Ready(Some(Err(ErrorCode::HttpProtocolError)))
        ));
        assert!(err_body.as_ref().is_end_stream());
        rt.advance(Duration::from_secs(10));
        assert!(matches!(
            err_body.as_mut().poll_frame(&mut cx),
            Poll::Ready(None)
        ));
        assert!(err_reasons.lock().expect("observer lock").is_empty());

        // 3. Pending -> deadline timer expiry sets is_end_stream() == true,
        //    emits RejectionReason::Deadline once, and re-poll returns None.
        let timeout_reasons = Arc::new(Mutex::new(Vec::new()));
        let observed = timeout_reasons.clone();
        let timeout_observer: RejectionObserver = Arc::new(move |reason| {
            observed.lock().expect("observer lock").push(reason);
        });
        let mut stalled_body = std::pin::pin!(DeadlineBody::<_, FakeRuntime>::new(
            ScriptedEndStreamBody(VecDeque::from([Poll::Pending, Poll::Pending])),
            clock,
            clock.now().plus(Duration::from_secs(5)),
            Some(timeout_observer),
        ));
        assert!(stalled_body.as_mut().poll_frame(&mut cx).is_pending());
        assert_eq!(rt.pending_timers(), 1);
        rt.advance(Duration::from_secs(5));
        assert!(matches!(
            stalled_body.as_mut().poll_frame(&mut cx),
            Poll::Ready(Some(Err(ErrorCode::HttpResponseTimeout)))
        ));
        assert_eq!(rt.pending_timers(), 0);
        assert!(stalled_body.as_ref().is_end_stream());
        assert!(matches!(
            stalled_body.as_mut().poll_frame(&mut cx),
            Poll::Ready(None)
        ));
        assert_eq!(
            timeout_reasons.lock().expect("observer lock").as_slice(),
            &[RejectionReason::Deadline]
        );

        // 4. Final `Some(Ok(frame))` that flips `inner.is_end_stream()` to true
        //    disarms the timer immediately and prevents spurious post-deadline timeouts.
        let final_reasons = Arc::new(Mutex::new(Vec::new()));
        let observed = final_reasons.clone();
        let final_observer: RejectionObserver = Arc::new(move |reason| {
            observed.lock().expect("observer lock").push(reason);
        });
        let mut final_body = std::pin::pin!(DeadlineBody::<_, FakeRuntime>::new(
            ScriptedEndStreamBody(VecDeque::from([
                Poll::Pending,
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"last"))))),
            ])),
            clock,
            clock.now().plus(Duration::from_secs(5)),
            Some(final_observer),
        ));
        assert!(final_body.as_mut().poll_frame(&mut cx).is_pending());
        assert_eq!(rt.pending_timers(), 1);
        assert!(matches!(
            final_body.as_mut().poll_frame(&mut cx),
            Poll::Ready(Some(Ok(_)))
        ));
        assert_eq!(rt.pending_timers(), 0);
        assert!(final_body.as_ref().is_end_stream());
        rt.advance(Duration::from_secs(10));
        assert!(matches!(
            final_body.as_mut().poll_frame(&mut cx),
            Poll::Ready(None)
        ));
        assert!(final_reasons.lock().expect("observer lock").is_empty());

        // 5. Already-expired empty body reports `!is_end_stream()` until polled,
        //    then yields HttpResponseTimeout and sets `is_end_stream() == true`.
        let expired_reasons = Arc::new(Mutex::new(Vec::new()));
        let observed = expired_reasons.clone();
        let expired_observer: RejectionObserver = Arc::new(move |reason| {
            observed.lock().expect("observer lock").push(reason);
        });
        let empty_inner: HyperIncomingBody = Empty::<Bytes>::new()
            .map_err(|never| match never {})
            .boxed_unsync();
        assert!(empty_inner.is_end_stream());
        let mut expired_empty = std::pin::pin!(DeadlineBody::<_, FakeRuntime>::new(
            empty_inner,
            clock,
            clock.now(),
            Some(expired_observer),
        ));
        assert!(!expired_empty.as_ref().is_end_stream());
        assert!(matches!(
            expired_empty.as_mut().poll_frame(&mut cx),
            Poll::Ready(Some(Err(ErrorCode::HttpResponseTimeout)))
        ));
        assert!(expired_empty.as_ref().is_end_stream());
        assert!(matches!(
            expired_empty.as_mut().poll_frame(&mut cx),
            Poll::Ready(None)
        ));
        assert_eq!(
            expired_reasons.lock().expect("observer lock").as_slice(),
            &[RejectionReason::Deadline]
        );

        // 6. Pending body whose `inner.is_end_stream()` flips asynchronously past
        //    the deadline still reports `!is_end_stream()` until polled, then
        //    emits HttpResponseTimeout, disarms the timer, and latches finished.
        struct AsyncEndBody {
            ended: Arc<std::sync::atomic::AtomicBool>,
        }
        impl Body for AsyncEndBody {
            type Data = Bytes;
            type Error = ErrorCode;

            fn poll_frame(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> ScriptedPoll {
                if self.ended.load(std::sync::atomic::Ordering::Acquire) {
                    Poll::Ready(None)
                } else {
                    Poll::Pending
                }
            }

            fn is_end_stream(&self) -> bool {
                self.ended.load(std::sync::atomic::Ordering::Acquire)
            }
        }
        let async_ended = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let async_reasons = Arc::new(Mutex::new(Vec::new()));
        let observed = async_reasons.clone();
        let async_observer: RejectionObserver = Arc::new(move |reason| {
            observed.lock().expect("observer lock").push(reason);
        });
        let mut async_body = std::pin::pin!(DeadlineBody::<_, FakeRuntime>::new(
            AsyncEndBody {
                ended: Arc::clone(&async_ended),
            },
            clock,
            clock.now().plus(Duration::from_secs(5)),
            Some(async_observer),
        ));
        assert!(async_body.as_mut().poll_frame(&mut cx).is_pending());
        assert_eq!(rt.pending_timers(), 1);
        rt.advance(Duration::from_secs(5));
        async_ended.store(true, std::sync::atomic::Ordering::Release);
        assert!(!async_body.as_ref().is_end_stream());
        assert!(matches!(
            async_body.as_mut().poll_frame(&mut cx),
            Poll::Ready(Some(Err(ErrorCode::HttpResponseTimeout)))
        ));
        assert_eq!(rt.pending_timers(), 0);
        assert!(async_body.as_ref().is_end_stream());
        assert_eq!(
            async_reasons.lock().expect("observer lock").as_slice(),
            &[RejectionReason::Deadline]
        );
    });
}

#[tokio::test]
async fn wasmtime_body_wrapper_preserves_host_deadline_mapping() {
    use ::wasmtime::component::ResourceTable;
    use ::wasmtime_wasi_http::p2::bindings::http::types;
    use ::wasmtime_wasi_http::{WasiHttpCtx, WasiHttpCtxView};

    let reasons = Arc::new(Mutex::new(Vec::new()));
    let observed = reasons.clone();
    let policy = ExactOriginPolicy::new("http://example.com")
        .expect("policy should build")
        .lifetime(Duration::from_millis(150))
        .on_rejection(move |reason| {
            observed.lock().expect("observer lock").push(reason);
        });
    let mut host = WasiHttpHost::builder()
        .transport(PendingResponseTransport)
        .policy(policy)
        .build()
        .expect("host should build");
    let cfg = config();
    let incoming = host
        .clone()
        .send_inner(request("http://example.com/".to_string()), cfg)
        .await
        .expect("host should return response headers");

    let IncomingResponse { resp, worker } = incoming;
    let mut body = HostIncomingBody::new(resp.into_body());
    if let Some(worker) = worker {
        body.retain_worker(worker);
    }
    let mut stream = body.take_stream().expect("body stream should be available");
    stream.ready().await;
    let err = stream.read(1).expect_err("deadline should surface");
    let StreamError::LastOperationFailed(error) = err else {
        panic!("expected last operation failure, got {err:?}");
    };
    let mut table = ResourceTable::new();
    let error = table.push(error).unwrap();
    let mut view = WasiHttpCtxView {
        ctx: &mut WasiHttpCtx::new(),
        hooks: &mut host,
        table: &mut table,
    };
    assert!(matches!(
        types::Host::http_error_code(&mut view, error).unwrap(),
        Some(types::ErrorCode::HttpResponseTimeout)
    ));
    let captured = reasons.lock().expect("observer lock");
    assert_eq!(captured.as_slice(), &[RejectionReason::Deadline]);
}

#[test]
fn wasi_body_error_mapping_preserves_error_code() {
    let slot = RequestBodyErrorSlot::new();
    let err = map_wasi_body_error_into_slot(&slot, ErrorCode::ConnectionWriteTimeout);
    assert!(matches!(
        err.wasi_host(),
        Some(WasiHostError::OutgoingBody { .. })
    ));
    assert!(matches!(
        map_forward_error_with_slot(err, &slot, false, || {}),
        ErrorCode::ConnectionWriteTimeout
    ));
}

#[test]
fn wasi_body_error_mapping_preserves_owned_io_error() {
    let slot = RequestBodyErrorSlot::new();
    let error = map_wasi_body_error_into_slot(
        &slot,
        ErrorCode::Connect(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "guest transport reset",
        )),
    );
    match map_forward_error_with_slot(error, &slot, false, || {}) {
        ErrorCode::Connect(error) => {
            assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
            assert_eq!(error.to_string(), "guest transport reset");
        }
        other => panic!("expected original owned I/O error, got {other:?}"),
    }
}

#[test]
fn side_channel_slot_does_not_mask_upstream_connect_or_host_timeout_errors() {
    let slot = RequestBodyErrorSlot::new();
    slot.record(ErrorCode::HttpRequestBodySize(Some(4)));
    // Upstream connect/DNS/TLS errors must never be masked by an eager background body pump.
    let upstream_io = crate::AioductError::Io(crate::IoError::new(
        std::io::ErrorKind::ConnectionRefused,
        "upstream refused",
    ));
    assert!(matches!(
        map_forward_error_with_slot(upstream_io, &slot, false, || {}),
        ErrorCode::ConnectionRefused
    ));
    // Slot remains intact when not consumed by an upstream failure.
    assert!(matches!(
        slot.take(),
        Some(ErrorCode::HttpRequestBodySize(Some(4)))
    ));

    // Host WriteTimeout and bare Io(TimedOut) must still trigger deadline callback and not be masked.
    slot.record(ErrorCode::HttpRequestDenied);
    let mut deadline_notified = false;
    assert!(matches!(
        map_forward_error_with_slot(crate::AioductError::WriteTimeout, &slot, true, || {
            deadline_notified = true;
        }),
        ErrorCode::ConnectionWriteTimeout
    ));
    assert!(deadline_notified);

    let mut io_timeout_notified = false;
    assert!(matches!(
        map_forward_error_with_slot(
            crate::AioductError::Io(crate::IoError::new(
                std::io::ErrorKind::TimedOut,
                "connect timed out",
            )),
            &slot,
            true,
            || {
                io_timeout_notified = true;
            },
        ),
        ErrorCode::ConnectionTimeout
    ));
    assert!(io_timeout_notified);

    // Unrelated internal/transport errors must not be masked by the slot.
    assert!(matches!(
        map_forward_error_with_slot(
            crate::AioductError::Internal {
                message: "proxy tunnel failed",
            },
            &slot,
            false,
            || {},
        ),
        ErrorCode::InternalError(_)
    ));
    assert!(matches!(slot.take(), Some(ErrorCode::HttpRequestDenied)));
}

#[test]
fn aioduct_error_mapping_uses_wasi_error_codes() {
    assert!(matches!(
        map_aioduct_error(crate::AioductError::InvalidUrl("bad url".into())),
        ErrorCode::HttpRequestUriInvalid
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::HttpsOnly("http".into())),
        ErrorCode::HttpRequestDenied
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Io(crate::IoError::new(
            std::io::ErrorKind::NotFound,
            "missing destination",
        ))),
        ErrorCode::DestinationNotFound
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Context {
            url: None,
            remote_addr: Some("127.0.0.1:80".parse().expect("address should parse")),
            source: Box::new(crate::AioductError::Io(crate::IoError::new(
                std::io::ErrorKind::ConnectionReset,
                "reset",
            ))),
        }),
        ErrorCode::ConnectionTerminated
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::ConnectTimeout),
        ErrorCode::ConnectionTimeout
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::InvalidMethod("BAD".into())),
        ErrorCode::HttpRequestMethodInvalid
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::BodyEncode {
            kind: crate::BodyEncodeKind::Json,
            message: "encode failed".into(),
        }),
        ErrorCode::HttpProtocolError
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::BodyDecode {
            kind: crate::BodyDecodeKind::Decompress {
                encoding: crate::DecompressEncoding::Gzip,
                io_kind: std::io::ErrorKind::InvalidData,
            },
            message: "corrupt gzip".into(),
        }),
        ErrorCode::HttpResponseContentCoding(Some(ref coding)) if coding == "gzip"
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::BodyDecode {
            kind: crate::BodyDecodeKind::Decompress {
                encoding: crate::DecompressEncoding::Brotli,
                io_kind: std::io::ErrorKind::InvalidData,
            },
            message: "corrupt brotli".into(),
        }),
        ErrorCode::HttpResponseContentCoding(Some(ref coding)) if coding == "br"
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::BodyDecode {
            kind: crate::BodyDecodeKind::Utf8 {
                valid_up_to: 0,
                error_len: Some(1),
            },
            message: "bad utf8".into(),
        }),
        ErrorCode::HttpProtocolError
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::BodyStream {
            message: "stream failed".into(),
        }),
        ErrorCode::HttpProtocolError
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::ChunkDownload(
            crate::ChunkDownloadError::UnexpectedMultipartByteRanges
        )),
        ErrorCode::InternalError(Some(ref tag)) if tag == "chunk_download"
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Entropy {
            os_code: Some(38),
            message: "entropy failed".into(),
        }),
        ErrorCode::InternalError(Some(ref tag)) if tag == "os entropy"
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Internal {
            message: "invariant",
        }),
        ErrorCode::InternalError(Some(ref tag)) if tag == "internal"
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::DownloadTooLarge {
            limit_bytes: 2048,
            actual_bytes: Some(4096),
        }),
        ErrorCode::HttpResponseBodySize(Some(2048))
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::NoAvailableEndpoints {
            reason: crate::NoEndpointsReason::AllUnready,
        }),
        ErrorCode::DestinationUnavailable
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::WriteTimeout),
        ErrorCode::ConnectionWriteTimeout
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Dns(crate::dns::DnsError::TimedOut)),
        ErrorCode::DnsTimeout
    ));
    let url: http::Uri = "https://example.test/".parse().expect("uri should parse");
    assert!(matches!(
        map_aioduct_error(
            crate::AioductError::Dns(crate::dns::DnsError::AllServersFailed {
                last_server: "127.0.0.1:53".parse().expect("addr should parse"),
                last_failure: Box::new(crate::dns::DnsError::Connect {
                    kind: std::io::ErrorKind::TimedOut,
                    os_code: None,
                    message: "connect timed out".into(),
                }),
            })
            .with_url(url.clone()),
        ),
        ErrorCode::DnsTimeout
    ));
    match map_aioduct_error(
        crate::AioductError::Dns(crate::dns::DnsError::AllServersFailed {
            last_server: "127.0.0.1:53".parse().expect("addr should parse"),
            last_failure: Box::new(crate::dns::DnsError::ServerRcode { rcode: 2 }),
        })
        .with_url(url.clone()),
    ) {
        ErrorCode::DnsError { rcode, info_code } => {
            assert_eq!(rcode.as_deref(), Some("SERVFAIL"));
            assert_eq!(info_code, None);
        }
        other => panic!("expected DnsError with SERVFAIL and None info_code, got {other:?}"),
    }
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Dns(
            crate::dns::DnsError::NoNameServers
        )),
        ErrorCode::ConfigurationError
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Dns(
            crate::dns::DnsError::ForbiddenPlaintextPort {
                protocol: crate::dns::DnsEncryptedProtocol::DoT,
                port: 53,
            }
        )),
        ErrorCode::ConfigurationError
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Dns(
            crate::dns::DnsError::ForbiddenPlaintextPort {
                protocol: crate::dns::DnsEncryptedProtocol::DoQ,
                port: 53,
            }
        )),
        ErrorCode::ConfigurationError
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Dns(crate::dns::DnsError::Quic {
            kind: crate::dns::DnsQuicKind::TimedOut,
            message: "quic idle timeout".into(),
        })),
        ErrorCode::DnsTimeout
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Dns(crate::dns::DnsError::Http {
            kind: crate::dns::DnsHttpKind::TimedOut,
            message: "http/2 keep-alive ping timed out".into(),
        })),
        ErrorCode::DnsTimeout
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Dns(
            crate::dns::DnsError::InvalidServerTarget {
                server: "0.0.0.0:53".parse().expect("addr should parse"),
            }
        )),
        ErrorCode::ConfigurationError
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Dns(
            crate::dns::DnsError::UnsupportedTransport
        )),
        ErrorCode::ConfigurationError
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Dns(crate::dns::DnsError::Io {
            kind: std::io::ErrorKind::TimedOut,
            os_code: None,
            message: "socket timed out".into(),
        })),
        ErrorCode::DnsTimeout
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Dns(crate::dns::DnsError::Tls {
            kind: crate::dns::DnsTlsKind::Certificate,
            message: "bad cert".into(),
        })),
        ErrorCode::DnsError {
            rcode: None,
            info_code: None
        }
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Dns(crate::dns::DnsError::Http {
            kind: crate::dns::DnsHttpKind::UnexpectedStatus { status: 503 },
            message: "unavailable".into(),
        })),
        ErrorCode::DnsError {
            rcode: None,
            info_code: None
        }
    ));
    // Nested Context(Context(Dns / EndpointDiscovery)) unwraps accurately.
    let nested_dns = crate::AioductError::Context {
        url: Some(Box::new(url.clone())),
        remote_addr: None,
        source: Box::new(
            crate::AioductError::Dns(crate::dns::DnsError::ServerRcode { rcode: 3 })
                .with_url(url.clone()),
        ),
    };
    match map_aioduct_error(nested_dns) {
        ErrorCode::DnsError { rcode, info_code } => {
            assert_eq!(rcode.as_deref(), Some("NXDOMAIN"));
            assert_eq!(info_code, None);
        }
        other => panic!("expected nested DnsError NXDOMAIN, got {other:?}"),
    }
    let nested_discovery = crate::AioductError::Context {
        url: Some(Box::new(url.clone())),
        remote_addr: None,
        source: Box::new(
            crate::AioductError::EndpointDiscovery {
                kind: crate::EndpointDiscoveryErrorKind::ServFail,
                message: "servfail".into(),
            }
            .with_url(url.clone()),
        ),
    };
    match map_aioduct_error(nested_discovery) {
        ErrorCode::DnsError { rcode, info_code } => {
            assert_eq!(rcode.as_deref(), Some("SERVFAIL"));
            assert_eq!(info_code, None);
        }
        other => panic!("expected nested EndpointDiscovery ServFail, got {other:?}"),
    }
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Dns(crate::dns::DnsError::Entropy {
            os_code: None,
            message: "rng failed".into(),
        })),
        ErrorCode::InternalError(Some(ref detail)) if detail == "dns entropy"
    ));
    match map_aioduct_error(crate::AioductError::Dns(
        crate::dns::DnsError::DnssecValidation(
            crate::dns::DnssecValidationKind::SignatureVerificationFailed,
        ),
    )) {
        ErrorCode::DnsError { rcode, info_code } => {
            assert_eq!(rcode.as_deref(), Some("SERVFAIL"));
            assert_eq!(info_code, Some(6));
        }
        other => panic!("expected DnsError SERVFAIL + EDE 6 for DNSSEC failure, got {other:?}"),
    }
    assert!(matches!(
        map_aioduct_error(
            crate::AioductError::EndpointDiscovery {
                kind: crate::EndpointDiscoveryErrorKind::Timeout,
                message: "timed out".into(),
            }
            .with_url(url.clone()),
        ),
        ErrorCode::DnsTimeout
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::EndpointDiscovery {
            kind: crate::EndpointDiscoveryErrorKind::Io(std::io::ErrorKind::TimedOut),
            message: "socket timed out".into(),
        }),
        ErrorCode::DnsTimeout
    ));
    match map_aioduct_error(
        crate::AioductError::EndpointDiscovery {
            kind: crate::EndpointDiscoveryErrorKind::ServFail,
            message: "servfail".into(),
        }
        .with_url(url.clone()),
    ) {
        ErrorCode::DnsError { rcode, info_code } => {
            assert_eq!(rcode.as_deref(), Some("SERVFAIL"));
            assert_eq!(info_code, None);
        }
        other => panic!("expected EndpointDiscovery ServFail -> DnsError, got {other:?}"),
    }

    // Structured TlsError, WasiHostError, and DecodedSizeExceeded mappings (bare and Context-wrapped).
    assert!(matches!(
        map_aioduct_error(
            crate::AioductError::Tls(crate::tls::TlsError::Certificate {
                message: "bad cert".to_owned(),
            })
            .with_url(url.clone())
        ),
        ErrorCode::TlsCertificateError
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Tls(crate::tls::TlsError::PeerAlert {
            alert_id: Some(42),
            message: "bad cert alert".to_owned(),
        })),
        ErrorCode::TlsAlertReceived {
            alert_id: Some(42),
            alert_message: Some(ref msg),
        } if msg == "bad cert alert"
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Tls(
            crate::tls::TlsError::ConnectorNotConfigured
        )),
        ErrorCode::ConfigurationError
    ));
    assert!(matches!(
        map_aioduct_error(
            crate::AioductError::DecodedSizeExceeded { limit_bytes: 2048 }.with_url(url.clone())
        ),
        ErrorCode::HttpResponseBodySize(Some(2048))
    ));
    assert!(matches!(
        map_aioduct_error(
            crate::AioductError::WasiHost(WasiHostError::RequestBodyLimitExceeded { limit: 128 })
                .with_url(url.clone())
        ),
        ErrorCode::HttpRequestBodySize(Some(128))
    ));
    // Context-wrapped Io(ConnectionRefused), Tls(TimedOut), and nested Context preserve exact codes.
    assert!(matches!(
        map_aioduct_error(
            crate::AioductError::Io(crate::IoError::new(
                std::io::ErrorKind::ConnectionRefused,
                "refused",
            ))
            .with_remote_addr("127.0.0.1:443".parse().expect("addr should parse"))
            .with_url(url.clone())
        ),
        ErrorCode::ConnectionRefused
    ));
    assert!(matches!(
        map_aioduct_error(
            crate::AioductError::Tls(crate::tls::TlsError::Io {
                kind: std::io::ErrorKind::TimedOut,
                os_code: None,
                message: "tls read timeout".to_owned(),
            })
            .with_url(url.clone())
        ),
        ErrorCode::ConnectionTimeout
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Tls(
            crate::tls::TlsError::UnexpectedEof
        )),
        ErrorCode::ConnectionTerminated
    ));
    assert!(matches!(
        map_aioduct_error(
            crate::AioductError::Tls(crate::tls::TlsError::Io {
                kind: std::io::ErrorKind::ConnectionReset,
                os_code: None,
                message: "peer reset".to_owned(),
            })
            .with_url(url)
        ),
        ErrorCode::ConnectionTerminated
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Tls(
            crate::tls::TlsError::AlpnMismatch {
                message: "no alpn".to_owned(),
            }
        )),
        ErrorCode::TlsProtocolError
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Tls(crate::tls::TlsError::Handshake {
            message: "bad handshake".to_owned(),
        })),
        ErrorCode::TlsProtocolError
    ));
}

#[tokio::test]
async fn wasi_body_error_mapping_preserves_hyper_wrapped_error() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener should bind");
    let addr = listener.local_addr().expect("listener should have address");
    tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0_u8; 1024];
        let _ = stream.read(&mut buf).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    });

    let policy = ExactOriginPolicy::new(&format!("http://{addr}")).expect("policy should build");
    let host = test_host(policy);
    let req = hyper::Request::builder()
        .method(http::Method::POST)
        .uri(format!("http://{addr}/"))
        .body(failing_body(ErrorCode::ConnectionWriteTimeout))
        .expect("request should build");
    let err = host
        .send_inner(req, config())
        .await
        .expect_err("request body error should be preserved");
    assert!(matches!(err, ErrorCode::ConnectionWriteTimeout));
}

#[cfg(feature = "rustls")]
#[tokio::test]
async fn wasi_h2_streaming_body_error_limit_and_trailer_rejections_preserve_error_codes() {
    use crate::runtime::test_runtime::{DevPollRuntime, DevTcpConnector};

    let (addr, cert, counter) = aioduct_test_server::tls::tls_h2_server_with(|req| async move {
        assert_eq!(req.version(), http::Version::HTTP_2);
        let _ = req.into_body().collect().await;
        Ok(hyper::Response::new(Full::new(Bytes::new())))
    })
    .await;

    let origin = format!("https://localhost:{}", addr.port());
    let transport = crate::HttpEngine::<DevPollRuntime, DevTcpConnector>::builder()
        .tls(crate::tls::RustlsConnector::new(
            aioduct_test_server::tls::make_client_config(&cert),
        ))
        .resolve_to_addrs("localhost", &[addr])
        .build()
        .expect("h2 TLS transport should build");

    // 1. Streaming guest body error over H2 preserves exact WASI ErrorCode.
    let host = WasiHttpHost::builder()
        .transport(transport.clone())
        .policy(ExactOriginPolicy::new(&origin).expect("policy should build"))
        .build()
        .expect("host should build");
    let req = hyper::Request::builder()
        .method(http::Method::POST)
        .uri(format!("{origin}/body-err"))
        .body(failing_body(ErrorCode::ConnectionWriteTimeout))
        .expect("request should build");
    let err = host
        .send_inner(req, config())
        .await
        .expect_err("H2 guest body error must be preserved");
    assert!(
        matches!(err, ErrorCode::ConnectionWriteTimeout),
        "expected ConnectionWriteTimeout over H2, got {err:?}"
    );

    // 2. Streaming body_limit over H2 preserves HttpRequestBodySize(Some(2)).
    let host_limit = WasiHttpHost::builder()
        .transport(transport.clone())
        .policy(
            ExactOriginPolicy::new(&origin)
                .expect("policy should build")
                .body_limit(2),
        )
        .build()
        .expect("host should build");
    let stream_oversized = http_body_util::StreamBody::new(futures_util::stream::iter([
        Ok::<_, ErrorCode>(Frame::data(Bytes::from_static(b"ab"))),
        Ok(Frame::data(Bytes::from_static(b"cd"))),
    ]))
    .boxed_unsync();
    let req = hyper::Request::builder()
        .method(http::Method::POST)
        .uri(format!("{origin}/body-limit"))
        .body(stream_oversized)
        .expect("request should build");
    let err = host_limit
        .send_inner(req, config())
        .await
        .expect_err("H2 streaming body limit must be preserved");
    assert!(
        matches!(err, ErrorCode::HttpRequestBodySize(Some(2))),
        "expected HttpRequestBodySize(Some(2)) over H2, got {err:?}"
    );

    // 3. Streaming protected request trailer over H2 preserves HttpRequestDenied.
    let host_trailer = WasiHttpHost::builder()
        .transport(transport)
        .policy(
            ExactOriginPolicy::new(&origin)
                .expect("policy should build")
                .forbid_sensitive_headers(),
        )
        .build()
        .expect("host should build");
    let mut trailers = http::HeaderMap::new();
    trailers.insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_static("Bearer secret"),
    );
    let stream_trailer = http_body_util::StreamBody::new(futures_util::stream::iter([
        Ok::<_, ErrorCode>(Frame::data(Bytes::from_static(b"ok"))),
        Ok(Frame::trailers(trailers)),
    ]))
    .boxed_unsync();
    let req = hyper::Request::builder()
        .method(http::Method::POST)
        .uri(format!("{origin}/trailer"))
        .body(stream_trailer)
        .expect("request should build");
    let err = host_trailer
        .send_inner(req, config())
        .await
        .expect_err("H2 streaming protected trailer must be rejected");
    assert!(
        matches!(err, ErrorCode::HttpRequestDenied),
        "expected HttpRequestDenied over H2, got {err:?}"
    );
    assert!(
        counter.connections() >= 1,
        "requests must have negotiated HTTP/2 over TLS"
    );
}

#[test]
fn map_aioduct_error_maps_proxy_and_http_protocol_variants() {
    use crate::proxy::{ProxyError, ProxyProtocol, Socks5AuthFailure, Socks5ReplyCode};
    use crate::{HttpProtocolError, HttpProtocolVersion};

    assert!(matches!(
        map_aioduct_error(crate::AioductError::Proxy(ProxyError::EmptyChain)),
        ErrorCode::ConfigurationError
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Proxy(ProxyError::ConnectRejected {
            status: http::StatusCode::PROXY_AUTHENTICATION_REQUIRED,
            proxy_authenticate: Vec::new(),
        })),
        ErrorCode::HttpRequestDenied
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Proxy(ProxyError::Socks5Auth(
            Socks5AuthFailure::CredentialsRejected { status: 1 },
        ))),
        ErrorCode::HttpRequestDenied
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Proxy(ProxyError::Socks5Rejected {
            code: Socks5ReplyCode::ConnectionRefused,
        })),
        ErrorCode::ConnectionRefused
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::Proxy(ProxyError::Io {
            protocol: ProxyProtocol::Http,
            kind: std::io::ErrorKind::TimedOut,
            os_code: None,
            message: "timed out".to_owned(),
        })),
        ErrorCode::ConnectionTimeout
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::HttpProtocol(
            HttpProtocolError::Timeout {
                version: Some(HttpProtocolVersion::Http3),
                message: "idle timeout".to_owned(),
            }
        )),
        ErrorCode::ConnectionTimeout
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::HttpProtocol(
            HttpProtocolError::Parse {
                message: "invalid header".to_owned(),
            }
        )),
        ErrorCode::HttpProtocolError
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::HttpProtocol(HttpProtocolError::Io {
            kind: std::io::ErrorKind::ConnectionRefused,
            os_code: None,
            message: "refused".to_owned(),
        })),
        ErrorCode::ConnectionRefused
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::HttpProtocol(
            HttpProtocolError::QuicDriver {
                kind: crate::QuicDriverErrorKind::Io {
                    kind: std::io::ErrorKind::ConnectionReset,
                    os_code: None,
                },
                endpoint_lost: true,
                message: "udp reset".to_owned(),
            }
        )),
        ErrorCode::ConnectionTerminated
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::HttpProtocol(
            HttpProtocolError::QuicTransport {
                origin: crate::PeerOrigin::Remote,
                error_code: HttpProtocolError::QUIC_CONNECTION_REFUSED,
                frame_type: None,
                reason: "refused".to_owned(),
            }
        )),
        ErrorCode::ConnectionRefused
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::HttpProtocol(
            HttpProtocolError::QuicTransport {
                origin: crate::PeerOrigin::Local,
                error_code: 0x100 + 42,
                frame_type: None,
                reason: "bad cert".to_owned(),
            }
        )),
        ErrorCode::TlsCertificateError
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::HttpProtocol(
            HttpProtocolError::QuicTransport {
                origin: crate::PeerOrigin::Local,
                error_code: 0x100 + 120,
                frame_type: None,
                reason: "no alpn".to_owned(),
            }
        )),
        ErrorCode::TlsProtocolError
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::HttpProtocol(
            HttpProtocolError::QuicTransport {
                origin: crate::PeerOrigin::Remote,
                error_code: 0x100 + 40,
                frame_type: None,
                reason: "handshake failure".to_owned(),
            }
        )),
        ErrorCode::TlsAlertReceived {
            alert_id: Some(40),
            alert_message: Some(ref msg),
        } if msg == "handshake failure"
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::HttpProtocol(
            HttpProtocolError::IncompleteMessage {
                message: "eof".to_owned(),
            }
        )),
        ErrorCode::HttpResponseIncomplete
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::HttpProtocol(
            HttpProtocolError::HeaderTooLarge {
                version: Some(HttpProtocolVersion::Http3),
                message: "too large".to_owned(),
            }
        )),
        ErrorCode::HttpResponseHeaderSectionSize(None)
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::HttpProtocol(
            HttpProtocolError::UpgradeUnavailable {
                message: "no upgrade".to_owned(),
            }
        )),
        ErrorCode::HttpUpgradeFailed
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::HttpProtocol(
            HttpProtocolError::ConnectionClosed {
                message: "closed".to_owned(),
            }
        )),
        ErrorCode::ConnectionTerminated
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::HttpProtocol(
            HttpProtocolError::QuicConnect {
                kind: crate::QuicConnectErrorKind::InvalidServerName,
                message: "bad name".to_owned(),
            }
        )),
        ErrorCode::ConfigurationError
    ));
    assert!(matches!(
        map_aioduct_error(crate::AioductError::HttpProtocol(
            HttpProtocolError::QuicConnect {
                kind: crate::QuicConnectErrorKind::CidsExhausted,
                message: "cids exhausted".to_owned(),
            }
        )),
        ErrorCode::ConnectionLimitReached
    ));

    // RequestBody and BodyWriteAborted consult the side-channel RequestBodyErrorSlot.
    for error in [
        crate::AioductError::HttpProtocol(HttpProtocolError::RequestBody {
            message: "body failed".to_owned(),
        }),
        crate::AioductError::HttpProtocol(HttpProtocolError::BodyWriteAborted {
            message: "write aborted".to_owned(),
        }),
    ] {
        let slot = RequestBodyErrorSlot::new();
        slot.record(ErrorCode::HttpRequestBodySize(Some(16)));
        assert!(matches!(
            map_forward_error_with_slot(error, &slot, false, || {}),
            ErrorCode::HttpRequestBodySize(Some(16))
        ));
    }
}
