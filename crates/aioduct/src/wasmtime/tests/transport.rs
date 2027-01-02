use super::*;

#[tokio::test]
async fn native_forward_deadline_timeout_notifies_rejection() {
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
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
            .await;
    });

    let reasons = Arc::new(Mutex::new(Vec::new()));
    let observed = reasons.clone();
    let policy = ExactOriginPolicy::new(&format!("http://{addr}"))
        .expect("policy should build")
        .lifetime(Duration::from_millis(10))
        .on_rejection(move |reason| {
            observed.lock().expect("observer lock").push(reason);
        });
    let host = test_host(policy);
    let err = host
        .send_inner(request(format!("http://{addr}/")), config())
        .await
        .expect_err("host deadline should time out native forward");
    assert!(matches!(
        err,
        ErrorCode::HttpResponseTimeout | ErrorCode::ConnectionReadTimeout
    ));
    let captured = reasons.lock().expect("observer lock");
    assert_eq!(captured.as_slice(), &[RejectionReason::Deadline]);
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn paused_tokio_forward_deadline_timeout_emits_deadline_rejection() {
    use crate::runtime::{RuntimeCompletion, TokioRuntime};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener should bind");
    let addr = listener.local_addr().expect("listener should have address");
    let _server = tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0_u8; 1024];
        let _ = stream.read(&mut buf).await;
        std::future::pending::<()>().await;
    });

    // Advance virtual time well past wall clock so wall-clock `Instant::now()`
    // remains far behind the deadline even after virtual forwarding times out.
    tokio::time::advance(Duration::from_secs(30)).await;
    let virtual_deadline = TokioRuntime::now() + Duration::from_secs(5);
    assert!(
        Instant::now() < virtual_deadline,
        "wall clock must remain behind the paused virtual deadline"
    );

    let (policy, reasons) = record_rejections(
        ExactOriginPolicy::new(&format!("http://{addr}"))
            .expect("policy should build")
            .lifetime(Duration::from_secs(5)),
    );
    let host = WasiHttpHost::builder()
        .transport(crate::TokioClient::builder().build().expect("tokio client"))
        .policy(policy)
        .build()
        .expect("host should build");

    let err = host
        .send_inner(request(format!("http://{addr}/")), config())
        .await
        .expect_err("virtual host deadline should time out native forward");
    assert!(matches!(
        err,
        ErrorCode::HttpResponseTimeout | ErrorCode::ConnectionReadTimeout
    ));
    assert!(TokioRuntime::now() >= virtual_deadline);
    assert!(
        Instant::now() < virtual_deadline,
        "wall clock must still be behind the virtual deadline after timeout"
    );
    let captured = reasons.lock().expect("observer lock");
    assert_eq!(captured.as_slice(), &[RejectionReason::Deadline]);
}

#[tokio::test]
async fn lifetime_zero_unset_and_duration_max_host_lifetime_semantics() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 1. `lifetime(Duration::ZERO)` expires immediately at `build()`, rejecting
    //    the first request before touching the transport.
    let (zero_policy, zero_reasons) = record_rejections(
        ExactOriginPolicy::new("http://example.local")
            .expect("policy should build")
            .lifetime(Duration::ZERO),
    );
    let zero_host = WasiHttpHost::builder()
        .transport(PanickingTransport)
        .policy(zero_policy)
        .build()
        .expect("host should build");
    let err = zero_host
        .send_inner(request("http://example.local/zero".to_owned()), config())
        .await
        .expect_err("zero lifetime must expire immediately");
    assert!(matches!(err, ErrorCode::HttpResponseTimeout), "got {err:?}");
    assert_eq!(
        zero_reasons.lock().expect("observer lock").as_slice(),
        &[RejectionReason::Deadline]
    );

    // 2. Unset `lifetime` never calls `transport.clock()` during `build()` or `send_inner()`.
    struct CountingClockTransport {
        clock_calls: Arc<AtomicUsize>,
    }
    impl sealed::Sealed for CountingClockTransport {
        fn forward_wasi_http(
            &self,
            _request: http::Request<crate::body::BoxBodySend>,
            options: HostForwardOptions,
        ) -> BoxFuture<Result<HostResponse, crate::AioductError>> {
            assert_eq!(options.deadline, None);
            assert_eq!(options.timeout, None);
            Box::pin(async {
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
            self.clock_calls.fetch_add(1, Ordering::Relaxed);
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
    impl WasiHostTransport for CountingClockTransport {}

    let clock_calls = Arc::new(AtomicUsize::new(0));
    let unset_host = WasiHttpHost::builder()
        .transport(CountingClockTransport {
            clock_calls: Arc::clone(&clock_calls),
        })
        .policy(ExactOriginPolicy::new("http://example.local").expect("policy should build"))
        .build()
        .expect("host should build");
    assert_eq!(
        clock_calls.load(Ordering::Relaxed),
        0,
        "unset lifetime must not sample clock during build()"
    );
    let unset_resp = unset_host
        .send_inner(request("http://example.local/unset".to_owned()), config())
        .await
        .expect("unset lifetime request should succeed");
    assert_eq!(unset_resp.resp.status(), http::StatusCode::OK);
    assert_eq!(
        clock_calls.load(Ordering::Relaxed),
        0,
        "unset lifetime must not sample clock during send_inner()"
    );

    // 3. `lifetime(Duration::MAX)` saturates cleanly without dropping or rejecting.
    let max_host = WasiHttpHost::builder()
        .transport(CollectingTransport)
        .policy(
            ExactOriginPolicy::new("http://example.local")
                .expect("policy should build")
                .lifetime(Duration::MAX),
        )
        .build()
        .expect("host should build");
    let max_resp = max_host
        .send_inner(request("http://example.local/max".to_owned()), config())
        .await
        .expect("Duration::MAX lifetime must not overflow or fail");
    assert_eq!(max_resp.resp.status(), http::StatusCode::OK);
    assert!(
        max_resp
            .resp
            .into_body()
            .collect()
            .await
            .expect("empty response body should collect")
            .to_bytes()
            .is_empty()
    );

    // 4. `CompioHostTransport` also rejects `lifetime(Duration::ZERO)` before forwarding.
    #[cfg(feature = "compio")]
    {
        let compio_transport =
            CompioHostTransport::new().expect("compio host transport should start");
        let (compio_policy, compio_reasons) = record_rejections(
            ExactOriginPolicy::new("http://example.local")
                .expect("policy should build")
                .lifetime(Duration::ZERO),
        );
        let compio_host = WasiHttpHost::builder()
            .transport(compio_transport)
            .policy(compio_policy)
            .build()
            .expect("compio host should build");
        let err = compio_host
            .send_inner(
                request("http://example.local/compio-zero".to_owned()),
                config(),
            )
            .await
            .expect_err("compio zero lifetime must expire immediately");
        assert!(matches!(err, ErrorCode::HttpResponseTimeout), "got {err:?}");
        assert_eq!(
            compio_reasons.lock().expect("observer lock").as_slice(),
            &[RejectionReason::Deadline]
        );
    }
}

#[tokio::test(start_paused = true)]
async fn pre_request_guest_time_expires_host_lifetime_before_transport() {
    use crate::runtime::test_runtime::{DevPollRuntime, DevTcpConnector};

    // Host-wide lifetime starts at `build()`, so guest CPU time elapsed
    // before the first request consumes the budget and rejects before
    // reaching the transport.
    let (policy, reasons) = record_rejections(
        ExactOriginPolicy::new("http://example.local")
            .expect("policy should build")
            .lifetime(Duration::from_secs(5)),
    );
    let host = WasiHttpHost::builder()
        .transport(
            crate::HttpEngine::<DevPollRuntime, DevTcpConnector>::builder()
                .build()
                .expect("client"),
        )
        .policy(policy)
        .build()
        .expect("host should build");
    tokio::time::advance(Duration::from_secs(5)).await;
    let err = host
        .send_inner(request("http://example.local/late".to_owned()), config())
        .await
        .expect_err("pre-request guest time must count against host lifetime");
    assert!(matches!(err, ErrorCode::HttpResponseTimeout), "got {err:?}");
    assert_eq!(
        reasons.lock().expect("observer lock").as_slice(),
        &[RejectionReason::Deadline]
    );
}

#[tokio::test]
async fn deadline_upload_timeout_notifies_rejection() {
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

    let reasons = Arc::new(Mutex::new(Vec::new()));
    let observed = reasons.clone();
    let policy = ExactOriginPolicy::new(&format!("http://{addr}"))
        .expect("policy should build")
        .lifetime(Duration::from_millis(10))
        .on_rejection(move |reason| {
            observed.lock().expect("observer lock").push(reason);
        });
    let host = test_host(policy);
    let req = hyper::Request::builder()
        .method(http::Method::POST)
        .uri(format!("http://{addr}/"))
        .body(pending_body())
        .expect("request should build");
    let err = host
        .send_inner(req, config())
        .await
        .expect_err("host deadline should time out stalled upload");
    assert!(matches!(
        err,
        ErrorCode::HttpResponseTimeout | ErrorCode::ConnectionWriteTimeout
    ));
    let captured = reasons.lock().expect("observer lock");
    assert_eq!(captured.as_slice(), &[RejectionReason::Deadline]);
}

#[tokio::test]
async fn first_byte_timeout_maps_to_connection_read_timeout() {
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
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
            .await;
    });

    let policy = ExactOriginPolicy::new(&format!("http://{addr}")).expect("policy should build");
    let host = test_host(policy);
    let mut cfg = config();
    cfg.first_byte_timeout = Some(Duration::from_millis(10));
    let err = host
        .send_inner(request(format!("http://{addr}/")), cfg)
        .await
        .expect_err("first byte should time out");
    assert!(matches!(err, ErrorCode::ConnectionReadTimeout));
}

#[cfg(feature = "smol")]
#[tokio::test]
async fn smol_transport_services_wasi_http_request() {
    let response = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
    let (addr, seen) = raw_server(response).await;
    let policy = ExactOriginPolicy::new(&format!("http://{addr}"))
        .expect("policy should build")
        .inject_header(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer smol-secret"),
        );
    let transport = crate::SmolClient::builder()
        .build()
        .expect("smol transport should build");
    let host = WasiHttpHost::builder()
        .transport(transport)
        .policy(policy)
        .build()
        .expect("host should build");
    let incoming = host
        .send_inner(request(format!("http://{addr}/")), config())
        .await
        .expect("smol transport should forward request");
    assert_eq!(incoming.resp.status(), http::StatusCode::OK);
    let text = seen.await.expect("server should capture request");
    assert!(
        text.to_ascii_lowercase()
            .contains("authorization: bearer smol-secret")
    );
}

#[cfg(feature = "compio")]
#[tokio::test]
async fn compio_transport_services_wasi_http_request() {
    let response = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
    let (addr, seen) = raw_server(response).await;
    let policy = ExactOriginPolicy::new(&format!("http://{addr}"))
        .expect("policy should build")
        .inject_header(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer compio-secret"),
        );
    let transport = CompioHostTransport::new().expect("compio host transport should start");
    let host = WasiHttpHost::builder()
        .transport(transport)
        .policy(policy)
        .build()
        .expect("host should build");
    let incoming = host
        .send_inner(request(format!("http://{addr}/")), config())
        .await
        .expect("compio transport should forward request");
    assert_eq!(incoming.resp.status(), http::StatusCode::OK);
    let body = incoming
        .resp
        .into_body()
        .collect()
        .await
        .expect("compio transport should forward response body");
    assert_eq!(body.to_bytes(), Bytes::from_static(b"ok"));
    let text = seen.await.expect("server should capture request");
    assert!(
        text.to_ascii_lowercase()
            .contains("authorization: bearer compio-secret")
    );
}

#[cfg(feature = "rustls")]
#[tokio::test]
async fn custom_ca_allows_self_signed_tls() {
    use crate::runtime::test_runtime::{DevPollRuntime, DevTcpConnector};

    let (addr, cert_der, _counter) = aioduct_test_server::tls::tls_h1_server(&[b"http/1.1"]).await;
    let cert = crate::Certificate::from_der(cert_der.to_vec());
    let transport = crate::HttpEngine::<DevPollRuntime, DevTcpConnector>::builder()
        .add_root_certificates(&[cert])
        .build()
        .expect("transport should build");
    let policy =
        ExactOriginPolicy::new(&format!("https://localhost:{}", addr.port())).expect("policy");
    let host = WasiHttpHost::builder()
        .transport(transport)
        .policy(policy)
        .build()
        .expect("host should build");
    let incoming = host
        .send_inner(
            request(format!("https://localhost:{}/", addr.port())),
            config(),
        )
        .await
        .expect("custom CA should trust self-signed server");
    assert_eq!(incoming.resp.status(), http::StatusCode::OK);
}

#[cfg(all(feature = "tokio", feature = "rustls"))]
#[tokio::test]
async fn insecure_transport_allows_self_signed_tls() {
    let (addr, _cert_der, _counter) = aioduct_test_server::tls::tls_h1_server(&[b"http/1.1"]).await;
    let transport = crate::TokioClient::builder().danger_accept_invalid_certs();
    let policy =
        ExactOriginPolicy::new(&format!("https://localhost:{}", addr.port())).expect("policy");
    let host = WasiHttpHost::builder()
        .transport_builder(transport)
        .policy(policy)
        .build()
        .expect("host should build");
    let incoming = host
        .send_inner(
            request(format!("https://localhost:{}/", addr.port())),
            config(),
        )
        .await
        .expect("insecure mode should accept self-signed server");
    assert_eq!(incoming.resp.status(), http::StatusCode::OK);
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn tokio_host_transport_clock_and_response_deadline() {
    use crate::runtime::{RuntimeCompletion, TokioRuntime};

    let transport = crate::TokioClient::builder()
        .build()
        .expect("tokio transport should build");

    tokio::time::advance(Duration::from_secs(30)).await;
    let clock = transport.clock();
    let now = clock.now();
    assert_eq!(
        now,
        MonoTime::ZERO,
        "transport clock must anchor lazily on first access rather than during build()"
    );
    assert_eq!(clock.at(TokioRuntime::now()), now);

    let reasons = Arc::new(Mutex::new(Vec::new()));
    let observed = reasons.clone();
    let observer: RejectionObserver = Arc::new(move |reason| {
        observed.lock().expect("observer lock").push(reason);
    });

    let ok_body: HyperIncomingBody = Full::new(Bytes::from_static(b"tokio-ok"))
        .map_err(|never| match never {})
        .boxed_unsync();
    let collected = transport
        .apply_response_deadline(
            ok_body,
            now.plus(Duration::from_secs(5)),
            Some(observer.clone()),
        )
        .collect()
        .await
        .expect("non-expired tokio response body should pass through");
    assert_eq!(collected.to_bytes(), Bytes::from_static(b"tokio-ok"));
    assert!(reasons.lock().expect("observer lock").is_empty());

    let mut stalled = std::pin::pin!(transport.apply_response_deadline(
        pending_incoming_body(),
        now.plus(Duration::from_secs(5)),
        Some(observer),
    ));
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(stalled.as_mut().poll_frame(&mut cx).is_pending());

    tokio::time::advance(Duration::from_secs(4)).await;
    assert!(stalled.as_mut().poll_frame(&mut cx).is_pending());
    assert!(reasons.lock().expect("observer lock").is_empty());

    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(matches!(
        stalled.as_mut().poll_frame(&mut cx),
        Poll::Ready(Some(Err(ErrorCode::HttpResponseTimeout)))
    ));
    assert_eq!(
        reasons.lock().expect("observer lock").as_slice(),
        &[RejectionReason::Deadline]
    );
}

#[cfg(feature = "compio")]
#[tokio::test]
async fn compio_host_transport_clock_and_response_deadline() {
    use crate::runtime::{CompioRuntime, RuntimeCompletion};

    let transport = CompioHostTransport::new().expect("compio host transport should start");
    let before = CompioRuntime::now();
    let clock = transport.clock();
    clock.assert_runtime::<CompioRuntime>();
    let now = clock.now();
    assert!(now >= clock.at(before));

    let reasons = Arc::new(Mutex::new(Vec::new()));
    let observed = reasons.clone();
    let observer: RejectionObserver = Arc::new(move |reason| {
        observed.lock().expect("observer lock").push(reason);
    });

    let ok_body: HyperIncomingBody = Full::new(Bytes::from_static(b"compio-ok"))
        .map_err(|never| match never {})
        .boxed_unsync();
    let collected = transport
        .apply_response_deadline(
            ok_body,
            now.plus(Duration::from_secs(5)),
            Some(observer.clone()),
        )
        .collect()
        .await
        .expect("non-expired compio response body should pass through");
    assert_eq!(collected.to_bytes(), Bytes::from_static(b"compio-ok"));
    assert!(reasons.lock().expect("observer lock").is_empty());

    let expired_body: HyperIncomingBody = Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed_unsync();
    let err = transport
        .apply_response_deadline(
            expired_body,
            now.minus(Duration::from_millis(1)),
            Some(observer.clone()),
        )
        .collect()
        .await
        .expect_err("already-expired compio deadline should fail immediately");
    assert!(matches!(err, ErrorCode::HttpResponseTimeout));
    assert_eq!(
        reasons.lock().expect("observer lock").as_slice(),
        &[RejectionReason::Deadline]
    );

    reasons.lock().expect("observer lock").clear();
    let err = transport
        .apply_response_deadline(
            pending_incoming_body(),
            transport.clock().now().plus(Duration::from_millis(10)),
            Some(observer),
        )
        .collect()
        .await
        .expect_err("pending compio response body should time out at deadline");
    assert!(matches!(err, ErrorCode::HttpResponseTimeout));
    assert_eq!(
        reasons.lock().expect("observer lock").as_slice(),
        &[RejectionReason::Deadline]
    );
}

#[tokio::test]
async fn post_receipt_deadline_expiry_rejects_empty_response_and_drops_worker() {
    use std::sync::atomic::{AtomicU64, Ordering};

    static ADVANCE_NOW_NS: AtomicU64 = AtomicU64::new(0);
    fn advance_clock_now() -> MonoTime {
        MonoTime::ZERO.plus(Duration::from_nanos(ADVANCE_NOW_NS.load(Ordering::Acquire)))
    }
    ADVANCE_NOW_NS.store(0, Ordering::Release);

    struct AdvanceOnForwardTransport {
        advance_by: Duration,
        worker_dropped: Arc<Mutex<Option<futures_channel::oneshot::Sender<()>>>>,
    }

    impl sealed::Sealed for AdvanceOnForwardTransport {
        fn forward_wasi_http(
            &self,
            _request: http::Request<crate::body::BoxBodySend>,
            _options: HostForwardOptions,
        ) -> BoxFuture<Result<HostResponse, crate::AioductError>> {
            let advance_by = self.advance_by;
            let worker_dropped = Arc::clone(&self.worker_dropped);
            Box::pin(async move {
                struct DropFlag(Option<futures_channel::oneshot::Sender<()>>);
                impl Drop for DropFlag {
                    fn drop(&mut self) {
                        if let Some(tx) = self.0.take() {
                            let _ = tx.send(());
                        }
                    }
                }
                let flag = DropFlag(worker_dropped.lock().expect("drop lock").take());
                let worker = ::wasmtime_wasi::runtime::spawn(async move {
                    let _keep_flag = flag;
                    std::future::pending::<()>().await;
                });
                ADVANCE_NOW_NS.fetch_add(advance_by.as_nanos() as u64, Ordering::AcqRel);
                let mut resp = HostResponse::new(
                    http::Response::builder()
                        .status(http::StatusCode::OK)
                        .body(crate::body::box_send_body(
                            Empty::<Bytes>::new().map_err(|never| match never {}),
                        ))
                        .expect("response should build"),
                );
                resp.worker = Some(worker);
                Ok(resp)
            })
        }

        fn clock(&self) -> MonoClock {
            MonoClock::from_mono_fn(advance_clock_now)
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

    impl WasiHostTransport for AdvanceOnForwardTransport {}

    let (dropped_tx, dropped_rx) = futures_channel::oneshot::channel();
    let (policy, reasons) = record_rejections(
        ExactOriginPolicy::new("http://example.local")
            .expect("policy should build")
            .lifetime(Duration::from_secs(5)),
    );
    let host = WasiHttpHost::builder()
        .transport(AdvanceOnForwardTransport {
            advance_by: Duration::from_secs(5),
            worker_dropped: Arc::new(Mutex::new(Some(dropped_tx))),
        })
        .policy(policy)
        .build()
        .expect("host should build");

    let err = host
        .send_inner(request("http://example.local/empty".to_owned()), config())
        .await
        .expect_err("response arriving at or after deadline must be rejected");
    assert!(matches!(err, ErrorCode::HttpResponseTimeout));
    assert_eq!(
        reasons.lock().expect("observer lock").as_slice(),
        &[RejectionReason::Deadline]
    );
    tokio::time::timeout(Duration::from_secs(1), dropped_rx)
        .await
        .expect("post-receipt deadline rejection must abort and drop the transport worker")
        .expect("drop signal should fire");
}

#[tokio::test(start_paused = true)]
async fn deferred_forward_enforces_absolute_deadline() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::runtime::RuntimeCompletion;
    use crate::runtime::test_runtime::{DevPollRuntime, DevTcpConnector};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener should bind");
    let addr = listener.local_addr().expect("listener should have address");
    let _server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0_u8; 1024];
                let _ = stream.read(&mut buf).await;
                std::future::pending::<()>().await;
            });
        }
    });

    let upstream: http::Uri = format!("http://{addr}")
        .parse()
        .expect("upstream uri should parse");
    let make_native_req = |target_addr: std::net::SocketAddr, path: &str| {
        http::Request::builder()
            .method(http::Method::GET)
            .uri(format!("http://{target_addr}{path}"))
            .header(http::header::HOST, target_addr.to_string())
            .body(crate::body::box_send_body(
                Empty::<Bytes>::new().map_err(|never| match never {}),
            ))
            .expect("native request should build")
    };

    // 1. Pre-computed options (`timeout = 5s`, `deadline = t0 + 5s`) passed to
    //    `forward_wasi_http`, then deferred 4s before first poll: `cap_options_for_deadline`
    //    + `RaceDeadline` must expire at `t0 + 5s` (1s remaining), NOT `t0 + 9s`!
    let client = crate::HttpEngine::<DevPollRuntime, DevTcpConnector>::builder()
        .build()
        .expect("client");
    let t0 = DevPollRuntime::now();
    let deadline = client.clock().now().plus(Duration::from_secs(5));
    let options = HostForwardOptions {
        upstream,
        deadline: Some(deadline),
        timeout: Some(Duration::from_secs(5)),
        connect_timeout: Duration::from_secs(5),
        first_byte_timeout: Duration::from_secs(5),
        write_timeout: Some(Duration::from_secs(5)),
        read_timeout: Duration::from_secs(5),
    };
    let fut = client.forward_wasi_http(make_native_req(addr, "/deferred-4s"), options);
    tokio::time::advance(Duration::from_secs(4)).await;
    let err = fut
        .await
        .err()
        .expect("deferred forward_wasi_http should expire at absolute deadline");
    assert!(err.is_timeout(), "expected timeout error, got {err:?}");
    assert_eq!(
        DevPollRuntime::now(),
        t0 + Duration::from_secs(5),
        "forward_wasi_http must expire at exact absolute deadline, not deadline + deferral"
    );

    // 2. Pre-computed options deferred all the way to `deadline` before first
    //    poll fail immediately with `AioductError::Timeout` and zero TCP accepts
    //    (using an isolated listener so subtest 1's pending accept cannot race).
    let expired_accepts = Arc::new(AtomicUsize::new(0));
    let expired_accepts_server = Arc::clone(&expired_accepts);
    let expired_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("expired listener should bind");
    let expired_addr = expired_listener
        .local_addr()
        .expect("expired listener should have address");
    let _expired_server = tokio::spawn(async move {
        while expired_listener.accept().await.is_ok() {
            expired_accepts_server.fetch_add(1, Ordering::SeqCst);
        }
    });
    let t1 = DevPollRuntime::now();
    let deadline_expired = client.clock().now().plus(Duration::from_secs(5));
    let expired_options = HostForwardOptions {
        upstream: format!("http://{expired_addr}")
            .parse()
            .expect("expired upstream uri should parse"),
        deadline: Some(deadline_expired),
        timeout: Some(Duration::from_secs(5)),
        connect_timeout: Duration::from_secs(5),
        first_byte_timeout: Duration::from_secs(5),
        write_timeout: Some(Duration::from_secs(5)),
        read_timeout: Duration::from_secs(5),
    };
    let expired_fut = client.forward_wasi_http(
        make_native_req(expired_addr, "/deferred-5s"),
        expired_options,
    );
    tokio::time::advance(Duration::from_secs(5)).await;
    let err = expired_fut
        .await
        .err()
        .expect("already-expired deferred forward_wasi_http must fail immediately");
    assert!(matches!(err, crate::AioductError::Timeout), "got {err:?}");
    assert_eq!(DevPollRuntime::now(), t1 + Duration::from_secs(5));
    tokio::task::yield_now().await;
    assert_eq!(
        expired_accepts.load(Ordering::SeqCst),
        0,
        "expired forward_wasi_http must not open a TCP connection"
    );
}

#[tokio::test]
async fn shorter_guest_first_byte_timeout_before_host_deadline_omits_deadline_rejection() {
    use crate::runtime::test_runtime::{DevPollRuntime, DevTcpConnector};

    // Real wall-clock test: loopback TCP connect completes in sub-millisecond
    // time, well before `connect_timeout` (5s) and host `deadline` (5s), so
    // the shorter guest `first_byte_timeout` (30 ms) deterministically fires
    // `ConnectionReadTimeout` without emitting `RejectionReason::Deadline`.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener should bind");
    let addr = listener.local_addr().expect("listener should have address");
    let _server = tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0_u8; 1024];
        let _ = stream.read(&mut buf).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let (policy, reasons) = record_rejections(
        ExactOriginPolicy::new(&format!("http://{addr}"))
            .expect("policy should build")
            .lifetime(Duration::from_secs(5)),
    );
    let host = WasiHttpHost::builder()
        .transport(
            crate::HttpEngine::<DevPollRuntime, DevTcpConnector>::builder()
                .build()
                .expect("client"),
        )
        .policy(policy)
        .build()
        .expect("host should build");
    let mut guest_cfg = config();
    guest_cfg.first_byte_timeout = Some(Duration::from_millis(30));
    let err = host
        .send_inner(request(format!("http://{addr}/guest-timeout")), guest_cfg)
        .await
        .expect_err("shorter guest first_byte_timeout should fire before host deadline");
    assert!(
        matches!(err, ErrorCode::ConnectionReadTimeout),
        "got {err:?}"
    );
    assert!(
        reasons.lock().expect("observer lock").is_empty(),
        "shorter guest timeout must not record RejectionReason::Deadline"
    );
}

#[tokio::test]
async fn tokio_full_duplex_upload_aborts_at_absolute_deadline_without_clean_eof() {
    use crate::runtime::test_runtime::{DevPollRuntime, DevTcpConnector};

    // Full-duplex trickling POST hitting `options.deadline` after
    // `200 OK` headers arrive aborts the upload via `RequestDeadlineBody`
    // even though chunks trickle faster than `write_timeout` (no `0\r\n\r\n`
    // truncation). Runs with real wall-clock timers because loopback TCP I/O
    // must deliver the 200 headers before the deadline expires.
    let client = crate::HttpEngine::<DevPollRuntime, DevTcpConnector>::builder()
        .build()
        .expect("client");
    let duplex_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("duplex listener should bind");
    let duplex_addr = duplex_listener
        .local_addr()
        .expect("duplex listener should have address");
    let (duplex_done_tx, duplex_done_rx) = futures_channel::oneshot::channel();
    let _duplex_server = tokio::spawn(async move {
        let Ok((mut stream, _)) = duplex_listener.accept().await else {
            return;
        };
        let _ = stream.set_nodelay(true);
        let mut req_buf = Vec::new();
        let mut tmp = [0_u8; 1024];
        while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let Ok(n) = stream.read(&mut tmp).await else {
                break;
            };
            if n == 0 {
                break;
            }
            req_buf.extend_from_slice(&tmp[..n]);
        }
        let header_end = req_buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map_or(req_buf.len(), |pos| pos + 4);
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await;
        let _ = stream.flush().await;
        let mut tail = req_buf.split_off(header_end);
        while let Ok(n) = stream.read(&mut tmp).await {
            if n == 0 {
                break;
            }
            tail.extend_from_slice(&tmp[..n]);
        }
        let _ = duplex_done_tx.send(tail);
    });
    let trickle = futures_util::stream::unfold(true, |first| async move {
        if !first {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        Some((
            Ok::<Frame<Bytes>, crate::AioductError>(Frame::data(Bytes::from_static(b"x"))),
            false,
        ))
    });
    let duplex_req = http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("http://{duplex_addr}/tokio-duplex"))
        .header(http::header::HOST, duplex_addr.to_string())
        .body(crate::body::box_send_body(StreamBody::new(trickle)))
        .expect("duplex request should build");
    let duplex_deadline = client.clock().now().plus(Duration::from_millis(500));
    let duplex_options = HostForwardOptions {
        upstream: format!("http://{duplex_addr}")
            .parse()
            .expect("duplex upstream uri should parse"),
        deadline: Some(duplex_deadline),
        timeout: Some(Duration::from_secs(5)),
        connect_timeout: Duration::from_secs(5),
        first_byte_timeout: Duration::from_secs(5),
        write_timeout: Some(Duration::from_secs(5)),
        read_timeout: Duration::from_secs(5),
    };
    let duplex_resp = client
        .forward_wasi_http(duplex_req, duplex_options)
        .await
        .expect("tokio full-duplex 200 headers should arrive before deadline");
    assert_eq!(duplex_resp.response.status(), http::StatusCode::OK);
    let tail = tokio::time::timeout(Duration::from_secs(3), duplex_done_rx)
        .await
        .expect("tokio full-duplex upload must abort at deadline")
        .expect("duplex server should report tail");
    assert!(
        !tail.is_empty(),
        "trickled chunks should have arrived before deadline abort"
    );
    assert!(
        !tail.windows(5).any(|w| w == b"0\r\n\r\n"),
        "tokio deadline expiry must abort upload without sending clean chunked EOF: {tail:?}"
    );

    // Pre-deadline upstream premature EOF through `SendMode::forward_wasi_http`
    // with `deadline: Some(...)` preserves the non-timeout protocol error.
    let eof_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("eof listener should bind");
    let eof_addr = eof_listener
        .local_addr()
        .expect("eof listener should have address");
    let _eof_server = tokio::spawn(async move {
        let Ok((mut stream, _)) = eof_listener.accept().await else {
            return;
        };
        let mut buf = [0_u8; 1024];
        let _ = stream.read(&mut buf).await;
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhi")
            .await;
        let _ = stream.shutdown().await;
    });
    let eof_req = http::Request::builder()
        .method(http::Method::GET)
        .uri(format!("http://{eof_addr}/trunc"))
        .header(http::header::HOST, eof_addr.to_string())
        .body(crate::body::box_send_body(
            Empty::<Bytes>::new().map_err(|never| match never {}),
        ))
        .expect("eof req should build");
    let eof_resp = client
        .forward_wasi_http(
            eof_req,
            HostForwardOptions {
                upstream: format!("http://{eof_addr}").parse().expect("uri"),
                deadline: Some(client.clock().now().plus(Duration::from_secs(5))),
                timeout: Some(Duration::from_secs(5)),
                connect_timeout: Duration::from_secs(5),
                first_byte_timeout: Duration::from_secs(5),
                write_timeout: Some(Duration::from_secs(5)),
                read_timeout: Duration::from_secs(5),
            },
        )
        .await
        .expect("headers should arrive");
    let body_err = eof_resp
        .response
        .into_body()
        .collect()
        .await
        .expect_err("premature EOF must fail body collect");
    assert!(
        !body_err.is_timeout(),
        "pre-deadline premature EOF on SendMode must not become timeout: {body_err:?}"
    );
}

#[test]
fn deadline_body_notifies_deadline_rejection_when_inner_times_out_at_deadline() {
    use crate::runtime::fake::FakeRuntime;

    FakeRuntime::enter(|rt| {
        let clock = MonoClock::for_runtime::<FakeRuntime>();
        struct AdvanceAndErrBody {
            clock: crate::runtime::fake::FakeClock,
            advance_by: Duration,
            err: Option<ErrorCode>,
        }

        impl Body for AdvanceAndErrBody {
            type Data = Bytes;
            type Error = ErrorCode;

            fn poll_frame(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                if let Some(err) = self.err.take() {
                    self.clock.advance(self.advance_by);
                    return Poll::Ready(Some(Err(err)));
                }
                Poll::Ready(None)
            }
        }

        // 1. Inner returns timeout right as clock crosses deadline -> DeadlineBody
        //    emits RejectionReason::Deadline and returns HttpResponseTimeout.
        let reasons = Arc::new(Mutex::new(Vec::new()));
        let observed = reasons.clone();
        let observer: RejectionObserver = Arc::new(move |reason| {
            observed.lock().expect("observer lock").push(reason);
        });
        let deadline = clock.now().plus(Duration::from_secs(5));
        let mut body = std::pin::pin!(DeadlineBody::<_, FakeRuntime>::new(
            AdvanceAndErrBody {
                clock: rt.clock(),
                advance_by: Duration::from_secs(5),
                err: Some(ErrorCode::ConnectionReadTimeout),
            },
            clock,
            deadline,
            Some(observer.clone()),
        ));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            body.as_mut().poll_frame(&mut cx),
            Poll::Ready(Some(Err(ErrorCode::HttpResponseTimeout)))
        ));
        assert_eq!(
            reasons.lock().expect("observer lock").as_slice(),
            &[RejectionReason::Deadline]
        );

        // 1b. Inner returns `ConnectionWriteTimeout` (full-duplex upload write
        //     timeout derived from host deadline) right as clock crosses
        //     deadline -> also emits RejectionReason::Deadline and normalizes
        //     to HttpResponseTimeout.
        reasons.lock().expect("observer lock").clear();
        let deadline_w = clock.now().plus(Duration::from_secs(5));
        let mut body_w = std::pin::pin!(DeadlineBody::<_, FakeRuntime>::new(
            AdvanceAndErrBody {
                clock: rt.clock(),
                advance_by: Duration::from_secs(5),
                err: Some(ErrorCode::ConnectionWriteTimeout),
            },
            clock,
            deadline_w,
            Some(observer.clone()),
        ));
        assert!(matches!(
            body_w.as_mut().poll_frame(&mut cx),
            Poll::Ready(Some(Err(ErrorCode::HttpResponseTimeout)))
        ));
        assert_eq!(
            reasons.lock().expect("observer lock").as_slice(),
            &[RejectionReason::Deadline]
        );

        // 2. Inner returns a non-timeout error (BodyLimit) as clock crosses
        //    deadline -> preserved untouched with zero Deadline rejection.
        reasons.lock().expect("observer lock").clear();
        let deadline2 = clock.now().plus(Duration::from_secs(5));
        let mut body2 = std::pin::pin!(DeadlineBody::<_, FakeRuntime>::new(
            AdvanceAndErrBody {
                clock: rt.clock(),
                advance_by: Duration::from_secs(5),
                err: Some(ErrorCode::HttpResponseBodySize(Some(16))),
            },
            clock,
            deadline2,
            Some(observer),
        ));
        assert!(matches!(
            body2.as_mut().poll_frame(&mut cx),
            Poll::Ready(Some(Err(ErrorCode::HttpResponseBodySize(Some(16)))))
        ));
        assert!(reasons.lock().expect("observer lock").is_empty());
    });
}

#[cfg(feature = "compio")]
#[tokio::test]
async fn compio_host_transport_enforces_absolute_deadline_during_forward() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener should bind");
    let addr = listener.local_addr().expect("listener should have address");
    let _server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0_u8; 1024];
                let _ = stream.read(&mut buf).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            });
        }
    });

    let transport = CompioHostTransport::new().expect("compio transport should start");
    let upstream: http::Uri = format!("http://{addr}")
        .parse()
        .expect("upstream uri should parse");
    let make_native_req = |target_addr: std::net::SocketAddr, path: &str| {
        http::Request::builder()
            .method(http::Method::GET)
            .uri(format!("http://{target_addr}{path}"))
            .header(http::header::HOST, target_addr.to_string())
            .body(crate::body::box_send_body(
                Empty::<Bytes>::new().map_err(|never| match never {}),
            ))
            .expect("native request should build")
    };

    // 1. Stale 5s `options.timeout` with a 30 ms absolute `deadline` must be
    //    capped and raced down to `deadline` (well under 1500 ms), NOT 5s!
    let started = Instant::now();
    let options = HostForwardOptions {
        upstream,
        deadline: Some(transport.clock().now().plus(Duration::from_millis(30))),
        timeout: Some(Duration::from_secs(5)),
        connect_timeout: Duration::from_secs(5),
        first_byte_timeout: Duration::from_secs(5),
        write_timeout: Some(Duration::from_secs(5)),
        read_timeout: Duration::from_secs(5),
    };
    let err = transport
        .forward_wasi_http(make_native_req(addr, "/stale-timeout"), options)
        .await
        .err()
        .expect("compio forward should time out at absolute deadline despite stale 5s timeout");
    assert!(err.is_timeout(), "expected timeout error, got {err:?}");
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "compio forward must honor 30 ms deadline rather than stale 5s timeout (elapsed {:?})",
        started.elapsed()
    );

    // 2. Already-expired deadline with stale 5s timeout fails immediately with
    //    `AioductError::Timeout` and zero server accepts (isolated listener).
    let expired_accepts = Arc::new(AtomicUsize::new(0));
    let expired_accepts_server = Arc::clone(&expired_accepts);
    let expired_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("expired listener should bind");
    let expired_addr = expired_listener
        .local_addr()
        .expect("expired listener should have address");
    let _expired_server = tokio::spawn(async move {
        while expired_listener.accept().await.is_ok() {
            expired_accepts_server.fetch_add(1, Ordering::SeqCst);
        }
    });
    let expired_options = HostForwardOptions {
        upstream: format!("http://{expired_addr}")
            .parse()
            .expect("expired upstream uri should parse"),
        deadline: Some(transport.clock().now().minus(Duration::from_millis(1))),
        timeout: Some(Duration::from_secs(5)),
        connect_timeout: Duration::from_secs(5),
        first_byte_timeout: Duration::from_secs(5),
        write_timeout: Some(Duration::from_secs(5)),
        read_timeout: Duration::from_secs(5),
    };
    let err = transport
        .forward_wasi_http(make_native_req(expired_addr, "/expired"), expired_options)
        .await
        .err()
        .expect("already-expired compio forward must fail immediately");
    assert!(matches!(err, crate::AioductError::Timeout), "got {err:?}");
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        expired_accepts.load(Ordering::SeqCst),
        0,
        "expired compio forward must not connect to upstream"
    );

    // 3. Dropping a `HostResponse` whose upstream stalls on body bytes promptly
    //    cancels `pump_local_response_body` and closes the upstream connection
    //    well before the 5s `read_timeout`.
    let body_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("body listener should bind");
    let body_addr = body_listener
        .local_addr()
        .expect("body listener should have address");
    let (closed_tx, closed_rx) = futures_channel::oneshot::channel();
    let _body_server = tokio::spawn(async move {
        let Ok((mut stream, _)) = body_listener.accept().await else {
            return;
        };
        let mut buf = [0_u8; 1024];
        let _ = stream.read(&mut buf).await;
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
            .await;
        let _ = stream.flush().await;
        // Wait until the compio worker drops the upstream body and closes the socket.
        let _ = stream.read(&mut buf).await;
        let _ = closed_tx.send(());
    });
    let body_req = http::Request::builder()
        .method(http::Method::GET)
        .uri(format!("http://{body_addr}/stalled-body"))
        .header(http::header::HOST, body_addr.to_string())
        .body(crate::body::box_send_body(
            Empty::<Bytes>::new().map_err(|never| match never {}),
        ))
        .expect("body request should build");
    let body_options = HostForwardOptions {
        upstream: format!("http://{body_addr}")
            .parse()
            .expect("body upstream uri should parse"),
        deadline: None,
        timeout: Some(Duration::from_secs(5)),
        connect_timeout: Duration::from_secs(5),
        first_byte_timeout: Duration::from_secs(5),
        write_timeout: Some(Duration::from_secs(5)),
        read_timeout: Duration::from_secs(5),
    };
    let host_resp = transport
        .forward_wasi_http(body_req, body_options)
        .await
        .expect("stalled body response headers should arrive");
    drop(host_resp);
    tokio::time::timeout(Duration::from_millis(1500), closed_rx)
        .await
        .expect("dropping HostResponse must cancel compio response pump promptly")
        .expect("body server should observe socket close");

    // 4. Early upstream 413 response + close on a streaming POST with a
    //    pending request body must drop the request ChannelBody and terminate
    //    `body_pump` (`HostResponse.worker`) promptly instead of hanging.
    let early_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("early listener should bind");
    let early_addr = early_listener
        .local_addr()
        .expect("early listener should have address");
    let _early_server = tokio::spawn(async move {
        let Ok((mut stream, _)) = early_listener.accept().await else {
            return;
        };
        let mut buf = [0_u8; 1024];
        let _ = stream.read(&mut buf).await;
        let _ = stream
            .write_all(
                b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        let _ = stream.shutdown().await;
    });
    let early_req = http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("http://{early_addr}/early-413"))
        .header(http::header::HOST, early_addr.to_string())
        .body(pending_native_body())
        .expect("early request should build");
    let early_options = HostForwardOptions {
        upstream: format!("http://{early_addr}")
            .parse()
            .expect("early upstream uri should parse"),
        deadline: None,
        timeout: Some(Duration::from_secs(5)),
        connect_timeout: Duration::from_secs(5),
        first_byte_timeout: Duration::from_secs(5),
        write_timeout: Some(Duration::from_secs(5)),
        read_timeout: Duration::from_secs(5),
    };
    let early_resp = transport
        .forward_wasi_http(early_req, early_options)
        .await
        .expect("early 413 headers should arrive");
    assert_eq!(
        early_resp.response.status(),
        http::StatusCode::PAYLOAD_TOO_LARGE
    );
    let worker = early_resp
        .worker
        .expect("compio forward should attach request body_pump worker");
    tokio::time::timeout(Duration::from_millis(1500), worker)
        .await
        .expect("early response + socket close must terminate request body_pump promptly");

    // 5. Full-duplex trickling POST hitting `deadline` after headers arrive
    //    must abort the upload via `ChannelBody`'s absolute deadline (NOT
    //    per-frame `WriteTimeoutBody`, which resets on every trickled chunk,
    //    and NOT by sending a clean `0\r\n\r\n` terminator) and stop `body_pump`.
    let duplex_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("duplex listener should bind");
    let duplex_addr = duplex_listener
        .local_addr()
        .expect("duplex listener should have address");
    let (duplex_done_tx, duplex_done_rx) = futures_channel::oneshot::channel();
    let _duplex_server = tokio::spawn(async move {
        let Ok((mut stream, _)) = duplex_listener.accept().await else {
            return;
        };
        let _ = stream.set_nodelay(true);
        let mut req_buf = Vec::new();
        let mut tmp = [0_u8; 1024];
        while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let Ok(n) = stream.read(&mut tmp).await else {
                break;
            };
            if n == 0 {
                break;
            }
            req_buf.extend_from_slice(&tmp[..n]);
        }
        let header_end = req_buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map_or(req_buf.len(), |pos| pos + 4);
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await;
        let _ = stream.flush().await;
        // Read remaining bytes until client aborts the upload at deadline.
        let mut tail = req_buf.split_off(header_end);
        while let Ok(n) = stream.read(&mut tmp).await {
            if n == 0 {
                break;
            }
            tail.extend_from_slice(&tmp[..n]);
        }
        let _ = duplex_done_tx.send(tail);
    });
    let trickle = futures_util::stream::unfold(true, |first| async move {
        if !first {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        Some((
            Ok::<Frame<Bytes>, crate::AioductError>(Frame::data(Bytes::from_static(b"x"))),
            false,
        ))
    });
    let duplex_req = http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("http://{duplex_addr}/duplex-deadline"))
        .header(http::header::HOST, duplex_addr.to_string())
        .body(crate::body::box_send_body(StreamBody::new(trickle)))
        .expect("duplex request should build");
    let duplex_options = HostForwardOptions {
        upstream: format!("http://{duplex_addr}")
            .parse()
            .expect("duplex upstream uri should parse"),
        deadline: Some(transport.clock().now().plus(Duration::from_millis(500))),
        timeout: Some(Duration::from_secs(5)),
        connect_timeout: Duration::from_secs(5),
        first_byte_timeout: Duration::from_secs(5),
        write_timeout: Some(Duration::from_secs(5)),
        read_timeout: Duration::from_secs(5),
    };
    let duplex_resp = transport
        .forward_wasi_http(duplex_req, duplex_options)
        .await
        .expect("duplex 200 headers should arrive before deadline");
    let duplex_worker = duplex_resp
        .worker
        .expect("compio forward should attach request body_pump worker");
    tokio::time::timeout(Duration::from_secs(3), duplex_worker)
        .await
        .expect("full-duplex upload must stop body_pump at deadline");
    let tail = tokio::time::timeout(Duration::from_secs(3), duplex_done_rx)
        .await
        .expect("full-duplex upload must close upstream socket at deadline")
        .expect("duplex server should report upload tail");
    assert!(
        !tail.is_empty(),
        "trickled chunks should have arrived before deadline abort (proving WriteTimeoutBody did not fire)"
    );
    assert!(
        !tail.windows(5).any(|w| w == b"0\r\n\r\n"),
        "deadline expiry must abort upload, never send a clean chunked EOF terminator: {tail:?}"
    );

    // 6. Dropping the `forward_wasi_http` future while the upstream is stalled
    //    (with no deadline and 5s timeout) must cancel `forward_compio_request`
    //    and close the upstream socket promptly.
    let cancel_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("cancel listener should bind");
    let cancel_addr = cancel_listener
        .local_addr()
        .expect("cancel listener should have address");
    let (accepted_tx, accepted_rx) = futures_channel::oneshot::channel();
    let (cancel_closed_tx, cancel_closed_rx) = futures_channel::oneshot::channel();
    let _cancel_server = tokio::spawn(async move {
        let Ok((mut stream, _)) = cancel_listener.accept().await else {
            return;
        };
        let mut buf = [0_u8; 1024];
        let _ = stream.read(&mut buf).await;
        let _ = accepted_tx.send(());
        let _ = stream.read(&mut buf).await;
        let _ = cancel_closed_tx.send(());
    });
    let cancel_req = http::Request::builder()
        .method(http::Method::GET)
        .uri(format!("http://{cancel_addr}/cancel-caller"))
        .header(http::header::HOST, cancel_addr.to_string())
        .body(crate::body::box_send_body(
            Empty::<Bytes>::new().map_err(|never| match never {}),
        ))
        .expect("cancel request should build");
    let cancel_options = HostForwardOptions {
        upstream: format!("http://{cancel_addr}")
            .parse()
            .expect("cancel upstream uri should parse"),
        deadline: None,
        timeout: Some(Duration::from_secs(5)),
        connect_timeout: Duration::from_secs(5),
        first_byte_timeout: Duration::from_secs(5),
        write_timeout: Some(Duration::from_secs(5)),
        read_timeout: Duration::from_secs(5),
    };
    let mut cancel_fut = transport.forward_wasi_http(cancel_req, cancel_options);
    tokio::select! {
        _ = &mut cancel_fut => panic!("stalled upstream should not complete before cancel"),
        res = tokio::time::timeout(Duration::from_millis(1500), accepted_rx) => {
            res.expect("upstream should accept request").expect("accepted_tx");
        }
    }
    drop(cancel_fut);
    tokio::time::timeout(Duration::from_millis(1500), cancel_closed_rx)
        .await
        .expect("dropping forward_wasi_http must cancel compio worker promptly")
        .expect("cancel server should observe socket close");

    // 7. Streaming response body aborted mid-stream by host deadline through
    //    CompioHostTransport + WasiHttpHost must return `HttpResponseTimeout`
    //    and record `[RejectionReason::Deadline]` (never a truncated `Ok`).
    let trunc_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("trunc listener should bind");
    let trunc_addr = trunc_listener
        .local_addr()
        .expect("trunc listener should have address");
    let _trunc_server = tokio::spawn(async move {
        let Ok((mut stream, _)) = trunc_listener.accept().await else {
            return;
        };
        let _ = stream.set_nodelay(true);
        let mut buf = [0_u8; 1024];
        let _ = stream.read(&mut buf).await;
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial")
            .await;
        let _ = stream.flush().await;
        std::future::pending::<()>().await;
    });
    let (trunc_policy, trunc_reasons) = record_rejections(
        ExactOriginPolicy::new(&format!("http://{trunc_addr}"))
            .expect("policy should build")
            .lifetime(Duration::from_millis(500)),
    );
    let trunc_host = WasiHttpHost::builder()
        .transport(transport)
        .policy(trunc_policy)
        .build()
        .expect("host should build");
    let incoming = trunc_host
        .send_inner(request(format!("http://{trunc_addr}/partial")), config())
        .await
        .expect("headers should arrive before deadline");
    let err = incoming
        .resp
        .into_body()
        .collect()
        .await
        .expect_err("mid-body compio deadline must fail, never return truncated Ok");
    assert!(matches!(err, ErrorCode::HttpResponseTimeout), "got {err:?}");
    assert_eq!(
        trunc_reasons.lock().expect("observer lock").as_slice(),
        &[RejectionReason::Deadline]
    );

    // 8. Dropping `WasiHttpHost` / `CompioHostTransport` after receiving headers
    //    (before the response body finishes) keeps the worker runtime alive
    //    until the streaming response completes cleanly to EOF.
    let drain_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("drain listener should bind");
    let drain_addr = drain_listener
        .local_addr()
        .expect("drain listener should have address");
    let _drain_server = tokio::spawn(async move {
        let Ok((mut stream, _)) = drain_listener.accept().await else {
            return;
        };
        let mut buf = [0_u8; 1024];
        let _ = stream.read(&mut buf).await;
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello ")
            .await;
        let _ = stream.flush().await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        let _ = stream.write_all(b"world").await;
        let _ = stream.flush().await;
    });
    let drain_transport = CompioHostTransport::new().expect("drain compio transport should start");
    let drain_policy =
        ExactOriginPolicy::new(&format!("http://{drain_addr}")).expect("drain policy should build");
    let drain_host = WasiHttpHost::builder()
        .transport(drain_transport)
        .policy(drain_policy)
        .build()
        .expect("drain host should build");
    // `send_inner` consumes `drain_host` (the sole owner of `drain_transport`).
    let drain_incoming = drain_host
        .send_inner(request(format!("http://{drain_addr}/drain")), config())
        .await
        .expect("drain headers should arrive");
    let collected = drain_incoming
        .resp
        .into_body()
        .collect()
        .await
        .expect("streaming response body must finish cleanly after transport drop")
        .to_bytes();
    assert_eq!(&collected[..], b"hello world");

    // 9. Dropping `WasiHttpHost` / `CompioHostTransport` after receiving a short
    //    `200 OK` response on a full-duplex streaming POST keeps the worker
    //    alive until the in-flight upload finishes cleanly.
    let upload_drain_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("upload drain listener should bind");
    let upload_drain_addr = upload_drain_listener
        .local_addr()
        .expect("upload drain listener should have address");
    let (upload_rx_tx, upload_rx_rx) = futures_channel::oneshot::channel();
    let _upload_drain_server = tokio::spawn(async move {
        let Ok((mut stream, _)) = upload_drain_listener.accept().await else {
            return;
        };
        let _ = stream.set_nodelay(true);
        let mut req_buf = Vec::new();
        let mut tmp = [0_u8; 1024];
        while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let Ok(n) = stream.read(&mut tmp).await else {
                break;
            };
            if n == 0 {
                break;
            }
            req_buf.extend_from_slice(&tmp[..n]);
        }
        let header_end = req_buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map_or(req_buf.len(), |pos| pos + 4);
        // Return a tiny 2-byte response immediately so `pump_local_response_body`
        // finishes and drops its own active guard before the upload completes.
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await;
        let _ = stream.flush().await;
        let mut body_tail = req_buf.split_off(header_end);
        while !body_tail.windows(5).any(|w| w == b"0\r\n\r\n") {
            let Ok(n) = stream.read(&mut tmp).await else {
                break;
            };
            if n == 0 {
                break;
            }
            body_tail.extend_from_slice(&tmp[..n]);
        }
        let _ = upload_rx_tx.send(body_tail);
    });
    let upload_transport =
        CompioHostTransport::new().expect("upload drain compio transport should start");
    let upload_policy = ExactOriginPolicy::new(&format!("http://{upload_drain_addr}"))
        .expect("upload drain policy should build");
    let upload_host = WasiHttpHost::builder()
        .transport(upload_transport)
        .policy(upload_policy)
        .build()
        .expect("upload drain host should build");
    // Gate 20 post-response chunks (> BODY_CHANNEL_CAPACITY = 16) behind
    // `release_final_tx` signaled AFTER `upload_host` has been dropped and the
    // short `200 OK` response body has been collected, deterministically
    // saturating the bounded channel before `Eof` and proving the worker stays
    // alive for the upload and flushes `0\r\n\r\n` onto the wire.
    const POST_GATE_CHUNKS: usize = 20;
    let (release_final_tx, release_final_rx) = futures_channel::oneshot::channel::<()>();
    let upload_stream = futures_util::stream::unfold(
        (0_usize, Some(release_final_rx)),
        |(step, mut gate)| async move {
            match step {
                0 | 1 => Some((
                    Ok::<Frame<Bytes>, ErrorCode>(Frame::data(Bytes::from_static(b"part"))),
                    (step + 1, gate),
                )),
                2 => {
                    if let Some(rx) = gate.take() {
                        let _ = rx.await;
                    }
                    Some((
                        Ok::<Frame<Bytes>, ErrorCode>(Frame::data(Bytes::from_static(b"part"))),
                        (step + 1, None),
                    ))
                }
                s if s < 2 + POST_GATE_CHUNKS => Some((
                    Ok::<Frame<Bytes>, ErrorCode>(Frame::data(Bytes::from_static(b"part"))),
                    (s + 1, None),
                )),
                _ => None,
            }
        },
    );
    let upload_req = hyper::Request::builder()
        .method(http::Method::POST)
        .uri(format!("http://{upload_drain_addr}/duplex-drain"))
        .body(StreamBody::new(upload_stream).boxed_unsync())
        .expect("upload drain request should build");
    // `send_inner` consumes `upload_host` (sole owner of `upload_transport`).
    let upload_incoming = upload_host
        .send_inner(upload_req, config())
        .await
        .expect("duplex drain 200 headers should arrive");
    let resp_bytes = upload_incoming
        .resp
        .into_body()
        .collect()
        .await
        .expect("short duplex response should collect")
        .to_bytes();
    assert_eq!(&resp_bytes[..], b"ok");
    let _ = release_final_tx.send(());
    let upload_worker = upload_incoming
        .worker
        .expect("compio duplex response should carry upload worker");
    tokio::time::timeout(Duration::from_secs(3), upload_worker)
        .await
        .expect("upload worker should complete cleanly after transport drop");
    let uploaded = tokio::time::timeout(Duration::from_secs(3), upload_rx_rx)
        .await
        .expect("server should receive full chunked upload after transport drop")
        .expect("upload drain server should report body");
    assert!(
        uploaded.windows(4).filter(|w| *w == b"part").count() == 2 + POST_GATE_CHUNKS
            && uploaded.windows(5).any(|w| w == b"0\r\n\r\n"),
        "full-duplex upload must finish cleanly after transport drop: {uploaded:?}"
    );

    // 10. Pre-deadline streaming request-body and response-body errors flow
    //     through `pump_send_body` and `pump_local_response_body` without
    //     misclassification as deadline timeouts.
    let err_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("err listener should bind");
    let err_addr = err_listener
        .local_addr()
        .expect("err listener should have address");
    let _err_server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = err_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0_u8; 1024];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req_head = String::from_utf8_lossy(&buf[..n]);
                if req_head.contains("/resp-eof") {
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhi")
                        .await;
                    let _ = stream.shutdown().await;
                } else {
                    while let Ok(k) = stream.read(&mut buf).await {
                        if k == 0 {
                            break;
                        }
                    }
                }
            });
        }
    });
    let err_transport = CompioHostTransport::new().expect("err compio transport should start");
    let (err_policy, err_reasons) = record_rejections(
        ExactOriginPolicy::new(&format!("http://{err_addr}"))
            .expect("err policy should build")
            .body_limit(4)
            .lifetime(Duration::from_secs(5)),
    );
    let err_host = WasiHttpHost::builder()
        .transport(err_transport)
        .policy(err_policy)
        .build()
        .expect("err host should build");

    // 10a. Streaming request exceeding `body_limit` forwards `HttpRequestBodySize`.
    let big_stream = futures_util::stream::iter([
        Ok::<Frame<Bytes>, ErrorCode>(Frame::data(Bytes::from_static(b"123"))),
        Ok::<Frame<Bytes>, ErrorCode>(Frame::data(Bytes::from_static(b"456"))),
    ]);
    let big_req = hyper::Request::builder()
        .method(http::Method::POST)
        .uri(format!("http://{err_addr}/upload-limit"))
        .body(StreamBody::new(big_stream).boxed_unsync())
        .expect("big req should build");
    let req_err = err_host
        .clone()
        .send_inner(big_req, config())
        .await
        .expect_err("oversized streaming POST should fail with body limit");
    assert!(
        matches!(req_err, ErrorCode::HttpRequestBodySize(Some(4))),
        "got {req_err:?}"
    );
    assert_eq!(
        err_reasons.lock().expect("observer lock").as_slice(),
        &[RejectionReason::BodyLimit]
    );

    // 10b. Upstream premature EOF on streaming response before deadline forwards
    //      a non-timeout protocol error with zero Deadline rejection.
    err_reasons.lock().expect("observer lock").clear();
    let eof_incoming = err_host
        .send_inner(request(format!("http://{err_addr}/resp-eof")), config())
        .await
        .expect("truncated response headers should arrive");
    let resp_err = eof_incoming
        .resp
        .into_body()
        .collect()
        .await
        .expect_err("premature upstream EOF must fail body read");
    assert!(
        !matches!(resp_err, ErrorCode::HttpResponseTimeout),
        "pre-deadline premature EOF must not become HttpResponseTimeout: {resp_err:?}"
    );
    assert!(
        err_reasons.lock().expect("observer lock").is_empty(),
        "pre-deadline premature EOF must not record RejectionReason::Deadline"
    );
}
