use super::*;
#[cfg(any(feature = "tokio", feature = "smol"))]
use crate::pool::{ActiveStreamPermit, ConnectionPool, PoolKey};

// QPACK static table index 63 = `:status: 100` (RFC 9204 Appendix A): 6-bit
// prefix integer 63 encodes as two bytes `0xff, 0x00` (RFC 9204 §4.5.2),
// preceded by required insert count `0x00` and delta base `0x00`.
// Frame: HEADERS(0x01), len=4.
const INTERIM_100_HEADERS: &[u8] = &[0x01, 0x04, 0x00, 0x00, 0xff, 0x00];

#[cfg(any(feature = "tokio", feature = "smol"))]
enum PeerResponse {
    Complete,
    Reset { after_headers: bool },
    Pending(H3ReplayEvidence),
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn stop_after_handoff<R: RuntimePoll>(code: u32, blocked_write: bool, reply: PeerResponse) {
    let (_endpoint, connection, peer) = pair::<R>(16).await;
    let mut pooled = connect_h3::<R>(connection, None).await.unwrap();
    // A delivered upload would leave a second slot available. A stopped
    // upload retires the connection after the live response is released.
    let pool = ConnectionPool::for_runtime::<R>()
        .with_max_active_streams_per_connection(std::num::NonZeroUsize::new(2));
    let key = PoolKey::new(http::uri::Scheme::HTTPS, "localhost".parse().unwrap());
    R::spawn_send(pool.track_exchanges(&key, &mut pooled, true));
    let Some(ActiveStreamPermit::H3(lease)) = pooled.take_active_stream_permit() else {
        unreachable!()
    };
    let group = pooled.task_group.clone().unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };
    let mut control = peer.open_uni().await.unwrap();
    control.write_all(&[0, 4, 0]).await.unwrap(); // control stream, empty SETTINGS

    let (started, polling) = oneshot::channel();
    let (produce, first) = oneshot::channel::<Bytes>();
    let (mut tail, remaining) = oneshot::channel::<Bytes>();
    let tail_polls = Arc::new(AtomicUsize::new(0));
    let count = tail_polls.clone();
    let frames = futures_util::stream::once(async move {
        started.send(()).unwrap();
        Ok(http_body::Frame::data(first.await.unwrap()))
    })
    .chain(futures_util::stream::once(async move {
        count.fetch_add(1, Ordering::SeqCst);
        Ok(http_body::Frame::data(remaining.await.unwrap()))
    }));
    let uri: http::Uri = "https://localhost/stop".parse().unwrap();
    let request = http::Request::post(&uri)
        .body(crate::body::box_send_body(http_body_util::StreamBody::new(
            frames,
        )))
        .unwrap();
    let mut sending = Box::pin(crate::h3_transport::send_request_pooled::<R, _>(
        sender,
        request,
        uri,
        None,
        Some(lease),
        || {},
    ));
    let mut received_headers = std::pin::pin!(async {
        let pair = peer.accept_bi().await.unwrap();
        polling.await.unwrap();
        pair
    });
    let (mut send, mut recv) = std::future::poll_fn(|cx| {
        assert!(sending.as_mut().poll(cx).is_pending());
        received_headers.as_mut().poll(cx)
    })
    .await;
    if blocked_write {
        // Only 4 KiB of stream credit. Read into the large DATA frame, then
        // stop while its write is pending and the next body frame is unpolled.
        produce.send(Bytes::from(vec![0xab; 128 * 1024])).unwrap();
        let mut prefix = [0; 1024];
        recv.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix[1000..], &[0xab; 24]);
    }
    recv.stop(quinn_proto::VarInt::from_u32(code)).unwrap();
    tail.cancellation().await;
    assert_eq!(tail_polls.load(Ordering::SeqCst), 0);

    let response_prefix = [1, 3, 0, 0, 0xd9, 0, 8]; // :status 200, DATA(8)
    match reply {
        PeerResponse::Complete => {
            // Wait for QUIC to acknowledge the entire response before the
            // caller gets to observe either half of the exchange.
            send.write_all(&response_prefix).await.unwrap();
            send.write_all(b"complete").await.unwrap();
            send.finish().unwrap();
            assert_eq!(send.stopped().await.unwrap(), None);
            let response = sending.await.unwrap_or_else(|outcome| {
                let error = outcome.into_error();
                panic!("STOP_SENDING({code:#x}), blocked_write={blocked_write}: {error:?}")
            });
            assert_eq!(response.status(), http::StatusCode::OK);
            assert!(!group.is_closing());
            assert_eq!(response.bytes().await.unwrap().as_ref(), b"complete");
        }
        PeerResponse::Reset { after_headers } => {
            let response = if after_headers {
                send.write_all(&response_prefix).await.unwrap();
                send.write_all(b"part").await.unwrap();
                let response = sending.as_mut().await.unwrap();
                assert_eq!(response.status(), http::StatusCode::OK);
                Some(response)
            } else {
                None
            };
            let reset = H3Code::H3_REQUEST_INCOMPLETE;
            send.reset(quinn_proto::VarInt::from_u64(reset.value()).unwrap())
                .unwrap();
            let error = match response {
                Some(response) => response.bytes().await.unwrap_err(),
                None => match sending.await.err().unwrap() {
                    crate::h3_transport::H3SendOutcome::Failed(error) => error,
                    crate::h3_transport::H3SendOutcome::Recovered { .. }
                    | crate::h3_transport::H3SendOutcome::ZeroRttRejected => {
                        panic!("stop after handoff must not recover the one-shot body")
                    }
                },
            };
            assert!(
                matches!(
                    error.http_protocol(),
                    Some(crate::HttpProtocolError::Http3StreamReset { code, .. })
                        if *code == reset.value()
                ),
                "{error:?}"
            );
            assert_eq!(replay_evidence(&error), Some(H3ReplayEvidence::Ambiguous));
        }
        PeerResponse::Pending(expected) => {
            // A peer can signal the error while its response direction is open.
            let error = match sending.await.err().unwrap() {
                crate::h3_transport::H3SendOutcome::Failed(error) => error,
                crate::h3_transport::H3SendOutcome::Recovered { .. }
                | crate::h3_transport::H3SendOutcome::ZeroRttRejected => {
                    panic!("stop after handoff must not recover the one-shot body")
                }
            };
            assert!(
                matches!(
                    error.http_protocol(),
                    Some(crate::HttpProtocolError::Http3StreamReset { code: received, .. })
                        if *received == u64::from(code)
                ),
                "{error:?}"
            );
            assert_eq!(replay_evidence(&error), Some(expected));
            assert!(!connection_is_unusable(&error));
            assert!(!is_endpoint_failure(&error));
        }
    }
    group.drained().await;
    assert!(group.retired_by_pool());
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn cases<R: RuntimePoll>() {
    for blocked_write in [false, true] {
        for (code, reply) in [
            (0x100, PeerResponse::Complete),
            (0x107, PeerResponse::Complete),
            (0x10c, PeerResponse::Complete),
            (0x10e, PeerResponse::Complete),
            (0x21, PeerResponse::Complete),
            (0xdead, PeerResponse::Complete),
            (
                0x10c,
                PeerResponse::Reset {
                    after_headers: false,
                },
            ),
            (
                0xdead,
                PeerResponse::Reset {
                    after_headers: false,
                },
            ),
            (
                0xdead,
                PeerResponse::Reset {
                    after_headers: true,
                },
            ),
            (
                0x10b,
                PeerResponse::Pending(H3ReplayEvidence::ProvenUnprocessed),
            ),
            (
                0x110,
                PeerResponse::Pending(H3ReplayEvidence::VersionFallback),
            ),
        ] {
            within::<R, _>(stop_after_handoff::<R>(code, blocked_write, reply)).await;
        }
    }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_peer_stop_after_upload_handoff() {
    cases::<TokioRuntime>().await;
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multiworker_peer_stop_after_upload_handoff() {
    cases::<TokioRuntime>().await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_peer_stop_after_upload_handoff() {
    smol::block_on(cases::<crate::runtime::SmolRuntime>());
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn check_interim_1xx_rejection<R: RuntimePoll>() {
    // Both response-side RESET_STREAM(H3_REQUEST_REJECTED) and request-side
    // STOP_SENDING(H3_REQUEST_REJECTED) after a 100 Continue interim response
    // must surface `Http3AmbiguousRejection` (preserving wire code 0x10b) and
    // downgrade replay evidence from ProvenUnprocessed to Ambiguous.
    for via_stop_sending in [false, true] {
        let (_endpoint, connection, peer) = pair::<R>(16).await;
        let mut pooled = connect_h3::<R>(connection, None).await.unwrap();
        let HttpConnection::H3(sender) = &mut pooled.conn else {
            unreachable!()
        };
        let mut control = peer.open_uni().await.unwrap();
        control.write_all(&[0, 4, 0]).await.unwrap(); // control stream, empty SETTINGS

        let uri: http::Uri = "https://localhost/interim-reject".parse().unwrap();
        let mut _hold_upload = None;
        let request = if via_stop_sending {
            let (tx, rx) = oneshot::channel::<Bytes>();
            _hold_upload = Some(tx);
            let body = futures_util::stream::once(async move {
                Ok::<_, crate::AioductError>(http_body::Frame::data(rx.await.unwrap_or_default()))
            });
            http::Request::post(&uri)
                .body(crate::body::box_send_body(http_body_util::StreamBody::new(
                    body,
                )))
                .unwrap()
        } else {
            http::Request::post(&uri)
                .body(crate::body::box_send_body(
                    http_body_util::Full::new(Bytes::from_static(b"non-idempotent"))
                        .map_err(|never| match never {}),
                ))
                .unwrap()
        };

        let server_future = async move {
            let (mut send, mut recv) = peer.accept_bi().await.unwrap();
            send.write_all(INTERIM_100_HEADERS).await.unwrap();
            // Let the client receive and decode the 100 Continue HEADERS frame
            // before terminating the stream; in QUIC an immediate RESET_STREAM
            // can discard unacknowledged STREAM data before delivery.
            R::sleep(Duration::from_millis(50)).await;
            if via_stop_sending {
                recv.stop(quinn_proto::VarInt::from_u32(
                    crate::HttpProtocolError::H3_REQUEST_REJECTED as u32,
                ))
                .unwrap();
            } else {
                send.reset(quinn_proto::VarInt::from_u32(
                    crate::HttpProtocolError::H3_REQUEST_REJECTED as u32,
                ))
                .unwrap();
            }
            (send, recv)
        };

        let (result, _keep_peer) = futures_util::future::join(
            crate::h3_transport::send_request_pooled::<R, _>(
                sender,
                request,
                uri,
                None,
                None,
                || {},
            ),
            server_future,
        )
        .await;
        let error = match result {
            Err(crate::h3_transport::H3SendOutcome::Failed(error)) => error,
            Err(
                crate::h3_transport::H3SendOutcome::Recovered { .. }
                | crate::h3_transport::H3SendOutcome::ZeroRttRejected,
            ) => {
                panic!("1xx + H3_REQUEST_REJECTED must not recover the request")
            }
            Ok(_) => panic!("1xx + H3_REQUEST_REJECTED must fail"),
        };

        assert!(
            matches!(
                error.http_protocol(),
                Some(crate::HttpProtocolError::Http3AmbiguousRejection {
                    code: crate::HttpProtocolError::H3_REQUEST_REJECTED,
                    ..
                })
            ),
            "via_stop_sending={via_stop_sending}: expected Http3AmbiguousRejection(0x10b), got {error:?}"
        );
        assert_eq!(
            replay_evidence(&error),
            Some(H3ReplayEvidence::Ambiguous),
            "via_stop_sending={via_stop_sending}: {error:?}"
        );
        assert!(!connection_is_unusable(&error), "{error:?}");
        assert!(!crate::retry::is_retryable_error(&error), "{error:?}");
    }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn interim_1xx_followed_by_h3_request_rejected_is_never_proven_unprocessed() {
    within::<TokioRuntime, _>(check_interim_1xx_rejection::<TokioRuntime>()).await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_interim_1xx_followed_by_h3_request_rejected_is_never_proven_unprocessed() {
    smol::block_on(within::<crate::runtime::SmolRuntime, _>(
        check_interim_1xx_rejection::<crate::runtime::SmolRuntime>(),
    ));
}

#[tokio::test]
async fn contradictory_stop_sending_rejected_and_response_cancelled_is_not_proven_unprocessed() {
    let (_endpoint, connection, peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DevPollRuntime>(connection, None)
        .await
        .unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };
    let mut control = peer.open_uni().await.unwrap();
    control.write_all(&[0, 4, 0]).await.unwrap();

    let (started, polling) = oneshot::channel();
    let (mut tail, remaining) = oneshot::channel::<Bytes>();
    let frames = futures_util::stream::once(async move {
        started.send(()).unwrap();
        Ok::<_, crate::AioductError>(http_body::Frame::data(remaining.await.unwrap_or_default()))
    });
    let uri: http::Uri = "https://localhost/contradictory-reject".parse().unwrap();
    let request = http::Request::post(&uri)
        .body(crate::body::box_send_body(http_body_util::StreamBody::new(
            frames,
        )))
        .unwrap();

    // Pause polling `sending` right after upload supervision starts so we can
    // deterministically populate `result_receiver` with `STOP_SENDING(H3_REQUEST_REJECTED)`
    // AND deliver `RESET_STREAM(H3_REQUEST_CANCELLED)` to Quinn's receive buffer
    // before resuming `sending`, guaranteeing `RequestProgress::Upload(Err)` ->
    // `now_or_never(&mut receive_response)` -> `Some(Err(H3_REQUEST_CANCELLED))`.
    let mut sending = Box::pin(
        crate::h3_transport::send_request_pooled::<DevPollRuntime, _>(
            sender,
            request,
            uri,
            None,
            None,
            || {},
        ),
    );
    let mut accepted = std::pin::pin!(async {
        let pair = peer.accept_bi().await.unwrap();
        polling.await.unwrap();
        pair
    });
    let (mut send, mut recv) = std::future::poll_fn(|cx| {
        assert!(sending.as_mut().poll(cx).is_pending());
        accepted.as_mut().poll(cx)
    })
    .await;

    recv.stop(quinn_proto::VarInt::from_u32(
        crate::HttpProtocolError::H3_REQUEST_REJECTED as u32,
    ))
    .unwrap();
    // Waiting for `tail` cancellation proves `supervise_upload` already
    // observed STOP_SENDING(H3_REQUEST_REJECTED), dropped the body, and sent
    // `Err(UploadFailure)` to `result_receiver`.
    tail.cancellation().await;

    let cancelled_code = H3Code::H3_REQUEST_CANCELLED.value();
    send.reset(quinn_proto::VarInt::from_u64(cancelled_code).unwrap())
        .unwrap();
    // Let Quinn deliver RESET_STREAM(H3_REQUEST_CANCELLED) to the client side
    // while `sending` is paused, then resume `sending` (which polls
    // `result_receiver` before `receive_response`).
    tokio::time::sleep(Duration::from_millis(30)).await;

    let error = match sending.await {
        Err(crate::h3_transport::H3SendOutcome::Failed(error)) => error,
        Err(
            crate::h3_transport::H3SendOutcome::Recovered { .. }
            | crate::h3_transport::H3SendOutcome::ZeroRttRejected,
        ) => {
            panic!("contradictory reset after handoff must not recover")
        }
        Ok(_) => panic!("contradictory stream reset must fail"),
    };

    assert!(
        matches!(
            error.http_protocol(),
            Some(crate::HttpProtocolError::Http3StreamReset { code, .. })
                if *code == cancelled_code
        ),
        "expected response-stream H3_REQUEST_CANCELLED to override upload STOP_SENDING(H3_REQUEST_REJECTED), got {error:?}"
    );
    assert_eq!(
        replay_evidence(&error),
        Some(H3ReplayEvidence::Ambiguous),
        "contradictory response H3_REQUEST_CANCELLED must override upload STOP_SENDING(H3_REQUEST_REJECTED): {error:?}"
    );
}

#[tokio::test]
async fn client_does_not_auto_replay_post_after_interim_1xx_and_h3_request_rejected() {
    let server = endpoint::<DevPollRuntime>(16, 16);
    let addr = server.local_addr().unwrap();
    let streams_accepted = Arc::new(AtomicUsize::new(0));
    let server_count = Arc::clone(&streams_accepted);

    let server_task = tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            let server_count = Arc::clone(&server_count);
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                let Ok(mut control) = conn.open_uni().await else {
                    return;
                };
                let _ = control.write_all(&[0, 4, 0]).await;
                while let Ok((mut send, _recv)) = conn.accept_bi().await {
                    server_count.fetch_add(1, Ordering::SeqCst);
                    if send.write_all(INTERIM_100_HEADERS).await.is_err() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let _ = send.reset(quinn_proto::VarInt::from_u32(
                        crate::HttpProtocolError::H3_REQUEST_REJECTED as u32,
                    ));
                }
            });
        }
    });

    let client = TestClient::builder()
        .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(crate::Http3Mode::Strict)
        .http3_config(crate::Http3Config::new().initial_rtt(Duration::from_millis(10)))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let err = client
        .post(&format!("https://127.0.0.1:{}/charge", addr.port()))
        .unwrap()
        .body("order-123")
        .send()
        .await
        .expect_err("POST after 1xx + H3_REQUEST_REJECTED must fail without replay");
    assert!(
        matches!(
            err.http_protocol(),
            Some(crate::HttpProtocolError::Http3AmbiguousRejection {
                code: crate::HttpProtocolError::H3_REQUEST_REJECTED,
                ..
            })
        ),
        "expected Http3AmbiguousRejection(0x10b) after 1xx + H3_REQUEST_REJECTED, got {err:?}"
    );
    assert_eq!(
        replay_evidence(&err),
        Some(H3ReplayEvidence::Ambiguous),
        "{err:?}"
    );
    assert_eq!(
        streams_accepted.load(Ordering::SeqCst),
        1,
        "non-idempotent POST must NOT be auto-replayed after 100 Continue + H3_REQUEST_REJECTED"
    );
    drop(client);
    server_task.abort();
}

#[tokio::test]
async fn stop_sending_before_finish_classifies_as_peer_stopped_and_delivers_response() {
    // When the peer sends STOP_SENDING(0) right after reading request headers
    // (before the client calls `finish()`), `H3RequestSendStream::finish()`
    // must classify `FinishRejection::Stopped(code)` as
    // `StreamWriteRejection::PeerStopped` so the complete HTTP response is
    // delivered cleanly rather than failing with an unstructured stream error.
    let (_endpoint, connection, peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DevPollRuntime>(connection, None)
        .await
        .unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };
    let mut control = peer.open_uni().await.unwrap();
    control.write_all(&[0, 4, 0]).await.unwrap();

    let (ready_tx, ready_rx) = oneshot::channel::<()>();
    let body = futures_util::stream::once(async move {
        let _ = ready_rx.await;
        // Emit an empty trailing chunk so the upload reaches `finish()` only
        // after peer `STOP_SENDING(0)` has already arrived at the QUIC stream.
        Ok::<_, crate::AioductError>(http_body::Frame::data(Bytes::new()))
    });
    let uri: http::Uri = "https://localhost/early-stop-finish".parse().unwrap();
    let request = http::Request::post(&uri)
        .body(crate::body::box_send_body(http_body_util::StreamBody::new(
            body,
        )))
        .unwrap();

    let server_task = async move {
        let (mut send, mut recv) = peer.accept_bi().await.unwrap();
        let _ = recv.read_chunk(4096, true).await.unwrap();
        recv.stop(quinn_proto::VarInt::from_u32(0)).unwrap();
        // Give the client QUIC driver time to receive STOP_SENDING before body ends.
        tokio::time::sleep(Duration::from_millis(30)).await;
        let _ = ready_tx.send(());
        send.write_all(&[1, 3, 0, 0, 0xd9, 0, 2]).await.unwrap();
        send.write_all(b"ok").await.unwrap();
        send.finish().unwrap();
        (send, recv)
    };

    let (resp, _keep_peer) = futures_util::future::join(
        send_on_h3::<DevPollRuntime>(sender, request, uri, None, None),
        server_task,
    )
    .await;
    let resp = resp.expect("STOP_SENDING(0) before finish() must not abort a complete response");
    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"ok");
}

#[tokio::test]
async fn stop_sending_with_recognized_h3_failure_code_preserves_delayed_complete_413_response() {
    //= references/rfc/rfc9114.txt#section-4.1
    //= type=test
    //# Clients MUST NOT discard complete responses as a
    //# result of having their request terminated abruptly, though clients
    //# can always discard responses at their discretion for other reasons.
    let (_endpoint, connection, peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DevPollRuntime>(connection, None)
        .await
        .unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };
    let mut control = peer.open_uni().await.unwrap();
    control.write_all(&[0, 4, 0]).await.unwrap();

    let (mut tail, remaining) = oneshot::channel::<Bytes>();
    let body = futures_util::stream::once(async move {
        Ok::<_, crate::AioductError>(http_body::Frame::data(remaining.await.unwrap_or_default()))
    });
    let uri: http::Uri = "https://localhost/too-large".parse().unwrap();
    let request = http::Request::post(&uri)
        .body(crate::body::box_send_body(http_body_util::StreamBody::new(
            body,
        )))
        .unwrap();

    let server_task = async move {
        let (mut send, mut recv) = peer.accept_bi().await.unwrap();
        let _ = recv.read_chunk(4096, true).await.unwrap();
        // Server stops reading with recognized failure code H3_REQUEST_CANCELLED
        // BEFORE transmitting the 413 response in a subsequent QUIC packet.
        recv.stop(quinn_proto::VarInt::from_u64(H3Code::H3_REQUEST_CANCELLED.value()).unwrap())
            .unwrap();
        tail.cancellation().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        // HEADERS(:status 413), DATA("too-large").
        // QPACK literal field line with static name reference index 24 (`:status`):
        // 4-bit prefix `0x50 | 0x0f = 0x5f`, continuation `24 - 15 = 0x09`.
        send.write_all(&[
            0x01, 0x08, // HEADERS frame, len 8
            0x00, 0x00, // QPACK empty prefix
            0x5f, 0x09, 0x03, b'4', b'1', b'3', // :status: 413
            0x00, 0x09, // DATA frame, len 9
            b't', b'o', b'o', b'-', b'l', b'a', b'r', b'g', b'e',
        ])
        .await
        .unwrap();
        send.finish().unwrap();
        (send, recv)
    };

    let (resp, _keep_peer) = futures_util::future::join(
        send_on_h3::<DevPollRuntime>(sender, request, uri, None, None),
        server_task,
    )
    .await;
    let resp = resp.expect("STOP_SENDING(H3_REQUEST_CANCELLED) must not discard 413 response");
    assert_eq!(resp.status(), http::StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"too-large");
}
