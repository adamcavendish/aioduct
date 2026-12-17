use bytes::Buf as _;
use futures_util::future::join;
use http::{Method, Request, Response, StatusCode, Uri};

use super::*;
use crate::AioductError;
use crate::pool::ActiveStreamPermit;

fn empty_body() -> BoxBodySend {
    crate::body::RequestBody::<crate::mode::SendMode>::Buffered(Bytes::new()).into_box_body()
}

fn buffered_body(bytes: &'static [u8]) -> BoxBodySend {
    crate::body::RequestBody::<crate::mode::SendMode>::Buffered(Bytes::from_static(bytes))
        .into_box_body()
}

async fn assert_peer_application_close(peer: &quinn::Connection, expected_code: u64) {
    let closed = within::<TokioRuntime, _>(peer.closed()).await;
    assert!(
        matches!(
            closed,
            quinn::ConnectionError::ApplicationClosed(ref close)
                if close.error_code.into_inner() == expected_code
        ),
        "expected peer ApplicationClosed({expected_code:#x}), got {closed:?}"
    );
}

//= references/rfc/rfc9114.txt#section-3.2
//= type=test
//# HTTP/3 clients MUST support a mechanism to indicate the
//# target host to the server during the TLS handshake.  If the server is
//# identified by a domain name ([DNS-TERMS]), clients MUST send the
//# Server Name Indication (SNI; [RFC6066]) TLS extension unless an
//# alternative mechanism to indicate the target host is used.
#[tokio::test]
async fn quic_tls_handshake_sends_sni_for_domain_name() {
    let ep = endpoint(Arc::new(quinn::TokioRuntime), 16, 16);
    let addr = ep.local_addr().unwrap();
    let (client, server_sni) =
        within::<TokioRuntime, _>(join(ep.connect(addr, "localhost").unwrap(), async {
            let incoming = ep.accept().await.unwrap();
            let mut connecting = incoming.accept().unwrap();
            let handshake = connecting.handshake_data().await.unwrap();
            let data = handshake
                .downcast::<quinn::crypto::rustls::HandshakeData>()
                .unwrap();
            let sni = data.server_name.clone();
            let _peer = connecting.await.unwrap();
            sni
        }))
        .await;
    assert!(client.is_ok());
    assert_eq!(server_sni.as_deref(), Some("localhost"));
}

//= references/rfc/rfc9114.txt#section-4.1
//= type=test
//# A response MAY consist of multiple messages when and only when one or
//# more interim responses (1xx; see Section 15.2 of [HTTP]) precede a
//# final response to the same request.  Interim responses do not contain
//# content or trailer sections.
#[tokio::test]
async fn multiple_1xx_interim_responses_precede_final_and_malformed_1xx_fails() {
    let (_ep, client, peer) = pair(Arc::new(quinn::TokioRuntime), 16).await;
    let mut pooled = connect_h3::<TokioRuntime>(client, None).await.unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };

    let (done_tx, done_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let mut h3 = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(peer))
            .await
            .unwrap();
        // Request 1: multiple valid 1xx followed by 200 OK.
        let (_, mut s1) = h3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        for status in [StatusCode::CONTINUE, StatusCode::EARLY_HINTS] {
            s1.send_response(Response::builder().status(status).body(()).unwrap())
                .await
                .unwrap();
        }
        s1.send_response(Response::builder().status(StatusCode::OK).body(()).unwrap())
            .await
            .unwrap();
        s1.send_data(Bytes::from_static(b"ok")).await.unwrap();
        s1.finish().await.unwrap();

        // Request 2: 100 Continue with forbidden Content-Length -> client rejects with H3_MESSAGE_ERROR.
        let (_, mut s2) = h3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        s2.send_response(
            Response::builder()
                .status(StatusCode::CONTINUE)
                .header(http::header::CONTENT_LENGTH, "5")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
        let _ = done_rx.await;
        drop((s2, h3));
    });

    let uri: Uri = "https://localhost/interim".parse().unwrap();
    let req1 = Request::get(&uri).body(empty_body()).unwrap();
    let resp1 = within::<TokioRuntime, _>(send_on_h3::<TokioRuntime>(
        sender,
        req1,
        uri.clone(),
        None,
        None,
    ))
    .await
    .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    assert_eq!(within::<TokioRuntime, _>(resp1.text()).await.unwrap(), "ok");

    let req2 = Request::get(&uri).body(empty_body()).unwrap();
    let err2 = within::<TokioRuntime, _>(send_on_h3::<TokioRuntime>(sender, req2, uri, None, None))
        .await
        .unwrap_err();
    assert!(
        err2.to_string().contains("H3_MESSAGE_ERROR"),
        "expected H3_MESSAGE_ERROR for 1xx Content-Length, got {err2:?}"
    );
    let _ = done_tx.send(());
    within::<TokioRuntime, _>(server).await.unwrap();

    // Separate connection: 103 interim head followed by DATA frame instead of final HEADERS -> H3_FRAME_UNEXPECTED.
    let (_ep2, client2, peer2) = pair(Arc::new(quinn::TokioRuntime), 16).await;
    let mut pooled2 = connect_h3::<TokioRuntime>(client2, None).await.unwrap();
    let HttpConnection::H3(sender2) = &mut pooled2.conn else {
        unreachable!()
    };
    let peer_task = tokio::spawn(async move {
        let mut control = peer2.open_uni().await.unwrap();
        control.write_all(&[0, 4, 0]).await.unwrap();
        let (mut send, mut recv) = peer2.accept_bi().await.unwrap();
        assert!(recv.read_chunk(4096, true).await.unwrap().is_some());
        // HEADERS(:status 103), then DATA("bad") before any final HEADERS.
        send.write_all(&[1, 3, 0, 0, 0xd8, 0, 3, b'b', b'a', b'd'])
            .await
            .unwrap();
        send.finish().unwrap();
        assert_peer_application_close(&peer2, h3::error::Code::H3_FRAME_UNEXPECTED.value()).await;
        drop(control);
    });
    let uri2: Uri = "https://localhost/interim-data".parse().unwrap();
    let err = within::<TokioRuntime, _>(send_on_h3::<TokioRuntime>(
        sender2,
        Request::get(&uri2).body(empty_body()).unwrap(),
        uri2,
        None,
        None,
    ))
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("H3_FRAME_UNEXPECTED"),
        "expected H3_FRAME_UNEXPECTED, got {err:?}"
    );
    within::<TokioRuntime, _>(peer_task).await.unwrap();
}

//= references/rfc/rfc9114.txt#section-4.1
//= type=test
//# After sending a request, a client MUST
//# close the stream for sending.  Unless using the CONNECT method (see
//# Section 4.4), clients MUST NOT make stream closure dependent on
//# receiving a response to their request.
#[tokio::test]
async fn client_closes_request_send_stream_without_waiting_for_response() {
    let (_ep, client, peer) = pair(Arc::new(quinn::TokioRuntime), 16).await;
    let mut pooled = connect_h3::<TokioRuntime>(client, None).await.unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };

    let (done_tx, done_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let mut h3 = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(peer))
            .await
            .unwrap();
        let (_, mut stream) = h3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        // Wait for full request body + client FIN BEFORE sending any response headers.
        let mut received = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await.unwrap() {
            received.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        assert_eq!(received, b"request payload");
        stream
            .send_response(Response::builder().status(StatusCode::OK).body(()).unwrap())
            .await
            .unwrap();
        stream.finish().await.unwrap();
        let _ = done_rx.await;
        drop(h3);
    });

    let uri: Uri = "https://localhost/fin-first".parse().unwrap();
    let req = Request::post(&uri)
        .body(buffered_body(b"request payload"))
        .unwrap();
    let resp = within::<TokioRuntime, _>(send_on_h3::<TokioRuntime>(sender, req, uri, None, None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = done_tx.send(());
    within::<TokioRuntime, _>(server).await.unwrap();
}

//= references/rfc/rfc9114.txt#section-4.1
//= type=test
//# Clients MUST NOT discard complete responses as a
//# result of having their request terminated abruptly, though clients
//# can always discard responses at their discretion for other reasons.
//# If the server sends a partial or complete response but does not abort
//# reading the request, clients SHOULD continue sending the content of
//# the request and close the stream normally.
#[tokio::test]
async fn early_complete_response_without_stop_allows_upload_to_finish() {
    let (_ep, client, peer) = pair(Arc::new(quinn::TokioRuntime), 16).await;
    let mut pooled = connect_h3::<TokioRuntime>(client, None).await.unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };

    let (release_upload, upload_released) = oneshot::channel::<Bytes>();
    let (done_tx, done_rx) = oneshot::channel::<Vec<u8>>();
    let server = tokio::spawn(async move {
        let mut h3 = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(peer))
            .await
            .unwrap();
        let (_, mut stream) = h3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        // Send complete response BEFORE reading the request body, without STOP_SENDING.
        stream
            .send_response(
                Response::builder()
                    .status(StatusCode::ACCEPTED)
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        stream
            .send_data(Bytes::from_static(b"early"))
            .await
            .unwrap();
        stream.finish().await.unwrap();

        let mut received = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await.unwrap() {
            received.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        done_tx.send(received).unwrap();
    });

    let body = crate::body::box_send_body(http_body_util::StreamBody::new(
        futures_util::stream::once(async move {
            Ok::<_, AioductError>(http_body::Frame::data(upload_released.await.unwrap()))
        }),
    ));
    let uri: Uri = "https://localhost/early-continue".parse().unwrap();
    let req = Request::post(&uri).body(body).unwrap();
    let resp = within::<TokioRuntime, _>(send_on_h3::<TokioRuntime>(sender, req, uri, None, None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    assert_eq!(
        within::<TokioRuntime, _>(resp.text()).await.unwrap(),
        "early"
    );

    // Release the upload after the response body has been completely consumed.
    release_upload
        .send(Bytes::from_static(b"tail upload"))
        .unwrap();
    assert_eq!(
        within::<TokioRuntime, _>(done_rx).await.unwrap(),
        b"tail upload"
    );
    within::<TokioRuntime, _>(server).await.unwrap();
}

//= references/rfc/rfc9114.txt#section-4.1.1
//= type=test
//# Implementations SHOULD cancel requests by abruptly terminating any
//# directions of a stream that are still open.  To do so, an
//# implementation resets the sending parts of streams and aborts reading
//# on the receiving parts of streams; see Section 2.4 of
//# [QUIC-TRANSPORT].
//
//= references/rfc/rfc9114.txt#section-4.1.1
//= type=test
//# Client SHOULD use the error code H3_REQUEST_CANCELLED to cancel
//# requests.  Upon receipt of this error code, a server MAY abruptly
//# terminate the response using the error code H3_REQUEST_REJECTED if no
//# processing was performed.  Clients MUST NOT use the
//# H3_REQUEST_REJECTED error code, except when a server has requested
//# closure of the request stream with this error code.
#[tokio::test]
async fn local_cancellation_terminates_both_stream_directions_with_h3_request_cancelled() {
    let (_ep, client, peer) = pair(Arc::new(quinn::TokioRuntime), 16).await;
    let mut pooled = connect_h3::<TokioRuntime>(client, None).await.unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };

    let (headers_seen, seen_rx) = oneshot::channel();
    let (send_headers_tx, send_headers_rx) = oneshot::channel();
    let (codes_tx, codes_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let mut control = peer.open_uni().await.unwrap();
        control.write_all(&[0, 4, 0]).await.unwrap();
        let (mut send, mut recv) = peer.accept_bi().await.unwrap();
        assert!(recv.read_chunk(4096, true).await.unwrap().is_some());
        headers_seen.send(()).unwrap();
        // Wait until the client confirms `sending` is still pending before
        // sending the response HEADERS frame (without FIN so receive stays open).
        send_headers_rx.await.unwrap();
        send.write_all(&[1, 3, 0, 0, 0xd9]).await.unwrap();
        let recv_reset = loop {
            match recv.read_chunk(4096, true).await {
                Ok(Some(_)) => {}
                Ok(None) => panic!("expected RESET_STREAM on request send direction"),
                Err(quinn::ReadError::Reset(code)) => break code.into_inner(),
                Err(error) => panic!("unexpected read error: {error:?}"),
            }
        };
        let send_stopped = send
            .stopped()
            .await
            .unwrap()
            .expect("expected STOP_SENDING")
            .into_inner();
        codes_tx.send((recv_reset, send_stopped)).unwrap();
        drop(control);
    });

    let dropped = Arc::new(AtomicBool::new(false));
    let uri: Uri = "https://localhost/cancel".parse().unwrap();
    let req = Request::post(&uri)
        .body(crate::body::box_send_body(PendingBody(dropped.clone())))
        .unwrap();
    let mut sending = Box::pin(send_on_h3::<TokioRuntime>(sender, req, uri, None, None));
    let mut seen_rx = Box::pin(seen_rx);
    within::<TokioRuntime, _>(futures_util::future::poll_fn(|cx| {
        assert!(sending.as_mut().poll(cx).is_pending());
        seen_rx.as_mut().poll(cx)
    }))
    .await
    .unwrap();
    send_headers_tx.send(()).unwrap();
    // Wait for response headers, then drop the incomplete response before EOF.
    let resp = within::<TokioRuntime, _>(sending).await.unwrap();
    drop(resp);

    let (recv_reset, send_stopped) = within::<TokioRuntime, _>(codes_rx).await.unwrap();
    let cancelled = h3::error::Code::H3_REQUEST_CANCELLED.value();
    assert_eq!(recv_reset, cancelled);
    assert_eq!(send_stopped, cancelled);
    assert_ne!(recv_reset, h3::error::Code::H3_REQUEST_REJECTED.value());
    assert!(dropped.load(Ordering::SeqCst));
    within::<TokioRuntime, _>(server).await.unwrap();
}

//= references/rfc/rfc9114.txt#section-4.1.2
//= type=test
//# Malformed requests or responses that are
//# detected MUST be treated as a stream error of type H3_MESSAGE_ERROR.
//
//= references/rfc/rfc9114.txt#section-4.1.2
//= type=test
//# Clients MUST NOT
//# accept a malformed response.
//
//= references/rfc/rfc9114.txt#section-4.5
//= type=test
//# HTTP/3 does not support the HTTP Upgrade mechanism (Section 7.8 of
//# [HTTP]) or the 101 (Switching Protocols) informational status code
//# (Section 15.2.2 of [HTTP]).
#[tokio::test]
async fn malformed_response_headers_and_101_abort_stream_with_h3_message_error() {
    let (_ep, client, peer) = pair(Arc::new(quinn::TokioRuntime), 16).await;
    let mut pooled = connect_h3::<TokioRuntime>(client, None).await.unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };

    #[derive(Clone, Copy)]
    struct MalformedResponseCase {
        path: &'static str,
        status: StatusCode,
        headers: &'static [(&'static str, &'static str)],
    }

    let cases: &[MalformedResponseCase] = &[
        MalformedResponseCase {
            path: "/101",
            status: StatusCode::SWITCHING_PROTOCOLS,
            headers: &[],
        },
        MalformedResponseCase {
            path: "/conn",
            status: StatusCode::OK,
            headers: &[("connection", "close")],
        },
        MalformedResponseCase {
            path: "/te-enc",
            status: StatusCode::OK,
            headers: &[("transfer-encoding", "chunked")],
        },
        MalformedResponseCase {
            path: "/te-resp",
            status: StatusCode::OK,
            headers: &[("te", "trailers")],
        },
        MalformedResponseCase {
            path: "/ows",
            status: StatusCode::OK,
            headers: &[("x-pad", " padded")],
        },
        MalformedResponseCase {
            path: "/bad-cl",
            status: StatusCode::OK,
            headers: &[("content-length", "not-a-num")],
        },
        MalformedResponseCase {
            path: "/conflict-cl",
            status: StatusCode::OK,
            headers: &[("content-length", "5"), ("content-length", "9")],
        },
        MalformedResponseCase {
            path: "/204-cl",
            status: StatusCode::NO_CONTENT,
            headers: &[("content-length", "0")],
        },
        MalformedResponseCase {
            path: "/205-cl",
            status: StatusCode::RESET_CONTENT,
            headers: &[("content-length", "4")],
        },
    ];
    let expected_count = cases.len();
    let (stop_tx, mut stop_rx) = tokio::sync::mpsc::unbounded_channel();

    let (done_tx, done_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let mut h3 = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(peer))
            .await
            .unwrap();
        for &case in cases {
            let MalformedResponseCase {
                path,
                status,
                headers,
            } = case;
            let (head, mut stream) = h3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            assert_eq!(head.uri().path(), path);
            let mut builder = Response::builder().status(status);
            for &(name, value) in headers {
                builder = builder.header(name, value);
            }
            stream
                .send_response(builder.body(()).unwrap())
                .await
                .unwrap();
            // Send a follow-up DATA chunk (or wait for STOP_SENDING) so the peer observes the stream error code.
            let stop_code = loop {
                match stream.send_data(Bytes::from_static(b"payload")).await {
                    Err(h3::error::StreamError::RemoteTerminate { code, .. }) => break code,
                    Ok(()) => tokio::task::yield_now().await,
                    Err(other) => panic!("unexpected send error on {path}: {other:?}"),
                }
            };
            stop_tx.send((path, stop_code)).unwrap();
        }
        // Final healthy request proves stream-local H3_MESSAGE_ERROR kept the connection alive.
        let (head, mut ok_stream) = h3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        assert_eq!(head.uri().path(), "/healthy");
        ok_stream
            .send_response(Response::builder().status(StatusCode::OK).body(()).unwrap())
            .await
            .unwrap();
        ok_stream
            .send_data(Bytes::from_static(b"alive"))
            .await
            .unwrap();
        ok_stream.finish().await.unwrap();
        let _ = done_rx.await;
        drop(h3);
    });

    for &case in cases {
        let path = case.path;
        let uri: Uri = format!("https://localhost{path}").parse().unwrap();
        let err = within::<TokioRuntime, _>(send_on_h3::<TokioRuntime>(
            sender,
            Request::get(&uri).body(empty_body()).unwrap(),
            uri,
            None,
            None,
        ))
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("H3_MESSAGE_ERROR"),
            "{path}: expected H3_MESSAGE_ERROR, got {err:?}"
        );
    }

    for _ in 0..expected_count {
        let (path, code) = within::<TokioRuntime, _>(stop_rx.recv()).await.unwrap();
        assert_eq!(
            code,
            h3::error::Code::H3_MESSAGE_ERROR,
            "{path}: expected peer STOP_SENDING(H3_MESSAGE_ERROR)"
        );
    }

    let ok_uri: Uri = "https://localhost/healthy".parse().unwrap();
    let ok = within::<TokioRuntime, _>(send_on_h3::<TokioRuntime>(
        sender,
        Request::get(&ok_uri).body(empty_body()).unwrap(),
        ok_uri,
        None,
        None,
    ))
    .await
    .unwrap();
    assert_eq!(within::<TokioRuntime, _>(ok.text()).await.unwrap(), "alive");
    let _ = done_tx.send(());
    within::<TokioRuntime, _>(server).await.unwrap();
}

//= references/rfc/rfc9114.txt#section-4.1.2
//= type=test
//# A request or response that is defined as having content when it
//# contains a Content-Length header field (Section 8.6 of [HTTP]) is
//# malformed if the value of the Content-Length header field does not
//# equal the sum of the DATA frame lengths received.  A response that is
//# defined as never having content, even when a Content-Length is
//# present, can have a non-zero Content-Length header field even though
//# no content is included in DATA frames.
#[tokio::test]
async fn content_length_mismatch_and_bodyless_responses_enforced() {
    let (_ep, client, peer) = pair(Arc::new(quinn::TokioRuntime), 16).await;
    let mut pooled = connect_h3::<TokioRuntime>(client, None).await.unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };

    let (stop_tx, mut stop_rx) = tokio::sync::mpsc::unbounded_channel();
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let mut h3 = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(peer))
            .await
            .unwrap();

        // 1. Exact Content-Length across multiple DATA frames -> succeeds.
        let (_, mut s) = h3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        s.send_response(
            Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_LENGTH, "5")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
        s.send_data(Bytes::from_static(b"he")).await.unwrap();
        s.send_data(Bytes::from_static(b"llo")).await.unwrap();
        s.finish().await.unwrap();

        // 2. Short response (Content-Length: 10, only 5 bytes + FIN) -> malformed.
        let (_, mut s) = h3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        s.send_response(
            Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_LENGTH, "10")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
        s.send_data(Bytes::from_static(b"short")).await.unwrap();
        s.finish().await.unwrap();

        // 3. Oversized response (Content-Length: 3, 6 bytes) -> STOP_SENDING(H3_MESSAGE_ERROR).
        let (_, mut s) = h3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        s.send_response(
            Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_LENGTH, "3")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
        s.send_data(Bytes::from_static(b"too-long")).await.unwrap();
        let stop = loop {
            match s.send_data(Bytes::from_static(b"more")).await {
                Err(h3::error::StreamError::RemoteTerminate { code, .. }) => break code,
                Ok(()) => tokio::task::yield_now().await,
                Err(e) => panic!("unexpected oversized error: {e:?}"),
            }
        };
        stop_tx.send(("oversized", stop)).unwrap();

        // 4. HEAD with non-zero Content-Length and 0 DATA -> valid, preserves Content-Length.
        let (_, mut s) = h3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        s.send_response(
            Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_LENGTH, "1024")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
        s.finish().await.unwrap();

        // 5. 304 Not Modified with non-zero Content-Length and 0 DATA -> valid.
        let (_, mut s) = h3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        s.send_response(
            Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header(http::header::CONTENT_LENGTH, "512")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
        s.finish().await.unwrap();

        // 6. HEAD / 204 / 304 with non-empty DATA -> STOP_SENDING(H3_MESSAGE_ERROR).
        for (label, status) in [
            ("head-data", StatusCode::OK),
            ("204-data", StatusCode::NO_CONTENT),
            ("304-data", StatusCode::NOT_MODIFIED),
        ] {
            let (_, mut s) = h3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            s.send_response(Response::builder().status(status).body(()).unwrap())
                .await
                .unwrap();
            s.send_data(Bytes::from_static(b"forbidden")).await.unwrap();
            let stop = loop {
                match s.send_data(Bytes::from_static(b"more")).await {
                    Err(h3::error::StreamError::RemoteTerminate { code, .. }) => break code,
                    Ok(()) => tokio::task::yield_now().await,
                    Err(e) => panic!("unexpected {label} error: {e:?}"),
                }
            };
            stop_tx.send((label, stop)).unwrap();
        }

        // 7. Streaming request with Content-Length: 10 that ends after 4 bytes -> client resets upload.
        let (_, mut s) = h3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        let mut saw_reset = false;
        loop {
            match s.recv_data().await {
                Ok(Some(mut chunk)) => chunk.advance(chunk.remaining()),
                Ok(None) => break,
                Err(h3::error::StreamError::RemoteTerminate { code, .. }) => {
                    assert_eq!(code, h3::error::Code::H3_REQUEST_CANCELLED);
                    saw_reset = true;
                    break;
                }
                Err(e) => panic!("unexpected short upload error: {e:?}"),
            }
        }
        assert!(
            saw_reset,
            "short streaming upload must reset instead of finishing cleanly"
        );
        let _ = done_rx.await;
        drop(h3);
    });

    // 1. Exact
    let uri: Uri = "https://localhost/exact".parse().unwrap();
    let resp = within::<TokioRuntime, _>(send_on_h3::<TokioRuntime>(
        sender,
        Request::get(&uri).body(empty_body()).unwrap(),
        uri,
        None,
        None,
    ))
    .await
    .unwrap();
    assert_eq!(
        within::<TokioRuntime, _>(resp.text()).await.unwrap(),
        "hello"
    );

    // 2. Short
    let uri: Uri = "https://localhost/short".parse().unwrap();
    let resp = within::<TokioRuntime, _>(send_on_h3::<TokioRuntime>(
        sender,
        Request::get(&uri).body(empty_body()).unwrap(),
        uri,
        None,
        None,
    ))
    .await
    .unwrap();
    let err = within::<TokioRuntime, _>(resp.bytes()).await.unwrap_err();
    assert!(
        matches!(err, AioductError::InvalidHeader(ref m) if m.contains("Content-Length is 10")),
        "{err:?}"
    );

    // 3. Oversized
    let uri: Uri = "https://localhost/oversized".parse().unwrap();
    let resp = within::<TokioRuntime, _>(send_on_h3::<TokioRuntime>(
        sender,
        Request::get(&uri).body(empty_body()).unwrap(),
        uri,
        None,
        None,
    ))
    .await
    .unwrap();
    let err = within::<TokioRuntime, _>(resp.bytes()).await.unwrap_err();
    assert!(
        matches!(err, AioductError::InvalidHeader(ref m) if m.contains("exceeds Content-Length 3")),
        "{err:?}"
    );

    // 4. HEAD valid
    let uri: Uri = "https://localhost/head".parse().unwrap();
    let resp = within::<TokioRuntime, _>(send_on_h3::<TokioRuntime>(
        sender,
        Request::head(&uri).body(empty_body()).unwrap(),
        uri,
        None,
        None,
    ))
    .await
    .unwrap();
    assert_eq!(resp.headers()[http::header::CONTENT_LENGTH], "1024");
    assert!(
        within::<TokioRuntime, _>(resp.bytes())
            .await
            .unwrap()
            .is_empty()
    );

    // 5. 304 valid
    let uri: Uri = "https://localhost/304".parse().unwrap();
    let resp = within::<TokioRuntime, _>(send_on_h3::<TokioRuntime>(
        sender,
        Request::get(&uri).body(empty_body()).unwrap(),
        uri,
        None,
        None,
    ))
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(resp.headers()[http::header::CONTENT_LENGTH], "512");
    assert!(
        within::<TokioRuntime, _>(resp.bytes())
            .await
            .unwrap()
            .is_empty()
    );

    // 6. HEAD / 204 / 304 with non-empty DATA
    for (method, path) in [
        (Method::HEAD, "/head-data"),
        (Method::GET, "/204-data"),
        (Method::GET, "/304-data"),
    ] {
        let uri: Uri = format!("https://localhost{path}").parse().unwrap();
        let req = Request::builder()
            .method(method)
            .uri(&uri)
            .body(empty_body())
            .unwrap();
        let resp =
            within::<TokioRuntime, _>(send_on_h3::<TokioRuntime>(sender, req, uri, None, None))
                .await
                .unwrap();
        let err = within::<TokioRuntime, _>(resp.bytes()).await.unwrap_err();
        assert!(
            matches!(err, AioductError::InvalidHeader(ref m) if m.contains("exceeds Content-Length 0")),
            "{path}: {err:?}"
        );
    }

    for _ in 0..4 {
        let (label, code) = within::<TokioRuntime, _>(stop_rx.recv()).await.unwrap();
        assert_eq!(code, h3::error::Code::H3_MESSAGE_ERROR, "{label}");
    }

    // 7. Streaming request shorter than Content-Length
    let uri: Uri = "https://localhost/short-upload".parse().unwrap();
    let short_stream =
        crate::body::box_send_body(http_body_util::StreamBody::new(futures_util::stream::once(
            async { Ok::<_, AioductError>(http_body::Frame::data(Bytes::from_static(b"four"))) },
        )));
    let req = Request::post(&uri)
        .header(http::header::CONTENT_LENGTH, "10")
        .body(short_stream)
        .unwrap();
    let err = within::<TokioRuntime, _>(send_on_h3::<TokioRuntime>(sender, req, uri, None, None))
        .await
        .unwrap_err();
    assert!(
        matches!(err, AioductError::InvalidHeader(ref m) if m.contains("Content-Length is 10")),
        "{err:?}"
    );
    let _ = done_tx.send(());
    within::<TokioRuntime, _>(server).await.unwrap();
}

//= references/rfc/rfc9114.txt#section-4.3.1
//= type=test
//# This pseudo-header field MUST NOT be empty for "http" or "https"
//# URIs; "http" or "https" URIs that do not contain a path component
//# MUST include a value of / (ASCII 0x2f).  An OPTIONS request that
//# does not include a path component includes the value * (ASCII
//# 0x2a) for the :path pseudo-header field; see Section 7.1 of
//# [HTTP].
#[tokio::test]
async fn empty_path_uri_sends_slash_on_the_wire() {
    let (_ep, client, peer) = pair(Arc::new(quinn::TokioRuntime), 16).await;
    let mut pooled = connect_h3::<TokioRuntime>(client, None).await.unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };

    let (done_tx, done_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let mut h3 = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(peer))
            .await
            .unwrap();
        let (head, mut stream) = h3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        assert_eq!(head.uri().path(), "/");
        stream.send_response(Response::new(())).await.unwrap();
        stream.finish().await.unwrap();
        let _ = done_rx.await;
        drop(h3);
    });

    let uri: Uri = "https://localhost".parse().unwrap();
    let resp = within::<TokioRuntime, _>(send_on_h3::<TokioRuntime>(
        sender,
        Request::get(&uri).body(empty_body()).unwrap(),
        uri,
        None,
        None,
    ))
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = done_tx.send(());
    within::<TokioRuntime, _>(server).await.unwrap();
}

//= references/rfc/rfc9114.txt#section-4.6
//= type=test
//# A client MUST treat receipt of a push stream as a connection
//# error of type H3_ID_ERROR when no MAX_PUSH_ID frame has been sent or
//# when the stream references a push ID that is greater than the maximum
//# push ID.
#[tokio::test]
async fn unexpected_push_stream_closes_connection_with_h3_id_error() {
    for chunks in [
        vec![&[0x01u8, 0x00][..]],
        // 2-byte non-minimal QUIC varint encoding of 0x01 split across two chunks.
        vec![&[0x40u8][..], &[0x01u8, 0x00][..]],
    ] {
        let (_ep, client, peer) = pair(Arc::new(quinn::TokioRuntime), 16).await;
        let pooled = connect_h3::<TokioRuntime>(client, None).await.unwrap();
        let group = pooled.task_group.clone().unwrap();

        let mut control = peer.open_uni().await.unwrap();
        control.write_all(&[0, 4, 0]).await.unwrap();

        let mut push = peer.open_uni().await.unwrap();
        for chunk in chunks {
            push.write_all(chunk).await.unwrap();
            tokio::task::yield_now().await;
        }
        assert_peer_application_close(&peer, h3::error::Code::H3_ID_ERROR.value()).await;
        within::<TokioRuntime, _>(group.drained()).await;
        drop((push, control));
    }
}

//= references/rfc/rfc9114.txt#section-5.2
//= type=test
//# Receiving a GOAWAY containing a larger identifier than previously
//# received MUST be treated as a connection error of type H3_ID_ERROR.
#[tokio::test]
async fn increasing_goaway_id_closes_connection_with_h3_id_error() {
    let (_ep, client, peer) = pair(Arc::new(quinn::TokioRuntime), 16).await;
    let pooled = connect_h3::<TokioRuntime>(client, None).await.unwrap();
    let group = pooled.task_group.clone().unwrap();

    let mut control = peer.open_uni().await.unwrap();
    // Control stream, empty SETTINGS, GOAWAY(8), then GOAWAY(12) (increasing -> H3_ID_ERROR).
    control
        .write_all(&[0, 4, 0, 7, 1, 8, 7, 1, 12])
        .await
        .unwrap();
    assert_peer_application_close(&peer, h3::error::Code::H3_ID_ERROR.value()).await;
    within::<TokioRuntime, _>(group.drained()).await;
    drop(control);
}

//= references/rfc/rfc9114.txt#section-7.2.6
//= type=test
//# A client MUST treat receipt of a GOAWAY frame containing a stream ID
//# of any other type as a connection error of type H3_ID_ERROR.
#[tokio::test]
async fn goaway_with_non_request_stream_id_closes_connection_with_h3_id_error() {
    let (_ep, client, peer) = pair(Arc::new(quinn::TokioRuntime), 16).await;
    let pooled = connect_h3::<TokioRuntime>(client, None).await.unwrap();
    let group = pooled.task_group.clone().unwrap();

    let mut control = peer.open_uni().await.unwrap();
    // Stream ID 1 is server-initiated bidirectional, not client-initiated bidirectional.
    control.write_all(&[0, 4, 0, 7, 1, 1]).await.unwrap();
    assert_peer_application_close(&peer, h3::error::Code::H3_ID_ERROR.value()).await;
    within::<TokioRuntime, _>(group.drained()).await;
    drop(control);
}

//= references/rfc/rfc9114.txt#section-5.2
//= type=test
//# An endpoint that completes a
//# graceful shutdown SHOULD use the H3_NO_ERROR error code when closing
//# the connection.
#[tokio::test]
async fn graceful_shutdown_after_goaway_closes_with_h3_no_error() {
    use crate::pool::{ConnectionPool, PoolKey};

    let (_ep, client, peer) = pair(Arc::new(quinn::TokioRuntime), 16).await;
    let mut pooled = connect_h3::<TokioRuntime>(client, None).await.unwrap();
    let group = pooled.task_group.clone().unwrap();
    let pool = ConnectionPool::new();
    let key = PoolKey::new(http::uri::Scheme::HTTPS, "localhost".parse().unwrap());
    let watch = pool.track_exchanges(&key, &mut pooled, true);
    let Some(ActiveStreamPermit::H3(lease)) = pooled.take_active_stream_permit() else {
        unreachable!()
    };
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };
    let admission_closed = sender.admission_closed();
    let uri: Uri = "https://localhost/graceful".parse().unwrap();
    let req_fut = send_on_h3::<TokioRuntime>(
        sender,
        Request::get(&uri).body(empty_body()).unwrap(),
        uri,
        None,
        Some(lease),
    );
    pool.checkin(key, pooled);

    let mut h3 = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(peer.clone()))
        .await
        .unwrap();
    let (resp, mut stream) = within::<TokioRuntime, _>(join(req_fut, async {
        let (_, mut stream) = h3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        stream.send_response(Response::new(())).await.unwrap();
        stream
    }))
    .await;
    let resp = resp.unwrap();

    h3.shutdown(1).await.unwrap(); // GOAWAY(4) lets stream 0 finish.
    within::<TokioRuntime, _>(admission_closed).await;
    within::<TokioRuntime, _>(watch).await;
    stream.send_data(Bytes::from_static(b"done")).await.unwrap();
    stream.finish().await.unwrap();
    assert_eq!(
        within::<TokioRuntime, _>(resp.text()).await.unwrap(),
        "done"
    );
    within::<TokioRuntime, _>(group.drained()).await;
    assert_peer_application_close(&peer, h3::error::Code::H3_NO_ERROR.value()).await;
}

//= references/rfc/rfc9114.txt#section-6.1
//= type=test
//# Clients MUST treat
//# receipt of a server-initiated bidirectional stream as a connection
//# error of type H3_STREAM_CREATION_ERROR unless such an extension has
//# been negotiated.
#[tokio::test]
async fn server_initiated_bidi_stream_closes_connection_with_h3_stream_creation_error() {
    let (_ep, client, peer) = pair(Arc::new(quinn::TokioRuntime), 16).await;
    let pooled = connect_h3::<TokioRuntime>(client, None).await.unwrap();
    let group = pooled.task_group.clone().unwrap();

    let mut control = peer.open_uni().await.unwrap();
    control.write_all(&[0, 4, 0]).await.unwrap();

    let (mut bidi_send, _bidi_recv) = peer.open_bi().await.unwrap();
    bidi_send.write_all(&[0x00]).await.unwrap();
    assert_peer_application_close(&peer, h3::error::Code::H3_STREAM_CREATION_ERROR.value()).await;
    within::<TokioRuntime, _>(group.drained()).await;
    drop((bidi_send, control));
}

//= references/rfc/rfc9114.txt#section-6.2
//= type=test
//# A receiver MUST tolerate unidirectional streams being
//# closed or reset prior to the reception of the unidirectional stream
//# header.
//
//= references/rfc/rfc9114.txt#section-6.2
//= type=test
//# Recipients of unknown stream types MUST
//# either abort reading of the stream or discard incoming data without
//# further processing.  If reading is aborted, the recipient SHOULD use
//# the H3_STREAM_CREATION_ERROR error code or a reserved error code
//# (Section 8.1).  The recipient MUST NOT consider unknown stream types
//# to be a connection error of any kind.
#[tokio::test]
async fn empty_uni_stream_and_unknown_uni_stream_type_do_not_fail_connection() {
    let (_ep, client, peer) = pair(Arc::new(quinn::TokioRuntime), 16).await;
    let mut pooled = connect_h3::<TokioRuntime>(client, None).await.unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };

    let (done_tx, done_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        // 1. Open and immediately close a uni stream before writing its stream type header.
        let mut empty_uni = peer.open_uni().await.unwrap();
        empty_uni.finish().unwrap();

        // 2. Open and immediately reset a uni stream before writing its stream type header.
        let mut reset_uni = peer.open_uni().await.unwrap();
        reset_uni.reset(quinn::VarInt::from_u32(0x100)).unwrap();

        // 3. Open an unknown/GREASE uni stream (0x21) -> client aborts reading with H3_STREAM_CREATION_ERROR.
        let mut grease_uni = peer.open_uni().await.unwrap();
        grease_uni.write_all(&[0x21, 0x00]).await.unwrap();
        let stopped = grease_uni.stopped().await.unwrap();
        assert_eq!(
            stopped.map(quinn::VarInt::into_inner),
            Some(h3::error::Code::H3_STREAM_CREATION_ERROR.value())
        );

        // 4. Connection stays healthy and serves a normal HTTP/3 request.
        let mut h3 = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(peer))
            .await
            .unwrap();
        let (_, mut stream) = h3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        stream.send_response(Response::new(())).await.unwrap();
        stream.send_data(Bytes::from_static(b"ok")).await.unwrap();
        stream.finish().await.unwrap();
        let _ = done_rx.await;
        drop(h3);
    });

    let uri: Uri = "https://localhost/uni-tolerant".parse().unwrap();
    let resp = within::<TokioRuntime, _>(send_on_h3::<TokioRuntime>(
        sender,
        Request::get(&uri).body(empty_body()).unwrap(),
        uri,
        None,
        None,
    ))
    .await
    .unwrap();
    assert_eq!(within::<TokioRuntime, _>(resp.text()).await.unwrap(), "ok");
    let _ = done_tx.send(());
    within::<TokioRuntime, _>(server).await.unwrap();
}

//= references/rfc/rfc9114.txt#section-6.2.1
//= type=test
//# If the first frame of the control stream is any other frame
//# type, this MUST be treated as a connection error of type
//# H3_MISSING_SETTINGS.  Only one control stream per peer is permitted;
//# receipt of a second stream claiming to be a control stream MUST be
//# treated as a connection error of type H3_STREAM_CREATION_ERROR.  The
//# sender MUST NOT close the control stream, and the receiver MUST NOT
//# request that the sender close the control stream.  If either control
//# stream is closed at any point, this MUST be treated as a connection
//# error of type H3_CLOSED_CRITICAL_STREAM.
#[tokio::test]
async fn control_stream_violations_trigger_mandated_connection_errors() {
    // 1. Non-SETTINGS first frame (GOAWAY) -> H3_MISSING_SETTINGS.
    {
        let (_ep, client, peer) = pair(Arc::new(quinn::TokioRuntime), 16).await;
        let pooled = connect_h3::<TokioRuntime>(client, None).await.unwrap();
        let group = pooled.task_group.clone().unwrap();
        let mut control = peer.open_uni().await.unwrap();
        control.write_all(&[0, 7, 1, 0]).await.unwrap();
        assert_peer_application_close(&peer, h3::error::Code::H3_MISSING_SETTINGS.value()).await;
        within::<TokioRuntime, _>(group.drained()).await;
        drop(control);
    }

    // 2. Duplicate control stream -> H3_STREAM_CREATION_ERROR.
    {
        let (_ep, client, peer) = pair(Arc::new(quinn::TokioRuntime), 16).await;
        let pooled = connect_h3::<TokioRuntime>(client, None).await.unwrap();
        let group = pooled.task_group.clone().unwrap();
        let mut c1 = peer.open_uni().await.unwrap();
        c1.write_all(&[0, 4, 0]).await.unwrap();
        let mut c2 = peer.open_uni().await.unwrap();
        c2.write_all(&[0, 4, 0]).await.unwrap();
        assert_peer_application_close(&peer, h3::error::Code::H3_STREAM_CREATION_ERROR.value())
            .await;
        within::<TokioRuntime, _>(group.drained()).await;
        drop((c1, c2));
    }

    // 3. Peer closes its control stream -> H3_CLOSED_CRITICAL_STREAM.
    {
        let (_ep, client, peer) = pair(Arc::new(quinn::TokioRuntime), 16).await;
        let pooled = connect_h3::<TokioRuntime>(client, None).await.unwrap();
        let group = pooled.task_group.clone().unwrap();
        let mut control = peer.open_uni().await.unwrap();
        control.write_all(&[0, 4, 0]).await.unwrap();
        control.finish().unwrap();
        assert_peer_application_close(&peer, h3::error::Code::H3_CLOSED_CRITICAL_STREAM.value())
            .await;
        within::<TokioRuntime, _>(group.drained()).await;
    }
}

//= references/rfc/rfc9114.txt#section-7.2.4
//= type=test
//# If an endpoint receives a second SETTINGS
//# frame on the control stream, the endpoint MUST respond with a
//# connection error of type H3_FRAME_UNEXPECTED.
//
//= references/rfc/rfc9114.txt#section-7.2.4.1
//= type=test
//# Setting identifiers that were defined in [HTTP/2] where there is no
//# corresponding HTTP/3 setting have also been reserved
//# (Section 11.2.2).  These reserved settings MUST NOT be sent, and
//# their receipt MUST be treated as a connection error of type
//# H3_SETTINGS_ERROR.
//
//= references/rfc/rfc9114.txt#section-7.2.5
//= type=test
//# If a PUSH_PROMISE frame is received on the control stream, the client
//# MUST respond with a connection error of type H3_FRAME_UNEXPECTED.
#[tokio::test]
async fn settings_and_control_stream_frame_violations_trigger_mandated_errors() {
    for (bytes, expected) in [
        // Second SETTINGS frame -> H3_FRAME_UNEXPECTED.
        (
            &[0u8, 4, 0, 4, 0][..],
            h3::error::Code::H3_FRAME_UNEXPECTED.value(),
        ),
        // Reserved HTTP/2 setting 0x02 inside SETTINGS -> H3_SETTINGS_ERROR.
        (
            &[0u8, 4, 2, 2, 0][..],
            h3::error::Code::H3_SETTINGS_ERROR.value(),
        ),
        // PUSH_PROMISE on control stream -> H3_FRAME_UNEXPECTED.
        (
            &[0u8, 4, 0, 5, 1, 0][..],
            h3::error::Code::H3_FRAME_UNEXPECTED.value(),
        ),
    ] {
        let (_ep, client, peer) = pair(Arc::new(quinn::TokioRuntime), 16).await;
        let pooled = connect_h3::<TokioRuntime>(client, None).await.unwrap();
        let group = pooled.task_group.clone().unwrap();
        let mut control = peer.open_uni().await.unwrap();
        control.write_all(bytes).await.unwrap();
        assert_peer_application_close(&peer, expected).await;
        within::<TokioRuntime, _>(group.drained()).await;
        drop(control);
    }
}

#[tokio::test]
async fn peer_close_with_reserved_or_unknown_error_code_is_observed_as_clean_close() {
    use crate::observer::{
        ConnectionObservation, ConnectionObservationEvent, ConnectionObservationOwner, Interest,
        NoopRequestObservation, Observer, RequestInfo,
    };

    #[derive(Clone, Default)]
    struct CloseRecorder {
        errors: Arc<std::sync::Mutex<Vec<Option<String>>>>,
    }

    impl ConnectionObservation for CloseRecorder {
        fn on_connection(&self, event: &ConnectionObservationEvent<'_>) {
            if let ConnectionObservationEvent::Closed { error, .. } = event {
                self.errors
                    .lock()
                    .unwrap()
                    .push(error.map(ToString::to_string));
            }
        }
    }

    struct Provider(CloseRecorder);
    impl Observer for Provider {
        type Context = ();
        type Observation = NoopRequestObservation;
        type ConnectionObservation = CloseRecorder;

        fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
            (Interest::EMPTY, NoopRequestObservation)
        }

        fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
            (Interest::CONNECTION_LIFECYCLE, self.0.clone())
        }
    }

    for (code, expect_error) in [(0x21u32, false), (0xdead, false), (0x102, true)] {
        let (_ep, client, peer) = pair(Arc::new(quinn::TokioRuntime), 16).await;
        let recorder = CloseRecorder::default();
        let observation = ConnectionObservationOwner::send(&Provider(recorder.clone()));
        let pooled = connect_h3::<TokioRuntime>(client, observation)
            .await
            .unwrap();
        let group = pooled.task_group.clone().unwrap();
        peer.close(quinn::VarInt::from_u32(code), b"peer close");
        within::<TokioRuntime, _>(group.drained()).await;
        let errors = recorder.errors.lock().unwrap();
        assert_eq!(errors.len(), 1, "code {code:#x}");
        assert_eq!(
            errors[0].is_some(),
            expect_error,
            "code {code:#x}: {:?}",
            errors[0]
        );
    }
}

#[tokio::test]
async fn oversized_streaming_request_resets_upload_instead_of_sending_excess_data() {
    let (_ep, client, peer) = pair(Arc::new(quinn::TokioRuntime), 16).await;
    let mut pooled = connect_h3::<TokioRuntime>(client, None).await.unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };

    let (allow_excess_tx, allow_excess_rx) = oneshot::channel::<()>();
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let mut h3 = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(peer))
            .await
            .unwrap();
        let (_, mut stream) = h3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        let mut allow_excess_tx = Some(allow_excess_tx);
        let mut total = 0usize;
        let mut saw_reset = false;
        loop {
            match stream.recv_data().await {
                Ok(Some(mut chunk)) => {
                    total += chunk.remaining();
                    chunk.advance(chunk.remaining());
                    if total == 4
                        && let Some(tx) = allow_excess_tx.take()
                    {
                        let _ = tx.send(());
                    }
                }
                Ok(None) => break,
                Err(h3::error::StreamError::RemoteTerminate { code, .. }) => {
                    assert_eq!(code, h3::error::Code::H3_REQUEST_CANCELLED);
                    saw_reset = true;
                    break;
                }
                Err(error) => panic!("unexpected oversized upload error: {error:?}"),
            }
        }
        assert!(
            saw_reset,
            "oversized streaming upload must reset with H3_REQUEST_CANCELLED"
        );
        assert_eq!(
            total, 4,
            "excess chunk must not be transmitted past Content-Length (received {total} bytes)"
        );
        let _ = done_rx.await;
        drop(h3);
    });

    let first_chunk = futures_util::stream::once(async {
        Ok::<_, AioductError>(http_body::Frame::data(Bytes::from_static(b"abcd")))
    });
    let excess_chunk = futures_util::stream::once(async move {
        let _ = allow_excess_rx.await;
        Ok::<_, AioductError>(http_body::Frame::data(Bytes::from_static(b"ef")))
    });
    let frames = futures_util::StreamExt::chain(first_chunk, excess_chunk);
    let uri: Uri = "https://localhost/oversized-upload".parse().unwrap();
    let req = Request::post(&uri)
        .header(http::header::CONTENT_LENGTH, "4")
        .body(crate::body::box_send_body(http_body_util::StreamBody::new(
            frames,
        )))
        .unwrap();
    let err = within::<TokioRuntime, _>(send_on_h3::<TokioRuntime>(sender, req, uri, None, None))
        .await
        .unwrap_err();
    assert!(
        matches!(err, AioductError::InvalidHeader(ref m) if m.contains("exceeds Content-Length 4")),
        "{err:?}"
    );
    let _ = done_tx.send(());
    within::<TokioRuntime, _>(server).await.unwrap();
}
