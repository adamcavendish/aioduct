use std::sync::atomic::AtomicUsize;

use bytes::Buf as _;
use futures_util::future::join;
use http::{Method, Request, Response, StatusCode, Uri};

use crate::pool::ActiveStreamPermit;
use crate::{AioductError, HttpProtocolError, HttpProtocolVersion, PeerOrigin};

use super::*;

fn empty_body() -> BoxBodySend {
    crate::body::RequestBody::<crate::mode::SendMode>::Buffered(Bytes::new()).into_box_body()
}

fn buffered_body(bytes: &'static [u8]) -> BoxBodySend {
    crate::body::RequestBody::<crate::mode::SendMode>::Buffered(Bytes::from_static(bytes))
        .into_box_body()
}

async fn assert_peer_application_close(peer: &ServerConnection, expected_code: u64) {
    let closed = within::<DevPollRuntime, _>(peer.closed()).await;
    assert!(
        matches!(
            closed,
            ServerConnectionError::ApplicationClosed(ref close)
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
    let ep = endpoint::<DevPollRuntime>(16, 16);
    let addr = ep.local_addr().unwrap();
    let (client, server_sni) =
        within::<DevPollRuntime, _>(join(ep.connect(addr, "localhost").unwrap(), async {
            let incoming = ep.accept().await.unwrap();
            let mut connecting = incoming.accept().unwrap();
            let handshake = connecting.handshake_data().await.unwrap();
            let data = handshake.downcast::<ServerHandshakeData>().unwrap();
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
    let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };

    let (done_tx, done_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let mut h3 = H3ServerConnection::new(peer).await.unwrap();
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
    let resp1 = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
        sender,
        req1,
        uri.clone(),
        None,
        None,
    ))
    .await
    .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    assert_eq!(
        within::<DevPollRuntime, _>(resp1.text()).await.unwrap(),
        "ok"
    );

    let req2 = Request::get(&uri).body(empty_body()).unwrap();
    let err2 =
        within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(sender, req2, uri, None, None))
            .await
            .unwrap_err();
    assert!(
        err2.to_string().contains("H3_MESSAGE_ERROR"),
        "expected H3_MESSAGE_ERROR for 1xx Content-Length, got {err2:?}"
    );
    let _ = done_tx.send(());
    within::<DevPollRuntime, _>(server).await.unwrap();

    // Separate connection: 103 interim head followed by DATA frame instead of final HEADERS -> H3_FRAME_UNEXPECTED.
    let (_ep2, client2, peer2) = pair::<DevPollRuntime>(16).await;
    let mut pooled2 = connect_h3::<DevPollRuntime>(client2, None).await.unwrap();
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
        assert_peer_application_close(&peer2, H3Code::H3_FRAME_UNEXPECTED.value()).await;
        drop(control);
    });
    let uri2: Uri = "https://localhost/interim-data".parse().unwrap();
    let err = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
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
    within::<DevPollRuntime, _>(peer_task).await.unwrap();
}

//= references/rfc/rfc9114.txt#section-4.1
//= type=test
//# After sending a request, a client MUST
//# close the stream for sending.  Unless using the CONNECT method (see
//# Section 4.4), clients MUST NOT make stream closure dependent on
//# receiving a response to their request.
#[tokio::test]
async fn client_closes_request_send_stream_without_waiting_for_response() {
    let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };

    let (done_tx, done_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let mut h3 = H3ServerConnection::new(peer).await.unwrap();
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
    let resp =
        within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(sender, req, uri, None, None))
            .await
            .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = done_tx.send(());
    within::<DevPollRuntime, _>(server).await.unwrap();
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
    let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };

    let (release_upload, upload_released) = oneshot::channel::<Bytes>();
    let (done_tx, done_rx) = oneshot::channel::<Vec<u8>>();
    let server = tokio::spawn(async move {
        let mut h3 = H3ServerConnection::new(peer).await.unwrap();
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
    let resp =
        within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(sender, req, uri, None, None))
            .await
            .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    assert_eq!(
        within::<DevPollRuntime, _>(resp.text()).await.unwrap(),
        "early"
    );

    // Release the upload after the response body has been completely consumed.
    release_upload
        .send(Bytes::from_static(b"tail upload"))
        .unwrap();
    assert_eq!(
        within::<DevPollRuntime, _>(done_rx).await.unwrap(),
        b"tail upload"
    );
    within::<DevPollRuntime, _>(server).await.unwrap();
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
    let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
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
                Err(ServerReadError::Reset(code)) => break code.into_inner(),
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
    let mut sending = Box::pin(send_on_h3::<DevPollRuntime>(sender, req, uri, None, None));
    let mut seen_rx = Box::pin(seen_rx);
    within::<DevPollRuntime, _>(futures_util::future::poll_fn(|cx| {
        assert!(sending.as_mut().poll(cx).is_pending());
        seen_rx.as_mut().poll(cx)
    }))
    .await
    .unwrap();
    send_headers_tx.send(()).unwrap();
    // Wait for response headers, then drop the incomplete response before EOF.
    let resp = within::<DevPollRuntime, _>(sending).await.unwrap();
    drop(resp);

    let (recv_reset, send_stopped) = within::<DevPollRuntime, _>(codes_rx).await.unwrap();
    let cancelled = H3Code::H3_REQUEST_CANCELLED.value();
    assert_eq!(recv_reset, cancelled);
    assert_eq!(send_stopped, cancelled);
    assert_ne!(recv_reset, H3Code::H3_REQUEST_REJECTED.value());
    assert!(dropped.load(Ordering::SeqCst));
    within::<DevPollRuntime, _>(server).await.unwrap();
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
    let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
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
        let mut h3 = H3ServerConnection::new(peer).await.unwrap();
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
                    Err(H3StreamError::RemoteTerminate { code }) => break code,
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
        let err = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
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
        let (path, code) = within::<DevPollRuntime, _>(stop_rx.recv()).await.unwrap();
        assert_eq!(
            code,
            H3Code::H3_MESSAGE_ERROR,
            "{path}: expected peer STOP_SENDING(H3_MESSAGE_ERROR)"
        );
    }

    let ok_uri: Uri = "https://localhost/healthy".parse().unwrap();
    let ok = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
        sender,
        Request::get(&ok_uri).body(empty_body()).unwrap(),
        ok_uri,
        None,
        None,
    ))
    .await
    .unwrap();
    assert_eq!(
        within::<DevPollRuntime, _>(ok.text()).await.unwrap(),
        "alive"
    );
    let _ = done_tx.send(());
    within::<DevPollRuntime, _>(server).await.unwrap();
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
    let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };

    let (stop_tx, mut stop_rx) = tokio::sync::mpsc::unbounded_channel();
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let mut h3 = H3ServerConnection::new(peer).await.unwrap();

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
                Err(H3StreamError::RemoteTerminate { code }) => break code,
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
                    Err(H3StreamError::RemoteTerminate { code }) => break code,
                    Ok(()) => tokio::task::yield_now().await,
                    Err(e) => panic!("unexpected {label} error: {e:?}"),
                }
            };
            stop_tx.send((label, stop)).unwrap();
        }

        // 7. Streaming request with Content-Length: 10 that ends after 4 bytes -> client resets upload.
        let mut saw_reset = false;
        match h3.accept().await.unwrap().unwrap().resolve_request().await {
            Ok((_, mut s)) => loop {
                match s.recv_data().await {
                    Ok(Some(mut chunk)) => chunk.advance(chunk.remaining()),
                    Ok(None) => break,
                    Err(H3StreamError::RemoteTerminate { code }) => {
                        assert_eq!(code, H3Code::H3_REQUEST_CANCELLED);
                        saw_reset = true;
                        break;
                    }
                    Err(e) => panic!("unexpected short upload error: {e:?}"),
                }
            },
            Err(H3StreamError::RemoteTerminate { code }) => {
                assert_eq!(code, H3Code::H3_REQUEST_CANCELLED);
                saw_reset = true;
            }
            Err(e) => panic!("unexpected short upload error: {e:?}"),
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
    let resp = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
        sender,
        Request::get(&uri).body(empty_body()).unwrap(),
        uri,
        None,
        None,
    ))
    .await
    .unwrap();
    assert_eq!(
        within::<DevPollRuntime, _>(resp.text()).await.unwrap(),
        "hello"
    );

    // 2. Short
    let uri: Uri = "https://localhost/short".parse().unwrap();
    let resp = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
        sender,
        Request::get(&uri).body(empty_body()).unwrap(),
        uri,
        None,
        None,
    ))
    .await
    .unwrap();
    let err = within::<DevPollRuntime, _>(resp.bytes()).await.unwrap_err();
    assert!(
        matches!(err, AioductError::InvalidHeader(ref m) if m.contains("Content-Length is 10")),
        "{err:?}"
    );

    // 3. Oversized
    let uri: Uri = "https://localhost/oversized".parse().unwrap();
    let resp = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
        sender,
        Request::get(&uri).body(empty_body()).unwrap(),
        uri,
        None,
        None,
    ))
    .await
    .unwrap();
    let err = within::<DevPollRuntime, _>(resp.bytes()).await.unwrap_err();
    assert!(
        matches!(err, AioductError::InvalidHeader(ref m) if m.contains("exceeds Content-Length 3")),
        "{err:?}"
    );

    // 4. HEAD valid
    let uri: Uri = "https://localhost/head".parse().unwrap();
    let resp = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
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
        within::<DevPollRuntime, _>(resp.bytes())
            .await
            .unwrap()
            .is_empty()
    );

    // 5. 304 valid
    let uri: Uri = "https://localhost/304".parse().unwrap();
    let resp = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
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
        within::<DevPollRuntime, _>(resp.bytes())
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
            within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(sender, req, uri, None, None))
                .await
                .unwrap();
        let err = within::<DevPollRuntime, _>(resp.bytes()).await.unwrap_err();
        assert!(
            matches!(err, AioductError::InvalidHeader(ref m) if m.contains("exceeds Content-Length 0")),
            "{path}: {err:?}"
        );
    }

    for _ in 0..4 {
        let (label, code) = within::<DevPollRuntime, _>(stop_rx.recv()).await.unwrap();
        assert_eq!(code, H3Code::H3_MESSAGE_ERROR, "{label}");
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
    let err =
        within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(sender, req, uri, None, None))
            .await
            .unwrap_err();
    assert!(
        matches!(err, AioductError::InvalidHeader(ref m) if m.contains("Content-Length is 10")),
        "{err:?}"
    );
    let _ = done_tx.send(());
    within::<DevPollRuntime, _>(server).await.unwrap();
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
    let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };

    let (done_tx, done_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let mut h3 = H3ServerConnection::new(peer).await.unwrap();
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
    let resp = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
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
    within::<DevPollRuntime, _>(server).await.unwrap();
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
        let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
        let pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
        let group = pooled.task_group.clone().unwrap();

        let mut control = peer.open_uni().await.unwrap();
        control.write_all(&[0, 4, 0]).await.unwrap();

        let mut push = peer.open_uni().await.unwrap();
        for chunk in chunks {
            push.write_all(chunk).await.unwrap();
            tokio::task::yield_now().await;
        }
        assert_peer_application_close(&peer, H3Code::H3_ID_ERROR.value()).await;
        within::<DevPollRuntime, _>(group.drained()).await;
        drop((push, control));
    }
}

//= references/rfc/rfc9114.txt#section-5.2
//= type=test
//# Receiving a GOAWAY containing a larger identifier than previously
//# received MUST be treated as a connection error of type H3_ID_ERROR.
#[tokio::test]
async fn increasing_goaway_id_closes_connection_with_h3_id_error() {
    let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
    let pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
    let group = pooled.task_group.clone().unwrap();

    let mut control = peer.open_uni().await.unwrap();
    // Control stream, empty SETTINGS, GOAWAY(8), then GOAWAY(12) (increasing -> H3_ID_ERROR).
    control
        .write_all(&[0, 4, 0, 7, 1, 8, 7, 1, 12])
        .await
        .unwrap();
    assert_peer_application_close(&peer, H3Code::H3_ID_ERROR.value()).await;
    within::<DevPollRuntime, _>(group.drained()).await;
    drop(control);
}

//= references/rfc/rfc9114.txt#section-7.2.6
//= type=test
//# A client MUST treat receipt of a GOAWAY frame containing a stream ID
//# of any other type as a connection error of type H3_ID_ERROR.
#[tokio::test]
async fn goaway_with_non_request_stream_id_closes_connection_with_h3_id_error() {
    let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
    let pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
    let group = pooled.task_group.clone().unwrap();

    let mut control = peer.open_uni().await.unwrap();
    // Stream ID 1 is server-initiated bidirectional, not client-initiated bidirectional.
    control.write_all(&[0, 4, 0, 7, 1, 1]).await.unwrap();
    assert_peer_application_close(&peer, H3Code::H3_ID_ERROR.value()).await;
    within::<DevPollRuntime, _>(group.drained()).await;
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

    let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
    let group = pooled.task_group.clone().unwrap();
    let pool = ConnectionPool::for_runtime::<DevPollRuntime>();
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
    let req_fut = send_on_h3::<DevPollRuntime>(
        sender,
        Request::get(&uri).body(empty_body()).unwrap(),
        uri,
        None,
        Some(lease),
    );
    pool.checkin(key, pooled);

    let mut h3 = H3ServerConnection::new(peer.clone()).await.unwrap();
    let (resp, mut stream) = within::<DevPollRuntime, _>(join(req_fut, async {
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
    within::<DevPollRuntime, _>(admission_closed).await;
    within::<DevPollRuntime, _>(watch).await;
    stream.send_data(Bytes::from_static(b"done")).await.unwrap();
    stream.finish().await.unwrap();
    assert_eq!(
        within::<DevPollRuntime, _>(resp.text()).await.unwrap(),
        "done"
    );
    within::<DevPollRuntime, _>(group.drained()).await;
    assert_peer_application_close(&peer, H3Code::H3_NO_ERROR.value()).await;
}

//= references/rfc/rfc9114.txt#section-6.1
//= type=test
//# Clients MUST treat
//# receipt of a server-initiated bidirectional stream as a connection
//# error of type H3_STREAM_CREATION_ERROR unless such an extension has
//# been negotiated.
#[tokio::test]
async fn server_initiated_bidi_stream_closes_connection_with_h3_stream_creation_error() {
    let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
    let pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
    let group = pooled.task_group.clone().unwrap();

    let mut control = peer.open_uni().await.unwrap();
    control.write_all(&[0, 4, 0]).await.unwrap();

    let (mut bidi_send, _bidi_recv) = peer.open_bi().await.unwrap();
    bidi_send.write_all(&[0x00]).await.unwrap();
    assert_peer_application_close(&peer, H3Code::H3_STREAM_CREATION_ERROR.value()).await;
    within::<DevPollRuntime, _>(group.drained()).await;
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
    let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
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
        reset_uni
            .reset(quinn_proto::VarInt::from_u32(0x100))
            .unwrap();

        // 3. Open an unknown/GREASE uni stream (0x21) -> client aborts reading with H3_STREAM_CREATION_ERROR.
        let mut grease_uni = peer.open_uni().await.unwrap();
        grease_uni.write_all(&[0x21, 0x00]).await.unwrap();
        let stopped = grease_uni.stopped().await.unwrap();
        assert_eq!(
            stopped.map(quinn_proto::VarInt::into_inner),
            Some(H3Code::H3_STREAM_CREATION_ERROR.value())
        );

        // 4. Connection stays healthy and serves a normal HTTP/3 request.
        let mut h3 = H3ServerConnection::new(peer).await.unwrap();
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
    let resp = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
        sender,
        Request::get(&uri).body(empty_body()).unwrap(),
        uri,
        None,
        None,
    ))
    .await
    .unwrap();
    assert_eq!(
        within::<DevPollRuntime, _>(resp.text()).await.unwrap(),
        "ok"
    );
    let _ = done_tx.send(());
    within::<DevPollRuntime, _>(server).await.unwrap();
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
        let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
        let pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
        let group = pooled.task_group.clone().unwrap();
        let mut control = peer.open_uni().await.unwrap();
        control.write_all(&[0, 7, 1, 0]).await.unwrap();
        assert_peer_application_close(&peer, H3Code::H3_MISSING_SETTINGS.value()).await;
        within::<DevPollRuntime, _>(group.drained()).await;
        drop(control);
    }

    // 2. Duplicate control stream -> H3_STREAM_CREATION_ERROR.
    {
        let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
        let pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
        let group = pooled.task_group.clone().unwrap();
        let mut c1 = peer.open_uni().await.unwrap();
        c1.write_all(&[0, 4, 0]).await.unwrap();
        let mut c2 = peer.open_uni().await.unwrap();
        c2.write_all(&[0, 4, 0]).await.unwrap();
        assert_peer_application_close(&peer, H3Code::H3_STREAM_CREATION_ERROR.value()).await;
        within::<DevPollRuntime, _>(group.drained()).await;
        drop((c1, c2));
    }

    // 3. Peer closes its control stream -> H3_CLOSED_CRITICAL_STREAM.
    {
        let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
        let pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
        let group = pooled.task_group.clone().unwrap();
        let mut control = peer.open_uni().await.unwrap();
        control.write_all(&[0, 4, 0]).await.unwrap();
        control.finish().unwrap();
        assert_peer_application_close(&peer, H3Code::H3_CLOSED_CRITICAL_STREAM.value()).await;
        within::<DevPollRuntime, _>(group.drained()).await;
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
        (&[0u8, 4, 0, 4, 0][..], H3Code::H3_FRAME_UNEXPECTED.value()),
        // Reserved HTTP/2 setting 0x02 inside SETTINGS -> H3_SETTINGS_ERROR.
        (&[0u8, 4, 2, 2, 0][..], H3Code::H3_SETTINGS_ERROR.value()),
        // PUSH_PROMISE on control stream -> H3_FRAME_UNEXPECTED.
        (
            &[0u8, 4, 0, 5, 1, 0][..],
            H3Code::H3_FRAME_UNEXPECTED.value(),
        ),
    ] {
        let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
        let pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
        let group = pooled.task_group.clone().unwrap();
        let mut control = peer.open_uni().await.unwrap();
        control.write_all(bytes).await.unwrap();
        assert_peer_application_close(&peer, expected).await;
        within::<DevPollRuntime, _>(group.drained()).await;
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
        let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
        let recorder = CloseRecorder::default();
        let observation = ConnectionObservationOwner::new(&Provider(recorder.clone()));
        let pooled = connect_h3::<DevPollRuntime>(client, observation)
            .await
            .unwrap();
        let group = pooled.task_group.clone().unwrap();
        peer.close(quinn_proto::VarInt::from_u32(code), b"peer close");
        within::<DevPollRuntime, _>(group.drained()).await;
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
    let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };

    let (allow_excess_tx, allow_excess_rx) = oneshot::channel::<()>();
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let mut h3 = H3ServerConnection::new(peer).await.unwrap();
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
                Err(H3StreamError::RemoteTerminate { code }) => {
                    assert_eq!(code, H3Code::H3_REQUEST_CANCELLED);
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
    let err =
        within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(sender, req, uri, None, None))
            .await
            .unwrap_err();
    assert!(
        matches!(err, AioductError::InvalidHeader(ref m) if m.contains("exceeds Content-Length 4")),
        "{err:?}"
    );
    let _ = done_tx.send(());
    within::<DevPollRuntime, _>(server).await.unwrap();
}

fn h3_raw_frame(frame_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    crate::h3_proto::varint::encode_vec(frame_type, &mut out);
    crate::h3_proto::varint::encode_vec(payload.len() as u64, &mut out);
    out.extend_from_slice(payload);
    out
}

fn h3_raw_qpack_headers(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut qpack = Vec::new();
    crate::h3_proto::qpack::encode_empty_prefix(&mut qpack);
    for &(name, value) in fields {
        crate::h3_proto::qpack::encode_field_line(
            &mut qpack,
            name,
            value,
            crate::h3_proto::qpack::Indexing::Default,
        );
    }
    h3_raw_frame(crate::h3_proto::frame::FRAME_HEADERS, &qpack)
}

#[tokio::test]
async fn truncated_data_frame_at_clean_fin_closes_with_h3_frame_error_without_panic() {
    //= references/rfc/rfc9114.txt#section-7.1
    //= type=test
    //# A frame payload that contains additional bytes
    //# after the identified fields or a frame payload that terminates before
    //# the end of the identified fields MUST be treated as a connection
    //# error of type H3_FRAME_ERROR.
    let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
    let group = pooled.task_group.clone().unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };

    let server_peer = peer.clone();
    let server = tokio::spawn(async move {
        let mut control = server_peer.open_uni().await.unwrap();
        control.write_all(&[0x00, 0x04, 0x00]).await.unwrap();
        let (mut send, mut recv) = server_peer.accept_bi().await.unwrap();
        let _ = recv.read_to_end(4096).await;
        // Valid :status 200 HEADERS followed by DATA frame declaring 10 bytes
        // with only 3 bytes before clean stream FIN.
        let mut wire = h3_raw_qpack_headers(&[(b":status", b"200")]);
        wire.extend_from_slice(&[0x00, 10, b'a', b'b', b'c']);
        send.write_all(&wire).await.unwrap();
        send.finish().unwrap();
        assert_peer_application_close(&server_peer, 0x106).await; // H3_FRAME_ERROR
        drop(control);
    });

    let uri: Uri = "https://localhost/truncated-data".parse().unwrap();
    let resp = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
        sender,
        Request::get(&uri).body(empty_body()).unwrap(),
        uri,
        None,
        None,
    ))
    .await
    .unwrap();
    let err = within::<DevPollRuntime, _>(resp.bytes()).await.unwrap_err();
    assert!(
        matches!(
            err.http_protocol(),
            Some(HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Local,
                code: Some(0x106),
                ..
            })
        ),
        "expected H3_FRAME_ERROR on truncated DATA at FIN, got {err:?}"
    );
    within::<DevPollRuntime, _>(server).await.unwrap();
    within::<DevPollRuntime, _>(group.drained()).await;
    // Driver lifecycle cause MUST also preserve H3_FRAME_ERROR rather than
    // degrading to QuicClosed::LocallyClosed.
    assert!(matches!(
        sender.lifecycle.cause(),
        Some(HttpProtocolError::Http3Connection {
            origin: PeerOrigin::Local,
            code: Some(0x106),
            ..
        })
    ));
}

#[tokio::test]
async fn huge_response_headers_frame_rejected_pre_buffer_without_closing_connection() {
    let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };

    let (done_tx, done_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let mut control = peer.open_uni().await.unwrap();
        control.write_all(&[0x00, 0x04, 0x00]).await.unwrap();

        // Request 1: send HEADERS header declaring 1 GiB payload (no payload bytes sent).
        let (mut send1, mut recv1) = peer.accept_bi().await.unwrap();
        let _ = recv1.read_to_end(4096).await;
        let mut huge = Vec::new();
        crate::h3_proto::varint::encode_vec(crate::h3_proto::frame::FRAME_HEADERS, &mut huge);
        crate::h3_proto::varint::encode_vec(1_073_741_824, &mut huge);
        send1.write_all(&huge).await.unwrap();
        let stopped = send1.stopped().await.unwrap();
        assert_eq!(
            stopped.map(quinn_proto::VarInt::into_inner),
            Some(crate::h3_proto::error::H3ErrorCode::H3_REQUEST_CANCELLED.value())
        );

        // Request 2 on the same connection still succeeds cleanly.
        let (mut send2, mut recv2) = peer.accept_bi().await.unwrap();
        let _ = recv2.read_to_end(4096).await;
        let mut ok_wire = h3_raw_qpack_headers(&[(b":status", b"200")]);
        ok_wire.extend_from_slice(&h3_raw_frame(crate::h3_proto::frame::FRAME_DATA, b"alive"));
        send2.write_all(&ok_wire).await.unwrap();
        send2.finish().unwrap();
        let _ = done_rx.await;
        drop(control);
    });

    let uri1: Uri = "https://localhost/huge-hdr".parse().unwrap();
    let err = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
        sender,
        Request::get(&uri1).body(empty_body()).unwrap(),
        uri1,
        None,
        None,
    ))
    .await
    .unwrap_err();
    assert!(
        matches!(
            err.http_protocol(),
            Some(HttpProtocolError::HeaderTooLarge {
                version: Some(HttpProtocolVersion::Http3),
                ..
            })
        ),
        "expected HeaderTooLarge, got {err:?}"
    );

    let uri2: Uri = "https://localhost/healthy".parse().unwrap();
    let resp = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
        sender,
        Request::get(&uri2).body(empty_body()).unwrap(),
        uri2,
        None,
        None,
    ))
    .await
    .unwrap();
    assert_eq!(
        within::<DevPollRuntime, _>(resp.text()).await.unwrap(),
        "alive"
    );
    let _ = done_tx.send(());
    within::<DevPollRuntime, _>(server).await.unwrap();
}

#[tokio::test]
async fn zero_length_data_and_unknown_grease_frames_including_0x41_and_0x54_are_tolerated() {
    let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };

    let (done_tx, done_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        // Control stream with SETTINGS + unknown/GREASE frames 0x41, 0x54, 0x21.
        let mut control = peer.open_uni().await.unwrap();
        let mut ctrl_bytes = vec![0x00, 0x04, 0x00];
        ctrl_bytes.extend_from_slice(&h3_raw_frame(0x41, b"ext-41"));
        ctrl_bytes.extend_from_slice(&h3_raw_frame(0x54, b"ext-54"));
        ctrl_bytes.extend_from_slice(&h3_raw_frame(0x21, b"grease"));
        control.write_all(&ctrl_bytes).await.unwrap();

        let (mut send, mut recv) = peer.accept_bi().await.unwrap();
        let _ = recv.read_to_end(4096).await;
        // Interleave unknown 0x41/0x54/0x21 frames AND 0-length DATA frames around real body chunks.
        let mut wire = Vec::new();
        wire.extend_from_slice(&h3_raw_frame(0x41, b"pre-hdr"));
        wire.extend_from_slice(&h3_raw_qpack_headers(&[(b":status", b"200")]));
        wire.extend_from_slice(&h3_raw_frame(crate::h3_proto::frame::FRAME_DATA, b""));
        wire.extend_from_slice(&h3_raw_frame(crate::h3_proto::frame::FRAME_DATA, b"hello "));
        wire.extend_from_slice(&h3_raw_frame(0x54, b"mid-body"));
        wire.extend_from_slice(&h3_raw_frame(crate::h3_proto::frame::FRAME_DATA, b""));
        wire.extend_from_slice(&h3_raw_frame(crate::h3_proto::frame::FRAME_DATA, b"world"));
        wire.extend_from_slice(&h3_raw_frame(crate::h3_proto::frame::FRAME_DATA, b""));
        wire.extend_from_slice(&h3_raw_frame(0x21, b"post-body"));
        send.write_all(&wire).await.unwrap();
        send.finish().unwrap();
        let _ = done_rx.await;
        drop(control);
    });

    let uri: Uri = "https://localhost/zero-data-and-grease".parse().unwrap();
    let resp = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
        sender,
        Request::get(&uri).body(empty_body()).unwrap(),
        uri,
        None,
        None,
    ))
    .await
    .unwrap();
    assert_eq!(
        within::<DevPollRuntime, _>(resp.text()).await.unwrap(),
        "hello world"
    );
    let _ = done_tx.send(());
    within::<DevPollRuntime, _>(server).await.unwrap();
}

#[tokio::test]
async fn control_frame_trailing_bytes_boolean_settings_and_push_without_max_push_id_close_connection()
 {
    // 1. GOAWAY with trailing byte -> H3_FRAME_ERROR (0x106).
    {
        let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
        let pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
        let group = pooled.task_group.clone().unwrap();
        let mut control = peer.open_uni().await.unwrap();
        control
            .write_all(&[0x00, 0x04, 0x00, 0x07, 0x02, 0x04, 0xff])
            .await
            .unwrap();
        assert_peer_application_close(&peer, 0x106).await;
        within::<DevPollRuntime, _>(group.drained()).await;
        drop(control);
    }

    // 2. Boolean SETTINGS_ENABLE_CONNECT_PROTOCOL (0x08) = 2 -> H3_SETTINGS_ERROR (0x109).
    {
        let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
        let pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
        let group = pooled.task_group.clone().unwrap();
        let mut control = peer.open_uni().await.unwrap();
        control
            .write_all(&[0x00, 0x04, 0x02, 0x08, 0x02])
            .await
            .unwrap();
        assert_peer_application_close(&peer, 0x109).await;
        within::<DevPollRuntime, _>(group.drained()).await;
        drop(control);
    }

    // 3. CANCEL_PUSH on control stream without client MAX_PUSH_ID -> H3_ID_ERROR (0x108).
    {
        let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
        let pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
        let group = pooled.task_group.clone().unwrap();
        let mut control = peer.open_uni().await.unwrap();
        control
            .write_all(&[0x00, 0x04, 0x00, 0x03, 0x01, 0x00])
            .await
            .unwrap();
        assert_peer_application_close(&peer, 0x108).await;
        within::<DevPollRuntime, _>(group.drained()).await;
        drop(control);
    }

    // 4. PUSH_PROMISE on request stream without client MAX_PUSH_ID -> H3_ID_ERROR (0x108).
    {
        let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
        let mut pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
        let group = pooled.task_group.clone().unwrap();
        let HttpConnection::H3(sender) = &mut pooled.conn else {
            unreachable!()
        };
        let server_peer = peer.clone();
        let server = tokio::spawn(async move {
            let mut control = server_peer.open_uni().await.unwrap();
            control.write_all(&[0x00, 0x04, 0x00]).await.unwrap();
            let (mut send, mut recv) = server_peer.accept_bi().await.unwrap();
            let _ = recv.read_to_end(4096).await;
            send.write_all(&h3_raw_frame(
                crate::h3_proto::frame::FRAME_PUSH_PROMISE,
                &[0x00],
            ))
            .await
            .unwrap();
            assert_peer_application_close(&server_peer, 0x108).await;
            drop(control);
        });
        let uri: Uri = "https://localhost/push-promise".parse().unwrap();
        let err = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
            sender,
            Request::get(&uri).body(empty_body()).unwrap(),
            uri,
            None,
            None,
        ))
        .await
        .unwrap_err();
        assert!(matches!(
            err.http_protocol(),
            Some(HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Local,
                code: Some(0x108),
                ..
            })
        ));
        within::<DevPollRuntime, _>(server).await.unwrap();
        within::<DevPollRuntime, _>(group.drained()).await;
    }
}

#[tokio::test]
async fn peer_qpack_critical_stream_closure_and_invalid_instructions_trigger_rfc9204_errors() {
    // 1. Closing QPACK encoder stream (0x02) -> H3_CLOSED_CRITICAL_STREAM (0x104).
    {
        let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
        let pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
        let group = pooled.task_group.clone().unwrap();
        let mut enc = peer.open_uni().await.unwrap();
        enc.write_all(&[0x02]).await.unwrap();
        enc.finish().unwrap();
        assert_peer_application_close(&peer, 0x104).await;
        within::<DevPollRuntime, _>(group.drained()).await;
    }

    // 2. Closing QPACK decoder stream (0x03) -> H3_CLOSED_CRITICAL_STREAM (0x104).
    {
        let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
        let pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
        let group = pooled.task_group.clone().unwrap();
        let mut dec = peer.open_uni().await.unwrap();
        dec.write_all(&[0x03]).await.unwrap();
        dec.finish().unwrap();
        assert_peer_application_close(&peer, 0x104).await;
        within::<DevPollRuntime, _>(group.drained()).await;
    }

    // 3. Non-zero capacity instruction on peer QPACK encoder stream -> QPACK_ENCODER_STREAM_ERROR (0x201).
    {
        let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
        let pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
        let group = pooled.task_group.clone().unwrap();
        let mut enc = peer.open_uni().await.unwrap();
        enc.write_all(&[0x02, 0x21]).await.unwrap();
        assert_peer_application_close(&peer, 0x201).await;
        within::<DevPollRuntime, _>(group.drained()).await;
        drop(enc);
    }

    // 4. Section Acknowledgment on peer QPACK decoder stream -> QPACK_DECODER_STREAM_ERROR (0x202).
    {
        let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
        let pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
        let group = pooled.task_group.clone().unwrap();
        let mut dec = peer.open_uni().await.unwrap();
        dec.write_all(&[0x03, 0x80]).await.unwrap();
        assert_peer_application_close(&peer, 0x202).await;
        within::<DevPollRuntime, _>(group.drained()).await;
        drop(dec);
    }

    // 5. Response HEADERS with non-zero Required Insert Count -> QPACK_DECOMPRESSION_FAILED (0x200).
    {
        let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
        let mut pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
        let group = pooled.task_group.clone().unwrap();
        let HttpConnection::H3(sender) = &mut pooled.conn else {
            unreachable!()
        };
        let server_peer = peer.clone();
        let server = tokio::spawn(async move {
            let mut control = server_peer.open_uni().await.unwrap();
            control.write_all(&[0x00, 0x04, 0x00]).await.unwrap();
            let (mut send, mut recv) = server_peer.accept_bi().await.unwrap();
            let _ = recv.read_to_end(4096).await;
            // HEADERS frame with Encoded Insert Count = 1, Delta Base = 0, :status 200.
            send.write_all(&[0x01, 0x03, 0x01, 0x00, 0xd9])
                .await
                .unwrap();
            assert_peer_application_close(&server_peer, 0x200).await;
            drop(control);
        });
        let uri: Uri = "https://localhost/qpack-ric".parse().unwrap();
        let err = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
            sender,
            Request::get(&uri).body(empty_body()).unwrap(),
            uri,
            None,
            None,
        ))
        .await
        .unwrap_err();
        assert!(matches!(
            err.http_protocol(),
            Some(HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Local,
                code: Some(0x200),
                ..
            })
        ));
        within::<DevPollRuntime, _>(server).await.unwrap();
        within::<DevPollRuntime, _>(group.drained()).await;
    }
}

#[tokio::test]
async fn malformed_response_pseudo_headers_illegal_trailers_and_excess_1xx_emit_h3_message_error() {
    let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };

    let (done_tx, done_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let mut control = peer.open_uni().await.unwrap();
        control.write_all(&[0x00, 0x04, 0x00]).await.unwrap();

        // 1. Duplicate :status -> STOP_SENDING(H3_MESSAGE_ERROR).
        {
            let (mut send, mut recv) = peer.accept_bi().await.unwrap();
            let _ = recv.read_to_end(4096).await;
            send.write_all(&h3_raw_qpack_headers(&[
                (b":status", b"200"),
                (b":status", b"200"),
            ]))
            .await
            .unwrap();
            let stopped = send.stopped().await.unwrap();
            assert_eq!(stopped.map(quinn_proto::VarInt::into_inner), Some(0x10e));
        }

        // 2. Trailers on 204 No Content -> STOP_SENDING(H3_MESSAGE_ERROR).
        {
            let (mut send, mut recv) = peer.accept_bi().await.unwrap();
            let _ = recv.read_to_end(4096).await;
            let mut wire = h3_raw_qpack_headers(&[(b":status", b"204")]);
            wire.extend_from_slice(&h3_raw_qpack_headers(&[(b"x-trailer", b"bad")]));
            send.write_all(&wire).await.unwrap();
            let stopped = send.stopped().await.unwrap();
            assert_eq!(stopped.map(quinn_proto::VarInt::into_inner), Some(0x10e));
        }

        // 3. > 16 consecutive 1xx interim responses -> STOP_SENDING(H3_MESSAGE_ERROR).
        {
            let (mut send, mut recv) = peer.accept_bi().await.unwrap();
            let _ = recv.read_to_end(4096).await;
            let h103 = h3_raw_qpack_headers(&[(b":status", b"103")]);
            let mut wire = Vec::new();
            for _ in 0..=crate::h3_proto::stream::MAX_INTERIM_RESPONSES {
                wire.extend_from_slice(&h103);
            }
            send.write_all(&wire).await.unwrap();
            let stopped = send.stopped().await.unwrap();
            assert_eq!(stopped.map(quinn_proto::VarInt::into_inner), Some(0x10e));
        }

        // 4. Connection remains healthy after stream-scoped H3_MESSAGE_ERRORs.
        {
            let (mut send, mut recv) = peer.accept_bi().await.unwrap();
            let _ = recv.read_to_end(4096).await;
            let mut wire = h3_raw_qpack_headers(&[(b":status", b"200")]);
            wire.extend_from_slice(&h3_raw_frame(crate::h3_proto::frame::FRAME_DATA, b"ok"));
            send.write_all(&wire).await.unwrap();
            send.finish().unwrap();
        }
        let _ = done_rx.await;
        drop(control);
    });

    // 1. Duplicate :status
    let uri1: Uri = "https://localhost/dup-status".parse().unwrap();
    let err1 = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
        sender,
        Request::get(&uri1).body(empty_body()).unwrap(),
        uri1,
        None,
        None,
    ))
    .await
    .unwrap_err();
    assert_eq!(
        err1.http_protocol()
            .and_then(HttpProtocolError::h3_error_code),
        Some(HttpProtocolError::H3_MESSAGE_ERROR),
        "{err1:?}"
    );

    // 2. 204 with trailers
    let uri2: Uri = "https://localhost/204-trailers".parse().unwrap();
    let resp2 = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
        sender,
        Request::get(&uri2).body(empty_body()).unwrap(),
        uri2,
        None,
        None,
    ))
    .await
    .unwrap();
    let err2 = within::<DevPollRuntime, _>(resp2.bytes())
        .await
        .unwrap_err();
    assert_eq!(
        err2.http_protocol()
            .and_then(HttpProtocolError::h3_error_code),
        Some(HttpProtocolError::H3_MESSAGE_ERROR),
        "{err2:?}"
    );

    // 3. Excess 1xx
    let uri3: Uri = "https://localhost/excess-1xx".parse().unwrap();
    let err3 = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
        sender,
        Request::get(&uri3).body(empty_body()).unwrap(),
        uri3,
        None,
        None,
    ))
    .await
    .unwrap_err();
    assert_eq!(
        err3.http_protocol()
            .and_then(HttpProtocolError::h3_error_code),
        Some(HttpProtocolError::H3_MESSAGE_ERROR),
        "{err3:?}"
    );

    // 4. Healthy follow-up on same connection
    let uri4: Uri = "https://localhost/after-errors".parse().unwrap();
    let resp4 = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
        sender,
        Request::get(&uri4).body(empty_body()).unwrap(),
        uri4,
        None,
        None,
    ))
    .await
    .unwrap();
    assert_eq!(
        within::<DevPollRuntime, _>(resp4.text()).await.unwrap(),
        "ok"
    );
    let _ = done_tx.send(());
    within::<DevPollRuntime, _>(server).await.unwrap();
}

#[tokio::test]
async fn goaway_stream_id_boundary_proves_unprocessed_for_excluded_streams_only() {
    //= references/rfc/rfc9114.txt#section-5.2
    //= type=test
    //# Upon receipt of a GOAWAY frame, if the client has already sent
    //# requests with a stream ID greater than or equal to the identifier
    //# contained in the GOAWAY frame, those requests will not be
    //# processed.  Clients can safely retry unprocessed requests on a
    //# different HTTP connection.
    let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
    let group = pooled.task_group.clone().unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };

    let (goaway_seen_tx, goaway_seen_rx) = oneshot::channel::<()>();
    let server_peer = peer.clone();
    let server = tokio::spawn(async move {
        let mut control = server_peer.open_uni().await.unwrap();
        control.write_all(&[0x00, 0x04, 0x00]).await.unwrap();

        let (mut s0, mut r0) = server_peer.accept_bi().await.unwrap();
        let (mut s4, mut r4) = server_peer.accept_bi().await.unwrap();
        assert_eq!(u64::from(r0.id()), 0);
        assert_eq!(u64::from(r4.id()), 4);
        let _ = r0.read_to_end(4096).await;
        let _ = r4.read_to_end(4096).await;

        // Send GOAWAY(last_stream_id = 4): stream 0 (< 4) may have been
        // processed; stream 4 (>= 4) is guaranteed unprocessed.
        control.write_all(&[0x07, 0x01, 0x04]).await.unwrap();
        let _ = goaway_seen_rx.await;
        s4.reset(quinn_proto::VarInt::from_u32(0x10c)).unwrap(); // H3_REQUEST_CANCELLED
        s0.reset(quinn_proto::VarInt::from_u32(0x10c)).unwrap(); // H3_REQUEST_CANCELLED
        server_peer.close(quinn_proto::VarInt::from_u32(0x100), b"draining");
        drop(control);
    });

    let uri0: Uri = "https://localhost/stream0".parse().unwrap();
    let uri4: Uri = "https://localhost/stream4".parse().unwrap();
    let mut sender_clone = sender.clone();
    let admission_closed = sender.admission_closed();
    let f0 = send_on_h3::<DevPollRuntime>(
        sender,
        Request::post(&uri0).body(empty_body()).unwrap(),
        uri0,
        None,
        None,
    );
    let f4 = send_on_h3::<DevPollRuntime>(
        &mut sender_clone,
        Request::post(&uri4).body(empty_body()).unwrap(),
        uri4,
        None,
        None,
    );

    let (res0, res4, ()) =
        within::<DevPollRuntime, _>(futures_util::future::join3(f0, f4, async {
            admission_closed.await;
            let _ = goaway_seen_tx.send(());
        }))
        .await;

    let err0 = res0.unwrap_err();
    let err4 = res4.unwrap_err();

    // Stream 0 (< 4) MUST remain Ambiguous (never auto-replayed for POST).
    assert_eq!(
        crate::h3_transport::replay_evidence(&err0),
        Some(crate::h3_transport::H3ReplayEvidence::Ambiguous),
        "stream 0 < last_stream_id 4 must remain Ambiguous: {err0:?}"
    );
    // Stream 4 (>= 4) MUST be promoted to Http3GoAway { last_stream_id: 4 } -> ProvenUnprocessed!
    assert_eq!(
        crate::h3_transport::replay_evidence(&err4),
        Some(crate::h3_transport::H3ReplayEvidence::ProvenUnprocessed),
        "stream 4 >= last_stream_id 4 must be ProvenUnprocessed: {err4:?}"
    );
    assert_eq!(
        err4.http_protocol()
            .and_then(HttpProtocolError::h3_last_stream_id),
        Some(4)
    );

    within::<DevPollRuntime, _>(server).await.unwrap();
    within::<DevPollRuntime, _>(group.drained()).await;
}

#[tokio::test]
async fn engine_replays_non_idempotent_post_excluded_by_h3_goaway_on_replacement_connection() {
    let server_ep = endpoint::<DevPollRuntime>(16, 16);
    let addr = server_ep.local_addr().unwrap();

    let server = tokio::spawn(async move {
        // Connection 1: serve GET on stream 0, then accept POST on stream 4,
        // emit GOAWAY(4) and reset stream 4 with H3_REQUEST_CANCELLED.
        let conn1 = server_ep.accept().await.unwrap().await.unwrap();
        let mut ctrl1 = conn1.open_uni().await.unwrap();
        ctrl1.write_all(&[0x00, 0x04, 0x00]).await.unwrap();

        let (mut s0, mut r0) = conn1.accept_bi().await.unwrap();
        assert_eq!(u64::from(r0.id()), 0);
        let _ = r0.read_to_end(4096).await;
        let mut ok0 = h3_raw_qpack_headers(&[(b":status", b"200")]);
        ok0.extend_from_slice(&h3_raw_frame(crate::h3_proto::frame::FRAME_DATA, b"warm"));
        s0.write_all(&ok0).await.unwrap();
        s0.finish().unwrap();

        let (mut s4, mut r4) = conn1.accept_bi().await.unwrap();
        assert_eq!(u64::from(r4.id()), 4);
        let _ = r4.read_to_end(4096).await;
        // Send GOAWAY(4) + stream reset, wait only for Quinn's server endpoint
        // to emit the STREAM frame onto UDP (calling `conn1.close()` before
        // transmission drops queued STREAM frames in quinn-proto), then close
        // the connection immediately with H3_NO_ERROR (RFC 9114 §5.3).
        let tx_streams_before = conn1.stats().frame_tx.stream;
        ctrl1.write_all(&[0x07, 0x01, 0x04]).await.unwrap(); // GOAWAY(4)
        s4.reset(quinn_proto::VarInt::from_u32(0x10c)).unwrap(); // H3_REQUEST_CANCELLED
        while conn1.stats().frame_tx.stream == tx_streams_before {
            tokio::task::yield_now().await;
        }
        conn1.close(quinn_proto::VarInt::from_u32(0x100), b"draining");
        drop(ctrl1);

        // Connection 2: accept replayed POST on fresh connection and return 200.
        let conn2 = server_ep.accept().await.unwrap().await.unwrap();
        let mut ctrl2 = conn2.open_uni().await.unwrap();
        ctrl2.write_all(&[0x00, 0x04, 0x00]).await.unwrap();
        let (mut s2, mut r2) = conn2.accept_bi().await.unwrap();
        assert_eq!(u64::from(r2.id()), 0);
        let payload = r2.read_to_end(4096).await.unwrap();
        assert!(payload.windows(7).any(|w| w == b"payload"));
        let mut ok2 = h3_raw_qpack_headers(&[(b":status", b"200")]);
        ok2.extend_from_slice(&h3_raw_frame(
            crate::h3_proto::frame::FRAME_DATA,
            b"replayed-ok",
        ));
        s2.write_all(&ok2).await.unwrap();
        s2.finish().unwrap();
        let _ = conn2.closed().await;
        drop(ctrl2);
    });

    let client = TestClient::builder()
        .resolve("localhost", addr)
        .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(crate::Http3Mode::Strict)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // Warm the pooled H3 connection with stream 0.
    let warm = within::<DevPollRuntime, _>(
        client
            .get(&format!("https://localhost:{}/warm", addr.port()))
            .unwrap()
            .send(),
    )
    .await
    .unwrap();
    assert_eq!(
        within::<DevPollRuntime, _>(warm.text()).await.unwrap(),
        "warm"
    );

    // Non-idempotent POST on stream 4 is excluded by GOAWAY(4) and MUST replay
    // automatically onto connection 2!
    let post = within::<DevPollRuntime, _>(
        client
            .post(&format!("https://localhost:{}/submit", addr.port()))
            .unwrap()
            .body(Bytes::from_static(b"payload"))
            .send(),
    )
    .await
    .unwrap();
    assert_eq!(post.status(), StatusCode::OK);
    assert_eq!(
        within::<DevPollRuntime, _>(post.text()).await.unwrap(),
        "replayed-ok"
    );
    drop(client);
    within::<DevPollRuntime, _>(server).await.unwrap();
}

#[tokio::test]
async fn peer_stopping_client_control_stream_and_uni_stream_floods_close_with_rfc_codes() {
    // 1. Peer sending STOP_SENDING on the client's outgoing control stream
    //    must close the connection with H3_CLOSED_CRITICAL_STREAM (0x104, RFC 9114 §6.2.1).
    {
        let (_ep, conn, peer) = pair::<DevPollRuntime>(16).await;
        let pooled = connect_h3::<DevPollRuntime>(conn, None).await.unwrap();
        let mut client_ctrl = peer.accept_uni().await.unwrap();
        let mut first = [0u8; 1];
        client_ctrl.read_exact(&mut first).await.unwrap();
        assert_eq!(first[0], 0x00);
        client_ctrl
            .stop(quinn_proto::VarInt::from_u32(
                crate::HttpProtocolError::H3_NO_ERROR as u32,
            ))
            .unwrap();
        let close = within::<DevPollRuntime, _>(peer.closed()).await;
        assert!(
            matches!(
                close,
                quinn_proto::ConnectionError::ApplicationClosed(quinn_proto::ApplicationClose {
                    error_code,
                    ..
                }) if error_code.into_inner() == crate::HttpProtocolError::H3_CLOSED_CRITICAL_STREAM
            ),
            "expected H3_CLOSED_CRITICAL_STREAM (0x104), got {close:?}"
        );
        drop(pooled);
    }

    // 2. Peer flooding > MAX_PENDING_UNI_STREAMS (67) silent 0-byte uni streams
    //    must close with H3_EXCESSIVE_LOAD (0x107, RFC 9114 §10.5).
    {
        let endpoint = super::super::super::test_peer::endpoint::<DevPollRuntime>(128, 16);
        let addr = endpoint.local_addr().unwrap();
        let connecting = endpoint.connect(addr, "localhost").unwrap();
        let (client_conn, peer) =
            tokio::join!(super::super::super::finish_connect(connecting), async {
                endpoint.accept().await.unwrap().await.unwrap()
            });
        let pooled = connect_h3::<DevPollRuntime>(client_conn.unwrap(), None)
            .await
            .unwrap();
        let mut silent = Vec::with_capacity(72);
        for _ in 0..72 {
            match peer.open_uni().await {
                Ok(mut stream) => {
                    // Send only the first byte of an 8-byte varint (`0xc0`) so
                    // Quinn transmits the stream on the wire while keeping its
                    // stream-type header incomplete inside `pending_uni`.
                    let _ = stream.write_all(&[0xc0]).await;
                    silent.push(stream);
                }
                Err(_) => break,
            }
        }
        let close = within::<DevPollRuntime, _>(peer.closed()).await;
        assert!(
            matches!(
                close,
                quinn_proto::ConnectionError::ApplicationClosed(quinn_proto::ApplicationClose {
                    error_code,
                    ..
                }) if error_code.into_inner() == crate::HttpProtocolError::H3_EXCESSIVE_LOAD
            ),
            "expected H3_EXCESSIVE_LOAD (0x107) on silent pending_uni flood, got {close:?}"
        );
        drop(silent);
        drop(pooled);
    }

    // 3. Burst of > MAX_DRIVER_STEPS_PER_POLL (40) unknown/GREASE uni streams
    //    alongside a peer control stream must NOT starve GOAWAY observation.
    {
        let endpoint = super::super::super::test_peer::endpoint::<DevPollRuntime>(128, 16);
        let addr = endpoint.local_addr().unwrap();
        let connecting = endpoint.connect(addr, "localhost").unwrap();
        let (client_conn, peer) =
            tokio::join!(super::super::super::finish_connect(connecting), async {
                endpoint.accept().await.unwrap().await.unwrap()
            });
        let mut pooled = connect_h3::<DevPollRuntime>(client_conn.unwrap(), None)
            .await
            .unwrap();
        let HttpConnection::H3(h3) = &mut pooled.conn else {
            unreachable!()
        };
        let mut ctrl = peer.open_uni().await.unwrap();
        ctrl.write_all(&[0x00, 0x04, 0x00]).await.unwrap();
        within::<DevPollRuntime, _>(h3.wait_peer_settings()).await;

        for i in 0..40u64 {
            let mut u = peer.open_uni().await.unwrap();
            let mut hdr = Vec::new();
            assert!(crate::h3_proto::varint::encode_vec(
                0x21 + 0x1f * i,
                &mut hdr
            ));
            let _ = u.write_all(&hdr).await;
            let _ = u.finish();
        }
        ctrl.write_all(&[0x07, 0x01, 0x04]).await.unwrap();
        within::<DevPollRuntime, _>(h3.admission_closed()).await;
        assert_eq!(h3.admission.goaway_id(), Some(4));
        drop(ctrl);
        drop(pooled);
    }
}

#[tokio::test]
async fn open_request_promotes_coalesced_goaway_and_h3_no_error_close_for_replay() {
    let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
    let group = pooled.task_group.clone().unwrap();
    let HttpConnection::H3(h3) = &mut pooled.conn else {
        unreachable!()
    };

    // Server sends SETTINGS + GOAWAY(0) and closes cleanly with H3_NO_ERROR
    // BEFORE the client initiates its request. `Admission` transitions to
    // Terminal(Remote H3_NO_ERROR) and `RequestOwners` is revoked, while
    // `admission.goaway_id()` retains `Some(0)`.
    let mut ctrl = peer.open_uni().await.unwrap();
    let tx_before = peer.stats().frame_tx.stream;
    ctrl.write_all(&[0x00, 0x04, 0x00, 0x07, 0x01, 0x00])
        .await
        .unwrap();
    while peer.stats().frame_tx.stream == tx_before {
        tokio::task::yield_now().await;
    }
    peer.close(quinn_proto::VarInt::from_u32(0x100), b"draining");
    drop(ctrl);

    // Wait for H3ClientDriver to terminate so the connection is fully closed
    // with `lifecycle.cause() = Some(Remote H3_NO_ERROR)` and `goaway_id = Some(0)`.
    within::<DevPollRuntime, _>(group.drained()).await;
    assert_eq!(h3.admission.goaway_id(), Some(0));

    let uri: Uri = "https://localhost/submit".parse().unwrap();
    let req = Request::post(&uri)
        .body(crate::body::box_send_body(
            http_body_util::BodyExt::map_err(
                http_body_util::Full::new(Bytes::from_static(b"payload")),
                |never| match never {},
            ),
        ))
        .unwrap();
    let outcome = within::<DevPollRuntime, _>(crate::h3_transport::send_request_pooled::<
        DevPollRuntime,
        _,
    >(h3, req, uri, None, None, || {}))
    .await
    .unwrap_err();
    match outcome {
        crate::h3_transport::H3SendOutcome::Recovered { error, .. } => {
            assert_eq!(
                crate::h3_transport::replay_evidence(&error),
                Some(crate::h3_transport::H3ReplayEvidence::ProvenUnprocessed),
                "OpenRequest after GOAWAY(0) + H3_NO_ERROR close must promote to ProvenUnprocessed: {error:?}"
            );
            assert_eq!(
                error
                    .http_protocol()
                    .and_then(HttpProtocolError::h3_last_stream_id),
                Some(0)
            );
        }
        other => panic!("expected Recovered with Http3GoAway(0), got {other:?}"),
    }
}

#[tokio::test]
async fn partial_headers_open_request_recovers_streaming_post_on_goaway_and_h3_no_error() {
    let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
    let HttpConnection::H3(h3) = &mut pooled.conn else {
        unreachable!()
    };

    let mut ctrl = peer.open_uni().await.unwrap();
    ctrl.write_all(&[0x00, 0x04, 0x00]).await.unwrap();
    within::<DevPollRuntime, _>(h3.wait_peer_settings()).await;

    // Warm stream 0 so the streaming POST opens stream 4.
    let warm_uri: Uri = "https://localhost/warm".parse().unwrap();
    let warm_req = Request::get(&warm_uri)
        .body(crate::body::RequestBody::<crate::mode::SendMode>::from(Bytes::new()).into_box_body())
        .unwrap();
    let (warm_res, ()) = within::<DevPollRuntime, _>(futures_util::future::join(
        send_on_h3::<DevPollRuntime>(h3, warm_req, warm_uri, None, None),
        async {
            let (mut send, mut recv) = peer.accept_bi().await.unwrap();
            assert_eq!(u64::from(recv.id()), 0);
            let _ = recv.read_to_end(4096).await.unwrap();
            send.write_all(&[0x01, 0x03, 0x00, 0x00, 0xd9])
                .await
                .unwrap();
            send.finish().unwrap();
        },
    ))
    .await;
    assert_eq!(warm_res.unwrap().status(), http::StatusCode::OK);

    // Send a one-shot streaming POST whose 32 KiB HEADERS frame stalls mid-write
    // on the 4 KiB QUIC stream window so byte 0 reaches the peer while body
    // polling has not started.
    let polls = Arc::new(AtomicUsize::new(0));
    let body_polls = Arc::clone(&polls);
    let uri: Uri = "https://localhost/charge".parse().unwrap();
    let stream_body = futures_util::stream::once(async move {
        body_polls.fetch_add(1, Ordering::SeqCst);
        Ok::<_, AioductError>(http_body::Frame::data(Bytes::from_static(b"once-only")))
    });
    let req = Request::post(&uri)
        .header("x-large", "q".repeat(32_768))
        .body(crate::body::box_send_body(http_body_util::StreamBody::new(
            stream_body,
        )))
        .unwrap();
    let mut sending = Box::pin(
        crate::h3_transport::send_request_pooled::<DevPollRuntime, _>(
            h3,
            req,
            uri,
            None,
            None,
            || panic!("partial HEADERS must not complete"),
        ),
    );
    assert!(futures_util::poll!(&mut sending).is_pending());

    let (_send, mut recv) = within::<DevPollRuntime, _>(peer.accept_bi()).await.unwrap();
    assert_eq!(u64::from(recv.id()), 4);
    let first = within::<DevPollRuntime, _>(recv.read_chunk(1, true))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&first.bytes[..], &[0x01]);
    assert_eq!(polls.load(Ordering::SeqCst), 0);

    // Peer sends GOAWAY(4) excluding stream 4 and immediately closes with H3_NO_ERROR.
    let tx_before = peer.stats().frame_tx.stream;
    ctrl.write_all(&[0x07, 0x01, 0x04]).await.unwrap();
    while peer.stats().frame_tx.stream == tx_before {
        tokio::task::yield_now().await;
    }
    peer.close(quinn_proto::VarInt::from_u32(0x100), b"draining");
    drop(ctrl);

    let outcome = within::<DevPollRuntime, _>(sending).await.unwrap_err();
    match outcome {
        crate::h3_transport::H3SendOutcome::Recovered { error, request } => {
            assert_eq!(
                error
                    .http_protocol()
                    .and_then(HttpProtocolError::h3_last_stream_id),
                Some(4)
            );
            assert_eq!(
                crate::h3_transport::replay_evidence(&error),
                Some(crate::h3_transport::H3ReplayEvidence::ProvenUnprocessed)
            );
            assert_eq!(polls.load(Ordering::SeqCst), 0);
            let collected = http_body_util::BodyExt::collect(request.into_body())
                .await
                .unwrap()
                .to_bytes();
            assert_eq!(collected.as_ref(), b"once-only");
            assert_eq!(polls.load(Ordering::SeqCst), 1);
        }
        other => panic!(
            "partial HEADERS on stream 4 excluded by GOAWAY(4) + H3_NO_ERROR must recover request, got {other:?}"
        ),
    }
}

#[tokio::test]
async fn dropping_unpolled_bodyless_h3_responses_preserves_pooled_connection() {
    use http_body::Body as _;

    let server = endpoint::<DevPollRuntime>(16, 16);
    let addr = server.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_server = Arc::clone(&accepted);
    let (withheld_fin_tx, withheld_fin_rx) = oneshot::channel::<()>();
    let withheld_fin_rx = Arc::new(tokio::sync::Mutex::new(Some(withheld_fin_rx)));

    let server_task = tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            let accepted_server = Arc::clone(&accepted_server);
            let withheld_fin_rx = Arc::clone(&withheld_fin_rx);
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                accepted_server.fetch_add(1, Ordering::SeqCst);
                let Ok(mut h3) = H3ServerConnection::new(conn).await else {
                    return;
                };
                while let Ok(Some(resolver)) = h3.accept().await {
                    let withheld_fin_rx = Arc::clone(&withheld_fin_rx);
                    tokio::spawn(async move {
                        let Ok((req, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        while let Ok(Some(_)) = stream.recv_data().await {}
                        match req.uri().path() {
                            "/head" => {
                                let resp = Response::builder()
                                    .status(http::StatusCode::OK)
                                    .header("content-length", "128")
                                    .body(())
                                    .unwrap();
                                let _ = stream.send_response(resp).await;
                                let _ = stream.finish().await;
                            }
                            "/204" => {
                                let resp = Response::builder()
                                    .status(http::StatusCode::NO_CONTENT)
                                    .body(())
                                    .unwrap();
                                let _ = stream.send_response(resp).await;
                                let _ = stream.finish().await;
                            }
                            "/304" => {
                                let resp = Response::builder()
                                    .status(http::StatusCode::NOT_MODIFIED)
                                    .body(())
                                    .unwrap();
                                let _ = stream.send_response(resp).await;
                                let _ = stream.finish().await;
                            }
                            "/cl0" => {
                                let resp = Response::builder()
                                    .status(http::StatusCode::OK)
                                    .header("content-length", "0")
                                    .body(())
                                    .unwrap();
                                let _ = stream.send_response(resp).await;
                                let _ = stream.finish().await;
                            }
                            "/204-split-fin" => {
                                let resp = Response::builder()
                                    .status(http::StatusCode::NO_CONTENT)
                                    .body(())
                                    .unwrap();
                                let _ = stream.send_response(resp).await;
                                if let Some(rx) = withheld_fin_rx.lock().await.take() {
                                    let _ = rx.await;
                                }
                                let _ = stream.finish().await;
                            }
                            _ => {
                                let resp = Response::builder()
                                    .status(http::StatusCode::OK)
                                    .header("content-length", "2")
                                    .body(())
                                    .unwrap();
                                let _ = stream.send_response(resp).await;
                                let _ = stream.send_data(Bytes::from_static(b"ok")).await;
                                let _ = stream.finish().await;
                            }
                        }
                    });
                }
            });
        }
    });

    let client = TestClient::builder()
        .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(crate::Http3Mode::Strict)
        .http3_config(crate::Http3Config::new().initial_rtt(Duration::from_millis(10)))
        .pool_max_connections_per_key(1)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let origin = format!("https://127.0.0.1:{}", addr.port());

    let mut head = client
        .head(&format!("{origin}/head"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(head.status(), http::StatusCode::OK);
    assert_eq!(head.body_mut().size_hint().exact(), Some(0));
    drop(head);

    let mut r204 = client
        .get(&format!("{origin}/204"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(r204.status(), http::StatusCode::NO_CONTENT);
    assert_eq!(r204.body_mut().size_hint().exact(), Some(0));
    drop(r204);

    let mut r304 = client
        .get(&format!("{origin}/304"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(r304.status(), http::StatusCode::NOT_MODIFIED);
    assert_eq!(r304.body_mut().size_hint().exact(), Some(0));
    drop(r304);

    let mut cl0 = client
        .get(&format!("{origin}/cl0"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(cl0.status(), http::StatusCode::OK);
    assert_eq!(cl0.body_mut().size_hint().exact(), Some(0));
    drop(cl0);

    let mut split204 = client
        .get(&format!("{origin}/204-split-fin"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(split204.status(), http::StatusCode::NO_CONTENT);
    assert_eq!(split204.body_mut().size_hint().exact(), Some(0));
    drop(split204);
    let _ = withheld_fin_tx.send(());

    let mut tail = client
        .get(&format!("{origin}/tail"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(tail.body_mut().size_hint().exact(), Some(2));
    assert!(!tail.body_mut().is_end_stream());
    assert_eq!(tail.text().await.unwrap(), "ok");

    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "dropping unpolled HEAD/204/304/CL:0 responses must not destroy the pooled QUIC connection"
    );
    assert_eq!(client.pool_stats().checkout_hits, 5);
    drop(client);
    server_task.abort();
}

#[tokio::test]
async fn panicking_h3_request_body_isolates_stream_without_killing_pooled_connection() {
    struct PanickingBody;

    impl http_body::Body for PanickingBody {
        type Data = Bytes;
        type Error = AioductError;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            panic!("simulated user request body panic");
        }
    }

    let server = endpoint::<DevPollRuntime>(16, 16);
    let addr = server.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_server = Arc::clone(&accepted);
    let (reset_tx, reset_rx) = oneshot::channel::<H3Code>();
    let reset_tx = Arc::new(std::sync::Mutex::new(Some(reset_tx)));
    let (sibling_ready_tx, sibling_ready_rx) = oneshot::channel::<()>();
    let sibling_ready_tx = Arc::new(std::sync::Mutex::new(Some(sibling_ready_tx)));
    let (release_sibling_tx, release_sibling_rx) = oneshot::channel::<()>();
    let release_sibling_rx = Arc::new(tokio::sync::Mutex::new(Some(release_sibling_rx)));

    let server_task = tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            let accepted_server = Arc::clone(&accepted_server);
            let reset_tx = Arc::clone(&reset_tx);
            let sibling_ready_tx = Arc::clone(&sibling_ready_tx);
            let release_sibling_rx = Arc::clone(&release_sibling_rx);
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                accepted_server.fetch_add(1, Ordering::SeqCst);
                let Ok(mut h3) = H3ServerConnection::new(conn).await else {
                    return;
                };
                while let Ok(Some(resolver)) = h3.accept().await {
                    let reset_tx = Arc::clone(&reset_tx);
                    let sibling_ready_tx = Arc::clone(&sibling_ready_tx);
                    let release_sibling_rx = Arc::clone(&release_sibling_rx);
                    tokio::spawn(async move {
                        let (req, mut stream) = match resolver.resolve_request().await {
                            Ok(pair) => pair,
                            Err(aioduct_test_server::h3::StreamError::RemoteTerminate { code }) => {
                                if let Some(tx) = reset_tx.lock().unwrap().take() {
                                    let _ = tx.send(code);
                                }
                                return;
                            }
                            Err(_) => return,
                        };
                        if req.uri().path() == "/panic" {
                            loop {
                                match stream.recv_data().await {
                                    Ok(Some(_)) => {}
                                    Err(
                                        aioduct_test_server::h3::StreamError::RemoteTerminate {
                                            code,
                                        },
                                    ) => {
                                        if let Some(tx) = reset_tx.lock().unwrap().take() {
                                            let _ = tx.send(code);
                                        }
                                        break;
                                    }
                                    _ => break,
                                }
                            }
                        } else if req.uri().path() == "/sibling" {
                            while let Ok(Some(_)) = stream.recv_data().await {}
                            if let Some(tx) = sibling_ready_tx.lock().unwrap().take() {
                                let _ = tx.send(());
                            }
                            if let Some(rx) = release_sibling_rx.lock().await.take() {
                                let _ = rx.await;
                            }
                            let _ = stream.send_response(Response::new(())).await;
                            let _ = stream.send_data(Bytes::from_static(b"sibling-ok")).await;
                            let _ = stream.finish().await;
                        } else {
                            while let Ok(Some(_)) = stream.recv_data().await {}
                            let _ = stream.send_response(Response::new(())).await;
                            let _ = stream.send_data(Bytes::from_static(b"healthy")).await;
                            let _ = stream.finish().await;
                        }
                    });
                }
            });
        }
    });

    let client = TestClient::builder()
        .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(crate::Http3Mode::Strict)
        .http3_config(crate::Http3Config::new().initial_rtt(Duration::from_millis(10)))
        .pool_max_connections_per_key(1)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let origin = format!("https://127.0.0.1:{}", addr.port());

    // Warm the single pooled QUIC connection.
    let warm = client
        .get(&format!("{origin}/warm"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(warm.text().await.unwrap(), "healthy");

    // Hold a concurrent healthy sibling request open on the same pooled QUIC
    // connection while `/panic` panics in `Body::poll_frame`.
    let sibling_client = client.clone();
    let sibling_url = format!("{origin}/sibling");
    let sibling_task =
        tokio::spawn(async move { sibling_client.get(&sibling_url).unwrap().send().await });
    within::<DevPollRuntime, _>(sibling_ready_rx).await.unwrap();

    // Panicking request body must return RequestBody and reset only its own stream.
    let panic_err = client
        .post(&format!("{origin}/panic"))
        .unwrap()
        .body_stream(crate::body::StreamingBody::new(PanickingBody))
        .send()
        .await
        .expect_err("panicking H3 request body must fail");
    assert!(
        matches!(
            panic_err.http_protocol(),
            Some(HttpProtocolError::RequestBody { message }) if message.contains("panicked")
        ),
        "expected isolated RequestBody panic error, got {panic_err:?}"
    );
    assert_eq!(
        within::<DevPollRuntime, _>(reset_rx).await.unwrap(),
        H3Code::H3_REQUEST_CANCELLED
    );

    // Release the concurrent sibling: it must finish cleanly on the SAME QUIC
    // connection (zero `QuicDriver::Stopped`, zero connection teardown).
    let _ = release_sibling_tx.send(());
    let sibling_resp = within::<DevPollRuntime, _>(sibling_task)
        .await
        .unwrap()
        .expect(
            "healthy sibling request must survive panicking request body on shared H3 connection",
        );
    assert_eq!(sibling_resp.text().await.unwrap(), "sibling-ok");
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "panicking request body must not tear down the shared pooled H3 connection"
    );
    drop(client);
    server_task.abort();
}

#[tokio::test]
async fn h3_write_timeout_fires_during_stalled_headers_write() {
    let (_ep, client_conn, peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DevPollRuntime>(client_conn, None)
        .await
        .unwrap();
    let HttpConnection::H3(h3) = &mut pooled.conn else {
        unreachable!()
    };
    let mut ctrl = peer.open_uni().await.unwrap();
    ctrl.write_all(&[0x00, 0x04, 0x00]).await.unwrap();

    let uri: Uri = "https://localhost/huge-headers".parse().unwrap();
    let req = Request::get(&uri)
        .header("x-large", "q".repeat(32_768))
        .body(empty_body())
        .unwrap();

    let send_fut = crate::h3_transport::send_request_pooled::<DevPollRuntime, _>(
        h3,
        req,
        uri,
        Some(Duration::from_millis(80)),
        None,
        || panic!("stalled HEADERS must not complete"),
    );

    // Accept the stream and read only 1 byte (without draining the 4 KiB window)
    // so the 32 KiB HEADERS frame blocks on QUIC stream flow control until
    // write_timeout fires and resets the stream with H3_REQUEST_CANCELLED.
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let client_fut = async move {
        let res = send_fut.await;
        let _ = done_tx.send(());
        res
    };
    let accept_fut = async {
        let (_send, mut recv) = peer.accept_bi().await.unwrap();
        let first = recv.read_chunk(1, true).await.unwrap().unwrap();
        assert_eq!(&first.bytes[..], &[0x01]);
        let _ = done_rx.await;
        recv.read_to_end(64 * 1024).await.unwrap_err()
    };

    let (outcome, peer_err) = within::<DevPollRuntime, _>(join(client_fut, accept_fut)).await;
    match outcome {
        Err(crate::h3_transport::H3SendOutcome::Failed(AioductError::WriteTimeout)) => {}
        other => panic!("expected Failed(WriteTimeout) during stalled HEADERS, got {other:?}"),
    }
    assert!(
        matches!(
            peer_err,
            aioduct_test_server::h3::quic::ReadToEndError::Read(
                aioduct_test_server::h3::quic::ReadError::Reset(code)
            ) if code.into_inner() == H3Code::H3_REQUEST_CANCELLED.value()
        ),
        "expected H3_REQUEST_CANCELLED reset on timed-out HEADERS stream, got {peer_err:?}"
    );
    drop(ctrl);
}

#[tokio::test]
async fn fresh_h3_connection_recovers_zero_byte_post_on_pre_submit_close_and_observes_retry() {
    use crate::observer::{
        AttemptEvent, ConnectionObservation, Interest, Observer, RequestInfo, RequestObservation,
    };

    struct NoopConn;
    impl ConnectionObservation for NoopConn {}

    struct RetryObservation(Arc<AtomicUsize>);

    impl RequestObservation for RetryObservation {
        fn on_attempt(&self, event: &AttemptEvent<'_>) {
            if matches!(event, AttemptEvent::RetryScheduled { .. }) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    struct RetryRecorder(Arc<AtomicUsize>);

    impl Observer for RetryRecorder {
        type Context = ();
        type Observation = RetryObservation;
        type ConnectionObservation = NoopConn;

        fn begin(
            &self,
            _request: RequestInfo<'_>,
            _context: Option<Self::Context>,
        ) -> (Interest, Self::Observation) {
            (Interest::ATTEMPT, RetryObservation(Arc::clone(&self.0)))
        }

        fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
            (Interest::EMPTY, NoopConn)
        }
    }

    // First connection advertises 0 initial bidi streams and closes cleanly with
    // H3_NO_ERROR (Ambiguous close, NOT GOAWAY) before byte 0 is written,
    // yielding `PooledSendOutcome::Recovered` on a fresh H3 connection.
    let server = endpoint::<DevPollRuntime>(16, 0);
    let addr = server.local_addr().unwrap();
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_count_server = Arc::clone(&conn_count);

    let server_task = tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            let n = conn_count_server.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                if n == 0 {
                    // Close before granting any bidi stream credit (0 bytes sent).
                    let mut ctrl = conn.open_uni().await.unwrap();
                    let _ = ctrl.write_all(&[0x00, 0x04, 0x00]).await;
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    conn.close(
                        quinn_proto::VarInt::from_u64(H3Code::H3_NO_ERROR.value()).unwrap(),
                        b"graceful close before first request",
                    );
                    return;
                }
                conn.set_max_concurrent_bi_streams(quinn_proto::VarInt::from_u32(4));
                let Ok(mut h3) = H3ServerConnection::new(conn).await else {
                    return;
                };
                if let Ok(Some(resolver)) = h3.accept().await
                    && let Ok((req, mut stream)) = resolver.resolve_request().await
                {
                    let mut body = Vec::new();
                    while let Ok(Some(mut chunk)) = stream.recv_data().await {
                        use bytes::Buf as _;
                        body.extend_from_slice(chunk.chunk());
                        chunk.advance(chunk.remaining());
                    }
                    assert_eq!(req.method(), http::Method::POST);
                    assert_eq!(body, b"one-shot-payload");
                    let _ = stream.send_response(Response::new(())).await;
                    let _ = stream.send_data(Bytes::from_static(b"recovered")).await;
                    let _ = stream.finish().await;
                }
            });
        }
    });

    let retries = Arc::new(AtomicUsize::new(0));
    let client = TestClient::builder()
        .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(crate::Http3Mode::Strict)
        .http3_config(crate::Http3Config::new().initial_rtt(Duration::from_millis(10)))
        .retry(crate::RetryConfig::default().max_retries(0))
        .observer(RetryRecorder(Arc::clone(&retries)))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let polls = Arc::new(AtomicUsize::new(0));
    let polls_body = Arc::clone(&polls);
    let body = futures_util::stream::once(async move {
        polls_body.fetch_add(1, Ordering::SeqCst);
        Ok::<_, AioductError>(http_body::Frame::data(Bytes::from_static(
            b"one-shot-payload",
        )))
    });

    let resp = client
        .post(&format!("https://127.0.0.1:{}/charge", addr.port()))
        .unwrap()
        .body_stream(crate::body::StreamingBody::new(
            http_body_util::StreamBody::new(body),
        ))
        .send()
        .await
        .expect("fresh H3 connection must recover intact 0-byte POST on pre-submit close");
    assert_eq!(resp.text().await.unwrap(), "recovered");
    assert_eq!(conn_count.load(Ordering::SeqCst), 2);
    assert_eq!(polls.load(Ordering::SeqCst), 1);
    assert_eq!(retries.load(Ordering::SeqCst), 1);
    drop(client);
    server_task.abort();
}

#[tokio::test]
async fn request_trailers_enforce_peer_max_field_section_size_and_keep_connection_usable() {
    use http_body_util::BodyExt as _;

    let (_ep, client, peer) = pair::<DevPollRuntime>(16).await;
    let mut pooled = connect_h3::<DevPollRuntime>(client, None).await.unwrap();
    let group = pooled.task_group.clone().unwrap();
    let HttpConnection::H3(sender) = &mut pooled.conn else {
        unreachable!()
    };

    let (done_tx, done_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        // Advertise SETTINGS_MAX_FIELD_SECTION_SIZE (0x06) = 200 bytes.
        let mut settings_payload = Vec::new();
        assert!(crate::h3_proto::varint::encode_vec(
            0x06,
            &mut settings_payload
        ));
        assert!(crate::h3_proto::varint::encode_vec(
            200,
            &mut settings_payload
        ));
        let mut preface = vec![0x00u8];
        preface.extend_from_slice(&h3_raw_frame(
            crate::h3_proto::frame::FRAME_SETTINGS,
            &settings_payload,
        ));
        let mut control = peer.open_uni().await.unwrap();
        control.write_all(&preface).await.unwrap();

        // Stream 1: oversized request trailers fail locally and reset stream with H3_REQUEST_CANCELLED.
        {
            let (_send, mut recv) = peer.accept_bi().await.unwrap();
            let err = recv.read_to_end(8192).await.unwrap_err();
            assert!(
                matches!(
                    err,
                    aioduct_test_server::h3::quic::ReadToEndError::Read(
                        aioduct_test_server::h3::quic::ReadError::Reset(code)
                    )
                        if code.into_inner() == crate::h3_proto::error::H3ErrorCode::H3_REQUEST_CANCELLED.value()
                ),
                "expected H3_REQUEST_CANCELLED reset on oversized request trailers, got {err:?}"
            );
        }

        // Stream 2: small request trailers within 200-byte limit succeed on the same connection.
        {
            let (mut send, mut recv) = peer.accept_bi().await.unwrap();
            let raw = recv.read_to_end(8192).await.unwrap();
            let mut buf = Bytes::from(raw);
            let mut dec = crate::h3_proto::frame::FrameDecoder::new();
            let mut headers_frames = Vec::new();
            let mut data = Vec::new();
            while !buf.is_empty() {
                let item = dec
                    .decode_next(&mut buf, |ft, len| {
                        Ok::<_, ()>(if ft == crate::h3_proto::frame::FRAME_DATA {
                            crate::h3_proto::frame::FrameAction::StreamData
                        } else {
                            crate::h3_proto::frame::FrameAction::Buffer(len as usize)
                        })
                    })
                    .unwrap()
                    .unwrap();
                match item {
                    crate::h3_proto::frame::FrameItem::Data(chunk) => {
                        data.extend_from_slice(&chunk)
                    }
                    crate::h3_proto::frame::FrameItem::Buffered {
                        frame_type: crate::h3_proto::frame::FRAME_HEADERS,
                        payload,
                    } => headers_frames.push(payload),
                    _ => {}
                }
            }
            assert_eq!(data, b"ok");
            assert_eq!(
                headers_frames.len(),
                2,
                "expected initial HEADERS + trailer HEADERS"
            );
            let trailers = crate::h3_proto::headers::decode_response_trailers(
                &headers_frames[1],
                &http::Method::POST,
                http::StatusCode::OK,
                200,
            )
            .unwrap();
            assert_eq!(trailers["x-ok"], "yes");

            let mut resp_wire = h3_raw_qpack_headers(&[(b":status", b"200")]);
            resp_wire.extend_from_slice(&h3_raw_frame(
                crate::h3_proto::frame::FRAME_DATA,
                b"accepted",
            ));
            send.write_all(&resp_wire).await.unwrap();
            send.finish().unwrap();
        }

        let _ = done_rx.await;
        drop(control);
    });

    within::<DevPollRuntime, _>(sender.wait_peer_settings()).await;

    // 1. Oversized trailer (> 200 bytes) fails with HeaderTooLarge before wire write.
    let mut big_trailers = http::HeaderMap::new();
    big_trailers.insert(
        "x-big",
        http::HeaderValue::from_str(&"a".repeat(260)).unwrap(),
    );
    let big_frames = futures_util::stream::iter([
        Ok::<_, AioductError>(http_body::Frame::data(Bytes::from_static(b"hello"))),
        Ok(http_body::Frame::trailers(big_trailers)),
    ]);
    let big_body = crate::body::box_send_body(http_body_util::StreamBody::new(big_frames));
    let uri1: Uri = "https://localhost/oversized-trailer".parse().unwrap();
    let err = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
        sender,
        Request::post(&uri1).body(big_body).unwrap(),
        uri1,
        None,
        None,
    ))
    .await
    .unwrap_err();
    assert!(
        matches!(
            err.http_protocol(),
            Some(HttpProtocolError::HeaderTooLarge {
                version: Some(crate::HttpProtocolVersion::Http3),
                ..
            })
        ),
        "expected H3 HeaderTooLarge for oversized request trailers, got {err:?}"
    );

    // 2. Valid small trailer succeeds on the same QUIC connection.
    let mut small_trailers = http::HeaderMap::new();
    small_trailers.insert("x-ok", http::HeaderValue::from_static("yes"));
    let small_frames = futures_util::stream::iter([
        Ok::<_, AioductError>(http_body::Frame::data(Bytes::from_static(b"ok"))),
        Ok(http_body::Frame::trailers(small_trailers)),
    ]);
    let small_body = crate::body::box_send_body(http_body_util::StreamBody::new(small_frames));
    let uri2: Uri = "https://localhost/small-trailer".parse().unwrap();
    let resp = within::<DevPollRuntime, _>(send_on_h3::<DevPollRuntime>(
        sender,
        Request::post(&uri2).body(small_body).unwrap(),
        uri2,
        None,
        None,
    ))
    .await
    .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
    let collected = within::<DevPollRuntime, _>(resp.into_body().collect())
        .await
        .unwrap();
    assert_eq!(collected.to_bytes(), Bytes::from_static(b"accepted"));

    let _ = done_tx.send(());
    drop(pooled);
    within::<DevPollRuntime, _>(server).await.unwrap();
    within::<DevPollRuntime, _>(group.drained()).await;
}

#[tokio::test]
async fn request_trailers_enforce_write_timeout_on_quic_flow_control_stall() {
    use aioduct_test_server::h3::{TransportConfig, server_endpoint};

    let mut transport = TransportConfig::default();
    transport
        .stream_receive_window(quinn_proto::VarInt::from_u32(128))
        .initial_rtt(Duration::from_millis(10));
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let (server_ep, _) = server_endpoint(udp, Arc::new(transport));
    let addr = server_ep.local_addr().unwrap();

    let (done_tx, done_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let Some(incoming) = server_ep.accept().await else {
            return;
        };
        let Ok(conn) = incoming.await else {
            return;
        };
        let mut control = conn.open_uni().await.unwrap();
        let _ = control.write_all(&[0x00, 0x04, 0x00]).await;
        // Accept the request stream and deliberately do NOT read from it so
        // the 128-byte QUIC stream receive window stays completely saturated.
        let _bi = conn.accept_bi().await.unwrap();
        let _ = done_rx.await;
        drop(control);
    });

    let client = TestClient::builder()
        .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(crate::Http3Mode::Strict)
        .http3_config(crate::Http3Config::new().initial_rtt(Duration::from_millis(10)))
        .write_timeout(Duration::from_millis(60))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // Small DATA fills the 128-byte stream receive window (together with the
    // initial HEADERS frame), so the subsequent large trailer HEADERS frame
    // stalls in `send_trailers` until `write_timeout` fires.
    let mut trailers = http::HeaderMap::new();
    trailers.insert(
        "x-large-trailer",
        http::HeaderValue::from_str(&"t".repeat(2048)).unwrap(),
    );
    let frames = futures_util::stream::iter([
        Ok::<_, AioductError>(http_body::Frame::data(Bytes::from(vec![b'd'; 64]))),
        Ok(http_body::Frame::trailers(trailers)),
    ]);
    let body = crate::body::StreamingBody::new(http_body_util::StreamBody::new(frames));
    let err = client
        .post(&format!("https://127.0.0.1:{}/stall-trailer", addr.port()))
        .unwrap()
        .body_stream(body)
        .send()
        .await
        .expect_err("stalled trailer write must hit write_timeout");
    assert!(
        matches!(err.inner().unwrap_or(&err), AioductError::WriteTimeout),
        "expected WriteTimeout on stalled H3 trailer write, got {err:?}"
    );

    let _ = done_tx.send(());
    drop(client);
    server_task.abort();
}
