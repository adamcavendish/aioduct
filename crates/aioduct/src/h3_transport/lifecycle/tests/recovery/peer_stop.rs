use super::*;
use crate::pool::{ActiveStreamPermit, ConnectionPool, PoolKey};

enum PeerResponse {
    Complete,
    Reset { after_headers: bool },
    Pending(H3ReplayEvidence),
}

async fn stop_after_handoff<R: RuntimePoll>(
    runtime: Arc<dyn quinn::Runtime>,
    code: u32,
    blocked_write: bool,
    reply: PeerResponse,
) {
    let (_endpoint, connection, peer) = pair(runtime, 16).await;
    let mut pooled = connect_h3::<R>(connection, None).await.unwrap();
    // A delivered upload would leave a second slot available. A stopped
    // upload retires the connection after the live response is released.
    let pool = ConnectionPool::new()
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
    recv.stop(quinn::VarInt::from_u32(code)).unwrap();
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
            let reset = h3::error::Code::H3_REQUEST_INCOMPLETE;
            send.reset(quinn::VarInt::from_u64(reset.value()).unwrap())
                .unwrap();
            let error = match response {
                Some(response) => response.bytes().await.unwrap_err(),
                None => match sending.await.err().unwrap() {
                    crate::h3_transport::H3SendOutcome::Failed(error) => error,
                    crate::h3_transport::H3SendOutcome::Recovered { .. } => {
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
                crate::h3_transport::H3SendOutcome::Recovered { .. } => {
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

async fn cases<R: RuntimePoll>(runtime: Arc<dyn quinn::Runtime>) {
    for blocked_write in [false, true] {
        for (code, reply) in [
            (0x100, PeerResponse::Complete),
            (0x21, PeerResponse::Complete),
            (0xdead, PeerResponse::Complete),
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
            within::<R, _>(stop_after_handoff::<R>(
                runtime.clone(),
                code,
                blocked_write,
                reply,
            ))
            .await;
        }
    }
}

#[tokio::test]
async fn tokio_peer_stop_after_upload_handoff() {
    cases::<TokioRuntime>(Arc::new(quinn::TokioRuntime)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multiworker_peer_stop_after_upload_handoff() {
    cases::<TokioRuntime>(Arc::new(quinn::TokioRuntime)).await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_peer_stop_after_upload_handoff() {
    smol::block_on(cases::<crate::runtime::SmolRuntime>(Arc::new(
        quinn::SmolRuntime,
    )));
}
