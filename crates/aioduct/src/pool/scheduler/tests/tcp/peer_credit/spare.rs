use super::*;
use crate::pool::scheduler::Assignment;
use crate::traits::{SseResponseExt, SseStreamExt};
use http_body::Frame;
use http_body_util::StreamBody;
use std::future::poll_fn;

pub(super) async fn exercise<R, B, T>(
    mut peer: Peer,
    finish_upload: bool,
    pool: &ConnectionPool<B>,
    get: impl AsyncFn(&str) -> crate::Response<T>,
    post: impl AsyncFn(crate::body::StreamingBody) -> crate::Response<T>,
) where
    R: RuntimeCompletion,
    B: 'static,
    T: http_body::Body<Data = Bytes, Error = crate::AioductError>,
    crate::Response<T>: SseResponseExt,
{
    let assert_open = |exchanges, waiters| {
        let s = pool.snapshot();
        assert_eq!(
            (
                s.connections,
                s.in_flight_requests,
                s.waiters,
                s.draining_connections
            ),
            (1, exchanges, waiters, 0)
        );
    };
    let a = get("/events").await;
    assert_eq!(a.headers()["x-test-connection"], "1");
    let mut events = a.into_sse_stream();
    let (_, mut stream_a) = peer.events.recv().await.unwrap();
    assert_eq!(stream_a.stream_id().as_u32(), 1);
    assert!(matches!(events.next().await,
        Some(Ok(crate::SseEvent::Message(m))) if m.data == "ready"));

    let (mut producer, body) =
        futures_channel::mpsc::channel::<Result<Frame<Bytes>, std::convert::Infallible>>(1);
    producer
        .try_send(Ok(Frame::data(Bytes::from_static(b"upload"))))
        .unwrap();
    if finish_upload {
        producer.close_channel();
    }
    let b = post(crate::body::StreamingBody::new(StreamBody::new(body))).await;
    let (mut incoming, mut stream_b) = peer.events.recv().await.unwrap();
    assert_eq!(stream_b.stream_id().as_u32(), 3);
    let mut received = Vec::new();
    while let Some(chunk) = incoming.data().await {
        received.extend_from_slice(&chunk.unwrap());
        if !finish_upload && received.len() >= b"upload".len() {
            break;
        }
    }
    assert_eq!(received, b"upload");
    drop(b); // Response headers arrived, but the response body is still open.
    let reset = poll_fn(|cx| stream_b.poll_reset(cx)).await.unwrap();
    assert_eq!(reset, h2::Reason::CANCEL);
    assert_open(2, 0);

    let c = get("/events").await;
    assert_eq!(c.status(), http::StatusCode::OK);
    assert_eq!(c.version(), http::Version::HTTP_2);
    assert_eq!(c.headers()["x-test-connection"], "1");
    let (_, mut stream_c) = peer.events.recv().await.unwrap();
    assert_eq!(stream_c.stream_id().as_u32(), 5);
    let mut d = Box::pin(get("/next"));
    assert!(poll(&mut d).is_pending());
    assert_open(3, 1);
    assert_eq!((peer.count.connections(), peer.count.requests()), (1, 3));

    stream_c.send_data(Bytes::new(), true).unwrap();
    assert_eq!(c.bytes().await.unwrap(), &b"data: ready\n\n"[..]);
    if !finish_upload {
        // Single-task H2Driver cancels and releases the upload body promptly
        // when the response is dropped, without leaking an upload helper task.
        assert!(
            producer.is_closed(),
            "expected prompt upload cancellation when response was dropped"
        );
    }
    let physical = pool.inner.lock().unwrap().physical.clone();
    until::<R>(|| {
        let state = physical.0.lock().unwrap();
        state
            .waiters
            .values()
            .any(|w| matches!(w.assignment, Some(Assignment::Stream(..))))
    })
    .await;

    // D owns C's returned slot but has not polled again. It is still Live when A ends.
    stream_a
        .send_data(Bytes::from_static(b"data: still live\n\n"), true)
        .unwrap();
    assert!(matches!(events.next().await,
        Some(Ok(crate::SseEvent::Message(m))) if m.data == "still live"));
    assert!(events.next().await.is_none());
    assert_open(2, 1);
    assert_eq!(peer.count.requests(), 3);
    if finish_upload {
        let d = d.await;
        assert_eq!(d.headers()["x-test-connection"], "1");
        assert!(d.bytes().await.unwrap().is_empty());
        assert_eq!(peer.count.requests(), 4);
    } else {
        drop(d); // Return the last Live reservation before dispatch.
    }
    peer.first_closed.await.unwrap();
    until::<R>(|| pool.snapshot().connections == 0).await;
    assert!(producer.is_closed());
    assert_eq!(peer.count.connections(), 1);
    assert_eq!(peer.count.requests(), if finish_upload { 4 } else { 3 });
    let s = pool.snapshot();
    assert_eq!((s.in_flight_requests, s.waiters), (0, 0));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Drain {
    GoAway,
    Lifetime,
}

pub(super) async fn claimed_at_lifetime<R, B, T>(
    mut peer: Peer,
    pool: &ConnectionPool<B>,
    get: impl AsyncFn() -> crate::Response<T>,
    post: impl AsyncFn(crate::body::StreamingBody, oneshot::Sender<()>) -> crate::Response<T>,
) where
    R: RuntimeCompletion,
    B: 'static,
    T: http_body::Body<Data = Bytes, Error = crate::AioductError>,
{
    let a = get().await;
    let (_, mut stream_a) = peer.events.recv().await.unwrap();
    assert_eq!(stream_a.stream_id().as_u32(), 1);
    let physical = pool.inner.lock().unwrap().physical.clone();
    let (old, group) = {
        let state = physical.0.lock().unwrap();
        let (&id, record) = state.physical.iter().next().unwrap();
        (id, record.group.clone())
    };
    let disposal = group.track(pending()).unwrap();
    let (signal, acquired) = oneshot::channel();
    let (body, _) = upload();
    let mut b = Box::pin(post(body, signal));
    poll_through_submission(b.as_mut(), acquired).await;
    let stats = pool.snapshot();
    assert_eq!(
        (
            stats.in_flight_requests,
            stats.reusable_connections,
            stats.waiters
        ),
        (2, 1, 0)
    );
    super::super::expire_lifetime_now(pool);
    until::<R>(|| pool.snapshot().draining_connections == 1).await;

    // A occupies the peer's one stream. B already owns a local exchange.
    // C can dial while both remain on the old connection.
    let c = get().await;
    assert_eq!(c.headers()["x-test-connection"], "2");
    let (_, mut stream_c) = peer.events.recv().await.unwrap();
    assert_eq!(stream_c.stream_id().as_u32(), 1);
    assert_eq!((peer.count.connections(), peer.count.requests()), (2, 2));
    let stats = pool.snapshot();
    assert_eq!(
        (
            stats.max_lifetime_evictions,
            stats.checkout_not_ready_evictions
        ),
        (1, 0)
    );
    assert!(!group.is_closing());

    stream_a
        .send_data(Bytes::from_static(b"end A"), true)
        .unwrap();
    assert_eq!(a.bytes().await.unwrap(), "data: ready\n\nend A");
    let b = b.await;
    assert_eq!(b.headers()["x-test-connection"], "1");
    let (mut incoming, mut stream_b) = peer.events.recv().await.unwrap();
    assert_eq!(stream_b.stream_id().as_u32(), 3);
    let mut received = Vec::new();
    while let Some(chunk) = incoming.data().await {
        received.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(received, b"one-shot upload");
    stream_b.send_data(Bytes::new(), true).unwrap();
    assert_eq!(b.bytes().await.unwrap(), "data: ready\n\n");
    peer.first_closed.await.unwrap();
    assert_eq!(charged(&physical), 2);
    disposal.await;
    until::<R>(|| charged(&physical) == 1).await;
    assert!(!physical.0.lock().unwrap().physical.contains_key(&old));
    stream_c
        .send_data(Bytes::from_static(b"end C"), true)
        .unwrap();
    assert_eq!(c.bytes().await.unwrap(), "data: ready\n\nend C");
    assert_eq!((peer.count.connections(), peer.count.requests()), (2, 3));
    // Shorten the reaper sweep-batching cadence before expiring the replacement.
    pool.inner.lock().unwrap().max_lifetime = Some(Duration::from_millis(1));
    super::super::expire_lifetime_now(pool);
    until::<R>(|| charged(&physical) == 0).await;
}

pub(super) async fn drain<R, B, T>(
    mut peer: Peer,
    cause: Drain,
    pool: &ConnectionPool<B>,
    get: impl AsyncFn(&str) -> crate::Response<T>,
    post: impl AsyncFn(crate::body::StreamingBody) -> crate::Response<T>,
) where
    R: RuntimeCompletion,
    B: 'static,
    T: http_body::Body<Data = Bytes, Error = crate::AioductError>,
    crate::Response<T>: SseResponseExt,
{
    let a = get("/events").await;
    let mut events = a.into_sse_stream();
    let (_, mut stream_a) = peer.events.recv().await.unwrap();
    assert!(matches!(events.next().await,
        Some(Ok(crate::SseEvent::Message(m))) if m.data == "ready"));
    let b = get("/events").await;
    let (_, mut stream_b) = peer.events.recv().await.unwrap();
    drop(b);
    assert_eq!(
        poll_fn(|cx| stream_b.poll_reset(cx)).await.unwrap(),
        h2::Reason::CANCEL
    );
    let s = pool.snapshot();
    assert_eq!(
        (s.connections, s.in_flight_requests, s.reusable_connections),
        (1, 2, 1)
    );
    let physical = pool.inner.lock().unwrap().physical.clone();
    let group = physical
        .0
        .lock()
        .unwrap()
        .physical
        .values()
        .next()
        .unwrap()
        .group
        .clone();
    let disposal = group.track(pending()).unwrap();

    if cause == Drain::GoAway {
        let trigger = get("/goaway").await;
        assert_eq!(trigger.headers()["x-test-connection"], "1");
        assert!(trigger.bytes().await.unwrap().is_empty());
    } else {
        super::super::expire_lifetime_now(pool);
    }
    until::<R>(|| pool.snapshot().draining_connections == 1).await;
    let before = peer.count.requests();
    let (body, owner) = upload();
    let mut c = Box::pin(post(body));
    // C waits for physical capacity without being submitted on the draining sender.
    let waiting = Box::pin(until::<R>(|| pool.snapshot().waiters == 1));
    assert!(matches!(
        select(c.as_mut(), waiting).await,
        Either::Right(_)
    ));
    let s = pool.snapshot();
    assert_eq!(
        (s.in_flight_requests, s.waiters, s.reusable_connections),
        (2, 1, 0)
    );

    stream_a
        .send_data(Bytes::from_static(b"data: after drain\n\n"), true)
        .unwrap();
    assert!(matches!(events.next().await,
        Some(Ok(crate::SseEvent::Message(m))) if m.data == "after drain"));
    assert!(events.next().await.is_none());
    peer.first_closed.await.unwrap();
    assert!(poll(&mut c).is_pending());
    let s = pool.snapshot();
    assert_eq!(
        (
            s.connections,
            s.draining_connections,
            s.in_flight_requests,
            s.waiters
        ),
        (1, 1, 1, 1)
    );
    assert_eq!(
        (peer.count.connections(), peer.count.requests()),
        (1, before)
    );
    assert!(owner.upgrade().is_some());
    disposal.await;

    let c = c.await;
    assert_eq!(c.status(), http::StatusCode::OK);
    assert_eq!(c.version(), http::Version::HTTP_2);
    assert_eq!(c.headers()["x-test-connection"], "2");
    let (mut incoming, mut stream) = peer.events.recv().await.unwrap();
    assert_eq!(stream.stream_id().as_u32(), 1);
    let mut received = Vec::new();
    while let Some(chunk) = incoming.data().await {
        received.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(received, b"one-shot upload");
    stream.send_data(Bytes::new(), true).unwrap();
    assert_eq!(c.bytes().await.unwrap(), &b"data: ready\n\n"[..]);
    assert_eq!(
        (peer.count.connections(), peer.count.requests()),
        (2, before + 1)
    );
}
