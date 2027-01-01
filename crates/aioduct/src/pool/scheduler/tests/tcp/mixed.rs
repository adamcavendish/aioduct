//! Exercise ALPN publication and flow-control retention through real clients.
use super::super::poll;
use super::*;
use crate::pool::scheduler::Assignment;
use aioduct_test_server::tls::{crypto_provider, generate_self_signed, make_client_config};
use bytes::Bytes;

const UPLOAD: usize = 32 * 1024;

struct Upload {
    data: Option<Bytes>,
    disposed: Option<oneshot::Sender<()>>,
}

impl Drop for Upload {
    fn drop(&mut self) {
        let _ = self.disposed.take().unwrap().send(());
    }
}

impl http_body::Body for Upload {
    type Data = Bytes;
    type Error = crate::AioductError;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, crate::AioductError>>> {
        std::task::Poll::Ready(
            self.data
                .take()
                .map(|data| Ok(http_body::Frame::data(data))),
        )
    }
    fn is_end_stream(&self) -> bool {
        self.data.is_none()
    }
    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(self.data.as_ref().map_or(0, |data| data.len() as u64))
    }
}

struct WindowPeer {
    addr: SocketAddr,
    tls: crate::tls::RustlsConnector,
    resume: oneshot::Sender<()>,
    counter: aioduct_test_server::ConnectionCounter,
    received: oneshot::Receiver<usize>,
    stop: oneshot::Sender<()>,
    server: std::thread::JoinHandle<()>,
}

// Return a complete response after accepting exactly one byte of the upload.
// The client cannot transmit the tail before the test opens the stream window.
fn window_peer() -> WindowPeer {
    let (start, started) = std::sync::mpsc::sync_channel(1);
    let (resume, mut grant) = oneshot::channel();
    let (received, bytes) = oneshot::channel();
    let (stop, mut stopped) = oneshot::channel();
    let counter = aioduct_test_server::ConnectionCounter::new();
    let counts = counter.clone();
    let server = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
            let cert = generate_self_signed(&["localhost"]);
            let tls = crate::tls::RustlsConnector::new(make_client_config(&cert.cert_der));
            let mut config = rustls::ServerConfig::builder_with_provider(crypto_provider())
                .with_safe_default_protocol_versions().unwrap().with_no_client_auth()
                .with_single_cert(vec![cert.cert_der], cert.key_der).unwrap();
            config.alpn_protocols = vec![b"h2".to_vec()];
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            start.send((listener.local_addr().unwrap(), tls)).unwrap();
            let (socket, _) = listener.accept().await.unwrap();
            drop(listener);
            let stream = tokio_rustls::TlsAcceptor::from(Arc::new(config)).accept(socket).await.unwrap();
            let mut conn = h2::server::Builder::new().initial_window_size(1)
                .handshake::<_, Bytes>(stream).await.unwrap();
            counts.inc_connections();
            let mut sse: Option<h2::SendStream<Bytes>> = None;
            let mut pending_headers = Vec::new();
            let mut granted = false;
            let mut received = Some(received);
            loop {
                tokio::select! {
                    _ = &mut stopped => break,
                    Ok(()) = &mut grant, if !granted => {
                        granted = true;
                        conn.set_initial_window_size(UPLOAD as u32).unwrap();
                        if let Some(mut stream) = sse.take() {
                            stream.send_data(Bytes::from_static(b"data: done\n\n"), true).unwrap();
                        }
                    }
                    next = conn.accept() => {
                        let Some(Ok((request, mut respond))) = next else { break };
                        counts.inc_requests();
                        if request.uri().path() == "/events" {
                            let response = http::Response::builder().header("content-type", "text/event-stream").body(()).unwrap();
                            let mut stream = respond.send_response(response, false).unwrap();
                            stream.send_data(Bytes::from_static(b"data: ready\n\n"), false).unwrap();
                            sse = Some(stream);
                        } else if request.uri().path() == "/cancel" {
                            pending_headers.push(respond);
                        } else if request.method() == http::Method::CONNECT {
                            let mut incoming = request.into_body();
                            let mut outgoing = respond.send_response(http::Response::new(()), false).unwrap();
                            tokio::spawn(async move {
                                while let Some(Ok(bytes)) = incoming.data().await {
                                    if incoming.flow_control().release_capacity(bytes.len()).is_err()
                                        || outgoing.send_data(bytes, false).is_err()
                                    {
                                        return;
                                    }
                                }
                            });
                        } else if request.method() == http::Method::POST {
                            let mut stream = request.into_body();
                            let received = received.take().unwrap();
                            tokio::spawn(async move {
                                let mut n = stream.data().await.unwrap().unwrap().len();
                                assert_eq!(n, 1);
                                respond.send_response(http::Response::new(()), true).unwrap();
                                while let Some(data) = stream.data().await {
                                    n += data.unwrap().len();
                                }
                                received.send(n).unwrap();
                            });
                        } else {
                            respond.send_response(http::Response::new(()), true).unwrap();
                        }
                    }
                }
            }
        });
    });
    let (addr, tls) = started.recv().unwrap();
    WindowPeer {
        addr,
        tls,
        counter,
        resume,
        received: bytes,
        stop,
        server,
    }
}

fn negotiation_peer(
    queued: oneshot::Receiver<()>,
    second_protocol: &'static [u8],
) -> (
    SocketAddr,
    crate::tls::RustlsConnector,
    aioduct_test_server::ConnectionCounter,
    oneshot::Sender<()>,
    std::thread::JoinHandle<()>,
) {
    let (send, recv) = std::sync::mpsc::sync_channel(1);
    let (stop, stopped) = oneshot::channel::<()>();
    let peer = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let cert = generate_self_signed(&["localhost"]);
                let tls = crate::tls::RustlsConnector::new(make_client_config(&cert.cert_der));
                let mut config = rustls::ServerConfig::builder_with_provider(crypto_provider())
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(vec![cert.cert_der], cert.key_der)
                    .unwrap();
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let counter = aioduct_test_server::ConnectionCounter::new();
                send.send((listener.local_addr().unwrap(), tls, counter.clone()))
                    .unwrap();
                let serve = async {
                    // The first poll of a request can reach the response wait on
                    // a fast loopback peer. Hold ALPN until both followers queue.
                    if queued.await.is_err() {
                        return;
                    }
                    for protocol in [b"h2".as_slice(), second_protocol] {
                        config.alpn_protocols = vec![protocol.to_vec()];
                        let (socket, _) = listener.accept().await.unwrap();
                        counter.inc_connections();
                        let stream = tokio_rustls::TlsAcceptor::from(Arc::new(config.clone()))
                            .accept(socket)
                            .await
                            .unwrap();
                        let counts = counter.clone();
                        let service = ::hyper::service::service_fn(move |_| {
                            counts.inc_requests();
                            async {
                                Ok::<_, std::convert::Infallible>(http::Response::new(
                                    http_body_util::Full::new(Bytes::from_static(b"hello tls")),
                                ))
                            }
                        });
                        let io = aioduct_test_server::TokioIo::new(stream);
                        tokio::spawn(async move {
                            if protocol == b"h2" {
                                let _ = ::hyper::server::conn::http2::Builder::new(
                                    aioduct_test_server::TokioExec,
                                )
                                .serve_connection(io, service)
                                .await;
                            } else {
                                let _ = ::hyper::server::conn::http1::Builder::new()
                                    .serve_connection(io, service)
                                    .await;
                            }
                        });
                    }
                    std::future::pending::<()>().await;
                };
                tokio::select! { _ = stopped => {}, () = serve => {} }
            });
    });
    let (addr, tls, counter) = recv.recv().unwrap();
    (addr, tls, counter, stop, peer)
}

async fn echo_byte<T: ::hyper::rt::Read + ::hyper::rt::Write + Unpin>(io: &mut T) {
    use std::future::poll_fn;
    use std::pin::Pin;

    let written = poll_fn(|cx| Pin::new(&mut *io).poll_write(cx, b"x"))
        .await
        .unwrap();
    assert_eq!(written, 1);
    poll_fn(|cx| Pin::new(&mut *io).poll_flush(cx))
        .await
        .unwrap();
    let mut byte = [0];
    let mut read = ::hyper::rt::ReadBuf::new(&mut byte);
    poll_fn(|cx| Pin::new(&mut *io).poll_read(cx, read.unfilled()))
        .await
        .unwrap();
    assert_eq!(read.filled(), b"x");
}

enum TunnelDisposition {
    DropEventsFirst,
    DropTunnelFirst,
    ConvertUnclaimed,
}

macro_rules! mixed {
    ($publish:ident, $invalidate:ident, $upload:ident, $sse:ident, $tunnel:ident,
     $rt:ident, $client:ident) => {
        #[test]
        fn $publish() {
            use crate::runtime::$rt;
            let (release, queued) = oneshot::channel();
            let (addr, tls, count, stop, peer) = negotiation_peer(queued, b"h2");
            $rt::block_on(async {
                let client = crate::$client::builder().tls(tls)
                    .resolve_to_addrs("localhost", &[addr])
                    .pool_max_connections_per_key(2).pool_max_idle_connections_per_key(0)
                    .pool_max_in_flight_requests_per_connection(3)
                    .pool_connection_wait_timeout(Duration::from_secs(3)).build().unwrap();
                let url = format!("https://localhost:{}/", addr.port());
                let get = || client.get(&url).unwrap().send();
                let physical = client.inner.core.pool.inner.lock().unwrap().physical.clone();
                let mut a = Box::pin(get());
                assert!(poll(&mut a).is_pending());
                assert_eq!(charged(&physical), 1);
                let mut b = Box::pin(get());
                let mut c = Box::pin(get());
                assert!(poll(&mut b).is_pending());
                assert!(poll(&mut c).is_pending());
                assert_eq!(physical.0.lock().unwrap().waiters.len(), 2, "both followers must be queued before ALPN");
                release.send(()).unwrap();
                let first = a.await.unwrap();
                // Two independent reservations on the same physical ID before
                // either B or C polls again. A younger arrival cannot steal one.
                {
                    let state = physical.0.lock().unwrap();
                    let id = *state.physical.keys().next().unwrap();
                    assert!(state.waiters.values().all(|w| matches!(&w.assignment, Some(Assignment::Stream(owner, _)) if *owner == id)));
                    assert_eq!(state.waiters.len(), 2, "both stream offers must survive publication");
                }
                let mut d = Box::pin(get());
                assert!(poll(&mut d).is_pending());
                drop(b);
                assert_eq!(d.await.unwrap().text().await.unwrap(), "hello tls");
                assert_eq!(c.await.unwrap().text().await.unwrap(), "hello tls");
                assert_eq!(first.text().await.unwrap(), "hello tls");
                assert_eq!((count.connections(), count.requests()), (1, 3));
                // A new arrival after the last release cannot reuse an idle
                // transport at idle limit zero, even before the notifier runs.
                assert_eq!(get().await.unwrap().text().await.unwrap(), "hello tls");
                assert_eq!(count.connections(), 2);
                crate::timeout::race_deadline(until::<$rt>(|| charged(&physical) == 0), $rt::sleep(Duration::from_secs(3))).await.unwrap();
            }).unwrap();
            let _ = stop.send(());
            peer.join().unwrap();
        }

        #[test]
        fn $invalidate() {
            use crate::runtime::$rt;
            let (release, queued) = oneshot::channel();
            let (addr, tls, count, stop, peer) = negotiation_peer(queued, b"http/1.1");
            $rt::block_on(async {
                let client = crate::$client::builder().tls(tls)
                    .resolve_to_addrs("localhost", &[addr]).pool_max_connections_per_key(1)
                    .pool_max_in_flight_requests_per_connection(2)
                    .pool_connection_wait_timeout(Duration::from_secs(3)).build().unwrap();
                let url = format!("https://localhost:{}/", addr.port());
                let get = || client.get(&url).unwrap().send();
                let physical = client.inner.core.pool.inner.lock().unwrap().physical.clone();
                let mut a = Box::pin(get());
                assert!(poll(&mut a).is_pending());
                let mut b = Box::pin(get());
                let mut c = Box::pin(get());
                assert!(poll(&mut b).is_pending() && poll(&mut c).is_pending());
                assert_eq!(physical.0.lock().unwrap().waiters.len(), 2, "both followers must be queued before ALPN");
                release.send(()).unwrap();
                let first = a.await.unwrap();
                let (key, before) = {
                    let state = physical.0.lock().unwrap();
                    let mut waiting = state.waiters.values();
                    let oldest = waiting.next().unwrap();
                    assert!(matches!(oldest.assignment, Some(Assignment::Stream(..))));
                    assert!(waiting.next().unwrap().assignment.is_none());
                    (oldest.key.clone(), state.waiters.iter().map(|(id,w)| (*id,w.deadline)).collect::<Vec<_>>())
                };
                client.inner.core.pool.evict(&key);
                {
                    // `first` still holds an unread HTTP/2 response body whose
                    // active `H2Lease` (`state.live == 1`) defers
                    // `TaskGroup::retire()` (and keeps `H2KeepAlive` alive)
                    // across `evict(&key)` until `first.text().await` drains
                    // and releases the lease below.
                    let state = physical.0.lock().unwrap();
                    assert_eq!(state.waiters.iter().map(|(id,w)| (*id,w.deadline)).collect::<Vec<_>>(), before);
                    assert!(state.waiters.values().all(|w| w.assignment.is_none()));
                }
                assert!(poll(&mut c).is_pending());
                assert_eq!(first.text().await.unwrap(), "hello tls");
                let b = b.await.unwrap();
                assert_eq!(b.version(), http::Version::HTTP_11);
                assert_eq!(b.text().await.unwrap(), "hello tls");
                let c = c.await.unwrap();
                assert_eq!(c.version(), http::Version::HTTP_11);
                assert_eq!(c.text().await.unwrap(), "hello tls");
                assert_eq!((count.connections(), count.requests()), (2, 3));
            }).unwrap();
            let _ = stop.send(());
            peer.join().unwrap();
        }

        #[test]
        fn $sse() {
            use crate::runtime::$rt;
            let peer = window_peer();
            $rt::block_on(async {
                let client = crate::$client::builder().tls(peer.tls)
                    .resolve_to_addrs("localhost", &[peer.addr])
                    .pool_max_connections_per_key(1).pool_max_in_flight_requests_per_connection(3)
                    .pool_connection_wait_timeout(Duration::from_secs(2)).build().unwrap();
                let url = |path: &str| format!("https://localhost:{}/{path}", peer.addr.port());
                let start = async |path: &str| client.get(&url(path)).unwrap().send().await;
                let mut events = start("events").await.unwrap().into_sse_stream();
                assert!(matches!(events.next().await, Some(Ok(crate::sse::SseEvent::Message(m))) if m.data == "ready"));
                let physical = client.inner.core.pool.inner.lock().unwrap().physical.clone();
                for n in [2, 4] {
                    let mut request = Box::pin(start("cancel"));
                    assert!(poll(&mut request).is_pending());
                    crate::timeout::race_deadline(until::<$rt>(|| peer.counter.requests() == n), $rt::sleep(Duration::from_secs(3))).await.unwrap();
                    drop(request);
                    let stats = client.pool_stats();
                    let occupied = if n == 2 { 2 } else { 3 };
                    assert_eq!((stats.connections, stats.in_flight_requests), (1, occupied));
                    assert_eq!(stats.reusable_connections, usize::from(n == 2));
                    assert_eq!(stats.draining_connections, 0);
                    if n == 2 {
                        assert!(start("free").await.unwrap().bytes().await.unwrap().is_empty());
                    }
                }
                let error = client.get(&url("full")).unwrap().connect_timeout(Duration::from_millis(40)).send().await.unwrap_err();
                assert!(error.is_connect() && error.is_timeout(), "{error:?}");
                assert_eq!(peer.counter.requests(), 4);
                peer.resume.send(()).unwrap();
                assert!(matches!(events.next().await, Some(Ok(crate::sse::SseEvent::Message(m))) if m.data == "done"));
                assert!(events.next().await.is_none());
                crate::timeout::race_deadline(until::<$rt>(|| charged(&physical) == 0), $rt::sleep(Duration::from_secs(3))).await.unwrap();
                assert_eq!(peer.counter.connections(), 1);
            }).unwrap();
            let _ = peer.stop.send(());
            peer.server.join().unwrap();
        }

        #[test]
        fn $tunnel() {
            use crate::runtime::$rt;
            use TunnelDisposition::*;
            for disposition in [DropEventsFirst, DropTunnelFirst, ConvertUnclaimed] {
                let peer = window_peer();
                $rt::block_on(async {
                    let work = async {
                        let client = crate::$client::builder()
                            .tls(peer.tls)
                            .resolve_to_addrs("localhost", &[peer.addr])
                            .pool_max_connections_per_key(1)
                            .pool_max_idle_connections_per_key(0)
                            .pool_max_in_flight_requests_per_connection(2)
                            .pool_connection_wait_timeout(Duration::from_secs(2))
                            .build().unwrap();
                        let url = format!("https://localhost:{}", peer.addr.port());
                        let mut events = client.get(&format!("{url}/events")).unwrap()
                            .send().await.unwrap().into_sse_stream();
                        assert!(matches!(events.next().await, Some(Ok(crate::sse::SseEvent::Message(m))) if m.data == "ready"));
                        let response = client.request(http::Method::CONNECT, &url).unwrap()
                            .send().await.unwrap();
                        assert_eq!(response.version(), http::Version::HTTP_2);
                        let extensions = response.extensions().clone();
                        assert!(extensions.get::<::hyper::upgrade::OnUpgrade>().is_none());
                        let physical = client.inner.core.pool.inner.lock().unwrap().physical.clone();
                        let assert_slots_held = || {
                            let mut waiting = Box::pin(client.get(&url).unwrap().send());
                            assert!(poll(&mut waiting).is_pending());
                            assert_eq!(physical.0.lock().unwrap().waiters.len(), 1);
                        };
                        let mut events = Some(events);
                        let converted = match disposition {
                            ConvertUnclaimed => {
                                assert_slots_held();
                                let mut raw = response.into_http_response();
                                assert!(::hyper::upgrade::on(&mut raw).await.is_err());
                                Some(raw)
                            }
                            DropEventsFirst | DropTunnelFirst => {
                                let mut tunnel = response.upgrade().await.unwrap();
                                echo_byte(&mut tunnel).await;
                                assert_slots_held();
                                if matches!(disposition, DropEventsFirst) {
                                    drop(events.take());
                                    echo_byte(&mut tunnel).await;
                                }
                                None
                            }
                        };
                        if let Some(mut events) = events {
                            peer.resume.send(()).unwrap();
                            assert!(matches!(events.next().await, Some(Ok(crate::sse::SseEvent::Message(m))) if m.data == "done"));
                            assert!(events.next().await.is_none());
                        }
                        until::<$rt>(|| charged(&physical) == 0).await;
                        assert_eq!((peer.counter.connections(), peer.counter.requests()), (1, 2));
                        drop((converted, extensions));
                    };
                    crate::timeout::race_deadline(work, $rt::sleep(Duration::from_secs(5)))
                        .await.expect("the surviving H2 stream or connection disposal stalled");
                }).unwrap();
                let _ = peer.stop.send(());
                peer.server.join().unwrap();
            }
        }

        #[test]
        fn $upload() {
            use crate::runtime::$rt;
            let peer = window_peer();
            $rt::block_on(async {
                let client = crate::$client::builder().tls(peer.tls)
                    .resolve_to_addrs("localhost", &[peer.addr])
                    .pool_max_connections_per_key(1).pool_max_in_flight_requests_per_connection(1)
                    .pool_connection_wait_timeout(Duration::from_secs(3)).build().unwrap();
                let url = format!("https://localhost:{}/", peer.addr.port());
                let get = || client.get(&url).unwrap().send();
                // Establish the connection and process the peer's initial SETTINGS.
                assert_eq!(get().await.unwrap().version(), http::Version::HTTP_2);
                let (dispose, disposed) = oneshot::channel();
                let body = Upload { data: Some(Bytes::from(vec![0x42; UPLOAD])), disposed: Some(dispose) };
                let response = client.post(&url).unwrap().body_stream(crate::body::StreamingBody::new(body)).send().await.unwrap();
                crate::timeout::race_deadline(disposed, $rt::sleep(Duration::from_secs(3))).await.unwrap().unwrap();
                assert!(response.bytes().await.unwrap().is_empty());
                let mut b = Box::pin(get());
                assert!(poll(&mut b).is_pending());
                let physical = client.inner.core.pool.inner.lock().unwrap().physical.clone();
                assert_eq!(physical.0.lock().unwrap().waiters.len(), 1,
                    "response EOF recycled a slot while the H2 send buffer still owns DATA");
                peer.resume.send(()).unwrap();
                assert_eq!(b.await.unwrap().version(), http::Version::HTTP_2);
                assert_eq!(peer.received.await.unwrap(), UPLOAD);
            }).unwrap();
            let _ = peer.stop.send(());
            peer.server.join().unwrap();
        }
    };
}

#[cfg(feature = "tokio")]
mixed!(
    tokio_mixed_publication,
    tokio_mixed_invalidation,
    tokio_mixed_upload,
    tokio_mixed_sse_cancel,
    tokio_mixed_tunnel_and_sse,
    TokioRuntime,
    TokioClient
);
#[cfg(feature = "smol")]
mixed!(
    smol_mixed_publication,
    smol_mixed_invalidation,
    smol_mixed_upload,
    smol_mixed_sse_cancel,
    smol_mixed_tunnel_and_sse,
    SmolRuntime,
    SmolClient
);
#[cfg(feature = "compio")]
mixed!(
    compio_mixed_publication,
    compio_mixed_invalidation,
    compio_mixed_upload,
    compio_mixed_sse_cancel,
    compio_mixed_tunnel_and_sse,
    CompioRuntime,
    CompioClient
);

#[tokio::test]
async fn tokio_h2_connect_claim_or_convert() {
    use crate::runtime::test_runtime::{DevPollRuntime, DevTcpConnector};
    use http_body_util::Full;
    use std::future::poll_fn;
    use std::pin::Pin;

    let (opened, mut tunnels) = tokio::sync::mpsc::unbounded_channel();
    let (addr, cert, _) = aioduct_test_server::tls::tls_h2_server_with(move |mut req| {
        let opened = opened.clone();
        async move {
            tokio::spawn(async move {
                let mut io = ::hyper::upgrade::on(&mut req).await.unwrap();
                let (closed, peer_closed) = oneshot::channel();
                opened.send(peer_closed).unwrap();
                loop {
                    let mut byte = [0];
                    let mut read = ::hyper::rt::ReadBuf::new(&mut byte);
                    if poll_fn(|cx| {
                        ::hyper::rt::Read::poll_read(Pin::new(&mut io), cx, read.unfilled())
                    })
                    .await
                    .is_err()
                        || read.filled().is_empty()
                    {
                        break;
                    }
                    let mut written = 0;
                    while written < read.filled().len() {
                        written += poll_fn(|cx| {
                            ::hyper::rt::Write::poll_write(
                                Pin::new(&mut io),
                                cx,
                                &read.filled()[written..],
                            )
                        })
                        .await
                        .unwrap();
                    }
                    poll_fn(|cx| ::hyper::rt::Write::poll_flush(Pin::new(&mut io), cx))
                        .await
                        .unwrap();
                }
                let _ = closed.send(());
            });
            Ok(http::Response::new(Full::new(Bytes::new())))
        }
    })
    .await;
    for (timeout, reuse) in [
        (Duration::ZERO, true),
        (Duration::from_secs(2), true),
        (Duration::from_secs(2), false),
    ] {
        let builder = crate::HttpEngine::<DevPollRuntime, DevTcpConnector>::builder()
            .tls(crate::tls::RustlsConnector::new(make_client_config(&cert)))
            .resolve_to_addrs("localhost", &[addr])
            .pool_max_connections_per_key(1)
            .pool_max_in_flight_requests_per_connection(1)
            .pool_connection_wait_timeout(timeout);
        let client = if reuse {
            builder
        } else {
            builder.no_connection_reuse()
        }
        .build()
        .unwrap();
        let url = format!("https://localhost:{}/", addr.port());
        tokio::time::timeout(Duration::from_secs(5), async {
            let connect = || client.request(http::Method::CONNECT, &url).unwrap().send();
            let mut response = connect().await.unwrap();
            assert_eq!(response.version(), http::Version::HTTP_2);
            let peer_closed = tunnels.recv().await.unwrap();
            response.extensions_mut().insert(42_u32);
            let extensions = response.extensions().clone();
            assert!(extensions.get::<::hyper::upgrade::OnUpgrade>().is_none());
            let mut converted = response.into_http_response();
            assert_eq!(converted.extensions().get::<u32>(), Some(&42));
            assert!(::hyper::upgrade::on(&mut converted).await.is_err());
            peer_closed.await.unwrap();
            drop((converted, extensions));

            let mut response = connect().await.unwrap();
            assert_eq!(response.version(), http::Version::HTTP_2);
            let peer_closed = tunnels.recv().await.unwrap();
            response.extensions_mut().clear();
            let mut tunnel = response.upgrade().await.unwrap().into_inner();
            echo_byte(&mut tunnel).await;
            drop(client);
            echo_byte(&mut tunnel).await;
            drop(tunnel);
            peer_closed.await.unwrap();
        })
        .await
        .expect("H2 CONNECT handoff or peer closure stalled");
    }
}
