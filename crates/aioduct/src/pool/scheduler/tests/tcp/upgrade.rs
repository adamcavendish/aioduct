use super::*;
use ::hyper::rt::{Read as HyperRead, ReadBuf, Write as HyperWrite};
use std::future::poll_fn;
use std::pin::Pin;

pub(super) const SWITCHING: &[u8] =
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n";
const CONNECTED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

#[derive(Clone, Copy)]
enum Held {
    Tunnel,
    PendingResponse,
    Extensions,
    HttpResponse,
}

#[derive(Debug, PartialEq, Eq)]
enum Terminal {
    Closed,
    HyperError,
    Detached,
}

#[derive(Clone, Default)]
struct UpgradeObserver {
    terminal_events: Arc<Mutex<Vec<Terminal>>>,
}

impl crate::Observer for UpgradeObserver {
    type Context = ();
    type Observation = crate::NoopRequestObservation;
    type ConnectionObservation = Self;

    fn begin(
        &self,
        _: crate::RequestInfo<'_>,
        _: Option<()>,
    ) -> (crate::Interest, Self::Observation) {
        (crate::Interest::EMPTY, crate::NoopRequestObservation)
    }

    fn begin_connection(&self) -> (crate::Interest, Self) {
        (crate::Interest::CONNECTION_LIFECYCLE, self.clone())
    }
}

impl crate::ConnectionObservation for UpgradeObserver {
    fn on_connection(&self, event: &crate::ConnectionObservationEvent<'_>) {
        use crate::ConnectionObservationEvent::{Closed, Detached};
        let terminal = match event {
            Closed {
                error: Some(crate::AioductError::HttpProtocol(_)),
                ..
            } => Terminal::HyperError,
            Closed { error: None, .. } => Terminal::Closed,
            Closed { error, .. } => panic!("unexpected connection error: {error:?}"),
            Detached { .. } => Terminal::Detached,
            _ => return,
        };
        self.terminal_events.lock().unwrap().push(terminal);
    }
}

async fn retire_pending_read<T: HyperRead + HyperWrite + Unpin>(io: &mut T, retire: impl FnOnce()) {
    let mut retire = Some(retire);
    let mut byte = [0];
    let error = poll_fn(|cx| {
        let result = Pin::new(&mut *io).poll_read(cx, ReadBuf::new(&mut byte).unfilled());
        if let Some(retire) = retire.take() {
            assert!(result.is_pending(), "the peer is holding the tunnel open");
            retire();
        }
        result
    })
    .await
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
    let error = poll_fn(|cx| Pin::new(&mut *io).poll_write(cx, b"x"))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
}

macro_rules! retained_upgrade_case {
    ($test:ident, $error_test:ident, $runtime:ident, $client:ident, $build:ident, $request:ident, $adapt:expr) => {
        #[test]
        fn $test() {
            use crate::runtime::$runtime;
            $runtime::block_on(async {
                let work = async {
                    for held in [
                        Held::Tunnel,
                        Held::PendingResponse,
                        Held::Extensions,
                        Held::HttpResponse,
                    ] {
                        for connect in [false, true] {
                            // A declined upgrade leaves a reusable H1 connection.
                            // Exercise the next tunnel on that same TCP socket.
                            let reuse = matches!(held, Held::Tunnel);
                            let responses: &'static [&[u8]] = match (reuse, connect) {
                                (true, true) => &[hyper::OK, CONNECTED],
                                (true, false) => &[hyper::OK, SWITCHING],
                                (false, true) => &[CONNECTED],
                                (false, false) => &[SWITCHING],
                            };
                            let (addr, peer) = hyper::peer(responses);
                            let url = format!("http://{addr}/");
                            let observer = UpgradeObserver::default();
                            let client = crate::$client::builder()
                                .observer(observer.clone())
                                .pool_max_connections_per_key(1)
                                .$build()
                                .unwrap();
                            let pool = &client.inner.core.pool;
                            if reuse {
                                let declined = client
                                    .$request(http::Method::GET, &url)
                                    .unwrap()
                                    .upgrade()
                                    .send()
                                    .await
                                    .unwrap();
                                assert_eq!(declined.text().await.unwrap(), "ok");
                                // The final body frame can arrive before Hyper reports
                                // the sender ready. The next request has no pool wait.
                                until::<$runtime>(|| pool.snapshot().reusable_connections == 1)
                                    .await;
                            }
                            let request = client
                                .$request(
                                    if connect {
                                        http::Method::CONNECT
                                    } else {
                                        http::Method::GET
                                    },
                                    &url,
                                )
                                .unwrap();
                            let request = if connect { request } else { request.upgrade() };
                            let response = request.send().await.unwrap();
                            assert!(
                                response
                                    .extensions()
                                    .get::<::hyper::upgrade::OnUpgrade>()
                                    .is_none()
                            );
                            let physical = pool.inner.lock().unwrap().physical.clone();
                            let (id, key, group) = {
                                let state = physical.0.lock().unwrap();
                                let (&id, record) = state.physical.iter().next().unwrap();
                                (id, record.lookup.clone(), record.group.clone())
                            };
                            assert_eq!(charged(&physical), 1);
                            assert!(pool.reserve_tcp(&key).is_err());
                            let stats = pool.snapshot();
                            assert_eq!(stats.checkout_hits, u64::from(reuse));
                            assert_eq!(
                                (
                                    stats.connections,
                                    stats.reusable_connections,
                                    stats.draining_connections,
                                    stats.in_flight_requests
                                ),
                                (1, 0, 1, 0)
                            );

                            match held {
                                Held::Tunnel => {
                                    let mut io = ($adapt)(response.upgrade().await.unwrap());
                                    assert!(
                                        observer.terminal_events.lock().unwrap().is_empty(),
                                        "connection observation ended while its tunnel was open"
                                    );
                                    retire_pending_read(&mut io, || physical.retire(id)).await;
                                    until::<$runtime>(|| charged(&physical) == 0).await;
                                    peer.join().unwrap();
                                    assert!(pool.reserve_tcp(&key).is_ok());
                                    assert_eq!(
                                        *observer.terminal_events.lock().unwrap(),
                                        [Terminal::Closed]
                                    );
                                    drop(io);
                                }
                                Held::PendingResponse => {
                                    physical.retire(id);
                                    until::<$runtime>(|| charged(&physical) == 0).await;
                                    peer.join().unwrap();
                                    assert!(pool.reserve_tcp(&key).is_ok());
                                    assert!(response.upgrade().await.is_err());
                                }
                                Held::Extensions | Held::HttpResponse => {
                                    let extensions = response.extensions().clone();
                                    let raw = match held {
                                        Held::HttpResponse => Some(response.into_http_response()),
                                        _ => {
                                            drop(response);
                                            None
                                        }
                                    };
                                    assert!(
                                        group.is_closing(),
                                        "response metadata kept an unclaimed HTTP/1 tunnel open"
                                    );
                                    until::<$runtime>(|| charged(&physical) == 0).await;
                                    peer.join().unwrap();
                                    assert!(pool.reserve_tcp(&key).is_ok());
                                    drop((extensions, raw));
                                }
                            }
                            assert_eq!(observer.terminal_events.lock().unwrap().len(), 1);
                        }
                    }
                };
                crate::timeout::race_deadline(work, $runtime::sleep(Duration::from_secs(8)))
                    .await
                    .expect("a retained tunnel blocked physical retirement");
            })
            .unwrap();
        }

        #[test]
        fn $error_test() {
            use crate::runtime::$runtime;
            $runtime::block_on(async {
                let (addr, peer) = hyper::peer(&[b"HTTP/1.1 204 No Content\r\n\r\nx"]);
                let observer = UpgradeObserver::default();
                let client = crate::$client::builder()
                    .observer(observer.clone())
                    .$build()
                    .unwrap();
                let work = async {
                    let response = client
                        .$request(http::Method::GET, &format!("http://{addr}/"))
                        .unwrap()
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(response.status(), http::StatusCode::NO_CONTENT);
                    until::<$runtime>(|| !observer.terminal_events.lock().unwrap().is_empty())
                        .await;
                    assert_eq!(
                        *observer.terminal_events.lock().unwrap(),
                        [Terminal::HyperError]
                    );
                    let physical = client
                        .inner
                        .core
                        .pool
                        .inner
                        .lock()
                        .unwrap()
                        .physical
                        .clone();
                    until::<$runtime>(|| charged(&physical) == 0).await;
                    peer.join().unwrap();
                };
                crate::timeout::race_deadline(work, $runtime::sleep(Duration::from_secs(5)))
                    .await
                    .expect("the HTTP/1 driver failed to report its result");
            })
            .unwrap();
        }
    };
}

#[cfg(feature = "tokio")]
retained_upgrade_case!(
    tokio_retained_h1_upgrade,
    tokio_h1_unsolicited_bytes_report_driver_error,
    TokioRuntime,
    TokioClient,
    build,
    request,
    crate::Upgraded::into_inner
);
#[cfg(feature = "smol")]
retained_upgrade_case!(
    smol_retained_h1_upgrade,
    smol_h1_unsolicited_bytes_report_driver_error,
    SmolRuntime,
    SmolClient,
    build,
    request,
    crate::Upgraded::into_inner
);
#[cfg(feature = "compio")]
retained_upgrade_case!(
    compio_retained_h1_upgrade,
    compio_h1_unsolicited_bytes_report_driver_error,
    CompioRuntime,
    CompioClient,
    build,
    request,
    crate::Upgraded::into_inner
);

#[cfg(feature = "compio")]
#[test]
fn compio_idle_h1_peer_eof_releases_capacity() {
    use crate::runtime::CompioRuntime;
    use std::io::{BufRead, BufReader, Write};
    use std::net::Shutdown;

    fn read_headers(socket: &TcpStream) {
        let mut request = BufReader::new(socket);
        let mut line = String::new();
        loop {
            line.clear();
            assert_ne!(request.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                return;
            }
        }
    }

    let timeout = Duration::from_secs(5);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (send_fin, wait_for_idle) = std::sync::mpsc::channel();
    let peer = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.set_read_timeout(Some(timeout)).unwrap();
        read_headers(&socket);
        socket
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .unwrap();
        wait_for_idle.recv_timeout(timeout).unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
        assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        let (mut next, _) = listener.accept().unwrap();
        next.set_read_timeout(Some(timeout)).unwrap();
        read_headers(&next);
        next.write_all(hyper::OK).unwrap();
    });

    CompioRuntime::block_on(async {
        let observer = UpgradeObserver::default();
        let client = crate::CompioClient::builder()
            .observer(observer.clone())
            .pool_max_connections_per_key(1)
            .build()
            .unwrap();
        let pool = &client.inner.core.pool;
        let url = format!("http://{address}/");
        let response = client.get(&url).unwrap().send().await.unwrap();
        assert_eq!(response.status(), http::StatusCode::NO_CONTENT);
        assert!(response.bytes().await.unwrap().is_empty());
        crate::timeout::race_deadline(
            until::<CompioRuntime>(|| pool.snapshot().reusable_connections == 1),
            CompioRuntime::sleep(timeout),
        )
        .await
        .expect("the HTTP/1 connection was never checked in");
        let (physical, key) = {
            let inner = pool.inner.lock().unwrap();
            (
                inner.physical.clone(),
                inner.physical.lock().cached.keys().next().unwrap().clone(),
            )
        };
        assert!(pool.reserve_tcp(&key).is_err());
        send_fin.send(()).unwrap();
        crate::timeout::race_deadline(
            until::<CompioRuntime>(|| charged(&physical) == 0),
            CompioRuntime::sleep(timeout),
        )
        .await
        .expect("peer EOF left the physical slot waiting for an upgrade");
        assert_eq!(
            *observer.terminal_events.lock().unwrap(),
            [Terminal::Closed]
        );
        let next = client.get(&url).unwrap().send();
        let next = crate::timeout::race_deadline(next, CompioRuntime::sleep(timeout))
            .await
            .expect("a new request could not use the released slot")
            .unwrap();
        assert_eq!(next.text().await.unwrap(), "ok");
    })
    .unwrap();
    peer.join().unwrap();
}
