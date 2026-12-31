use super::super::poll;
use super::*;
use bytes::Bytes;
use futures_channel::mpsc;
use futures_util::future::{Either, select};
use http::header::{CONNECTION, HeaderMap, HeaderValue};
use http_body::Frame;
use http_body_util::{BodyExt, StreamBody};
use std::io::{BufRead, BufReader, Write};
use std::net::Shutdown;
use std::sync::mpsc as sync;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Case {
    RequestClose,
    ResponseClose,
    Http10,
    Http10KeepAlive,
    PeerEof,
    Persistent,
    FreshOnly,
}

impl Case {
    fn reusable(self) -> bool {
        matches!(self, Self::Persistent | Self::Http10KeepAlive)
    }

    fn headers(self) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if self == Self::RequestClose {
            headers.append(CONNECTION, HeaderValue::from_static("foo"));
            headers.append(CONNECTION, HeaderValue::from_static("bar, cLoSe"));
        }
        headers
    }
}

fn accept(listener: &TcpListener) -> BufReader<TcpStream> {
    let (socket, _) = listener.accept().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    BufReader::new(socket)
}

fn read_head(peer: &mut BufReader<TcpStream>, request: &str, version: &str) -> String {
    let mut line = String::new();
    peer.read_line(&mut line).unwrap();
    assert_eq!(line, format!("{request} HTTP/{version}\r\n"));
    let mut headers = String::new();
    loop {
        let start = headers.len();
        assert_ne!(peer.read_line(&mut headers).unwrap(), 0);
        if &headers[start..] == "\r\n" {
            return headers;
        }
    }
}

struct Peer {
    addr: SocketAddr,
    started: oneshot::Receiver<()>,
    resume: sync::Sender<()>,
    closed: oneshot::Receiver<()>,
    server: std::thread::JoinHandle<()>,
}

fn peer(case: Case, warm: bool) -> Peer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (start, started) = oneshot::channel();
    let (resume, resumed) = sync::channel();
    let (close, closed) = oneshot::channel();
    let server = std::thread::spawn(move || {
        let mut socket = accept(&listener);
        if warm {
            read_head(&mut socket, "GET /warm", "1.1");
            socket.get_mut().write_all(hyper::OK).unwrap();
        }
        let headers = read_head(&mut socket, "POST /a", "1.1").to_ascii_lowercase();
        if case == Case::RequestClose {
            assert!(headers.contains("connection: foo\r\n"));
            assert!(headers.contains("connection: bar, close\r\n"));
        }
        assert!(headers.contains("transfer-encoding: chunked\r\n"));
        let mut chunk = [0; 6];
        socket.read_exact(&mut chunk).unwrap();
        assert_eq!(&chunk, b"1\r\nx\r\n");
        let mut byte = [0];
        start.send(()).unwrap();
        resumed.recv_timeout(Duration::from_secs(8)).unwrap();
        let head = match case {
            Case::ResponseClose => "HTTP/1.1 204 No Content\r\nConnection: foo, ClOsE\r\n\r\n",
            Case::Http10 => "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n",
            Case::Http10KeepAlive => {
                "HTTP/1.0 200 OK\r\nContent-Length: 2\r\nConnection: KeEp-AlIvE\r\n\r\n"
            }
            Case::PeerEof => "HTTP/1.1 200 OK\r\n\r\n",
            _ => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n",
        };
        socket.get_mut().write_all(head.as_bytes()).unwrap();
        if case != Case::ResponseClose {
            resumed.recv_timeout(Duration::from_secs(8)).unwrap();
            let data: &[u8] = if case == Case::PeerEof { b"k" } else { b"ok" };
            socket.get_mut().write_all(data).unwrap();
        }
        if case == Case::PeerEof {
            resumed.recv_timeout(Duration::from_secs(8)).unwrap();
            socket.get_mut().shutdown(Shutdown::Write).unwrap();
        }
        if case.reusable() || case == Case::FreshOnly {
            let mut rest = [0; 11];
            socket.read_exact(&mut rest).unwrap();
            assert_eq!(
                &rest, b"1\r\ny\r\n0\r\n\r\n",
                "early response truncated the upload"
            );
        }
        if !case.reusable() {
            assert_eq!(
                socket.read(&mut byte).unwrap(),
                0,
                "{case:?} expected client EOF"
            );
            close.send(()).unwrap();
            socket = accept(&listener);
        }
        drop(listener);
        read_head(
            &mut socket,
            "GET /b",
            if case == Case::Http10KeepAlive {
                "1.0"
            } else {
                "1.1"
            },
        );
        socket
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nb")
            .unwrap();
        assert_eq!(socket.read(&mut byte).unwrap(), 0);
    });
    Peer {
        addr,
        started,
        resume,
        closed,
        server,
    }
}

async fn exchange<R, B, T, E>(
    case: Case,
    peer: Peer,
    pool: &ConnectionPool<B>,
    get: impl AsyncFn(&str) -> Result<crate::Response<T>, E>,
    post: impl AsyncFn(crate::body::StreamingBody) -> Result<crate::Response<T>, E>,
) where
    R: RuntimeCompletion,
    B: 'static,
    T: http_body::Body<Data = Bytes, Error = crate::AioductError>,
    E: std::fmt::Debug,
{
    let (upload, frames) = mpsc::unbounded::<Result<Frame<Bytes>, std::convert::Infallible>>();
    upload
        .unbounded_send(Ok(Frame::data(Bytes::from_static(b"x"))))
        .unwrap();
    let a = Box::pin(post(crate::body::StreamingBody::new(StreamBody::new(
        frames,
    ))));
    let Either::Right((Ok(()), a)) = select(a, peer.started).await else {
        panic!("request ended before its first upload byte reached the peer");
    };
    let physical = pool.inner.lock().unwrap().physical.clone();
    let (id, group) = {
        let state = physical.0.lock().unwrap();
        let (&id, record) = state.physical.iter().next().unwrap();
        (id, record.group.clone())
    };
    // Keep a registered driver child alive until the test acknowledges disposal.
    let held = group.track(std::future::ready(())).unwrap();
    let mut b = Box::pin(get("b"));
    assert!(poll(&mut b).is_pending());
    assert_eq!(pool.snapshot().waiters, 1);
    peer.resume.send(()).unwrap();
    let response = a.await.unwrap();
    if case == Case::ResponseClose {
        assert_eq!(response.status(), 204);
        assert!(response.bytes().await.unwrap().is_empty());
    } else {
        assert_eq!(response.status(), 200);
        assert!(
            !group.is_closing(),
            "receiving headers closed a live response body"
        );
        peer.resume.send(()).unwrap();
        if case == Case::PeerEof {
            let mut body = std::pin::pin!(response.into_http_response().into_body());
            let data = body.frame().await.unwrap().unwrap().into_data().unwrap();
            assert_eq!(data, "k");
            let mut end = body.frame();
            assert!(poll(&mut end).is_pending());
            assert_eq!(pool.snapshot().in_flight_requests, 1);
            assert_eq!(pool.snapshot().waiters, 1);
            peer.resume.send(()).unwrap();
            assert!(end.await.is_none());
        } else {
            assert_eq!(response.text().await.unwrap(), "ok");
        }
    }
    if case.reusable() || case == Case::FreshOnly {
        assert!(!group.is_closing());
        assert_eq!(pool.snapshot().waiters, 1);
        upload
            .unbounded_send(Ok(Frame::data(Bytes::from_static(b"y"))))
            .unwrap();
        upload.close_channel();
    }
    if !case.reusable() {
        crate::timeout::race_deadline(peer.closed, R::sleep(Duration::from_secs(2)))
            .await
            .expect("client failed to close after the final response")
            .unwrap();
        until::<R>(|| upload.is_closed()).await;
        assert!(poll(&mut b).is_pending());
        let state = physical.0.lock().unwrap();
        assert_eq!(state.physical.len(), 1);
        assert!(state.physical.contains_key(&id));
        assert!(state.waiters.values().next().unwrap().assignment.is_none());
    }
    held.await;
    assert_eq!(b.await.unwrap().text().await.unwrap(), "b");
    until::<R>(|| charged(&physical) == 0).await;
    assert_eq!(pool.snapshot().waiters, 0);
    peer.server.join().unwrap();
}

macro_rules! cases {
    ($module:ident, $runtime:ident, $client:ident, $build:ident, $get:ident, $post:ident) => {
        mod $module {
            use super::*;
            use crate::runtime::{$module::TcpConnector, $runtime};

            fn run(case: Case, warm: bool) {
                $runtime::block_on(async {
                    let peer = peer(case, warm);
                    let addr = peer.addr;
                    let builder = crate::client::$client::<$runtime, TcpConnector>::builder()
                        .pool_max_connections_per_key(1)
                        .pool_connection_wait_timeout(Duration::from_secs(7));
                    let builder = if case == Case::FreshOnly {
                        builder.no_connection_reuse()
                    } else {
                        builder
                    };
                    let client = builder.$build().unwrap();
                    let get = async |path: &str| {
                        client
                            .$get(&format!("http://{addr}/{path}"))
                            .unwrap()
                            .send()
                            .await
                    };
                    let post = async |body| {
                        client
                            .$post(&format!("http://{addr}/a"))
                            .unwrap()
                            .headers(case.headers())
                            .body_stream(body)
                            .send()
                            .await
                    };
                    let work = async {
                        if warm {
                            assert_eq!(get("warm").await.unwrap().text().await.unwrap(), "ok");
                        }
                        exchange::<$runtime, _, _, _>(
                            case,
                            peer,
                            &client.inner.core.pool,
                            get,
                            post,
                        )
                        .await;
                    };
                    crate::timeout::race_deadline(work, $runtime::sleep(Duration::from_secs(6)))
                        .await
                        .expect("HTTP/1 persistence test stalled");
                })
                .unwrap();
            }

            #[test]
            fn request_close() {
                for warm in [false, true] {
                    run(Case::RequestClose, warm);
                }
            }

            #[test]
            fn response_close() {
                run(Case::ResponseClose, false);
            }

            #[test]
            fn http10_persistence_requires_keep_alive() {
                run(Case::Http10, false);
                run(Case::Http10KeepAlive, true);
            }

            #[test]
            fn peer_eof() {
                run(Case::PeerEof, true);
            }

            #[test]
            fn persistent_upload() {
                run(Case::Persistent, true);
            }

            #[test]
            fn fresh_only_upload() {
                run(Case::FreshOnly, false);
            }
        }
    };
}

#[cfg(feature = "tokio")]
cases!(tokio_rt, TokioRuntime, HttpEngineSend, build, get, post);
#[cfg(feature = "smol")]
cases!(smol_rt, SmolRuntime, HttpEngineSend, build, get, post);
#[cfg(feature = "compio")]
cases!(compio_rt, CompioRuntime, HttpEngineLocal, build, get, post);
