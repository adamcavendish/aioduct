//! Native `CompioClient` (`LocalMode`) HTTP/3 end-to-end integration tests:
//! eager build + lazy attach, multiplexed reuse, `!Send` streaming/multipart/trailers,
//! `Alt-Svc` upgrade + 421 fallback, `forward()` over HTTP/3, custom
//! `H3UdpSocketFactory`, and `BlockingCompioClient` HTTP/3 reuse.

use std::cell::Cell;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use aioduct::tls::RustlsConnector;
use aioduct::{
    Certificate, CompioClient, ConnectionAcquisitionEvent, H3UdpSender, H3UdpSocket,
    H3UdpSocketFactory, Http3Config, Interest, Multipart, NoopConnectionObservation, Observer,
    Part, PoolLookupResult, RequestInfo, RequestObservation, RetryConfig, RetryDecision,
    RetryOutcome, UdpRecvMeta, UdpTransmit,
};
use aioduct_test_server::ConnectionCounter;
use aioduct_test_server::h3::quic::{
    Endpoint, EndpointConfig, HandshakeData, QuicServerConfig, ServerConfig, TokioServerRuntime,
    TransportConfig,
};
use aioduct_test_server::h3::{
    Code, ServerConnection as H3ServerConnection, h3_server_streaming, h3_server_with,
    server_config_with_cert, server_endpoint_with_zero_rtt,
};
use aioduct_test_server::peer_runtime as peers;
use aioduct_test_server::tls::{
    crypto_provider, generate_self_signed, install_crypto_provider, tls_server_with,
};
use bytes::{Buf as _, Bytes};
use futures_util::future::join_all;
use http::header::{ALT_SVC, HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode, Version};
use http_body::Frame;
use http_body_util::{BodyExt as _, Full};

fn loopback_quic_config() -> Http3Config {
    Http3Config::new().initial_rtt(Duration::from_millis(10))
}

struct LocalFrameBody {
    frames: VecDeque<Frame<Bytes>>,
    polls: Rc<Cell<usize>>,
}

impl http_body::Body for LocalFrameBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.polls.set(self.polls.get() + 1);
        Poll::Ready(self.frames.pop_front().map(Ok))
    }
}

struct LocalPendingBody(Rc<Cell<usize>>);

impl http_body::Body for LocalPendingBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.0.set(self.0.get() + 1);
        Poll::Pending
    }
}

#[derive(Debug)]
struct SmolAsyncUdpSocket {
    io: smol::Async<UdpSocket>,
    local_addr: SocketAddr,
}

impl SmolAsyncUdpSocket {
    fn bind(addr: SocketAddr) -> io::Result<Self> {
        let std_sock = UdpSocket::bind(addr)?;
        let local_addr = std_sock.local_addr()?;
        let io = smol::Async::new(std_sock)?;
        Ok(Self { io, local_addr })
    }
}

#[derive(Debug)]
struct SmolAsyncUdpSender {
    socket: Arc<SmolAsyncUdpSocket>,
}

impl H3UdpSender for SmolAsyncUdpSender {
    fn poll_send(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        transmit: &UdpTransmit<'_>,
    ) -> Poll<io::Result<()>> {
        let seg_size = transmit.segment_size.unwrap_or(transmit.contents.len());
        let step = if seg_size == 0 {
            transmit.contents.len().max(1)
        } else {
            seg_size
        };
        for chunk in transmit.contents.chunks(step) {
            loop {
                match self
                    .socket
                    .io
                    .get_ref()
                    .send_to(chunk, transmit.destination)
                {
                    Ok(_) => break,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        match self.socket.io.poll_writable(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Ok(())) => continue,
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        }
                    }
                    Err(err) => return Poll::Ready(Err(err)),
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl H3UdpSocket for SmolAsyncUdpSocket {
    fn create_sender(self: Arc<Self>) -> Pin<Box<dyn H3UdpSender>> {
        Box::pin(SmolAsyncUdpSender { socket: self })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [UdpRecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            match self.io.get_ref().recv_from(&mut bufs[0]) {
                Ok((len, addr)) => {
                    meta[0] = UdpRecvMeta {
                        addr,
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: Some(self.local_addr.ip()),
                    };
                    return Poll::Ready(Ok(1));
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    match self.io.poll_readable(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(())) => continue,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    }
                }
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }
}

struct CountingLocalUdpFactory {
    shared_binds: AtomicUsize,
    exclusive_binds: AtomicUsize,
}

impl CountingLocalUdpFactory {
    fn new() -> Self {
        Self {
            shared_binds: AtomicUsize::new(0),
            exclusive_binds: AtomicUsize::new(0),
        }
    }
}

impl H3UdpSocketFactory for CountingLocalUdpFactory {
    fn bind_shared(&self, local: SocketAddr) -> io::Result<Arc<dyn H3UdpSocket>> {
        if local.is_ipv6() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "IPv6 disabled in local test factory",
            ));
        }
        self.shared_binds.fetch_add(1, Ordering::SeqCst);
        Ok(Arc::new(SmolAsyncUdpSocket::bind(local)?))
    }

    fn bind_exclusive(
        &self,
        local: IpAddr,
        _remote: SocketAddr,
    ) -> io::Result<Box<dyn H3UdpSocket>> {
        self.exclusive_binds.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(SmolAsyncUdpSocket::bind(SocketAddr::new(
            local, 0,
        ))?))
    }
}

#[test]
fn compio_h3_pre_runtime_build_multiplexed_reuse_and_convenience_constructors() {
    assert!(
        tokio::runtime::Handle::try_current().is_err(),
        "compio H3 test must run outside any Tokio runtime context"
    );

    let (addr, cert, counter) = peers().block_on(h3_server_with(|req, body| {
        let reply = if req.method() == Method::POST {
            body
        } else {
            Bytes::from(format!("path={}", req.uri().path()))
        };
        (StatusCode::OK, reply)
    }));

    // Build shared HTTP/3 CompioClient outside compio_runtime::Runtime.
    let client = CompioClient::builder()
        .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
            cert.to_vec(),
        )]))
        .http3(aioduct::Http3Mode::Strict)
        .http3_config(loopback_quic_config())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // Convenience constructors also succeed outside compio_runtime::Runtime.
    let _ = CompioClient::with_http3().unwrap();
    let _ = CompioClient::with_alt_svc_h3().unwrap();
    let _ = CompioClient::with_http3_connector(aioduct::runtime::compio_rt::TcpConnector).unwrap();
    let _ =
        CompioClient::with_alt_svc_h3_connector(aioduct::runtime::compio_rt::TcpConnector).unwrap();

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let base = format!("https://localhost:{}", addr.port());

        let first = client
            .get(&format!("{base}/warm"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(first.version(), Version::HTTP_3);
        assert_eq!(
            first.tls_info().and_then(|info| info.tls_version()),
            Some("TLSv1.3")
        );
        assert_eq!(first.text().await.unwrap(), "path=/warm");

        let post = client
            .post(&format!("{base}/echo"))
            .unwrap()
            .body("compio-h3-body")
            .send()
            .await
            .unwrap();
        assert_eq!(post.version(), Version::HTTP_3);
        assert_eq!(post.text().await.unwrap(), "compio-h3-body");

        // Multiplex 4 concurrent !Send requests over the warm QUIC connection.
        let futures = (0..4).map(|i| {
            let client = client.clone();
            let url = format!("{base}/mux/{i}");
            async move {
                let resp = client.get(&url).unwrap().send().await.unwrap();
                assert_eq!(resp.version(), Version::HTTP_3);
                (i, resp.text().await.unwrap())
            }
        });
        let results = join_all(futures).await;
        for (i, body) in results {
            assert_eq!(body, format!("path=/mux/{i}"));
        }

        assert_eq!(counter.connections(), 1);
        assert_eq!(counter.requests(), 6);
        let stats = client.pool_stats();
        assert_eq!(stats.checkout_misses, 1);
        assert_eq!(stats.checkout_hits, 5);
    });
}

#[test]
fn compio_h3_non_send_streaming_upload_multipart_trailers_and_write_timeout() {
    let (addr, cert, _counter) =
        peers().block_on(h3_server_streaming(|req, mut stream| async move {
            let mut received = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.unwrap_or(None) {
                received.extend_from_slice(chunk.chunk());
                chunk.advance(chunk.remaining());
            }
            let req_trailers = stream.recv_trailers().await.unwrap_or(None);
            let content_type = req
                .headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let mut resp = Response::builder().status(StatusCode::OK);
            if !content_type.is_empty() {
                resp = resp.header("x-echo-ct", content_type);
            }
            if let Some(ref trailers) = req_trailers
                && let Some(sig) = trailers.get("x-req-trailer")
            {
                resp = resp.header("x-seen-req-trailer", sig.clone());
            }
            stream.send_response(resp.body(()).unwrap()).await.unwrap();
            stream.send_data(Bytes::from(received)).await.unwrap();
            let mut resp_trailers = HeaderMap::new();
            resp_trailers.insert(
                HeaderName::from_static("x-resp-trailer"),
                HeaderValue::from_static("compio-h3-done"),
            );
            stream.send_trailers(resp_trailers).await.unwrap();
            stream.finish().await.unwrap();
        }));

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = CompioClient::builder()
            .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
                cert.to_vec(),
            )]))
            .http3(aioduct::Http3Mode::Strict)
            .http3_config(loopback_quic_config())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let base = format!("https://localhost:{}", addr.port());

        // 1. !Send StreamingBody<LocalMode> with request & response trailers.
        let polls = Rc::new(Cell::new(0));
        let mut req_trailers = HeaderMap::new();
        req_trailers.insert(
            HeaderName::from_static("x-req-trailer"),
            HeaderValue::from_static("local-digest"),
        );
        let mut frames = VecDeque::new();
        frames.push_back(Frame::data(Bytes::from_static(b"local-h3-")));
        frames.push_back(Frame::data(Bytes::from_static(b"stream")));
        frames.push_back(Frame::trailers(req_trailers));
        let stream_body = aioduct::body::StreamingBody::local(LocalFrameBody {
            frames,
            polls: Rc::clone(&polls),
        });
        let resp = client
            .post(&format!("{base}/stream"))
            .unwrap()
            .write_timeout(Duration::from_secs(5))
            .body_stream(stream_body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.version(), Version::HTTP_3);
        assert_eq!(
            resp.headers().get("x-seen-req-trailer").unwrap(),
            "local-digest"
        );
        let collected = resp
            .into_http_response()
            .into_body()
            .collect()
            .await
            .unwrap();
        assert_eq!(
            collected.trailers().and_then(|t| t.get("x-resp-trailer")),
            Some(&HeaderValue::from_static("compio-h3-done"))
        );
        assert_eq!(collected.to_bytes(), Bytes::from_static(b"local-h3-stream"));
        assert!(polls.get() >= 3);

        // 2. LocalMode Multipart with a !Send streaming part over HTTP/3.
        let mp_polls = Rc::new(Cell::new(0));
        let mut mp_frames = VecDeque::new();
        mp_frames.push_back(Frame::data(Bytes::from_static(b"h3-part-")));
        mp_frames.push_back(Frame::data(Bytes::from_static(b"payload")));
        let part_stream = aioduct::body::StreamingBody::local(LocalFrameBody {
            frames: mp_frames,
            polls: Rc::clone(&mp_polls),
        });
        let form = Multipart::local()
            .with_boundary("COMPIO_H3_MP")
            .unwrap()
            .text("mode", "local-h3")
            .part(
                Part::stream("blob", part_stream)
                    .file_name("blob.bin")
                    .mime_str("application/octet-stream"),
            );
        let resp = client
            .post(&format!("{base}/multipart"))
            .unwrap()
            .multipart(form)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.version(), Version::HTTP_3);
        assert_eq!(
            resp.headers().get("x-echo-ct").unwrap(),
            "multipart/form-data; boundary=\"COMPIO_H3_MP\""
        );
        let echoed = resp.text().await.unwrap();
        assert!(echoed.contains("local-h3"), "{echoed}");
        assert!(echoed.contains("h3-part-payload"), "{echoed}");
        assert!(mp_polls.get() >= 2);

        // 3. Stalled !Send StreamingBody<LocalMode> triggers WriteTimeout over H3.
        let stalled_polls = Rc::new(Cell::new(0));
        let stalled =
            aioduct::body::StreamingBody::local(LocalPendingBody(Rc::clone(&stalled_polls)));
        let err = client
            .post(&format!("{base}/stalled"))
            .unwrap()
            .write_timeout(Duration::from_millis(80))
            .body_stream(stalled)
            .send()
            .await
            .unwrap_err();
        assert!(
            err.inner().unwrap_or(&err).is_write_timeout(),
            "expected WriteTimeout over H3, got {err:?}"
        );
        assert!(stalled_polls.get() >= 1);
    });
}

#[test]
fn compio_h3_alt_svc_upgrade_alt_used_and_421_fallback_to_origin() {
    let ((h3_addr, h3_cert, h3_counter), (tcp_addr, tcp_cert, tcp_counter)) =
        peers().block_on(async {
            let (h3_addr, h3_cert, h3_counter) = h3_server_with(|req, _| {
                if req.uri().path() == "/misdirected" {
                    return (StatusCode::MISDIRECTED_REQUEST, Bytes::from_static(b"421"));
                }
                let alt_used = req
                    .headers()
                    .get("alt-used")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("missing")
                    .to_owned();
                (
                    StatusCode::OK,
                    Bytes::from(format!("h3:alt-used={alt_used}")),
                )
            })
            .await;

            let alt_header = format!("h3=\":{}\"; ma=60", h3_addr.port());
            let (tcp_addr, tcp_cert, tcp_counter) =
                tls_server_with(&[b"h2", b"http/1.1"], move |req| {
                    let alt_header = alt_header.clone();
                    async move {
                        let path = req.uri().path().to_owned();
                        let mut builder = Response::builder().status(StatusCode::OK);
                        if path == "/seed" {
                            builder = builder.header(ALT_SVC, alt_header);
                        }
                        Ok::<_, Infallible>(
                            builder
                                .body(Full::new(Bytes::from(format!("tcp:{path}"))))
                                .unwrap(),
                        )
                    }
                })
                .await;

            (
                (h3_addr, h3_cert, h3_counter),
                (tcp_addr, tcp_cert, tcp_counter),
            )
        });

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = CompioClient::builder()
            .tls(RustlsConnector::with_extra_roots(&[
                Certificate::from_der(h3_cert.to_vec()),
                Certificate::from_der(tcp_cert.to_vec()),
            ]))
            .http3(aioduct::Http3Mode::AltSvc)
            .retry(RetryConfig::default().max_retries(1))
            .http3_config(loopback_quic_config())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let base = format!("https://localhost:{}", tcp_addr.port());

        // 1. Origin TCP response advertises Alt-Svc h3.
        let r1 = client
            .get(&format!("{base}/seed"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(r1.version(), Version::HTTP_2);
        assert_eq!(r1.text().await.unwrap(), "tcp:/seed");

        // 2. Subsequent request upgrades to HTTP/3 and sends Alt-Used.
        let r2 = client
            .get(&format!("{base}/upgraded"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(r2.version(), Version::HTTP_3);
        assert_eq!(
            r2.text().await.unwrap(),
            format!("h3:alt-used=localhost:{}", h3_addr.port())
        );

        // 3. 421 Misdirected Request evicts Alt-Svc and retries onto TCP origin.
        let r3 = client
            .get(&format!("{base}/misdirected"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::OK);
        assert_eq!(r3.version(), Version::HTTP_2);
        assert_eq!(r3.text().await.unwrap(), "tcp:/misdirected");
        assert_eq!(h3_counter.requests(), 2);
        assert_eq!(tcp_counter.requests(), 2);
    });
}

#[test]
fn compio_h3_forward_streams_non_send_body_and_trailers() {
    let (addr, cert, counter) =
        peers().block_on(h3_server_streaming(|_req, mut stream| async move {
            let mut received = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.unwrap_or(None) {
                received.extend_from_slice(chunk.chunk());
                chunk.advance(chunk.remaining());
            }
            let req_trailers = stream.recv_trailers().await.unwrap_or(None);
            let mut resp = Response::builder().status(StatusCode::OK);
            if let Some(ref trailers) = req_trailers
                && let Some(val) = trailers.get("x-fwd-trailer")
            {
                resp = resp.header("x-seen-fwd-trailer", val.clone());
            }
            stream.send_response(resp.body(()).unwrap()).await.unwrap();
            stream.send_data(Bytes::from(received)).await.unwrap();
            let mut resp_trailers = HeaderMap::new();
            resp_trailers.insert(
                HeaderName::from_static("x-upstream-trailer"),
                HeaderValue::from_static("h3-fwd-ok"),
            );
            stream.send_trailers(resp_trailers).await.unwrap();
            stream.finish().await.unwrap();
        }));

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = CompioClient::builder()
            .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
                cert.to_vec(),
            )]))
            .http3(aioduct::Http3Mode::Strict)
            .http3_config(loopback_quic_config())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let polls = Rc::new(Cell::new(0));
        let mut req_trailers = HeaderMap::new();
        req_trailers.insert(
            HeaderName::from_static("x-fwd-trailer"),
            HeaderValue::from_static("local-fwd-sig"),
        );
        let mut frames = VecDeque::new();
        frames.push_back(Frame::data(Bytes::from_static(b"fwd-")));
        frames.push_back(Frame::data(Bytes::from_static(b"compio-h3")));
        frames.push_back(Frame::trailers(req_trailers));

        let incoming = Request::builder()
            .method(Method::POST)
            .uri("/forwarded")
            .version(Version::HTTP_3)
            .header(http::header::TE, "trailers")
            .body(LocalFrameBody {
                frames,
                polls: Rc::clone(&polls),
            })
            .unwrap();

        let resp = client
            .forward(incoming)
            .upstream(format!("https://localhost:{}", addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.version(), Version::HTTP_3);
        assert_eq!(
            resp.headers().get("x-seen-fwd-trailer").unwrap(),
            "local-fwd-sig"
        );
        let collected = resp
            .into_http_response()
            .into_body()
            .collect()
            .await
            .unwrap();
        assert_eq!(
            collected
                .trailers()
                .and_then(|t| t.get("x-upstream-trailer")),
            Some(&HeaderValue::from_static("h3-fwd-ok"))
        );
        assert_eq!(collected.to_bytes(), Bytes::from_static(b"fwd-compio-h3"));
        assert_eq!(counter.requests(), 1);
        assert!(polls.get() >= 3);
    });
}

#[test]
fn compio_h3_custom_udp_socket_factory_shared_and_exclusive() {
    let (addr, cert, counter) =
        peers().block_on(h3_server_with(|_req, body| (StatusCode::OK, body)));

    let shared_factory = Arc::new(CountingLocalUdpFactory::new());
    let exclusive_factory = Arc::new(CountingLocalUdpFactory::new());

    let shared_client = CompioClient::builder()
        .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
            cert.to_vec(),
        )]))
        .http3(aioduct::Http3Mode::Strict)
        .http3_config(loopback_quic_config())
        .h3_udp_socket_factory(Arc::clone(&shared_factory))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    assert_eq!(shared_factory.shared_binds.load(Ordering::SeqCst), 1);
    assert_eq!(shared_factory.exclusive_binds.load(Ordering::SeqCst), 0);

    let exclusive_client = CompioClient::builder()
        .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
            cert.to_vec(),
        )]))
        .http3(aioduct::Http3Mode::Strict)
        .http3_config(loopback_quic_config())
        .pool_max_connections_per_key(1)
        .resolve("localhost", addr)
        .h3_udp_socket_factory(Arc::clone(&exclusive_factory))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    assert_eq!(exclusive_factory.shared_binds.load(Ordering::SeqCst), 0);
    assert_eq!(exclusive_factory.exclusive_binds.load(Ordering::SeqCst), 0);

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let url = format!("https://localhost:{}/factory", addr.port());

        let r1 = shared_client
            .post(&url)
            .unwrap()
            .body("shared-factory-ok")
            .send()
            .await
            .unwrap();
        assert_eq!(r1.version(), Version::HTTP_3);
        assert_eq!(r1.text().await.unwrap(), "shared-factory-ok");

        let r2 = exclusive_client
            .post(&url)
            .unwrap()
            .body("exclusive-factory-ok")
            .send()
            .await
            .unwrap();
        assert_eq!(r2.version(), Version::HTTP_3);
        assert_eq!(r2.text().await.unwrap(), "exclusive-factory-ok");
        assert_eq!(exclusive_factory.exclusive_binds.load(Ordering::SeqCst), 1);
        assert_eq!(counter.requests(), 2);
    });
}

#[cfg(feature = "blocking")]
#[test]
fn compio_blocking_client_http3_reuses_quic_connection_and_alt_svc_upgrades() {
    let ((h3_addr, h3_cert, h3_counter), (tcp_addr, tcp_cert, tcp_counter)) =
        peers().block_on(async {
            let (h3_addr, h3_cert, h3_counter) = h3_server_with(|req, _| {
                (
                    StatusCode::OK,
                    Bytes::from(format!("blocking-h3:{}", req.uri().path())),
                )
            })
            .await;

            let alt_header = format!("h3=\":{}\"; ma=60", h3_addr.port());
            let (tcp_addr, tcp_cert, tcp_counter) =
                tls_server_with(&[b"h2", b"http/1.1"], move |_req| {
                    let alt_header = alt_header.clone();
                    async move {
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(ALT_SVC, alt_header)
                                .body(Full::new(Bytes::from_static(b"blocking-tcp")))
                                .unwrap(),
                        )
                    }
                })
                .await;

            (
                (h3_addr, h3_cert, h3_counter),
                (tcp_addr, tcp_cert, tcp_counter),
            )
        });

    // 1. Direct HTTP/3 BlockingCompioClient reuses the same QUIC connection
    //    across sequential blocking requests inside CompioBlockingSession.
    let inner = CompioClient::builder()
        .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
            h3_cert.to_vec(),
        )]))
        .http3(aioduct::Http3Mode::Strict)
        .http3_config(loopback_quic_config())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let client = aioduct::BlockingCompioClient::new(inner).unwrap();

    let r1 = client
        .get(&format!("https://localhost:{}/one", h3_addr.port()))
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(r1.version(), Version::HTTP_3);
    assert_eq!(r1.text().unwrap(), "blocking-h3:/one");

    let r2 = client
        .get(&format!("https://localhost:{}/two", h3_addr.port()))
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(r2.version(), Version::HTTP_3);
    assert_eq!(r2.text().unwrap(), "blocking-h3:/two");
    assert_eq!(h3_counter.connections(), 1);
    assert_eq!(h3_counter.requests(), 2);

    // 2. BlockingCompioClient with Alt-Svc upgrades from HTTP/2 to HTTP/3.
    let alt_inner = CompioClient::builder()
        .tls(RustlsConnector::with_extra_roots(&[
            Certificate::from_der(h3_cert.to_vec()),
            Certificate::from_der(tcp_cert.to_vec()),
        ]))
        .http3(aioduct::Http3Mode::AltSvc)
        .http3_config(loopback_quic_config())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let alt_client = aioduct::BlockingCompioClient::new(alt_inner).unwrap();
    let base = format!("https://localhost:{}", tcp_addr.port());

    let s1 = alt_client
        .get(&format!("{base}/seed"))
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(s1.version(), Version::HTTP_2);
    assert_eq!(s1.text().unwrap(), "blocking-tcp");

    let s2 = alt_client
        .get(&format!("{base}/upgraded"))
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(s2.version(), Version::HTTP_3);
    assert_eq!(s2.text().unwrap(), "blocking-h3:/upgraded");
    assert_eq!(tcp_counter.requests(), 1);
}

struct H3PoolLookupObserver {
    lookups: Arc<Mutex<Vec<PoolLookupResult>>>,
}

impl H3PoolLookupObserver {
    fn new() -> (Self, Arc<Mutex<Vec<PoolLookupResult>>>) {
        let lookups = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                lookups: Arc::clone(&lookups),
            },
            lookups,
        )
    }
}

struct H3PoolLookupAttempt {
    lookups: Arc<Mutex<Vec<PoolLookupResult>>>,
}

impl RequestObservation for H3PoolLookupAttempt {
    fn on_connection_acquisition(&self, event: &ConnectionAcquisitionEvent<'_>) {
        if let ConnectionAcquisitionEvent::PoolLookup { result, .. } = event {
            self.lookups.lock().unwrap().push(*result);
        }
    }
}

impl Observer for H3PoolLookupObserver {
    type Context = ();
    type Observation = H3PoolLookupAttempt;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin(
        &self,
        _info: RequestInfo<'_>,
        _: Option<Self::Context>,
    ) -> (Interest, Self::Observation) {
        (
            Interest::CONNECTION_ACQUISITION,
            H3PoolLookupAttempt {
                lookups: Arc::clone(&self.lookups),
            },
        )
    }

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }
}

async fn multi_san_h3_server(
    domains: &[&str],
    reject_mismatched_sni: bool,
) -> (
    SocketAddr,
    rustls::pki_types::CertificateDer<'static>,
    ConnectionCounter,
) {
    install_crypto_provider();
    let cert = generate_self_signed(domains);
    let cert_der = cert.cert_der.clone();

    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert_der], cert.key_der)
        .unwrap();
    tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
    tls_cfg.max_early_data_size = 0;

    let mut transport = TransportConfig::default();
    transport.initial_rtt(Duration::from_millis(10));
    let mut server_cfg =
        ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls_cfg).unwrap()));
    server_cfg.transport_config(Arc::new(transport));

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let endpoint = Endpoint::new(
        EndpointConfig::default(),
        Some(server_cfg),
        socket,
        Arc::new(TokioServerRuntime),
    )
    .unwrap();
    let addr = endpoint.local_addr().unwrap();
    let counter = ConnectionCounter::new();
    let conn_ids = Arc::new(AtomicUsize::new(0));
    let counter_srv = counter.clone();

    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let counter_srv = counter_srv.clone();
            let conn_ids = Arc::clone(&conn_ids);
            counter_srv.inc_connections();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                let conn_id = conn_ids.fetch_add(1, Ordering::SeqCst) + 1;
                let sni = conn
                    .handshake_data()
                    .and_then(|d| d.downcast::<HandshakeData>().ok())
                    .and_then(|d| d.server_name)
                    .unwrap_or_default();
                let Ok(mut h3_conn) = H3ServerConnection::new(conn).await else {
                    return;
                };
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    let counter_srv = counter_srv.clone();
                    let sni = sni.clone();
                    counter_srv.inc_requests();
                    tokio::spawn(async move {
                        let Ok((req, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        let mut body = Vec::new();
                        while let Some(mut chunk) = stream.recv_data().await.unwrap_or(None) {
                            body.extend_from_slice(chunk.chunk());
                            chunk.advance(chunk.remaining());
                        }
                        let host = req.uri().host().unwrap_or_default().to_owned();
                        let status = if reject_mismatched_sni && sni != host {
                            StatusCode::MISDIRECTED_REQUEST
                        } else {
                            StatusCode::OK
                        };
                        let reply = if status == StatusCode::MISDIRECTED_REQUEST {
                            Bytes::from_static(b"h3-misdirected")
                        } else {
                            Bytes::from(format!(
                                "conn={conn_id};host={host};body={}",
                                String::from_utf8_lossy(&body)
                            ))
                        };
                        let _ = stream
                            .send_response(Response::builder().status(status).body(()).unwrap())
                            .await;
                        let _ = stream.send_data(reply).await;
                        let _ = stream.finish().await;
                    });
                }
            });
        }
    });

    (addr, cert_der, counter)
}

#[test]
fn compio_h3_connection_coalescing_reuses_san_handles_421_and_non_send_one_shot() {
    let (accept_addr, accept_cert, accept_counter) = peers().block_on(multi_san_h3_server(
        &["coal-a.example", "coal-b.example"],
        false,
    ));
    let (strict_addr, strict_cert, strict_counter) = peers().block_on(multi_san_h3_server(
        &["coal-a.example", "coal-b.example"],
        true,
    ));

    compio_runtime::Runtime::new().unwrap().block_on(async {
        // 1. Default CompioClient coalesces HTTP/3 across SAN-covered origins.
        let (observer, lookups) = H3PoolLookupObserver::new();
        let client = CompioClient::builder()
            .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
                accept_cert.to_vec(),
            )]))
            .resolver(move |_: aioduct::ResolveRequest| async move { Ok(vec![accept_addr]) })
            .http3(aioduct::Http3Mode::Strict)
            .http3_config(loopback_quic_config())
            .observer(observer)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let ra = client
            .get(&format!("https://coal-a.example:{}/a", accept_addr.port()))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(ra.version(), Version::HTTP_3);
        assert_eq!(ra.text().await.unwrap(), "conn=1;host=coal-a.example;body=");

        let rb = client
            .get(&format!("https://coal-b.example:{}/b", accept_addr.port()))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(rb.version(), Version::HTTP_3);
        assert_eq!(rb.text().await.unwrap(), "conn=1;host=coal-b.example;body=");
        assert_eq!(accept_counter.connections(), 1);
        assert_eq!(client.pool_stats().checkout_coalesced_hits, 1);
        assert!(
            lookups
                .lock()
                .unwrap()
                .contains(&PoolLookupResult::Coalesced),
            "CompioClient H3 coalescing must emit PoolLookupResult::Coalesced"
        );

        // 2. Explicit opt-out opens separate QUIC connections per origin.
        let no_coalesce = CompioClient::builder()
            .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
                accept_cert.to_vec(),
            )]))
            .resolver(move |_: aioduct::ResolveRequest| async move { Ok(vec![accept_addr]) })
            .http3(aioduct::Http3Mode::Strict)
            .connection_coalescing(false)
            .http3_config(loopback_quic_config())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let r1 = no_coalesce
            .get(&format!(
                "https://coal-a.example:{}/no-coal-a",
                accept_addr.port()
            ))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(r1.text().await.unwrap(), "conn=2;host=coal-a.example;body=");

        let r2 = no_coalesce
            .get(&format!(
                "https://coal-b.example:{}/no-coal-b",
                accept_addr.port()
            ))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(r2.text().await.unwrap(), "conn=3;host=coal-b.example;body=");
        assert_eq!(accept_counter.connections(), 3);
        assert_eq!(no_coalesce.pool_stats().checkout_coalesced_hits, 0);

        // 3. Coalesced H3 421: buffered POST retries onto a dedicated QUIC connection
        //    while keeping the owner connection healthy for coal-a.example.
        let retry_421 = RetryConfig::default()
            .max_retries(2)
            .initial_backoff(Duration::ZERO)
            .classify(|ctx| match ctx.outcome() {
                RetryOutcome::Status(StatusCode::MISDIRECTED_REQUEST) => RetryDecision::Retry,
                _ => RetryDecision::UseDefault,
            });
        let retry_client = CompioClient::builder()
            .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
                strict_cert.to_vec(),
            )]))
            .resolver(move |_: aioduct::ResolveRequest| async move { Ok(vec![strict_addr]) })
            .http3(aioduct::Http3Mode::Strict)
            .http3_config(loopback_quic_config())
            .retry(retry_421.clone())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let warm = retry_client
            .get(&format!(
                "https://coal-a.example:{}/warm",
                strict_addr.port()
            ))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(warm.version(), Version::HTTP_3);
        assert_eq!(
            warm.text().await.unwrap(),
            "conn=1;host=coal-a.example;body="
        );

        let post = retry_client
            .post(&format!(
                "https://coal-b.example:{}/upload",
                strict_addr.port()
            ))
            .unwrap()
            .body("compio-h3-post")
            .send()
            .await
            .unwrap();
        assert_eq!(post.status(), StatusCode::OK);
        assert_eq!(post.version(), Version::HTTP_3);
        assert_eq!(
            post.text().await.unwrap(),
            "conn=2;host=coal-b.example;body=compio-h3-post"
        );
        assert_eq!(strict_counter.connections(), 2);
        assert_eq!(retry_client.pool_stats().checkout_coalesced_hits, 1);

        // 4. !Send one-shot StreamingBody<LocalMode> receiving coalesced H3 421
        //    is never replayed, returns the 421 response, and still excludes the alias.
        let oneshot_client = CompioClient::builder()
            .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
                strict_cert.to_vec(),
            )]))
            .resolver(move |_: aioduct::ResolveRequest| async move { Ok(vec![strict_addr]) })
            .http3(aioduct::Http3Mode::Strict)
            .http3_config(loopback_quic_config())
            .retry(retry_421)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let seed = oneshot_client
            .get(&format!(
                "https://coal-a.example:{}/seed",
                strict_addr.port()
            ))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(
            seed.text().await.unwrap(),
            "conn=3;host=coal-a.example;body="
        );

        let polls = Rc::new(Cell::new(0));
        let mut frames = VecDeque::new();
        frames.push_back(Frame::data(Bytes::from_static(b"non-send-oneshot")));
        let body = aioduct::body::StreamingBody::local(LocalFrameBody {
            frames,
            polls: Rc::clone(&polls),
        });
        let resp_421 = oneshot_client
            .post(&format!(
                "https://coal-b.example:{}/oneshot",
                strict_addr.port()
            ))
            .unwrap()
            .body_stream(body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp_421.status(), StatusCode::MISDIRECTED_REQUEST);
        assert_eq!(resp_421.version(), Version::HTTP_3);
        assert_eq!(resp_421.text().await.unwrap(), "h3-misdirected");
        assert!(polls.get() >= 2);
        assert_eq!(strict_counter.connections(), 3);

        // Subsequent coal-b.example request sees the alias exclusion and opens conn 4.
        let after = oneshot_client
            .get(&format!(
                "https://coal-b.example:{}/after",
                strict_addr.port()
            ))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(after.status(), StatusCode::OK);
        assert_eq!(
            after.text().await.unwrap(),
            "conn=4;host=coal-b.example;body="
        );
        assert_eq!(strict_counter.connections(), 4);
    });

    // 5. BlockingCompioClient inherits HTTP/3 SAN coalescing.
    #[cfg(feature = "blocking")]
    {
        let before_conns = accept_counter.connections();
        let inner = CompioClient::builder()
            .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
                accept_cert.to_vec(),
            )]))
            .resolver(move |_: aioduct::ResolveRequest| async move { Ok(vec![accept_addr]) })
            .http3(aioduct::Http3Mode::Strict)
            .http3_config(loopback_quic_config())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let blocking = aioduct::BlockingCompioClient::new(inner).unwrap();

        let r1 = blocking
            .get(&format!(
                "https://coal-a.example:{}/blk-a",
                accept_addr.port()
            ))
            .unwrap()
            .send()
            .unwrap();
        assert_eq!(r1.version(), Version::HTTP_3);
        assert_eq!(r1.text().unwrap(), "conn=4;host=coal-a.example;body=");

        let r2 = blocking
            .get(&format!(
                "https://coal-b.example:{}/blk-b",
                accept_addr.port()
            ))
            .unwrap()
            .send()
            .unwrap();
        assert_eq!(r2.version(), Version::HTTP_3);
        assert_eq!(r2.text().unwrap(), "conn=4;host=coal-b.example;body=");
        assert_eq!(accept_counter.connections(), before_conns + 1);
    }
}

#[test]
fn compio_h3_zero_rtt_accept_reject_425_and_blocking_parity() {
    install_crypto_provider();
    let rt = peers();
    let (endpoint, addr, cert_der, key_der) = rt.block_on(async {
        let mut transport = TransportConfig::default();
        transport.initial_rtt(Duration::from_millis(10));
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (ep, cert, key) = server_endpoint_with_zero_rtt(socket, Arc::new(transport), u32::MAX);
        let addr = ep.local_addr().unwrap();
        (ep, addr, cert, key)
    });
    let cert_for_reject = cert_der.clone();

    async fn accept_0rtt(ep: &Endpoint) -> (aioduct_test_server::h3::Connection, bool) {
        let incoming = ep.accept().await.unwrap();
        let connecting = incoming.accept().unwrap();
        match connecting.into_0rtt() {
            Ok((conn, accepted)) => {
                tokio::spawn(async move {
                    let _ = accepted.await;
                });
                (conn, true)
            }
            Err(connecting) => (connecting.await.unwrap(), false),
        }
    }

    let server_task = rt.spawn(async move {
        // Conn 1: warm ticket + SETTINGS (CompioClient)
        let (conn1, z1) = accept_0rtt(&endpoint).await;
        assert!(!z1);
        let mut h3_1 = H3ServerConnection::new(conn1.clone()).await.unwrap();
        let (_, mut s1) = h3_1
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        while s1.recv_data().await.unwrap_or(None).is_some() {}
        s1.send_response(Response::new(())).await.unwrap();
        s1.finish().await.unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        conn1.close(Code::H3_NO_ERROR.into(), b"warmed");

        // Conn 2: 0-RTT accepted + 425 Too Early -> automatic 1-RTT retry -> 200 OK
        let (conn2, z2) = accept_0rtt(&endpoint).await;
        assert!(z2, "CompioClient Conn 2 must use 0-RTT");
        let mut h3_2 = H3ServerConnection::new(conn2.clone()).await.unwrap();
        for (status, body) in [
            (StatusCode::TOO_EARLY, b"compio-425".as_slice()),
            (StatusCode::OK, b"compio-425-recovered".as_slice()),
        ] {
            let (_, mut s) = h3_2
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            while s.recv_data().await.unwrap_or(None).is_some() {}
            s.send_response(Response::builder().status(status).body(()).unwrap())
                .await
                .unwrap();
            s.send_data(Bytes::copy_from_slice(body)).await.unwrap();
            s.finish().await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(60)).await;

        // Swap to reject 0-RTT on Conn 3.
        let mut transport = TransportConfig::default();
        transport.initial_rtt(Duration::from_millis(10));
        let reject_cfg = server_config_with_cert(cert_for_reject, key_der, Arc::new(transport), 0);
        endpoint.set_server_config(Some(Arc::new(reject_cfg)));
        conn2.close(Code::H3_NO_ERROR.into(), b"reject");

        // Conn 3: 0-RTT rejected -> transparent 1-RTT retry on same conn
        let (conn3, z3) = accept_0rtt(&endpoint).await;
        assert!(!z3);
        let mut h3_3 = H3ServerConnection::new(conn3).await.unwrap();
        let (_, mut s3) = h3_3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        while s3.recv_data().await.unwrap_or(None).is_some() {}
        s3.send_response(Response::new(())).await.unwrap();
        s3.send_data(Bytes::from_static(b"compio-rejected-recovered"))
            .await
            .unwrap();
        s3.finish().await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        drop(h3_3);
    });

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = CompioClient::builder()
            .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
                cert_der.to_vec(),
            )]))
            .resolver(move |_: aioduct::ResolveRequest| async move { Ok(vec![addr]) })
            .http3(aioduct::Http3Mode::Strict)
            .h3_zero_rtt(true)
            .http3_config(loopback_quic_config())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let url = |p: &str| format!("https://localhost:{}{p}", addr.port());

        let r1 = client.get(&url("/warm")).unwrap().send().await.unwrap();
        assert_eq!(r1.version(), Version::HTTP_3);
        let _ = r1.bytes().await.unwrap();
        compio_runtime::time::sleep(Duration::from_millis(120)).await;

        let r2 = client.get(&url("/425")).unwrap().send().await.unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        assert_eq!(r2.version(), Version::HTTP_3);
        assert!(r2.tls_info().is_some());
        assert_eq!(r2.text().await.unwrap(), "compio-425-recovered");
        compio_runtime::time::sleep(Duration::from_millis(120)).await;

        let r3 = client.get(&url("/rej")).unwrap().send().await.unwrap();
        assert_eq!(r3.status(), StatusCode::OK);
        assert_eq!(r3.version(), Version::HTTP_3);
        assert!(r3.tls_info().is_some());
        assert_eq!(r3.text().await.unwrap(), "compio-rejected-recovered");
    });

    rt.block_on(server_task).unwrap();

    // BlockingCompioClient 0-RTT parity (accept + reject recovery).
    #[cfg(feature = "blocking")]
    {
        let (endpoint, addr, cert_der, key_der) = rt.block_on(async {
            let mut transport = TransportConfig::default();
            transport.initial_rtt(Duration::from_millis(10));
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            let (ep, cert, key) =
                server_endpoint_with_zero_rtt(socket, Arc::new(transport), u32::MAX);
            let addr = ep.local_addr().unwrap();
            (ep, addr, cert, key)
        });
        let cert_for_reject = cert_der.clone();

        let blocking_server = rt.spawn(async move {
            let (conn1, z1) = accept_0rtt(&endpoint).await;
            assert!(!z1);
            let mut h3_1 = H3ServerConnection::new(conn1.clone()).await.unwrap();
            let (_, mut s1) = h3_1
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            while s1.recv_data().await.unwrap_or(None).is_some() {}
            s1.send_response(Response::new(())).await.unwrap();
            s1.finish().await.unwrap();
            tokio::time::sleep(Duration::from_millis(60)).await;
            conn1.close(Code::H3_NO_ERROR.into(), b"warmed");

            let (conn2, z2) = accept_0rtt(&endpoint).await;
            assert!(z2, "BlockingCompioClient Conn 2 must use 0-RTT");
            let mut h3_2 = H3ServerConnection::new(conn2.clone()).await.unwrap();
            let (_, mut s2) = h3_2
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            while s2.recv_data().await.unwrap_or(None).is_some() {}
            s2.send_response(Response::new(())).await.unwrap();
            s2.send_data(Bytes::from_static(b"blocking-compio-0rtt"))
                .await
                .unwrap();
            s2.finish().await.unwrap();
            tokio::time::sleep(Duration::from_millis(60)).await;

            let mut transport = TransportConfig::default();
            transport.initial_rtt(Duration::from_millis(10));
            let reject_cfg =
                server_config_with_cert(cert_for_reject, key_der, Arc::new(transport), 0);
            endpoint.set_server_config(Some(Arc::new(reject_cfg)));
            conn2.close(Code::H3_NO_ERROR.into(), b"reject");

            let (conn3, z3) = accept_0rtt(&endpoint).await;
            assert!(!z3);
            let mut h3_3 = H3ServerConnection::new(conn3).await.unwrap();
            let (_, mut s3) = h3_3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            while s3.recv_data().await.unwrap_or(None).is_some() {}
            s3.send_response(Response::new(())).await.unwrap();
            s3.send_data(Bytes::from_static(b"blocking-compio-rejected"))
                .await
                .unwrap();
            s3.finish().await.unwrap();
            tokio::time::sleep(Duration::from_millis(40)).await;
            drop(h3_3);
        });

        let inner = CompioClient::builder()
            .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
                cert_der.to_vec(),
            )]))
            .resolver(move |_: aioduct::ResolveRequest| async move { Ok(vec![addr]) })
            .http3(aioduct::Http3Mode::Strict)
            .h3_zero_rtt(true)
            .http3_config(loopback_quic_config())
            .pool_idle_timeout(Duration::from_millis(50))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let blocking = aioduct::BlockingCompioClient::new(inner).unwrap();
        let url = |p: &str| format!("https://localhost:{}{p}", addr.port());

        let r1 = blocking.get(&url("/warm")).unwrap().send().unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        let _ = r1.bytes().unwrap();
        std::thread::sleep(Duration::from_millis(250));

        let r2 = blocking.get(&url("/early")).unwrap().send().unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        assert_eq!(r2.text().unwrap(), "blocking-compio-0rtt");
        std::thread::sleep(Duration::from_millis(250));

        let r3 = blocking.get(&url("/rej")).unwrap().send().unwrap();
        assert_eq!(r3.status(), StatusCode::OK);
        assert_eq!(r3.text().unwrap(), "blocking-compio-rejected");

        rt.block_on(blocking_server).unwrap();
    }
}
