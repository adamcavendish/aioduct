use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use crate::{ConnectionCounter, ErasedHandler};

pub async fn hello(
    _req: Request<hyper::body::Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    Ok(Response::new(Full::new(Bytes::from("hello aioduct"))))
}

pub async fn echo(
    req: Request<hyper::body::Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    use http_body_util::BodyExt;

    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let headers = req
        .headers()
        .iter()
        .map(|(k, v)| format!("{}: {}", k, v.to_str().unwrap_or("")))
        .collect::<Vec<_>>()
        .join("\n");
    let body_bytes = req.into_body().collect().await.unwrap().to_bytes();
    let body = format!(
        "method={method}\npath={path}\nheaders:\n{headers}\nbody={body}",
        body = String::from_utf8_lossy(&body_bytes)
    );
    Ok(Response::new(Full::new(Bytes::from(body))))
}

pub async fn echo_headers(
    req: Request<hyper::body::Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let host = req
        .headers()
        .get("host")
        .map(|v| v.to_str().unwrap_or(""))
        .unwrap_or("missing");
    let path = req.uri().path().to_string();
    let body = format!("host={host}\npath={path}");
    Ok(Response::new(Full::new(Bytes::from(body))))
}

pub fn http_200_keepalive() -> &'static [u8] {
    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
}

pub fn http_200_close() -> &'static [u8] {
    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
}

pub(crate) type ErasedH1Handler =
    ErasedHandler<Request<Incoming>, Result<Response<Full<Bytes>>, Infallible>>;

pub async fn h1_server() -> (SocketAddr, ConnectionCounter) {
    h1_server_with(hello).await
}

pub async fn h1_server_with<F, Fut>(handler: F) -> (SocketAddr, ConnectionCounter)
where
    F: Fn(Request<Incoming>) -> Fut + Send + Clone + 'static,
    Fut: Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send,
{
    h1_server_with_erased(ErasedH1Handler::new(handler)).await
}

async fn h1_server_with_erased(handler: ErasedH1Handler) -> (SocketAddr, ConnectionCounter) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    h1_server_on_listener_erased(listener, handler).await
}

/// Serve HTTP/1.1 on a caller-selected loopback address.
pub async fn h1_server_on_listener<F, Fut>(
    listener: TcpListener,
    handler: F,
) -> (SocketAddr, ConnectionCounter)
where
    F: Fn(Request<Incoming>) -> Fut + Send + Clone + 'static,
    Fut: Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send,
{
    h1_server_on_listener_erased(listener, ErasedH1Handler::new(handler)).await
}

async fn h1_server_on_listener_erased(
    listener: TcpListener,
    handler: ErasedH1Handler,
) -> (SocketAddr, ConnectionCounter) {
    let counter = ConnectionCounter::new();
    let counter2 = counter.clone();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => continue,
            };
            counter2.inc_connections();
            let io = crate::TokioIo::new(stream);
            let handler = handler.clone();
            let counter3 = counter2.clone();
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |req| {
                            counter3.inc_requests();
                            handler.call(req)
                        }),
                    )
                    .await;
            });
        }
    });

    (addr, counter)
}

pub async fn h1_echo_server() -> (SocketAddr, ConnectionCounter) {
    h1_server_with(echo).await
}

pub async fn h1_slow_body_server(
    chunk_size: usize,
    chunk_delay: Duration,
) -> (SocketAddr, ConnectionCounter) {
    let counter = ConnectionCounter::new();
    let counter2 = counter.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => continue,
            };
            counter2.inc_connections();
            let counter3 = counter2.clone();
            tokio::spawn(async move {
                loop {
                    let mut buf = [0u8; 8192];
                    let n = match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    if !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                        continue;
                    }
                    counter3.inc_requests();

                    let total_chunks = 10usize;
                    let total_size = chunk_size * total_chunks;
                    let header = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n".to_string();
                    let _ = stream.write_all(header.as_bytes()).await;

                    let chunk_data = vec![b'x'; chunk_size];
                    for _ in 0..total_chunks {
                        let chunk_header = format!("{:x}\r\n", chunk_size);
                        let _ = stream.write_all(chunk_header.as_bytes()).await;
                        let _ = stream.write_all(&chunk_data).await;
                        let _ = stream.write_all(b"\r\n").await;
                        let _ = stream.flush().await;
                        tokio::time::sleep(chunk_delay).await;
                    }
                    let _ = stream.write_all(b"0\r\n\r\n").await;
                    let _ = stream.flush().await;
                    let _ = total_size;
                }
            });
        }
    });

    (addr, counter)
}

pub async fn h1_large_body_server(body_size: usize) -> (SocketAddr, ConnectionCounter) {
    h1_server_with(move |_req| {
        let body = vec![b'x'; body_size];
        async move { Ok(Response::new(Full::new(Bytes::from(body)))) }
    })
    .await
}

pub fn spawn_h1_server() -> SocketAddr {
    spawn_h1_server_with(hello)
}

pub fn spawn_h1_server_with<F, Fut>(handler: F) -> SocketAddr
where
    F: Fn(Request<hyper::body::Incoming>) -> Fut + Send + Clone + 'static,
    Fut: Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send,
{
    spawn_h1_server_erased(ErasedH1Handler::new(handler))
}

fn spawn_h1_server_erased(handler: ErasedH1Handler) -> SocketAddr {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tx.send(addr).unwrap();

            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let io = crate::TokioIo::new(stream);
                let handler = handler.clone();
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, service_fn(move |req| handler.call(req)))
                        .await;
                });
            }
        });
    });
    rx.recv().unwrap()
}

/// A loopback server whose Tokio context stays on a dedicated thread.
/// Dropping the handle stops the listener and joins the thread.
pub struct H1Server {
    pub addr: SocketAddr,
    pub counter: ConnectionCounter,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl H1Server {
    pub fn spawn<F, Fut>(handler: F) -> Self
    where
        F: Fn(Request<hyper::body::Incoming>) -> Fut + Send + Clone + 'static,
        Fut: Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send + 'static,
    {
        Self::spawn_erased(ErasedH1Handler::new(handler))
    }

    fn spawn_erased(handler: ErasedH1Handler) -> Self {
        Self::start(async move {
            let (addr, counter) = h1_server_with_erased(handler).await;
            (addr, (), counter)
        })
        .0
    }

    /// Serve HTTPS for localhost and return the certificate to trust.
    #[cfg(feature = "rustls")]
    pub fn spawn_tls<F, Fut>(handler: F) -> (Self, rustls::pki_types::CertificateDer<'static>)
    where
        F: Fn(Request<hyper::body::Incoming>) -> Fut + Send + Clone + 'static,
        Fut: Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send + 'static,
    {
        Self::spawn_tls_erased(ErasedH1Handler::new(handler))
    }

    #[cfg(feature = "rustls")]
    fn spawn_tls_erased(
        handler: ErasedH1Handler,
    ) -> (Self, rustls::pki_types::CertificateDer<'static>) {
        Self::start(crate::tls::tls_server_erased(&[b"http/1.1"], handler))
    }

    /// Forward one authenticated CONNECT to a fixed loopback origin.
    pub fn connect_proxy(target: SocketAddr, authorization: String) -> Self {
        assert!(target.ip().is_loopback());
        Self::start(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let counter = ConnectionCounter::new();
            let observed = counter.clone();
            tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                observed.inc_connections();
                let mut lines = BufReader::new(&mut stream).lines();
                let request = lines.next_line().await.unwrap().unwrap();
                assert_eq!(request, format!("CONNECT {target} HTTP/1.1"));
                let mut authenticated = false;
                while let Some(line) = lines.next_line().await.unwrap() {
                    if line.is_empty() {
                        break;
                    }
                    if let Some((key, value)) = line.split_once(':')
                        && key.eq_ignore_ascii_case("proxy-authorization")
                    {
                        authenticated = value.trim() == authorization;
                    }
                }
                assert!(authenticated, "missing or incorrect proxy credentials");
                observed.inc_requests();
                let mut upstream = tokio::net::TcpStream::connect(target).await.unwrap();
                stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
            });
            (addr, (), counter)
        })
        .0
    }

    fn start<T: Send + 'static>(
        server: impl Future<Output = (SocketAddr, T, ConnectionCounter)> + Send + 'static,
    ) -> (Self, T) {
        let (ready, started) = std::sync::mpsc::channel();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let thread = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    ready.send(server.await).unwrap();
                    let _ = stopped.await;
                });
        });
        let (addr, info, counter) = started.recv().unwrap();
        (
            Self {
                addr,
                counter,
                stop: Some(stop),
                thread: Some(thread),
            },
            info,
        )
    }
}

impl Drop for H1Server {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
