use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use aioduct::connector::ConnectInfo;
use aioduct::runtime::{
    ConnectorLocal, ConnectorSend, RuntimeCompletion, SocketConfig, TransportLifetime,
};
use tower_layer::Layer;
use tower_service::Service;

struct PendingConnector<S> {
    _stream: PhantomData<fn() -> S>,
}

impl<S> Default for PendingConnector<S> {
    fn default() -> Self {
        Self {
            _stream: PhantomData,
        }
    }
}

impl<S> Clone for PendingConnector<S> {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl<S> ConnectorSend for PendingConnector<S>
where
    S: hyper::rt::Read + hyper::rt::Write + Send + Unpin + SocketConfig + 'static,
{
    type Stream = S;

    async fn connect(
        &self,
        _addr: SocketAddr,
        mut lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        lifetime.close_requested().await;
        lifetime.finish(Ok(()));
        Err(io::ErrorKind::Interrupted.into())
    }
}

impl<S> ConnectorLocal for PendingConnector<S>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + SocketConfig + 'static,
{
    type Stream = S;

    async fn connect(
        &self,
        _addr: SocketAddr,
        mut lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        lifetime.close_requested().await;
        lifetime.finish(Ok(()));
        Err(io::ErrorKind::Interrupted.into())
    }
}

enum DelayFuture<Sl, S, Fut> {
    Sleeping {
        sleep: Pin<Box<Sl>>,
        inner: S,
        req: Option<ConnectInfo>,
    },
    Calling(Pin<Box<Fut>>),
}

impl<Sl, S, Fut, Res, Err> Future for DelayFuture<Sl, S, Fut>
where
    Sl: Future<Output = ()>,
    S: Service<ConnectInfo, Response = Res, Error = Err, Future = Fut> + Unpin,
    Fut: Future<Output = Result<Res, Err>>,
{
    type Output = Result<Res, Err>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        loop {
            match this {
                Self::Sleeping { sleep, inner, req } => {
                    if sleep.as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                    let next_req = req.take().expect("DelayFuture polled after completion");
                    let fut = Box::pin(inner.call(next_req));
                    *this = Self::Calling(fut);
                }
                Self::Calling(fut) => return fut.as_mut().poll(cx),
            }
        }
    }
}

struct DelayService<R, S> {
    inner: S,
    delay: Duration,
    _runtime: PhantomData<fn() -> R>,
}

impl<R, S: Clone> Clone for DelayService<R, S> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            delay: self.delay,
            _runtime: PhantomData,
        }
    }
}

impl<R, S> Service<ConnectInfo> for DelayService<R, S>
where
    R: RuntimeCompletion,
    S: Service<ConnectInfo> + Clone + Unpin,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = DelayFuture<R::Sleep, S, S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: ConnectInfo) -> Self::Future {
        DelayFuture::Sleeping {
            sleep: Box::pin(R::sleep(self.delay)),
            inner: self.inner.clone(),
            req: Some(req),
        }
    }
}

struct TimeoutFuture<Sl, Fut> {
    sleep: Pin<Box<Sl>>,
    fut: Pin<Box<Fut>>,
}

impl<Sl, Fut, Res> Future for TimeoutFuture<Sl, Fut>
where
    Sl: Future<Output = ()>,
    Fut: Future<Output = io::Result<Res>>,
{
    type Output = io::Result<Res>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Poll::Ready(result) = this.fut.as_mut().poll(cx) {
            return Poll::Ready(result);
        }
        if this.sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "connection timed out",
            )));
        }
        Poll::Pending
    }
}

struct TimeoutLayer<R> {
    timeout: Duration,
    _runtime: PhantomData<fn() -> R>,
}

impl<R> Clone for TimeoutLayer<R> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<R> Copy for TimeoutLayer<R> {}

impl<R> TimeoutLayer<R> {
    fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            _runtime: PhantomData,
        }
    }
}

impl<R, S: Clone> Layer<S> for TimeoutLayer<R> {
    type Service = TimeoutService<R, S>;

    fn layer(&self, inner: S) -> TimeoutService<R, S> {
        TimeoutService {
            inner,
            timeout: self.timeout,
            _runtime: PhantomData,
        }
    }
}

struct TimeoutService<R, S> {
    inner: S,
    timeout: Duration,
    _runtime: PhantomData<fn() -> R>,
}

impl<R, S: Clone> Clone for TimeoutService<R, S> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            timeout: self.timeout,
            _runtime: PhantomData,
        }
    }
}

impl<R, S> Service<ConnectInfo> for TimeoutService<R, S>
where
    R: RuntimeCompletion,
    S: Service<ConnectInfo, Error = io::Error> + Clone,
{
    type Response = S::Response;
    type Error = io::Error;
    type Future = TimeoutFuture<R::Sleep, S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: ConnectInfo) -> Self::Future {
        let mut inner = self.inner.clone();
        TimeoutFuture {
            sleep: Box::pin(R::sleep(self.timeout)),
            fut: Box::pin(inner.call(req)),
        }
    }
}

struct DelayThenTimeoutLayer<R> {
    delay: Duration,
    timeout: Duration,
    _runtime: PhantomData<fn() -> R>,
}

impl<R> Clone for DelayThenTimeoutLayer<R> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<R> Copy for DelayThenTimeoutLayer<R> {}

impl<R> DelayThenTimeoutLayer<R> {
    fn new(delay: Duration, timeout: Duration) -> Self {
        Self {
            delay,
            timeout,
            _runtime: PhantomData,
        }
    }
}

impl<R, S: Clone> Layer<S> for DelayThenTimeoutLayer<R> {
    type Service = TimeoutService<R, DelayService<R, S>>;

    fn layer(&self, inner: S) -> Self::Service {
        let delayed = DelayService {
            inner,
            delay: self.delay,
            _runtime: PhantomData,
        };
        TimeoutService {
            inner: delayed,
            timeout: self.timeout,
            _runtime: PhantomData,
        }
    }
}

#[derive(Clone)]
struct UriCheckLayer {
    flag: Arc<AtomicBool>,
}

impl<S: Clone> Layer<S> for UriCheckLayer {
    type Service = UriCheckService<S>;

    fn layer(&self, inner: S) -> UriCheckService<S> {
        UriCheckService {
            inner,
            flag: Arc::clone(&self.flag),
        }
    }
}

#[derive(Clone)]
struct UriCheckService<S> {
    inner: S,
    flag: Arc<AtomicBool>,
}

impl<S> Service<ConnectInfo> for UriCheckService<S>
where
    S: Service<ConnectInfo, Error = io::Error> + Clone,
{
    type Response = S::Response;
    type Error = io::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: ConnectInfo) -> Self::Future {
        let uri_str = req.uri().to_string();
        assert!(!uri_str.is_empty(), "ConnectInfo URI should not be empty");
        assert!(
            uri_str.starts_with("http://") || uri_str.starts_with("https://"),
            "ConnectInfo URI should start with http:// or https://, got: {uri_str}"
        );
        self.flag.store(true, Ordering::SeqCst);
        self.inner.call(req)
    }
}

macro_rules! connector_layers_contract {
    ($name:ident, $runtime:ty, $client:ident, $stream:ty, $mode:ty) => {
        pub mod $name {
            pub mod tower {
                use std::sync::Arc;
                use std::sync::atomic::{AtomicBool, Ordering};
                use std::time::Duration;

                use aioduct::runtime::RuntimeCompletion;
                use aioduct::$client as Client;
                use aioduct::{HttpEngine, NoopObserver};
                use aioduct_test_server::h1::{H1Server, hello};

                use super::super::super::{
                    DelayThenTimeoutLayer, PendingConnector, TimeoutLayer, UriCheckLayer,
                };

                #[test]
                fn timeout_layer_slow_connect() {
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = HttpEngine::<
                            $runtime,
                            PendingConnector<$stream>,
                            NoopObserver,
                            $mode,
                        >::builder_with_connector(PendingConnector::<
                            $stream,
                        >::default(
                        ))
                        .connector_layer(TimeoutLayer::<$runtime>::new(Duration::from_millis(80)))
                        .build()
                        .unwrap();

                        let result = client
                            .get("http://127.0.0.1:9/slow")
                            .unwrap()
                            .timeout(Duration::from_secs(5))
                            .send()
                            .await;

                        assert!(result.is_err());
                    })
                    .unwrap();
                }

                #[test]
                fn delay_layer_with_timeout_layer_triggers() {
                    let server = H1Server::spawn(hello);
                    let addr = server.addr;
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .connector_layer(DelayThenTimeoutLayer::<$runtime>::new(
                                Duration::from_millis(200),
                                Duration::from_millis(80),
                            ))
                            .build()
                            .unwrap();

                        let result = client
                            .get(&format!("http://{addr}/"))
                            .unwrap()
                            .timeout(Duration::from_secs(5))
                            .send()
                            .await;

                        assert!(result.is_err(), "delay exceeds timeout layer, should fail");
                    })
                    .unwrap();
                }

                #[test]
                fn delay_layer_within_timeout_succeeds() {
                    let server = H1Server::spawn(hello);
                    let addr = server.addr;
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .connector_layer(DelayThenTimeoutLayer::<$runtime>::new(
                                Duration::from_millis(50),
                                Duration::from_millis(500),
                            ))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&format!("http://{addr}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(resp.status(), http::StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();
                }

                /// Verifies that the `ConnectInfo` passed to a tower service contains the
                /// correct URI. This guards against regressions where the connector layer loses
                /// the request URI before reaching the service.
                #[test]
                fn connector_layer_uri_visibility() {
                    let server = H1Server::spawn(hello);
                    let addr = server.addr;
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let uri_seen = Arc::new(AtomicBool::new(false));
                        let client = Client::builder()
                            .connector_layer(UriCheckLayer {
                                flag: Arc::clone(&uri_seen),
                            })
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&format!("http://{addr}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(resp.status(), http::StatusCode::OK);
                        assert!(
                            uri_seen.load(Ordering::SeqCst),
                            "Connector service should have received the URI"
                        );
                    })
                    .unwrap();
                }
            }
        }
    };
}

pub mod contract {
    #[cfg(feature = "tokio")]
    connector_layers_contract!(
        tokio,
        aioduct::runtime::TokioRuntime,
        TokioClient,
        aioduct::runtime::tokio_rt::TokioIo<tokio::net::TcpStream>,
        aioduct::SendMode
    );

    #[cfg(feature = "smol")]
    connector_layers_contract!(
        smol,
        aioduct::runtime::SmolRuntime,
        SmolClient,
        aioduct::runtime::smol_rt::SmolIo<smol::net::TcpStream>,
        aioduct::SendMode
    );

    #[cfg(feature = "compio")]
    connector_layers_contract!(
        compio,
        aioduct::runtime::CompioRuntime,
        CompioClient,
        aioduct::runtime::compio_rt::CompioTcpStream,
        aioduct::LocalMode
    );
}
