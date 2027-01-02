use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use aioduct::runtime::{
    ConnectorLocal, ConnectorSend, RuntimeCompletion, SocketConfig, TransportLifetime,
};
use futures_util::future::{Either, select};

pub(super) fn valid_forward_request<B>(mut request: http::Request<B>) -> http::Request<B> {
    if request.version() == http::Version::HTTP_11
        && !request.headers().contains_key(http::header::HOST)
    {
        request.headers_mut().insert(
            http::header::HOST,
            http::HeaderValue::from_static("downstream.test"),
        );
    }
    request
}

pub(super) async fn wait_until<R: RuntimeCompletion>(
    timeout: Duration,
    poll_interval: Duration,
    mut condition: impl FnMut() -> bool,
) -> bool {
    let deadline = Instant::now() + timeout;
    while !condition() {
        if Instant::now() >= deadline {
            return false;
        }
        R::sleep(poll_interval).await;
    }
    true
}

pub(super) async fn race_timeout<R: RuntimeCompletion, F: Future>(
    timeout: Duration,
    fut: F,
) -> Option<F::Output> {
    let fut = pin!(fut);
    let sleep = pin!(R::sleep(timeout));
    match select(fut, sleep).await {
        Either::Left((out, _)) => Some(out),
        Either::Right(((), _)) => None,
    }
}

/// Connector wrapper that counts `set_keepalive` calls on its streams.
pub(super) struct KeepaliveCountingConnector<C> {
    inner: C,
    keepalive_calls: Arc<AtomicU32>,
}

impl<C: Copy> Clone for KeepaliveCountingConnector<C> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner,
            keepalive_calls: Arc::clone(&self.keepalive_calls),
        }
    }
}

impl<C: Default> KeepaliveCountingConnector<C> {
    pub(super) fn new() -> Self {
        Self {
            inner: C::default(),
            keepalive_calls: Arc::new(AtomicU32::new(0)),
        }
    }

    pub(super) fn keepalive_calls(&self) -> u32 {
        self.keepalive_calls.load(Ordering::SeqCst)
    }
}

/// Stream wrapper that increments a counter when `set_keepalive` is called.
pub(super) struct KeepaliveCountingStream<S> {
    inner: S,
    counter: Arc<AtomicU32>,
}

impl<S: SocketConfig> SocketConfig for KeepaliveCountingStream<S> {
    fn set_keepalive(
        &self,
        time: Duration,
        interval: Option<Duration>,
        retries: Option<u32>,
    ) -> io::Result<()> {
        self.counter.fetch_add(1, Ordering::SeqCst);
        self.inner.set_keepalive(time, interval, retries)
    }

    fn set_fast_open(&self) -> io::Result<()> {
        self.inner.set_fast_open()
    }

    #[cfg(target_os = "linux")]
    fn bind_device(&self, interface: &str) -> io::Result<()> {
        self.inner.bind_device(interface)
    }
}

impl<S: hyper::rt::Read + Unpin> hyper::rt::Read for KeepaliveCountingStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: hyper::rt::Write + Unpin> hyper::rt::Write for KeepaliveCountingStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: Unpin> Unpin for KeepaliveCountingStream<S> {}

impl<C> ConnectorSend for KeepaliveCountingConnector<C>
where
    C: ConnectorSend + Copy + Send + Sync + 'static,
{
    type Stream = KeepaliveCountingStream<C::Stream>;

    fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let inner = self.inner;
        let counter = Arc::clone(&self.keepalive_calls);
        async move {
            let stream = inner.connect(addr, lifetime).await?;
            Ok(KeepaliveCountingStream {
                inner: stream,
                counter,
            })
        }
    }

    fn connect_bound(
        &self,
        addr: SocketAddr,
        local: IpAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let inner = self.inner;
        let counter = Arc::clone(&self.keepalive_calls);
        async move {
            let stream = inner.connect_bound(addr, local, lifetime).await?;
            Ok(KeepaliveCountingStream {
                inner: stream,
                counter,
            })
        }
    }
}

impl<C> ConnectorLocal for KeepaliveCountingConnector<C>
where
    C: ConnectorLocal + Copy + 'static,
{
    type Stream = KeepaliveCountingStream<C::Stream>;

    fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> {
        let inner = self.inner;
        let counter = Arc::clone(&self.keepalive_calls);
        async move {
            let stream = inner.connect(addr, lifetime).await?;
            Ok(KeepaliveCountingStream {
                inner: stream,
                counter,
            })
        }
    }

    fn connect_bound(
        &self,
        addr: SocketAddr,
        local: IpAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> {
        let inner = self.inner;
        let counter = Arc::clone(&self.keepalive_calls);
        async move {
            let stream = inner.connect_bound(addr, local, lifetime).await?;
            Ok(KeepaliveCountingStream {
                inner: stream,
                counter,
            })
        }
    }
}

/// Connector that adds a runtime-coherent delay only for the first `slow_count`
/// connections.
pub(super) struct SlowFirstConnector<R, C> {
    inner: C,
    delay: Duration,
    slow_count: u32,
    count: Arc<AtomicU32>,
    _runtime: PhantomData<fn() -> R>,
}

impl<R, C: Copy> Clone for SlowFirstConnector<R, C> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner,
            delay: self.delay,
            slow_count: self.slow_count,
            count: Arc::clone(&self.count),
            _runtime: PhantomData,
        }
    }
}

impl<R, C: Default> SlowFirstConnector<R, C> {
    pub(super) fn new(delay: Duration, slow_count: u32) -> Self {
        Self {
            inner: C::default(),
            delay,
            slow_count,
            count: Arc::new(AtomicU32::new(0)),
            _runtime: PhantomData,
        }
    }

    pub(super) fn connections(&self) -> u32 {
        self.count.load(Ordering::SeqCst)
    }
}

impl<R, C> ConnectorSend for SlowFirstConnector<R, C>
where
    R: RuntimeCompletion + 'static,
    R::Sleep: Send,
    C: ConnectorSend + Copy + Send + Sync + 'static,
{
    type Stream = C::Stream;

    fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let n = self.count.fetch_add(1, Ordering::SeqCst);
        let inner = self.inner;
        let delay = self.delay;
        let slow_count = self.slow_count;
        async move {
            if n < slow_count {
                R::sleep(delay).await;
            }
            inner.connect(addr, lifetime).await
        }
    }

    fn connect_bound(
        &self,
        addr: SocketAddr,
        local: IpAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let n = self.count.fetch_add(1, Ordering::SeqCst);
        let inner = self.inner;
        let delay = self.delay;
        let slow_count = self.slow_count;
        async move {
            if n < slow_count {
                R::sleep(delay).await;
            }
            inner.connect_bound(addr, local, lifetime).await
        }
    }
}

impl<R, C> ConnectorLocal for SlowFirstConnector<R, C>
where
    R: RuntimeCompletion + 'static,
    C: ConnectorLocal + Copy + 'static,
{
    type Stream = C::Stream;

    fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> {
        let n = self.count.fetch_add(1, Ordering::SeqCst);
        let inner = self.inner;
        let delay = self.delay;
        let slow_count = self.slow_count;
        async move {
            if n < slow_count {
                R::sleep(delay).await;
            }
            inner.connect(addr, lifetime).await
        }
    }

    fn connect_bound(
        &self,
        addr: SocketAddr,
        local: IpAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> {
        let n = self.count.fetch_add(1, Ordering::SeqCst);
        let inner = self.inner;
        let delay = self.delay;
        let slow_count = self.slow_count;
        async move {
            if n < slow_count {
                R::sleep(delay).await;
            }
            inner.connect_bound(addr, local, lifetime).await
        }
    }
}

/// Hold the transport before any socket is created. The connector counts actual
/// dial attempts independently of the pool's reservation statistics.
#[cfg(any(feature = "tokio", feature = "rustls"))]
pub(super) struct GatedConnector<C> {
    inner: C,
    calls: Arc<AtomicU32>,
    gate: tokio::sync::watch::Receiver<bool>,
}

#[cfg(any(feature = "tokio", feature = "rustls"))]
impl<C: Copy> Clone for GatedConnector<C> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner,
            calls: Arc::clone(&self.calls),
            gate: self.gate.clone(),
        }
    }
}

#[cfg(any(feature = "tokio", feature = "rustls"))]
impl<C: Default> GatedConnector<C> {
    pub(super) fn new(calls: Arc<AtomicU32>, gate: tokio::sync::watch::Receiver<bool>) -> Self {
        Self {
            inner: C::default(),
            calls,
            gate,
        }
    }
}

#[cfg(any(feature = "tokio", feature = "rustls"))]
impl<C> ConnectorSend for GatedConnector<C>
where
    C: ConnectorSend + Copy + Send + Sync + 'static,
{
    type Stream = C::Stream;

    fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let inner = self.inner;
        let mut gate = self.gate.clone();
        async move {
            gate.wait_for(|open| *open).await.unwrap();
            inner.connect(addr, lifetime).await
        }
    }
}

#[cfg(any(feature = "tokio", feature = "rustls"))]
impl<C> ConnectorLocal for GatedConnector<C>
where
    C: ConnectorLocal + Copy + 'static,
{
    type Stream = C::Stream;

    fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let inner = self.inner;
        let mut gate = self.gate.clone();
        async move {
            gate.wait_for(|open| *open).await.unwrap();
            inner.connect(addr, lifetime).await
        }
    }
}
