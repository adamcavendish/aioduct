use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tower_service::Service;

use crate::runtime::transport::connect_send;
use crate::runtime::{ConnectorSend, RuntimePoll};

use super::ConnectInfo;

/// Type-erased tower connector slot that can be stored without trait bounds on the struct.
///
/// Wraps a `LayeredConnectorSend<C>` but erases the `C` type parameter so the parent
/// struct doesn't need `C: ConnectorSend` in its definition.
#[derive(Clone)]
pub struct TowerConnectorSendSlot {
    inner: Arc<dyn std::any::Any + Send + Sync>,
}

impl TowerConnectorSendSlot {
    pub(crate) fn new<C: ConnectorSend>(connector: LayeredConnectorSend<C>) -> Self {
        Self {
            inner: Arc::new(connector),
        }
    }

    pub(crate) fn get<C: ConnectorSend>(&self) -> &LayeredConnectorSend<C> {
        #[allow(clippy::expect_used)]
        self.inner
            .downcast_ref::<LayeredConnectorSend<C>>()
            .expect("TowerConnectorSendSlot type mismatch")
    }
}

/// Default connector that delegates to a [`ConnectorSend`] instance's `connect` method.
pub struct ConnectorServiceSend<C: ConnectorSend, R: RuntimePoll> {
    connector: C,
    runtime: std::marker::PhantomData<fn() -> R>,
}

impl<C: ConnectorSend, R: RuntimePoll> ConnectorServiceSend<C, R> {
    /// Create a new connector service wrapping the given connector.
    pub fn new(connector: C) -> Self {
        Self {
            connector,
            runtime: std::marker::PhantomData,
        }
    }
}

impl<C: ConnectorSend + Default, R: RuntimePoll> Default for ConnectorServiceSend<C, R> {
    fn default() -> Self {
        Self {
            connector: C::default(),
            runtime: std::marker::PhantomData,
        }
    }
}

impl<C: ConnectorSend, R: RuntimePoll> Clone for ConnectorServiceSend<C, R> {
    fn clone(&self) -> Self {
        Self {
            connector: self.connector.clone(),
            runtime: std::marker::PhantomData,
        }
    }
}

impl<C: ConnectorSend, R: RuntimePoll> Service<ConnectInfo> for ConnectorServiceSend<C, R> {
    type Response = C::Stream;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<C::Stream>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, info: ConnectInfo) -> Self::Future {
        let connector = self.connector.clone();
        Box::pin(async move {
            connect_send::<R, C>(&connector, info.addr, info.local, info.ticket).await
        })
    }
}

pub(crate) trait BoxedConnectorSendTrait<Stream>: Send + Sync {
    fn connect(
        &self,
        info: ConnectInfo,
    ) -> Pin<Box<dyn Future<Output = io::Result<Stream>> + Send>>;
}

struct ServiceConnectorSend<S> {
    inner: std::sync::Mutex<S>,
}

impl<Stream, S> BoxedConnectorSendTrait<Stream> for ServiceConnectorSend<S>
where
    Stream: 'static,
    S: Service<ConnectInfo, Response = Stream, Error = io::Error> + Send + Sync + Clone + 'static,
    S::Future: Send + 'static,
{
    fn connect(
        &self,
        info: ConnectInfo,
    ) -> Pin<Box<dyn Future<Output = io::Result<Stream>> + Send>> {
        let svc = match self.inner.lock() {
            Ok(guard) => guard.clone(),
            Err(_) => return Box::pin(async { Err(io::Error::other("lock poisoned")) }),
        };
        Box::pin(async move {
            let mut svc = svc;
            std::future::poll_fn(|cx| svc.poll_ready(cx)).await?;
            svc.call(info).await
        })
    }
}

/// A connector wrapped with tower layers.
pub(crate) struct LayeredConnectorSend<C: ConnectorSend> {
    inner: Arc<dyn BoxedConnectorSendTrait<C::Stream>>,
}

impl<C: ConnectorSend> Clone for LayeredConnectorSend<C> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<C: ConnectorSend> LayeredConnectorSend<C> {
    pub fn new<S>(service: S) -> Self
    where
        S: Service<ConnectInfo, Response = C::Stream, Error = io::Error>
            + Send
            + Sync
            + Clone
            + 'static,
        S::Future: Send + 'static,
    {
        Self {
            inner: Arc::new(ServiceConnectorSend {
                inner: std::sync::Mutex::new(service),
            }),
        }
    }

    pub fn connect(
        &self,
        info: ConnectInfo,
    ) -> Pin<Box<dyn Future<Output = io::Result<C::Stream>> + Send>> {
        let guard = info.ticket.control().close_on_drop();
        let future = self.inner.connect(info);
        Box::pin(async move {
            let stream = future.await?;
            guard.claim()?;
            Ok(stream)
        })
    }
}

/// Apply a tower layer to a connector service, producing a layered connector.
pub(crate) fn apply_layer_send<R: RuntimePoll, C, L>(
    connector: C,
    layer: L,
) -> LayeredConnectorSend<C>
where
    C: ConnectorSend,
    L: tower_layer::Layer<ConnectorServiceSend<C, R>>,
    L::Service: Service<ConnectInfo, Response = C::Stream, Error = io::Error>
        + Send
        + Sync
        + Clone
        + 'static,
    <L::Service as Service<ConnectInfo>>::Future: Send + 'static,
{
    let base = ConnectorServiceSend::new(connector);
    let layered = layer.layer(base);
    LayeredConnectorSend::new(layered)
}

#[cfg(all(test, feature = "tower", feature = "tokio"))]
mod tests {
    use super::*;
    use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};
    use std::net::SocketAddr;

    #[test]
    fn connect_info_exposes_dial_metadata() {
        let info = ConnectInfo::new(
            "http://example.com".parse().unwrap(),
            "127.0.0.1:80".parse().unwrap(),
            None,
            crate::runtime::transport::DialTicket::new().0,
        );
        let dbg = format!("{info:?}");
        assert!(dbg.contains("ConnectInfo"));
        assert_eq!(
            info.uri(),
            &"http://example.com".parse::<http::Uri>().unwrap()
        );
        assert_eq!(info.addr(), "127.0.0.1:80".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn connector_service_poll_ready() {
        let mut conn = ConnectorServiceSend::<_, TokioRuntime>::new(TcpConnector);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let result = Service::poll_ready(&mut conn, &mut cx);
        assert!(matches!(result, Poll::Ready(Ok(()))));
    }

    #[test]
    fn connector_service_default() {
        let conn = ConnectorServiceSend::<TcpConnector, TokioRuntime>::default();
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut conn = conn;
        let result = Service::poll_ready(&mut conn, &mut cx);
        assert!(matches!(result, Poll::Ready(Ok(()))));
    }

    #[tokio::test]
    async fn layered_connector_connect_failure() {
        let layer = tower_layer::Identity::new();
        let connector: LayeredConnectorSend<TcpConnector> =
            apply_layer_send::<TokioRuntime, _, _>(TcpConnector, layer);
        let info = ConnectInfo::new(
            "http://127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:1".parse().unwrap(),
            None,
            crate::runtime::transport::DialTicket::new().0,
        );
        let result = connector.connect(info).await;
        assert!(result.is_err());
    }
}
