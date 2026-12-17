use std::any::Any;
use std::cell::RefCell;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tower_layer::Layer;
use tower_service::Service;

use crate::mode::{LocalMode, SendMode};
use crate::runtime::transport::{connect_local, connect_send};
use crate::runtime::{ConnectorLocal, ConnectorSend, RuntimeLocal, RuntimePoll};

use super::{ConnectInfo, ConnectorService};

// ── SendMode (RuntimePoll + ConnectorSend) ───────────────────────────────────

/// Type-erased tower connector slot that can be stored without trait bounds on the struct.
///
/// Wraps a `LayeredConnectorSend<C>` but erases the `C` type parameter so the parent
/// struct doesn't need `C: ConnectorSend` in its definition.
#[derive(Clone)]
pub struct TowerConnectorSendSlot {
    inner: Arc<dyn Any + Send + Sync>,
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

impl<R: RuntimePoll, C: ConnectorSend> Service<ConnectInfo> for ConnectorService<R, C, SendMode> {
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

trait BoxedConnectorSendTrait<Stream>: Send + Sync {
    fn connect(
        &self,
        info: ConnectInfo,
    ) -> Pin<Box<dyn Future<Output = io::Result<Stream>> + Send>>;
}

struct ServiceConnectorSend<S> {
    inner: Mutex<S>,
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
            poll_fn(|cx| svc.poll_ready(cx)).await?;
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
    fn new<S>(service: S) -> Self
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
                inner: Mutex::new(service),
            }),
        }
    }

    pub(crate) fn connect(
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
    L: Layer<ConnectorService<R, C, SendMode>>,
    L::Service: Service<ConnectInfo, Response = C::Stream, Error = io::Error>
        + Send
        + Sync
        + Clone
        + 'static,
    <L::Service as Service<ConnectInfo>>::Future: Send + 'static,
{
    let base = ConnectorService::<R, C, SendMode>::new(connector);
    let layered = layer.layer(base);
    LayeredConnectorSend::new(layered)
}

// ── LocalMode (RuntimeLocal + ConnectorLocal) ────────────────────────────────

/// Type-erased local (`!Send`) tower connector slot that can be stored without
/// trait bounds on the struct.
///
/// Wraps a `LayeredConnectorLocal<C>` while erasing `C` so the parent struct
/// does not need `C: ConnectorLocal` in its definition.
#[derive(Clone)]
pub struct TowerConnectorLocalSlot {
    inner: Rc<dyn Any>,
}

impl TowerConnectorLocalSlot {
    pub(crate) fn new<C: ConnectorLocal + Clone>(connector: LayeredConnectorLocal<C>) -> Self {
        Self {
            inner: Rc::new(connector),
        }
    }

    pub(crate) fn get<C: ConnectorLocal + Clone>(&self) -> &LayeredConnectorLocal<C> {
        #[allow(clippy::expect_used)]
        self.inner
            .downcast_ref::<LayeredConnectorLocal<C>>()
            .expect("TowerConnectorLocalSlot type mismatch")
    }
}

impl<R: RuntimeLocal, C: ConnectorLocal + Clone> Service<ConnectInfo>
    for ConnectorService<R, C, LocalMode>
{
    type Response = C::Stream;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<C::Stream>>>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, info: ConnectInfo) -> Self::Future {
        let connector = self.connector.clone();
        Box::pin(async move {
            connect_local::<R, C>(&connector, info.addr, info.local, info.ticket).await
        })
    }
}

trait BoxedConnectorLocalTrait<Stream> {
    fn connect(&self, info: ConnectInfo) -> Pin<Box<dyn Future<Output = io::Result<Stream>>>>;
}

struct ServiceConnectorLocal<S> {
    inner: RefCell<S>,
}

impl<Stream, S> BoxedConnectorLocalTrait<Stream> for ServiceConnectorLocal<S>
where
    Stream: 'static,
    S: Service<ConnectInfo, Response = Stream, Error = io::Error> + Clone + 'static,
{
    fn connect(&self, info: ConnectInfo) -> Pin<Box<dyn Future<Output = io::Result<Stream>>>> {
        let svc = self.inner.borrow().clone();
        Box::pin(async move {
            let mut svc = svc;
            poll_fn(|cx| svc.poll_ready(cx)).await?;
            svc.call(info).await
        })
    }
}

/// A local (`!Send`) connector wrapped with tower layers.
pub(crate) struct LayeredConnectorLocal<C: ConnectorLocal + Clone> {
    inner: Rc<dyn BoxedConnectorLocalTrait<C::Stream>>,
}

impl<C: ConnectorLocal + Clone> Clone for LayeredConnectorLocal<C> {
    fn clone(&self) -> Self {
        Self {
            inner: Rc::clone(&self.inner),
        }
    }
}

impl<C: ConnectorLocal + Clone> LayeredConnectorLocal<C> {
    fn new<S>(service: S) -> Self
    where
        S: Service<ConnectInfo, Response = C::Stream, Error = io::Error> + Clone + 'static,
    {
        Self {
            inner: Rc::new(ServiceConnectorLocal {
                inner: RefCell::new(service),
            }),
        }
    }

    pub(crate) fn connect(
        &self,
        info: ConnectInfo,
    ) -> Pin<Box<dyn Future<Output = io::Result<C::Stream>>>> {
        let guard = info.ticket.control().close_on_drop();
        let future = self.inner.connect(info);
        Box::pin(async move {
            let stream = future.await?;
            guard.claim()?;
            Ok(stream)
        })
    }
}

/// Apply a tower layer to a local connector service, producing a layered connector.
pub(crate) fn apply_layer_local<R: RuntimeLocal, C, L>(
    connector: C,
    layer: L,
) -> LayeredConnectorLocal<C>
where
    C: ConnectorLocal + Clone,
    L: Layer<ConnectorService<R, C, LocalMode>>,
    L::Service: Service<ConnectInfo, Response = C::Stream, Error = io::Error> + Clone + 'static,
{
    let base = ConnectorService::<R, C, LocalMode>::new(connector);
    let layered = layer.layer(base);
    LayeredConnectorLocal::new(layered)
}

#[cfg(all(test, feature = "tokio"))]
mod tests_send {
    use std::net::SocketAddr;

    use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};

    use super::*;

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
        let mut conn = ConnectorService::<TokioRuntime, _>::new(TcpConnector);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let result = Service::poll_ready(&mut conn, &mut cx);
        assert!(matches!(result, Poll::Ready(Ok(()))));
    }

    #[test]
    fn connector_service_default() {
        let conn = ConnectorService::<TokioRuntime, TcpConnector>::default();
        assert!(format!("{conn:?}").contains("ConnectorService"));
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

#[cfg(all(test, feature = "compio"))]
mod tests_local {
    use crate::runtime::RuntimeCompletion;
    use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};

    use super::*;

    #[test]
    fn connector_service_local_poll_ready() {
        let mut conn = ConnectorService::<CompioRuntime, _, LocalMode>::new(TcpConnector);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let result = Service::poll_ready(&mut conn, &mut cx);
        assert!(matches!(result, Poll::Ready(Ok(()))));
    }

    #[test]
    fn connector_service_local_clone() {
        let conn = ConnectorService::<CompioRuntime, _, LocalMode>::new(TcpConnector);
        let cloned = conn.clone();
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut cloned = cloned;
        assert!(matches!(
            Service::poll_ready(&mut cloned, &mut cx),
            Poll::Ready(Ok(()))
        ));
    }

    #[test]
    fn connector_service_local_default() {
        let conn = ConnectorService::<CompioRuntime, TcpConnector, LocalMode>::default();
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut conn = conn;
        assert!(matches!(
            Service::poll_ready(&mut conn, &mut cx),
            Poll::Ready(Ok(()))
        ));
    }

    #[test]
    fn layered_connector_local_connect_failure() {
        CompioRuntime::block_on(async {
            let layer = tower_layer::Identity::new();
            let connector = apply_layer_local::<CompioRuntime, _, _>(TcpConnector, layer);
            let info = ConnectInfo::new(
                "http://127.0.0.1:1".parse().unwrap(),
                "127.0.0.1:1".parse().unwrap(),
                None,
                crate::runtime::transport::DialTicket::new().0,
            );
            let result = connector.connect(info).await;
            assert!(result.is_err());
        })
        .unwrap();
    }

    #[test]
    fn layered_connector_local_clone_shares_behavior() {
        CompioRuntime::block_on(async {
            let layer = tower_layer::Identity::new();
            let connector = apply_layer_local::<CompioRuntime, _, _>(TcpConnector, layer);
            let cloned = connector.clone();
            let info = ConnectInfo::new(
                "http://127.0.0.1:1".parse().unwrap(),
                "127.0.0.1:1".parse().unwrap(),
                None,
                crate::runtime::transport::DialTicket::new().0,
            );
            let result = cloned.connect(info).await;
            assert!(result.is_err());
        })
        .unwrap();
    }

    #[test]
    fn dropping_a_local_layer_wait_revokes_a_retained_request() {
        use std::cell::Cell;

        #[derive(Clone)]
        struct RetainRequest(Rc<Cell<Option<ConnectInfo>>>);

        impl Service<ConnectInfo> for RetainRequest {
            type Response = <TcpConnector as ConnectorLocal>::Stream;
            type Error = io::Error;
            type Future = std::future::Pending<io::Result<Self::Response>>;

            fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn call(&mut self, info: ConnectInfo) -> Self::Future {
                self.0.set(Some(info));
                std::future::pending()
            }
        }

        CompioRuntime::block_on(async {
            let retained = Rc::new(Cell::new(None));
            let layer = tower_layer::layer_fn(|_| RetainRequest(retained.clone()));
            let service = apply_layer_local::<CompioRuntime, _, _>(TcpConnector, layer);
            let (ticket, receipt) = crate::runtime::transport::DialTicket::new();
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let info = ConnectInfo::new(
                http::Uri::from_static("http://example.test/"),
                listener.local_addr().unwrap(),
                None,
                ticket,
            );
            let mut cx = Context::from_waker(std::task::Waker::noop());
            let mut wait = service.connect(info);
            assert!(wait.as_mut().poll(&mut cx).is_pending());
            drop(wait);

            assert!(matches!(
                std::pin::pin!(receipt.disposed()).poll(&mut cx),
                Poll::Ready(Ok(()))
            ));
            let mut base = ConnectorService::<CompioRuntime, _, LocalMode>::new(TcpConnector);
            let late = retained.take().unwrap();
            assert!(
                matches!(base.call(late).await, Err(e) if e.kind() == io::ErrorKind::Interrupted)
            );
            listener.set_nonblocking(true).unwrap();
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        })
        .unwrap();
    }

    #[test]
    fn tower_connector_local_slot_roundtrip() {
        let layer = tower_layer::Identity::new();
        let connector = apply_layer_local::<CompioRuntime, _, _>(TcpConnector, layer);
        let slot = TowerConnectorLocalSlot::new(connector);
        let retrieved = slot.get::<TcpConnector>();
        let info = ConnectInfo::new(
            "http://127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:1".parse().unwrap(),
            None,
            crate::runtime::transport::DialTicket::new().0,
        );
        // Verify the slot round-trips correctly by calling connect
        let _fut = retrieved.connect(info);
    }

    #[test]
    fn tower_connector_local_slot_clone() {
        let layer = tower_layer::Identity::new();
        let connector = apply_layer_local::<CompioRuntime, _, _>(TcpConnector, layer);
        let slot = TowerConnectorLocalSlot::new(connector);
        let cloned = slot.clone();
        // Both the original and clone should resolve to the same type
        let _retrieved = cloned.get::<TcpConnector>();
    }
}
