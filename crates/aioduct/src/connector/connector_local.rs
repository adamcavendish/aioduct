use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tower_service::Service;

use crate::runtime::transport::connect_local;
use crate::runtime::{ConnectorLocal, RuntimeLocal};

use super::ConnectInfo;

/// Type-erased local tower connector slot (`!Send`).
pub struct TowerConnectorLocalSlot {
    inner: std::rc::Rc<dyn std::any::Any>,
}

impl TowerConnectorLocalSlot {
    pub(crate) fn new<C: ConnectorLocal + Clone>(connector: LayeredConnectorLocal<C>) -> Self {
        Self {
            inner: std::rc::Rc::new(connector),
        }
    }

    pub(crate) fn get<C: ConnectorLocal + Clone>(&self) -> &LayeredConnectorLocal<C> {
        #[allow(clippy::expect_used)]
        self.inner
            .downcast_ref::<LayeredConnectorLocal<C>>()
            .expect("TowerConnectorLocalSlot type mismatch")
    }
}

impl Clone for TowerConnectorLocalSlot {
    fn clone(&self) -> Self {
        Self {
            inner: std::rc::Rc::clone(&self.inner),
        }
    }
}

/// Default connector service for the `!Send` local path.
pub struct ConnectorServiceLocal<C: ConnectorLocal + Clone, R: RuntimeLocal> {
    connector: C,
    runtime: std::marker::PhantomData<fn() -> R>,
}

impl<C: ConnectorLocal + Clone, R: RuntimeLocal> ConnectorServiceLocal<C, R> {
    /// Create a new local connector service wrapping the given connector.
    pub fn new(connector: C) -> Self {
        Self {
            connector,
            runtime: std::marker::PhantomData,
        }
    }
}

impl<C: ConnectorLocal + Clone + Default, R: RuntimeLocal> Default for ConnectorServiceLocal<C, R> {
    fn default() -> Self {
        Self {
            connector: C::default(),
            runtime: std::marker::PhantomData,
        }
    }
}

impl<C: ConnectorLocal + Clone, R: RuntimeLocal> Clone for ConnectorServiceLocal<C, R> {
    fn clone(&self) -> Self {
        Self {
            connector: self.connector.clone(),
            runtime: std::marker::PhantomData,
        }
    }
}

impl<C: ConnectorLocal + Clone, R: RuntimeLocal> Service<ConnectInfo>
    for ConnectorServiceLocal<C, R>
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

pub(crate) trait BoxedConnectorLocalTrait<Stream> {
    fn connect(&self, info: ConnectInfo) -> Pin<Box<dyn Future<Output = io::Result<Stream>>>>;
}

struct ServiceConnectorLocal<S> {
    inner: std::cell::RefCell<S>,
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
            std::future::poll_fn(|cx| svc.poll_ready(cx)).await?;
            svc.call(info).await
        })
    }
}

/// A local (`!Send`) connector wrapped with tower layers.
pub(crate) struct LayeredConnectorLocal<C: ConnectorLocal + Clone> {
    inner: std::rc::Rc<dyn BoxedConnectorLocalTrait<C::Stream>>,
}

impl<C: ConnectorLocal + Clone> Clone for LayeredConnectorLocal<C> {
    fn clone(&self) -> Self {
        Self {
            inner: std::rc::Rc::clone(&self.inner),
        }
    }
}

impl<C: ConnectorLocal + Clone> LayeredConnectorLocal<C> {
    pub fn new<S>(service: S) -> Self
    where
        S: Service<ConnectInfo, Response = C::Stream, Error = io::Error> + Clone + 'static,
    {
        Self {
            inner: std::rc::Rc::new(ServiceConnectorLocal {
                inner: std::cell::RefCell::new(service),
            }),
        }
    }

    pub fn connect(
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
    L: tower_layer::Layer<ConnectorServiceLocal<C, R>>,
    L::Service: Service<ConnectInfo, Response = C::Stream, Error = io::Error> + Clone + 'static,
{
    let base = ConnectorServiceLocal::new(connector);
    let layered = layer.layer(base);
    LayeredConnectorLocal::new(layered)
}

#[cfg(all(test, feature = "tower", feature = "compio"))]
mod tests {
    use super::*;
    use crate::runtime::RuntimeCompletion;
    use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};

    #[test]
    fn connector_service_local_poll_ready() {
        let mut conn = ConnectorServiceLocal::<_, CompioRuntime>::new(TcpConnector);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let result = Service::poll_ready(&mut conn, &mut cx);
        assert!(matches!(result, Poll::Ready(Ok(()))));
    }

    #[test]
    fn connector_service_local_clone() {
        let conn = ConnectorServiceLocal::<_, CompioRuntime>::new(TcpConnector);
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
        let conn = ConnectorServiceLocal::<TcpConnector, CompioRuntime>::default();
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
        use std::rc::Rc;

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
            let mut base = ConnectorServiceLocal::<_, CompioRuntime>::new(TcpConnector);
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
