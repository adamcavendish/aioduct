use super::*;
use crate::connector::{ConnectInfo, ConnectorService};
use crate::runtime::test_runtime::{DevPollRuntime, DevTcpConnector};
use crate::runtime::{ConnectorSend, TransportLifetime};
use std::io;
use std::net::SocketAddr;
use tokio::sync::Notify;
use tower_service::Service;

#[derive(Clone)]
struct RetainRequest<S> {
    base: S,
    retained: Arc<Mutex<Option<ConnectInfo>>>,
}

impl<S: Service<ConnectInfo, Error = io::Error>> Service<ConnectInfo> for RetainRequest<S> {
    type Response = S::Response;
    type Error = io::Error;
    type Future = std::future::Pending<io::Result<Self::Response>>;
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.base.poll_ready(cx)
    }
    fn call(&mut self, info: ConnectInfo) -> Self::Future {
        *self.retained.lock().unwrap() = Some(info);
        pending()
    }
}

#[tokio::test]
async fn timeout_before_base_revokes_a_ticket_retained_by_middleware() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let key = key(&addr.to_string());
    let pool = pool::<()>(1, 1, 1);
    let (candidate, ticket, observe) = reserve(&pool, &key).start_with_ticket().unwrap();
    let completion = candidate.completion();
    let retained = Arc::new(Mutex::new(None));
    let layer = tower_layer::layer_fn(|base| RetainRequest {
        base,
        retained: retained.clone(),
    });
    let service =
        crate::connector::apply_layer_send::<DevPollRuntime, _, _>(DevTcpConnector, layer);
    let wait = service.connect(ConnectInfo::new(
        http::Uri::from_static("http://example.test"),
        addr,
        None,
        ticket,
    ));
    assert!(
        crate::timeout::race_deadline(wait, std::future::ready(()))
            .await
            .is_none()
    );
    drop(candidate);
    observe.await;
    completion.tasks_disposed().await;
    assert_eq!(charged(&pool), 0);
    let late = retained.lock().unwrap().take().unwrap();
    let mut base = ConnectorService::<DevPollRuntime, _>::new(DevTcpConnector);
    assert_eq!(
        base.call(late).await.err().unwrap().kind(),
        io::ErrorKind::Interrupted
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[derive(Default)]
struct Signals {
    connected: Notify,
    returned: Notify,
    release: Notify,
}

#[derive(Clone)]
struct DelayedCleanup(Arc<Signals>);

impl ConnectorSend for DelayedCleanup {
    type Stream = <DevTcpConnector as ConnectorSend>::Stream;
    async fn connect(
        &self,
        addr: SocketAddr,
        mut lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        let socket = tokio::net::TcpStream::connect(addr).await.unwrap();
        self.0.connected.notify_one();
        lifetime.close_requested().await;
        let signals = self.0.clone();
        tokio::spawn(async move {
            signals.release.notified().await;
            drop(socket);
            lifetime.finish(Ok(()));
        });
        self.0.returned.notify_one();
        Err(io::Error::other("setup failed after allocating a socket"))
    }
}

#[derive(Clone)]
struct TimeoutAfterConnect<S> {
    base: S,
    signals: Arc<Signals>,
}

impl<S> Service<ConnectInfo> for TimeoutAfterConnect<S>
where
    S: Service<ConnectInfo, Error = io::Error>,
    S::Future: Send + 'static,
    S::Response: 'static,
{
    type Response = S::Response;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.base.poll_ready(cx)
    }
    fn call(&mut self, info: ConnectInfo) -> Self::Future {
        let dial = self.base.call(info);
        let signals = self.signals.clone();
        Box::pin(async move {
            crate::timeout::race_deadline(dial, signals.connected.notified())
                .await
                .unwrap_or_else(|| Err(io::ErrorKind::TimedOut.into()))
        })
    }
}

#[tokio::test]
async fn inner_timeout_after_base_start_keeps_slot_through_failed_dial_cleanup() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let key = key(&addr.to_string());
        let pool = pool::<()>(1, 1, 1);
        let (candidate, ticket, observe) = reserve(&pool, &key).start_with_ticket().unwrap();
        let completion = candidate.completion();
        let signals = Arc::new(Signals::default());
        let layer = tower_layer::layer_fn(|base| TimeoutAfterConnect {
            base,
            signals: signals.clone(),
        });
        let service = crate::connector::apply_layer_send::<DevPollRuntime, _, _>(
            DelayedCleanup(signals.clone()),
            layer,
        );
        let result = service
            .connect(ConnectInfo::new(
                http::Uri::from_static("http://example.test"),
                addr,
                None,
                ticket,
            ))
            .await;
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::TimedOut);
        signals.returned.notified().await;
        let (mut peer, _) = listener.accept().await.unwrap();
        drop(candidate);
        completion.tasks_disposed().await;
        let mut observe = Box::pin(observe);
        assert!(poll(&mut observe).is_pending());
        let mut next = wait(&pool, &key);
        assert!(poll(&mut next).is_pending());
        signals.release.notify_one();
        observe.await;
        let Acquired::Dial(next) = next.await.unwrap() else {
            panic!("expected replacement")
        };
        assert_ne!(next.id, completion.id);
        use tokio::io::AsyncReadExt;
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    })
    .await
    .unwrap();
}
