use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use aioduct_test_server::TokioIo;

use crate::core::time::MonoTime;
use crate::error::AioductError;
use crate::mode::SendMode;
use crate::runtime::{
    BlockingRuntime, ConnectorSend, RuntimeCompletion, RuntimePoll, TransportLifetime,
};

/// Crate-internal `RuntimePoll` implementation backed by `dev-dependencies`'s
/// `tokio`, allowing native unit tests to drive real in-process loopback peers
/// even when `aioduct`'s public `tokio` feature is disabled (for example under
/// `--features smol,...` or `--features compio,...`).
pub(crate) struct DevPollRuntime;

pub(crate) struct DevSleep {
    end: Option<MonoTime>,
    inner: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl Future for DevSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Some(end) = self.end else {
            return Poll::Pending;
        };
        let timeline = crate::clock::system_timeline();
        let mut rearmed = false;
        loop {
            let now_std = tokio::time::Instant::now().into_std();
            let now_mono = timeline.at(now_std);
            if now_mono >= end {
                self.inner = None;
                return Poll::Ready(());
            }
            if self.inner.is_none() {
                let segment = end
                    .saturating_duration_since(now_mono)
                    .min(crate::runtime::time::MAX_SLEEP_SEGMENT);
                let Some(target) = now_std.checked_add(segment) else {
                    return Poll::Pending;
                };
                self.inner = Some(Box::pin(tokio::time::sleep_until(
                    tokio::time::Instant::from_std(target),
                )));
            }
            if let Some(sleep) = self.inner.as_mut() {
                if sleep.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                self.inner = None;
                if rearmed {
                    if timeline.at(tokio::time::Instant::now().into_std()) >= end {
                        return Poll::Ready(());
                    }
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                rearmed = true;
            }
        }
    }
}

impl RuntimeCompletion for DevPollRuntime {
    type Mode = SendMode;
    type Sleep = DevSleep;

    fn now() -> MonoTime {
        crate::clock::system_timeline().at(tokio::time::Instant::now().into_std())
    }

    fn system_time() -> SystemTime {
        SystemTime::now()
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        DevSleep {
            end: Self::now().checked_add(duration),
            inner: None,
        }
    }

    fn sleep_until(deadline: MonoTime) -> Self::Sleep {
        DevSleep {
            end: Some(deadline),
            inner: None,
        }
    }

    fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(AioductError::from)?;
        Ok(rt.block_on(future))
    }
}

impl RuntimePoll for DevPollRuntime {
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
        tokio::spawn(future);
    }
}

#[derive(Clone)]
pub(crate) struct DevBlockingSession(Arc<(tokio::runtime::Runtime, Mutex<()>)>);

impl BlockingRuntime for DevPollRuntime {
    type Session = DevBlockingSession;

    fn new_session() -> Result<Self::Session, AioductError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(AioductError::from)?;
        Ok(DevBlockingSession(Arc::new((runtime, Mutex::new(())))))
    }

    fn block_on_session<F: Future>(
        session: &Self::Session,
        future: F,
    ) -> Result<F::Output, AioductError> {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(AioductError::BlockingInAsyncRuntime);
        }
        let _guard = session
            .0
            .1
            .lock()
            .map_err(|_| AioductError::BlockingSessionPoisoned)?;
        Ok(session.0.0.block_on(future))
    }
}

/// Crate-local wrapper over `aioduct_test_server::TokioIo<tokio::net::TcpStream>`
/// implementing [`SocketConfig`](crate::runtime::SocketConfig) for [`DevTcpConnector`].
pub(crate) struct DevTcpStream(TokioIo<tokio::net::TcpStream>);

impl DevTcpStream {
    pub(crate) fn new(stream: tokio::net::TcpStream) -> Self {
        Self(TokioIo::new(stream))
    }
}

impl hyper::rt::Read for DevTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for DevTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl crate::runtime::SocketConfig for DevTcpStream {
    fn set_keepalive(
        &self,
        _time: Duration,
        _interval: Option<Duration>,
        _retries: Option<u32>,
    ) -> io::Result<()> {
        Ok(())
    }
}

/// Loopback TCP connector backed by `dev-dependencies`'s `tokio::net::TcpStream`
/// and `aioduct_test_server::TokioIo`, independent of `aioduct`'s `tokio` feature.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct DevTcpConnector;

async fn connect_dev_tcp(
    addr: SocketAddr,
    local: Option<IpAddr>,
    mut lifetime: TransportLifetime,
) -> io::Result<crate::runtime::tcp_transport::TcpTransport<DevTcpStream>> {
    let dial = async {
        let stream = if let Some(local) = local {
            let socket = if addr.is_ipv4() {
                tokio::net::TcpSocket::new_v4()?
            } else {
                tokio::net::TcpSocket::new_v6()?
            };
            socket.bind(SocketAddr::new(local, 0))?;
            socket.connect(addr).await?
        } else {
            tokio::net::TcpStream::connect(addr).await?
        };
        let _ = stream.set_nodelay(true);
        Ok(DevTcpStream(TokioIo::new(stream)))
    };
    let result = crate::timeout::race_deadline(dial, lifetime.close_requested())
        .await
        .unwrap_or_else(|| Err(io::ErrorKind::Interrupted.into()));
    crate::runtime::tcp_transport::TcpTransport::connected(result, lifetime)
}

impl ConnectorSend for DevTcpConnector {
    type Stream = crate::runtime::tcp_transport::TcpTransport<DevTcpStream>;

    async fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        connect_dev_tcp(addr, None, lifetime).await
    }

    async fn connect_bound(
        &self,
        addr: SocketAddr,
        local: IpAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        connect_dev_tcp(addr, Some(local), lifetime).await
    }
}
