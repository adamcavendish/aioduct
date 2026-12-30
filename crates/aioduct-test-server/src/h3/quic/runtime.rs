//! Async runtime abstraction for the `quinn-proto` QUIC test/probe server.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::UdpSocket;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use super::udp::{ServerUdpSocket, TokioUdpSocket};

/// Type-erased `Send` unit future spawned onto a [`ServerRuntime`].
pub type BoxUnitFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Runtime hooks used by [`Endpoint`](super::Endpoint) and server connections.
pub trait ServerRuntime: fmt::Debug + Send + Sync + 'static {
    fn now(&self) -> Instant;

    fn sleep_until(&self, deadline: Instant) -> BoxUnitFuture;

    fn spawn(&self, future: BoxUnitFuture);

    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Arc<dyn ServerUdpSocket>>;
}

/// Default [`ServerRuntime`] backed by the active Tokio runtime.
#[derive(Debug, Default, Clone, Copy)]
pub struct TokioServerRuntime;

impl ServerRuntime for TokioServerRuntime {
    fn now(&self) -> Instant {
        tokio::time::Instant::now().into_std()
    }

    fn sleep_until(&self, deadline: Instant) -> BoxUnitFuture {
        Box::pin(tokio::time::sleep_until(tokio::time::Instant::from_std(
            deadline,
        )))
    }

    fn spawn(&self, future: BoxUnitFuture) {
        tokio::spawn(future);
    }

    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Arc<dyn ServerUdpSocket>> {
        Ok(Arc::new(TokioUdpSocket::from_std(socket)?))
    }
}
