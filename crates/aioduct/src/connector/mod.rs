mod connector_local;
mod connector_send;

use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};

use http::Uri;

use crate::mode::{ExecutionMode, SendMode};
use crate::runtime::transport::DialTicket;

pub(crate) use connector_local::{TowerConnectorLocalSlot, apply_layer_local};
pub(crate) use connector_send::{TowerConnectorSendSlot, apply_layer_send};

/// Default connector service that delegates to a runtime connector's `connect`
/// method, parameterized by [`ExecutionMode`].
///
/// Uses [`SendMode`] by default (for `tokio`/`smol` with [`ConnectorSend`](crate::ConnectorSend))
/// and [`LocalMode`](crate::LocalMode) for completion-based runtimes (`compio`
/// with [`ConnectorLocal`](crate::ConnectorLocal)).
pub struct ConnectorService<R, C, M: ExecutionMode = SendMode> {
    connector: C,
    runtime: PhantomData<fn() -> R>,
    _mode: PhantomData<M::ObserverHandle<()>>,
}

impl<R, C, M: ExecutionMode> ConnectorService<R, C, M> {
    /// Create a new connector service wrapping the given connector.
    pub fn new(connector: C) -> Self {
        Self {
            connector,
            runtime: PhantomData,
            _mode: PhantomData,
        }
    }
}

impl<R, C: Default, M: ExecutionMode> Default for ConnectorService<R, C, M> {
    fn default() -> Self {
        Self::new(C::default())
    }
}

impl<R, C: Clone, M: ExecutionMode> Clone for ConnectorService<R, C, M> {
    fn clone(&self) -> Self {
        Self::new(self.connector.clone())
    }
}

impl<R, C, M: ExecutionMode> std::fmt::Debug for ConnectorService<R, C, M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectorService").finish_non_exhaustive()
    }
}

/// A single TCP candidate. Layers may inspect it and forward it once.
pub struct ConnectInfo {
    uri: Uri,
    addr: SocketAddr,
    local: Option<IpAddr>,
    ticket: DialTicket,
}

impl ConnectInfo {
    pub(crate) fn new(
        uri: Uri,
        addr: SocketAddr,
        local: Option<IpAddr>,
        ticket: DialTicket,
    ) -> Self {
        Self {
            uri,
            addr,
            local,
            ticket,
        }
    }

    /// The target URI for this dial.
    pub fn uri(&self) -> &Uri {
        &self.uri
    }

    /// The resolved address selected for this candidate.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl std::fmt::Debug for ConnectInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectInfo")
            .field("uri", &self.uri)
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}
