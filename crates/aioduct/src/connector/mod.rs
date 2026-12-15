mod connector_local;
mod connector_send;

use std::net::{IpAddr, SocketAddr};

use http::Uri;

pub use connector_local::ConnectorServiceLocal;
pub(crate) use connector_local::{TowerConnectorLocalSlot, apply_layer_local};

pub use connector_send::ConnectorServiceSend;
pub(crate) use connector_send::{TowerConnectorSendSlot, apply_layer_send};

use crate::runtime::transport::DialTicket;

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
