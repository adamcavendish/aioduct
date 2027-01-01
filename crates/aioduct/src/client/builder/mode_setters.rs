#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;

use crate::message_signatures::{
    AutomaticMessageSignature, MessageSignatureAsyncSigner, MessageSignatureConfig,
    MessageSignatureLocalAsyncSigner,
};
use crate::mode::{LocalMode, SendMode};
#[cfg(feature = "tower")]
use crate::runtime::{ConnectorLocal, ConnectorSend, RuntimeLocal, RuntimePoll};

use super::HttpEngineBuilder;

// ── SendMode (RuntimePoll + ConnectorSend) ───────────────────────────────────

impl<R, C, O> HttpEngineBuilder<R, C, O, SendMode> {
    #[cfg(unix)]
    /// Route all requests through a Unix domain socket (e.g. Docker socket).
    ///
    /// The URI host is still sent in the `Host` header, while the TCP
    /// connection is replaced by a connection to the given socket path.
    /// Available only on [`SendMode`] clients (`tokio`, `smol`).
    pub fn unix_socket(mut self, path: impl Into<PathBuf>) -> Self {
        self.inner.unix_socket = Some(path.into());
        self
    }

    /// Enable or disable HTTP/2 and HTTP/3 connection coalescing (default: enabled).
    ///
    /// A direct [`SendMode`] connection can serve another HTTPS origin after
    /// its peer certificate chain validates for that origin and its remote
    /// address matches DNS. HTTP/3 also checks the selected alternative service.
    /// A coalesced 421 excludes the rejected origin on that connection.
    pub fn connection_coalescing(mut self, enabled: bool) -> Self {
        self.inner.connection_coalescing = enabled;
        self
    }

    /// Enable async automatic RFC 9421 request signing for [`SendMode`] requests.
    ///
    /// The signer runs after default headers, cookies, cache validators,
    /// automatic `Content-Digest`, and digest-auth retry headers
    /// have finalized each request attempt. It receives an owned signature base,
    /// so request and header borrows do not cross the signer await boundary.
    ///
    /// The returned signing future must be [`Send`].
    pub fn message_signature_async(
        mut self,
        config: MessageSignatureConfig,
        signer: impl MessageSignatureAsyncSigner,
    ) -> Self {
        self.inner.message_signature = Some(AutomaticMessageSignature::new_async_send(
            config,
            Arc::new(signer),
        ));
        self
    }
}

#[cfg(feature = "tower")]
impl<R: RuntimePoll, C: ConnectorSend, O> HttpEngineBuilder<R, C, O, SendMode> {
    /// Wrap the TCP connector with a tower `Layer`.
    ///
    /// The layer wraps the default runtime connector, which connects to a
    /// resolved `SocketAddr`. It runs once per direct TCP candidate, including
    /// Happy Eyeballs and locally bound dials. Proxy hops bypass this layer.
    pub fn connector_layer<L>(mut self, layer: L) -> Self
    where
        L: tower_layer::Layer<crate::connector::ConnectorService<R, C, SendMode>>,
        L::Service: tower_service::Service<
                crate::connector::ConnectInfo,
                Response = C::Stream,
                Error = std::io::Error,
            > + Send
            + Sync
            + Clone
            + 'static,
        <L::Service as tower_service::Service<crate::connector::ConnectInfo>>::Future:
            Send + 'static,
    {
        self.inner.tower_connector = Some(crate::connector::TowerConnectorSendSlot::new(
            crate::connector::apply_layer_send::<R, _, _>(self.inner.connector.clone(), layer),
        ));
        self
    }
}

// ── LocalMode (RuntimeLocal + ConnectorLocal) ────────────────────────────────

impl<R, C, O> HttpEngineBuilder<R, C, O, LocalMode> {
    /// Enable async automatic RFC 9421 request signing for [`LocalMode`] requests.
    ///
    /// The signer runs after default headers, cookies, cache validators,
    /// automatic `Content-Digest`, and digest-auth retry headers
    /// have finalized each request attempt. It receives an owned signature base,
    /// so request and header borrows do not cross the signer await boundary.
    ///
    /// The returned signing future does not need to be [`Send`].
    pub fn message_signature_async(
        mut self,
        config: MessageSignatureConfig,
        signer: impl MessageSignatureLocalAsyncSigner,
    ) -> Self {
        self.inner.message_signature = Some(AutomaticMessageSignature::new_async_local(
            config,
            Arc::new(signer),
        ));
        self
    }
}

#[cfg(feature = "tower")]
impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O> HttpEngineBuilder<R, C, O, LocalMode> {
    /// Wrap the TCP connector with a tower `Layer`.
    ///
    /// The layer wraps the default runtime connector, which connects to a
    /// resolved `SocketAddr`. It runs once per direct TCP candidate, including
    /// Happy Eyeballs and locally bound dials. Proxy hops bypass this layer.
    pub fn connector_layer<L>(mut self, layer: L) -> Self
    where
        L: tower_layer::Layer<crate::connector::ConnectorService<R, C, LocalMode>>,
        L::Service: tower_service::Service<
                crate::connector::ConnectInfo,
                Response = C::Stream,
                Error = std::io::Error,
            > + Clone
            + 'static,
    {
        self.inner.tower_connector = Some(crate::connector::TowerConnectorLocalSlot::new(
            crate::connector::apply_layer_local::<R, _, _>(self.inner.connector.clone(), layer),
        ));
        self
    }
}
