use super::HttpEngine;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::error::AioductError;
use crate::mode::SendMode;
use crate::runtime::{ConnectorSend, RuntimePoll};

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<R: RuntimePoll, C: ConnectorSend + Default>
    HttpEngine<R, C, crate::observer::NoopObserver, SendMode>
{
    /// Create a client configured for HTTP/3 with rustls.
    pub fn with_http3() -> Result<Self, AioductError> {
        Self::with_http3_connector(C::default())
    }

    /// Create a client that upgrades to HTTP/3 via Alt-Svc discovery.
    pub fn with_alt_svc_h3() -> Result<Self, AioductError> {
        Self::with_alt_svc_h3_connector(C::default())
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<R: RuntimePoll, C: ConnectorSend> HttpEngine<R, C, crate::observer::NoopObserver, SendMode> {
    /// Create a client configured for HTTP/3 with rustls and a specific connector.
    pub fn with_http3_connector(connector: C) -> Result<Self, AioductError> {
        Self::builder_with_connector(connector)
            .tls(crate::tls::RustlsConnector::with_webpki_roots())
            .http3(true)?
            .build()
    }

    /// Create a client that upgrades to HTTP/3 via Alt-Svc discovery with a specific connector.
    pub fn with_alt_svc_h3_connector(connector: C) -> Result<Self, AioductError> {
        Self::builder_with_connector(connector)
            .tls(crate::tls::RustlsConnector::with_webpki_roots())
            .alt_svc_h3(true)?
            .build()
    }
}

impl<R: RuntimePoll, C: ConnectorSend, O> HttpEngine<R, C, O, SendMode>
where
    O: crate::observer::Observer + Send + Sync,
    O::Context: Send,
    O::Observation: Send + Sync,
    O::ConnectionObservation: Send + Sync,
{
    /// Start a parallel chunk download for the given URL.
    pub fn chunk_download(&self, url: &str) -> crate::chunk_download::ChunkDownloadSend<R, C, O> {
        crate::chunk_download::ChunkDownloadSend::new(self.clone(), url.to_owned())
    }

    /// Forward an incoming HTTP request to an upstream server.
    pub fn forward<B>(
        &self,
        request: http::Request<B>,
    ) -> crate::forward::ForwardBuilderSend<'_, R, C, B, O>
    where
        B: http_body::Body<Data = bytes::Bytes> + Send + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        crate::forward::ForwardBuilderSend::new(self, request)
    }
}
