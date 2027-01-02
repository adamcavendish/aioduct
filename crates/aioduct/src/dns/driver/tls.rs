//! Internal protocol-specific TLS configuration and handshake helpers for
//! DNS-over-TLS (RFC 7858), DNS-over-HTTPS (RFC 8484), DNS-over-QUIC
//! (RFC 9250), and DNS-over-HTTP/3 (RFC 8484 over RFC 9114).
//!
//! Strictly `pub(crate)` / `pub(super)`: callers supply [`RustlsConnector`] on
//! [`DnsResolverBuilder::tls`](crate::dns::DnsResolverBuilder::tls), and this module
//! lazily derives ALPN-isolated `rustls::ClientConfig`s (`dot` for DoT;
//! `h2`/`http/1.1` for DoH; `doq` for DoQ; `h3` for DoH3) while keeping plain
//! UDP/TCP lookups free of TLS initialization cost.

#![forbid(unsafe_code)]

#[cfg(any(feature = "dot", feature = "doh"))]
use std::io;
#[cfg(any(feature = "dot", feature = "doh"))]
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

#[cfg(any(feature = "dot", feature = "doh"))]
use super::transport::DnsTransport;
#[cfg(feature = "doh3")]
use crate::dns::proto::doh3::DOH3_ALPN;
#[cfg(feature = "doq")]
use crate::dns::proto::doq::DOQ_ALPN;
#[cfg(any(feature = "dot", feature = "doh"))]
use crate::dns::{DnsError, DnsTlsKind};
use crate::tls::RustlsConnector;
#[cfg(any(feature = "dot", feature = "doh"))]
use crate::tls::TlsStream;

#[cfg(feature = "dot")]
pub(super) const DOT_ALPN: &[u8] = b"dot";
#[cfg(feature = "doh")]
pub(super) const H2_ALPN: &[u8] = b"h2";
#[cfg(feature = "doh")]
pub(super) const HTTP11_ALPN: &[u8] = b"http/1.1";

#[cfg(feature = "doh")]
pub(super) use super::doh_http::DohHttpVersion;

/// Process-wide shared default WebPKI `rustls::ClientConfig` built lazily once
/// on first encrypted DNS query so multiple
/// [`DnsResolver`](crate::dns::DnsResolver) instances share one WebPKI root
/// store instead of rebuilding it per resolver.
static DEFAULT_BASE_CONFIG: OnceLock<rustls::ClientConfig> = OnceLock::new();
#[cfg(feature = "dot")]
static DEFAULT_DOT_CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
#[cfg(feature = "doh")]
static DEFAULT_DOH_CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
#[cfg(feature = "doq")]
static DEFAULT_DOQ_CONFIG: OnceLock<rustls::ClientConfig> = OnceLock::new();
#[cfg(feature = "doh3")]
static DEFAULT_DOH3_CONFIG: OnceLock<rustls::ClientConfig> = OnceLock::new();

fn default_base_client_config() -> &'static rustls::ClientConfig {
    DEFAULT_BASE_CONFIG.get_or_init(|| (**RustlsConnector::with_webpki_roots().config()).clone())
}

/// Internal per-resolver TLS state deriving isolated `rustls::ClientConfig`s
/// for DoT, DoH, DoQ, and DoH3 from an optional caller-supplied
/// [`RustlsConnector`].
pub(crate) struct DnsTlsConfig {
    base: Option<Arc<rustls::ClientConfig>>,
    #[cfg(feature = "dot")]
    dot_config: OnceLock<Arc<rustls::ClientConfig>>,
    #[cfg(feature = "doh")]
    doh_config: OnceLock<Arc<rustls::ClientConfig>>,
    #[cfg(feature = "doq")]
    doq_config: OnceLock<rustls::ClientConfig>,
    #[cfg(feature = "doh3")]
    doh3_config: OnceLock<rustls::ClientConfig>,
}

impl DnsTlsConfig {
    /// Lazily reuse the shared process-wide default WebPKI TLS configs only if
    /// an encrypted DNS query is actually executed.
    pub(crate) const fn default_lazy() -> Self {
        Self {
            base: None,
            #[cfg(feature = "dot")]
            dot_config: OnceLock::new(),
            #[cfg(feature = "doh")]
            doh_config: OnceLock::new(),
            #[cfg(feature = "doq")]
            doq_config: OnceLock::new(),
            #[cfg(feature = "doh3")]
            doh3_config: OnceLock::new(),
        }
    }

    /// Derive protocol-specific DNS TLS configs from `connector`.
    pub(crate) fn from_connector(connector: &RustlsConnector) -> Self {
        Self {
            base: Some(Arc::clone(connector.config())),
            #[cfg(feature = "dot")]
            dot_config: OnceLock::new(),
            #[cfg(feature = "doh")]
            doh_config: OnceLock::new(),
            #[cfg(feature = "doq")]
            doq_config: OnceLock::new(),
            #[cfg(feature = "doh3")]
            doh3_config: OnceLock::new(),
        }
    }

    /// Return the DoT-isolated `rustls::ClientConfig` advertising ONLY the
    /// `dot` ALPN token (never HTTP ALPNs), with cross-protocol session
    /// resumption and TLS 1.3 early data disabled and `check_selected_alpn`
    /// enforced.
    #[cfg(feature = "dot")]
    pub(crate) fn dot_client_config(&self) -> Arc<rustls::ClientConfig> {
        match &self.base {
            None => Arc::clone(DEFAULT_DOT_CONFIG.get_or_init(|| {
                isolate_dns_client_config(default_base_client_config(), vec![DOT_ALPN.to_vec()])
            })),
            Some(base) => Arc::clone(
                self.dot_config
                    .get_or_init(|| isolate_dns_client_config(base, vec![DOT_ALPN.to_vec()])),
            ),
        }
    }

    /// Return the DoH-isolated `rustls::ClientConfig` advertising HTTP ALPN
    /// tokens (`h2`, `http/1.1` per RFC 8484 §5.2, or the caller's deduplicated
    /// HTTP ALPN subset), stripping any non-HTTP ALPN tokens, with
    /// cross-protocol session resumption and TLS 1.3 early data disabled and
    /// `check_selected_alpn` enforced.
    #[cfg(feature = "doh")]
    pub(crate) fn doh_client_config(&self) -> Arc<rustls::ClientConfig> {
        match &self.base {
            None => Arc::clone(DEFAULT_DOH_CONFIG.get_or_init(|| {
                isolate_dns_client_config(
                    default_base_client_config(),
                    vec![H2_ALPN.to_vec(), HTTP11_ALPN.to_vec()],
                )
            })),
            Some(base) => Arc::clone(self.doh_config.get_or_init(|| {
                let mut http_alpns: Vec<Vec<u8>> = Vec::new();
                for proto in &base.alpn_protocols {
                    if matches!(proto.as_slice(), H2_ALPN | HTTP11_ALPN)
                        && !http_alpns.contains(proto)
                    {
                        http_alpns.push(proto.clone());
                    }
                }
                let alpns = if http_alpns.is_empty() {
                    vec![H2_ALPN.to_vec(), HTTP11_ALPN.to_vec()]
                } else {
                    http_alpns
                };
                isolate_dns_client_config(base, alpns)
            })),
        }
    }

    /// Return the DoQ-isolated `rustls::ClientConfig` advertising ONLY the
    /// `doq` ALPN token (RFC 9250 §§4.1, 8.1), with session resumption and
    /// 0-RTT early data disabled (RFC 9250 §§7.1–7.2) and `check_selected_alpn`
    /// enforced.
    #[cfg(feature = "doq")]
    pub(crate) fn doq_client_config(&self) -> &rustls::ClientConfig {
        match &self.base {
            None => DEFAULT_DOQ_CONFIG.get_or_init(|| {
                isolate_dns_client_config_value(
                    default_base_client_config(),
                    vec![DOQ_ALPN.to_vec()],
                )
            }),
            Some(base) => self
                .doq_config
                .get_or_init(|| isolate_dns_client_config_value(base, vec![DOQ_ALPN.to_vec()])),
        }
    }

    /// Return the DoH3-isolated `rustls::ClientConfig` advertising ONLY the
    /// `h3` ALPN token (RFC 9114 §3.1), with cross-protocol session resumption
    /// and 0-RTT early data disabled (RFC 8484 §8.2) and `check_selected_alpn`
    /// enforced.
    #[cfg(feature = "doh3")]
    pub(crate) fn doh3_client_config(&self) -> &rustls::ClientConfig {
        match &self.base {
            None => DEFAULT_DOH3_CONFIG.get_or_init(|| {
                isolate_dns_client_config_value(
                    default_base_client_config(),
                    vec![DOH3_ALPN.to_vec()],
                )
            }),
            Some(base) => self
                .doh3_config
                .get_or_init(|| isolate_dns_client_config_value(base, vec![DOH3_ALPN.to_vec()])),
        }
    }
}

fn isolate_dns_client_config_value(
    base: &rustls::ClientConfig,
    alpn_protocols: Vec<Vec<u8>>,
) -> rustls::ClientConfig {
    let mut cfg = base.clone();
    cfg.alpn_protocols = alpn_protocols;
    cfg.check_selected_alpn = true;
    cfg.enable_early_data = false;
    // Isolate encrypted DNS from origin / cross-protocol TLS resumption stores
    // (`ClientSessionMemoryCache` keys tickets solely by `ServerName`, ignoring
    // port and ALPN — RFC 8484 §8.2).
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg
}

#[cfg(any(feature = "dot", feature = "doh"))]
fn isolate_dns_client_config(
    base: &rustls::ClientConfig,
    alpn_protocols: Vec<Vec<u8>>,
) -> Arc<rustls::ClientConfig> {
    Arc::new(isolate_dns_client_config_value(base, alpn_protocols))
}

#[cfg(any(feature = "dot", feature = "doh"))]
pub(super) fn classify_rustls_in_io(err: &io::Error) -> Option<DnsTlsKind> {
    crate::error::io_error_payload::<rustls::Error>(err).map(classify_rustls_error)
}

#[cfg(any(feature = "dot", feature = "doh"))]
fn classify_rustls_error(err: &rustls::Error) -> DnsTlsKind {
    match err {
        rustls::Error::InvalidCertificate(_)
        | rustls::Error::InvalidCertRevocationList(_)
        | rustls::Error::NoCertificatesPresented => DnsTlsKind::Certificate,
        rustls::Error::AlertReceived(rustls::AlertDescription::NoApplicationProtocol)
        | rustls::Error::NoApplicationProtocol
        | rustls::Error::PeerMisbehaved(
            rustls::PeerMisbehaved::SelectedUnofferedApplicationProtocol,
        ) => DnsTlsKind::AlpnMismatch,
        rustls::Error::AlertReceived(alert) => DnsTlsKind::PeerAlert(u8::from(*alert)),
        _ => DnsTlsKind::Handshake,
    }
}

/// Classify a TLS handshake `io::Error`, distinguishing genuine TLS/certificate/
/// ALPN/SNI errors (`Tls`, permanent) from transient TCP peer drops or socket
/// resets during handshake (`UnexpectedEof` / `Io`, transient).
#[cfg(any(feature = "dot", feature = "doh"))]
fn map_tls_handshake_error(err: io::Error) -> DnsError {
    if let Some(kind) = classify_rustls_in_io(&err) {
        DnsError::Tls {
            kind,
            message: err.to_string(),
        }
    } else if err.kind() == io::ErrorKind::InvalidInput {
        DnsError::Tls {
            kind: DnsTlsKind::InvalidInput,
            message: err.to_string(),
        }
    } else if err.kind() == io::ErrorKind::InvalidData {
        DnsError::Tls {
            kind: DnsTlsKind::Handshake,
            message: err.to_string(),
        }
    } else if err.kind() == io::ErrorKind::UnexpectedEof {
        DnsError::UnexpectedEof
    } else {
        DnsError::from_io(&err)
    }
}

/// Establish a TCP connection to `server_addr` on transport `T` and immediately
/// complete a verified TLS handshake for a pre-validated `server_name` using
/// `client_config`.
///
/// Never falls back to cleartext on failure.
#[cfg(any(feature = "dot", feature = "doh"))]
pub(super) async fn connect_dns_tls<T: DnsTransport>(
    server_addr: SocketAddr,
    server_name: rustls::pki_types::ServerName<'static>,
    client_config: Arc<rustls::ClientConfig>,
) -> Result<TlsStream<T::TcpStream>, DnsError> {
    let tcp_stream = T::tcp_connect(server_addr)
        .await
        .map_err(|err| DnsError::connect_io(&err))?;

    //= references/rfc/rfc7858.txt#section-3.1
    //# The first data exchange on this TCP
    //# connection MUST be the client and server initiating a TLS handshake
    //# using the procedure described in [RFC5246].
    //= references/rfc/rfc7858.txt#section-3.1
    //# DNS clients MUST NOT send and DNS servers MUST NOT
    //# respond to cleartext DNS messages on any port used for DNS over TLS
    //# (including, for example, after a failed TLS handshake).
    //= references/rfc/rfc8310.txt#section-5.1
    //# A DNS client MUST NOT fall back from Strict Privacy to
    //# Opportunistic Privacy during the resolution of a given query, as this
    //# could invalidate the protection offered against attackers.
    //= references/rfc/rfc8310.txt#section-6.6
    //# A DNS client requiring Strict Privacy MUST only attempt to connect to
    //# DNS servers for which at least one piece of authentication
    //# information is known.  The client MUST use the available verification
    //# mechanisms described in Section 8 to authenticate the server and MUST
    //# abort connections to a server when no verification mechanism
    //# succeeds.
    //= references/rfc/rfc8310.txt#section-8.1
    //# In order to ensure proper
    //# authentication, DNS clients MUST verify the entire certification path
    //# per [RFC5280].
    RustlsConnector::connect_with_config(client_config, server_name, tcp_stream)
        .await
        .map_err(map_tls_handshake_error)
}

/// Verify the ALPN protocol negotiated on a DoT TLS session.
///
/// Accepts `Some(b"dot")` or `None` (for servers that do not echo ALPN), and
/// rejects any non-`dot` protocol token.
#[cfg(feature = "dot")]
pub(super) fn verify_dot_alpn(alpn: Option<&[u8]>) -> Result<(), DnsError> {
    match alpn {
        None | Some(DOT_ALPN) => Ok(()),
        Some(other) => Err(DnsError::Tls {
            kind: DnsTlsKind::AlpnMismatch,
            message: format!(
                "unexpected ALPN protocol `{}` negotiated for DNS-over-TLS",
                String::from_utf8_lossy(other)
            ),
        }),
    }
}

/// Verify the ALPN protocol negotiated on a DoH TLS session and select the
/// matching HTTP protocol version (`h2` -> HTTP/2, `http/1.1` or absent ->
/// HTTP/1.1; any other token is rejected).
#[cfg(feature = "doh")]
pub(super) fn verify_doh_alpn(alpn: Option<&[u8]>) -> Result<DohHttpVersion, DnsError> {
    match alpn {
        Some(H2_ALPN) => Ok(DohHttpVersion::Http2),
        None | Some(HTTP11_ALPN) => Ok(DohHttpVersion::Http1),
        Some(other) => Err(DnsError::Tls {
            kind: DnsTlsKind::AlpnMismatch,
            message: format!(
                "unexpected ALPN protocol `{}` negotiated for DNS-over-HTTPS",
                String::from_utf8_lossy(other)
            ),
        }),
    }
}

#[cfg(test)]
mod tests {
    #[cfg(any(feature = "dot", feature = "doh"))]
    use super::super::transport::TestAsyncIoTransport;
    use super::*;

    #[cfg(feature = "doh3")]
    #[test]
    fn doh3_client_config_sets_only_h3_alpn_and_disables_resumption_and_early_data() {
        let default_tls = DnsTlsConfig::default_lazy();
        let other_default_tls = DnsTlsConfig::default_lazy();
        let doh3_default = default_tls.doh3_client_config();
        assert_eq!(doh3_default.alpn_protocols, vec![b"h3".to_vec()]);
        assert!(doh3_default.check_selected_alpn);
        assert!(!doh3_default.enable_early_data);
        assert!(std::ptr::eq(doh3_default, default_tls.doh3_client_config()));
        assert!(std::ptr::eq(
            doh3_default,
            other_default_tls.doh3_client_config()
        ));

        let mut connector = RustlsConnector::with_webpki_roots();
        connector.config_mut().alpn_protocols =
            vec![b"h2".to_vec(), b"doq".to_vec(), b"dot".to_vec()];
        connector.config_mut().enable_early_data = true;
        connector.config_mut().check_selected_alpn = false;
        let custom_tls = DnsTlsConfig::from_connector(&connector);
        let doh3_cfg = custom_tls.doh3_client_config();
        assert_eq!(doh3_cfg.alpn_protocols, vec![b"h3".to_vec()]);
        assert!(doh3_cfg.check_selected_alpn);
        assert!(!doh3_cfg.enable_early_data);
        assert_eq!(
            format!("{:?}", doh3_cfg.resumption),
            format!("{:?}", rustls::client::Resumption::disabled())
        );
    }

    #[cfg(feature = "doq")]
    #[test]
    fn doq_client_config_sets_only_doq_alpn_and_disables_resumption_and_early_data() {
        let default_tls = DnsTlsConfig::default_lazy();
        let other_default_tls = DnsTlsConfig::default_lazy();
        let doq_default = default_tls.doq_client_config();
        assert_eq!(doq_default.alpn_protocols, vec![b"doq".to_vec()]);
        assert!(doq_default.check_selected_alpn);
        assert!(!doq_default.enable_early_data);
        assert!(std::ptr::eq(doq_default, default_tls.doq_client_config()));
        assert!(std::ptr::eq(
            doq_default,
            other_default_tls.doq_client_config()
        ));

        let mut connector = RustlsConnector::with_webpki_roots();
        connector.config_mut().alpn_protocols = vec![b"h2".to_vec(), b"dot".to_vec()];
        connector.config_mut().enable_early_data = true;
        connector.config_mut().check_selected_alpn = false;
        let custom_tls = DnsTlsConfig::from_connector(&connector);
        let doq_cfg = custom_tls.doq_client_config();
        assert_eq!(doq_cfg.alpn_protocols, vec![b"doq".to_vec()]);
        assert!(doq_cfg.check_selected_alpn);
        assert!(!doq_cfg.enable_early_data);
        assert_eq!(
            format!("{:?}", doq_cfg.resumption),
            format!("{:?}", rustls::client::Resumption::disabled())
        );
    }

    #[cfg(feature = "dot")]
    #[test]
    fn dot_client_config_sets_only_dot_alpn_and_strips_http_alpns() {
        let default_tls = DnsTlsConfig::default_lazy();
        let other_default_tls = DnsTlsConfig::default_lazy();
        let dot_default = default_tls.dot_client_config();
        assert_eq!(dot_default.alpn_protocols, vec![b"dot".to_vec()]);
        // Shared process-wide `OnceLock` returns the exact same `Arc` across resolvers.
        assert!(Arc::ptr_eq(&dot_default, &default_tls.dot_client_config()));
        assert!(Arc::ptr_eq(
            &dot_default,
            &other_default_tls.dot_client_config()
        ));

        let mut connector = RustlsConnector::with_webpki_roots();
        connector.config_mut().alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        connector.config_mut().enable_early_data = true;
        connector.config_mut().check_selected_alpn = false;
        let custom_tls = DnsTlsConfig::from_connector(&connector);
        let dot_cfg = custom_tls.dot_client_config();
        assert_eq!(dot_cfg.alpn_protocols, vec![b"dot".to_vec()]);
        assert!(dot_cfg.check_selected_alpn);
        assert!(!dot_cfg.enable_early_data);
        assert_eq!(
            format!("{:?}", dot_cfg.resumption),
            format!("{:?}", rustls::client::Resumption::disabled())
        );
    }

    #[cfg(feature = "doh")]
    #[test]
    fn doh_client_config_defaults_to_h2_http11_preserves_http_subset_and_strips_non_http() {
        let default_tls = DnsTlsConfig::default_lazy();
        let other_default_tls = DnsTlsConfig::default_lazy();
        let doh_default = default_tls.doh_client_config();
        assert_eq!(
            doh_default.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        assert!(doh_default.check_selected_alpn);
        assert!(!doh_default.enable_early_data);
        assert!(Arc::ptr_eq(&doh_default, &default_tls.doh_client_config()));
        assert!(Arc::ptr_eq(
            &doh_default,
            &other_default_tls.doh_client_config()
        ));

        // Caller's HTTP/1.1-only subset is preserved while non-HTTP tokens are stripped,
        // early data is disabled, check_selected_alpn is enforced, and resumption is isolated.
        let mut h1_only = RustlsConnector::with_webpki_roots();
        h1_only.config_mut().alpn_protocols =
            vec![b"dot".to_vec(), b"http/1.1".to_vec(), b"http/1.1".to_vec()];
        h1_only.config_mut().enable_early_data = true;
        h1_only.config_mut().check_selected_alpn = false;
        let custom_h1 = DnsTlsConfig::from_connector(&h1_only);
        let doh_h1 = custom_h1.doh_client_config();
        assert_eq!(doh_h1.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert!(doh_h1.check_selected_alpn);
        assert!(!doh_h1.enable_early_data);
        assert_eq!(
            format!("{:?}", doh_h1.resumption),
            format!("{:?}", rustls::client::Resumption::disabled())
        );

        // Duplicate HTTP ALPNs are deduplicated preserving order.
        let mut dup_http = RustlsConnector::with_webpki_roots();
        dup_http.config_mut().alpn_protocols = vec![
            b"h2".to_vec(),
            b"dot".to_vec(),
            b"h2".to_vec(),
            b"http/1.1".to_vec(),
            b"http/1.1".to_vec(),
        ];
        let custom_dup = DnsTlsConfig::from_connector(&dup_http);
        assert_eq!(
            custom_dup.doh_client_config().alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );

        // If caller configured only non-HTTP ALPNs, fall back to standard DoH ALPNs.
        let mut non_http = RustlsConnector::with_webpki_roots();
        non_http.config_mut().alpn_protocols = vec![b"dot".to_vec()];
        let custom_fallback = DnsTlsConfig::from_connector(&non_http);
        assert_eq!(
            custom_fallback.doh_client_config().alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }

    #[cfg(feature = "dot")]
    #[test]
    fn verify_dot_alpn_accepts_dot_or_none_and_rejects_other() {
        assert!(verify_dot_alpn(None).is_ok());
        assert!(verify_dot_alpn(Some(b"dot")).is_ok());
        let err = verify_dot_alpn(Some(b"h2")).unwrap_err();
        assert!(matches!(
            err,
            DnsError::Tls {
                kind: DnsTlsKind::AlpnMismatch,
                ..
            }
        ));
    }

    #[cfg(feature = "doh")]
    #[test]
    fn verify_doh_alpn_selects_http2_or_http1_and_rejects_other() {
        assert_eq!(verify_doh_alpn(Some(b"h2")).unwrap(), DohHttpVersion::Http2);
        assert_eq!(
            verify_doh_alpn(Some(b"http/1.1")).unwrap(),
            DohHttpVersion::Http1
        );
        assert_eq!(verify_doh_alpn(None).unwrap(), DohHttpVersion::Http1);
        let err = verify_doh_alpn(Some(b"dot")).unwrap_err();
        assert!(matches!(
            err,
            DnsError::Tls {
                kind: DnsTlsKind::AlpnMismatch,
                ..
            }
        ));
    }

    #[cfg(any(feature = "dot", feature = "doh"))]
    #[test]
    fn connect_dns_tls_maps_tcp_connect_failure_to_connect_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_addr = listener.local_addr().unwrap();
        drop(listener);

        let tls = DnsTlsConfig::default_lazy();
        #[cfg(feature = "dot")]
        let cfg = tls.dot_client_config();
        #[cfg(all(not(feature = "dot"), feature = "doh"))]
        let cfg = tls.doh_client_config();

        let server_name = rustls::pki_types::ServerName::try_from("dns.example.test").unwrap();
        let err = match smol::block_on(connect_dns_tls::<TestAsyncIoTransport>(
            closed_addr,
            server_name,
            cfg,
        )) {
            Ok(_) => panic!("expected TCP connect failure against closed port"),
            Err(err) => err,
        };
        assert!(matches!(err, DnsError::Connect { .. }));
    }

    #[cfg(any(feature = "dot", feature = "doh"))]
    #[test]
    fn map_tls_handshake_error_separates_transient_transport_drops_from_tls_failures() {
        // Raw EOF / socket reset without a rustls::Error source -> transient.
        assert!(matches!(
            map_tls_handshake_error(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TLS handshake: peer closed connection"
            )),
            DnsError::UnexpectedEof
        ));
        assert!(matches!(
            map_tls_handshake_error(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "connection reset by peer"
            )),
            DnsError::Io { .. }
        ));

        // Genuine rustls errors and InvalidData / InvalidInput -> permanent Tls with structured kind.
        assert!(matches!(
            map_tls_handshake_error(io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::NoApplicationProtocol
            )),
            DnsError::Tls {
                kind: DnsTlsKind::AlpnMismatch,
                ..
            }
        ));
        assert!(matches!(
            map_tls_handshake_error(io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::AlertReceived(rustls::AlertDescription::NoApplicationProtocol)
            )),
            DnsError::Tls {
                kind: DnsTlsKind::AlpnMismatch,
                ..
            }
        ));
        assert!(matches!(
            map_tls_handshake_error(io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::PeerMisbehaved(
                    rustls::PeerMisbehaved::SelectedUnofferedApplicationProtocol
                )
            )),
            DnsError::Tls {
                kind: DnsTlsKind::AlpnMismatch,
                ..
            }
        ));
        assert!(matches!(
            map_tls_handshake_error(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure)
            )),
            DnsError::Tls {
                kind: DnsTlsKind::PeerAlert(40),
                ..
            }
        ));
        assert!(matches!(
            map_tls_handshake_error(io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::InvalidCertificate(rustls::CertificateError::Expired)
            )),
            DnsError::Tls {
                kind: DnsTlsKind::Certificate,
                ..
            }
        ));
        assert!(matches!(
            map_tls_handshake_error(io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::NoCertificatesPresented
            )),
            DnsError::Tls {
                kind: DnsTlsKind::Certificate,
                ..
            }
        ));
        // Boxed, Arc-wrapped, Arc<dyn Error>, and nested io::Error rustls payloads are preserved.
        let boxed = io::Error::other(Box::new(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer,
        )));
        assert_eq!(classify_rustls_in_io(&boxed), Some(DnsTlsKind::Certificate));
        let arced = io::Error::other(Arc::new(rustls::Error::AlertReceived(
            rustls::AlertDescription::BadCertificate,
        )));
        assert_eq!(
            classify_rustls_in_io(&arced),
            Some(DnsTlsKind::PeerAlert(42))
        );
        let shared_dyn: Arc<dyn std::error::Error + Send + Sync> =
            Arc::new(rustls::Error::NoApplicationProtocol);
        let dyn_wrapped = io::Error::other(shared_dyn);
        assert_eq!(
            classify_rustls_in_io(&dyn_wrapped),
            Some(DnsTlsKind::AlpnMismatch)
        );
        let nested_io = io::Error::other(io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName),
        ));
        assert_eq!(
            classify_rustls_in_io(&nested_io),
            Some(DnsTlsKind::Certificate)
        );
        assert!(matches!(
            map_tls_handshake_error(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid DNS server name"
            )),
            DnsError::Tls {
                kind: DnsTlsKind::InvalidInput,
                ..
            }
        ));

        // Live loopback peer that accepts TCP and drops immediately before ServerHello -> UnexpectedEof.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                match listener.accept() {
                    Ok((_sock, _)) => return,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        if std::time::Instant::now() >= deadline {
                            return;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(2));
                    }
                    Err(_) => return,
                }
            }
        });
        let tls = DnsTlsConfig::default_lazy();
        #[cfg(feature = "dot")]
        let cfg = tls.dot_client_config();
        #[cfg(all(not(feature = "dot"), feature = "doh"))]
        let cfg = tls.doh_client_config();

        let server_name = rustls::pki_types::ServerName::try_from("dns.example.test").unwrap();
        let live_err = match smol::block_on(connect_dns_tls::<TestAsyncIoTransport>(
            addr,
            server_name,
            cfg,
        )) {
            Ok(_) => panic!("expected EOF when peer drops during TLS handshake"),
            Err(err) => err,
        };
        peer.join().unwrap();
        assert!(
            matches!(live_err, DnsError::UnexpectedEof | DnsError::Io { .. }),
            "expected transient EOF/Io on abrupt peer close during TLS handshake, got {live_err:?}"
        );
    }

    #[cfg(any(feature = "dot", feature = "doh"))]
    #[test]
    fn connect_dns_tls_ip_literal_verifies_ip_san_and_rejects_mismatched_or_dns_only_sans() {
        crate::tls::install_default_crypto_provider();
        let mut ca_params = rcgen::CertificateParams::new(vec!["DNS Test CA".into()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .key_usages
            .push(rcgen::KeyUsagePurpose::KeyCertSign);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

        let connector = RustlsConnector::with_extra_roots(&[crate::tls::Certificate::from_der(
            ca_cert.der().to_vec(),
        )]);
        let dns_tls = DnsTlsConfig::from_connector(&connector);

        let protocols: Vec<(&str, Arc<rustls::ClientConfig>, &'static [u8])> = vec![
            #[cfg(feature = "dot")]
            ("dot", dns_tls.dot_client_config(), DOT_ALPN),
            #[cfg(feature = "doh")]
            ("doh", dns_tls.doh_client_config(), HTTP11_ALPN),
        ];

        let mut ip_cases: Vec<(&str, &str, &str, Vec<rcgen::SanType>, bool)> = vec![
            (
                "IPv4 matching SAN",
                "127.0.0.1:0",
                "127.0.0.1",
                vec![rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap())],
                true,
            ),
            (
                "IPv4 wrong SAN",
                "127.0.0.1:0",
                "127.0.0.1",
                vec![rcgen::SanType::IpAddress("127.0.0.2".parse().unwrap())],
                false,
            ),
            (
                "IPv4 DNS-only SAN including dNSName 127.0.0.1",
                "127.0.0.1:0",
                "127.0.0.1",
                vec![
                    rcgen::SanType::DnsName("localhost".try_into().unwrap()),
                    rcgen::SanType::DnsName("127.0.0.1".try_into().unwrap()),
                ],
                false,
            ),
        ];
        if std::net::TcpListener::bind("[::1]:0").is_ok() {
            ip_cases.extend([
                (
                    "IPv6 matching SAN",
                    "[::1]:0",
                    "[::1]",
                    vec![rcgen::SanType::IpAddress("::1".parse().unwrap())],
                    true,
                ),
                (
                    "IPv6 wrong SAN",
                    "[::1]:0",
                    "[::1]",
                    vec![rcgen::SanType::IpAddress("::2".parse().unwrap())],
                    false,
                ),
                (
                    "IPv6 DNS-only SAN",
                    "[::1]:0",
                    "[::1]",
                    vec![rcgen::SanType::DnsName("localhost".try_into().unwrap())],
                    false,
                ),
            ]);
        }

        for (proto_label, client_cfg, alpn) in &protocols {
            for (label, bind_addr, raw_server_name, sans, should_succeed) in &ip_cases {
                let server_name = crate::dns::config::parse_tls_server_name(raw_server_name)
                    .unwrap()
                    .to_pki_server_name();
                let mut leaf_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
                leaf_params.is_ca = rcgen::IsCa::NoCa;
                leaf_params.subject_alt_names = sans.clone();
                let leaf_key = rcgen::KeyPair::generate().unwrap();
                let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

                let mut srv_cfg =
                    rustls::ServerConfig::builder_with_provider(crate::tls::crypto_provider())
                        .with_protocol_versions(&[&rustls::version::TLS13])
                        .expect("TLS 1.3")
                        .with_no_client_auth()
                        .with_single_cert(
                            vec![rustls::pki_types::CertificateDer::from(
                                leaf_cert.der().to_vec(),
                            )],
                            rustls::pki_types::PrivateKeyDer::Pkcs8(
                                leaf_key.serialize_der().into(),
                            ),
                        )
                        .unwrap();
                srv_cfg.alpn_protocols = vec![alpn.to_vec()];
                let srv_cfg = Arc::new(srv_cfg);

                let listener = std::net::TcpListener::bind(bind_addr).unwrap();
                listener.set_nonblocking(true).unwrap();
                let addr = listener.local_addr().unwrap();
                let peer = std::thread::spawn(move || {
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                    loop {
                        match listener.accept() {
                            Ok((mut sock, _)) => {
                                let _ = sock.set_nonblocking(false);
                                let _ = sock.set_nodelay(true);
                                let mut conn = rustls::ServerConnection::new(srv_cfg).unwrap();
                                let _ = conn.complete_io(&mut sock);
                                return Some(conn.server_name().map(str::to_owned));
                            }
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                                if std::time::Instant::now() >= deadline {
                                    return None;
                                }
                                std::thread::sleep(std::time::Duration::from_millis(2));
                            }
                            Err(_) => return None,
                        }
                    }
                });

                let result = smol::block_on(connect_dns_tls::<TestAsyncIoTransport>(
                    addr,
                    server_name,
                    Arc::clone(client_cfg),
                ));
                let observed_sni = peer.join().unwrap();
                assert_eq!(
                    observed_sni,
                    Some(None),
                    "{proto_label} / {label}: IP literal must omit SNI per RFC 6066 §3"
                );

                if *should_succeed {
                    let stream = result.unwrap_or_else(|e| {
                        panic!("{proto_label} / {label} must succeed, got {e:?}")
                    });
                    assert_eq!(stream.tls_connection().alpn_protocol(), Some(*alpn));
                } else {
                    let err = match result {
                        Ok(_) => {
                            panic!("{proto_label} / {label} must fail certificate verification")
                        }
                        Err(err) => err,
                    };
                    assert!(
                        matches!(
                            err,
                            DnsError::Tls {
                                kind: DnsTlsKind::Certificate,
                                ..
                            }
                        ),
                        "{proto_label} / {label}: expected DnsError::Tls(Certificate), got {err:?}"
                    );
                }
            }
        }
    }
}
