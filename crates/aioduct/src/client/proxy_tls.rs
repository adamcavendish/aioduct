use crate::error::AioductError;
use crate::proxy::{ProxyEstablishmentPlan, ProxyScheme};
use crate::tls::{RustlsConnector, TlsError, TlsStream};

fn http1_connector(connector: &RustlsConnector) -> RustlsConnector {
    let mut connector = connector.clone();
    let config = connector.config_mut();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.enable_early_data = false;
    // Isolate HTTPS proxy TLS from origin session caches so proxy handshakes
    // neither resume origin sessions nor evict cached origin TLS 1.3 tickets.
    config.resumption = rustls::client::Resumption::disabled();
    connector
}

fn validate_http1_alpn_protocol(alpn: Option<&[u8]>) -> Result<(), AioductError> {
    match alpn {
        Some(b"http/1.1") => Ok(()),
        Some(protocol) => Err(AioductError::Tls(TlsError::AlpnMismatch {
            message: format!(
                "HTTPS proxy negotiated unsupported ALPN protocol `{}`; textual CONNECT requires `http/1.1`",
                String::from_utf8_lossy(protocol)
            ),
        })),
        // RFC 7301 leaves ALPN optional. Because this connector advertises only
        // HTTP/1.1, no negotiated protocol falls back to HTTP/1.1 semantics.
        None => Ok(()),
    }
}

fn validate_http1_alpn<S>(stream: &TlsStream<S>) -> Result<(), AioductError> {
    validate_http1_alpn_protocol(stream.tls_connection().alpn_protocol())
}

pub(super) fn preflight_https_proxy_hops(
    connector: &RustlsConnector,
    plan: &ProxyEstablishmentPlan,
) -> Result<(), AioductError> {
    for hop in [Some(plan.first()), plan.second()].into_iter().flatten() {
        if hop.scheme() == &ProxyScheme::Https {
            connector
                .preflight_https_proxy(hop.endpoint().host())
                .map_err(|error| AioductError::Tls(TlsError::from_handshake_io_error(&error)))?;
        }
    }
    Ok(())
}

pub(super) async fn connect<S>(
    connector: &RustlsConnector,
    host: &str,
    stream: S,
) -> Result<TlsStream<S>, AioductError>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin,
{
    let connector = http1_connector(connector);
    let stream = connector
        .connect_https_proxy(host, stream)
        .await
        .map_err(|error| AioductError::Tls(TlsError::from_handshake_io_error(&error)))?;
    validate_http1_alpn(&stream)?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use std::marker::PhantomData;
    use std::rc::Rc;
    use std::sync::Arc;

    use futures_util::FutureExt as _;
    use hyper::rt::Read as _;
    use tokio::io::AsyncWriteExt;

    use crate::pool::ProtocolHint;
    use crate::proxy::{ProxyChain, ProxyConfig, ProxyDispatchRoute};

    use super::*;

    #[derive(Debug)]
    struct PanicOnProxyTlsIo<M = ()>(PhantomData<M>);

    impl PanicOnProxyTlsIo<()> {
        fn send() -> Self {
            Self(PhantomData)
        }
    }

    impl PanicOnProxyTlsIo<Rc<()>> {
        fn local() -> Self {
            Self(PhantomData)
        }
    }

    impl<M> Unpin for PanicOnProxyTlsIo<M> {}

    impl<M> hyper::rt::Read for PanicOnProxyTlsIo<M> {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: hyper::rt::ReadBufCursor<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            panic!("proxy TLS preflight rejection must happen before reading from the transport")
        }
    }

    impl<M> hyper::rt::Write for PanicOnProxyTlsIo<M> {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            panic!("proxy TLS preflight rejection must happen before writing to the transport")
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            panic!("proxy TLS preflight rejection must happen before flushing the transport")
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            panic!("proxy TLS preflight rejection must happen before shutting down the transport")
        }
    }

    fn assert_send<F: Future + Send>(fut: F) -> F {
        fut
    }

    fn proxy_plan(proxies: Vec<ProxyConfig>) -> ProxyEstablishmentPlan {
        let origin = "https://origin.example/".parse().unwrap();
        let chain = ProxyChain::new(proxies);
        ProxyDispatchRoute::resolve(&origin, Some(&chain), None, ProtocolHint::Http1, None)
            .unwrap()
            .establishment_plan()
            .unwrap()
            .expect("proxy plan")
    }

    #[cfg(feature = "rustls-aws-lc-rs")]
    fn ech_grease_connector() -> RustlsConnector {
        use rustls::crypto::hpke::Hpke as _;

        let hpke = rustls::crypto::aws_lc_rs::hpke::DH_KEM_P256_HKDF_SHA256_AES_128;
        let (placeholder_key, _) = hpke.generate_key_pair().expect("HPKE key pair");
        let ech_mode = rustls::client::EchMode::Grease(rustls::client::EchGreaseConfig::new(
            hpke,
            placeholder_key,
        ));
        let root_store =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = rustls::ClientConfig::builder_with_provider(crate::tls::crypto_provider())
            .with_ech(ech_mode)
            .expect("ECH config")
            .with_root_certificates(root_store)
            .with_no_client_auth();
        RustlsConnector::new(Arc::new(config))
    }

    #[cfg(feature = "rustls-aws-lc-rs")]
    fn assert_ech_proxy_rejection(error: AioductError) {
        assert!(
            matches!(error, AioductError::Tls(ref source) if source.to_string().contains("cannot inherit an ECH-enabled origin configuration")),
            "{error}"
        );
    }

    #[test]
    fn validate_http1_alpn_protocol_accepts_http1_and_none_and_rejects_others() {
        assert!(validate_http1_alpn_protocol(Some(b"http/1.1")).is_ok());
        assert!(validate_http1_alpn_protocol(None).is_ok());

        let h2_err = validate_http1_alpn_protocol(Some(b"h2")).unwrap_err();
        assert!(matches!(
            h2_err,
            AioductError::Tls(ref err)
                if err.to_string().contains("unsupported ALPN protocol `h2`")
        ));

        let non_utf8_err = validate_http1_alpn_protocol(Some(b"\xff\xfe")).unwrap_err();
        assert!(matches!(
            non_utf8_err,
            AioductError::Tls(ref err)
                if err.to_string().contains("textual CONNECT requires `http/1.1`")
        ));
    }

    #[test]
    fn preflight_https_proxy_hops_validates_single_and_two_hop_chains() {
        crate::tls::install_default_crypto_provider();
        let connector = RustlsConnector::danger_accept_invalid_certs();

        // RFC 1035 limits DNS labels to 63 bytes; rustls ServerName rejects a 64-byte label.
        let oversized_label = "a".repeat(64);
        let oversized_http = format!("http://{oversized_label}.example:8080");
        let oversized_https = format!("https://{oversized_label}.example:8443");

        // Non-HTTPS hops must be skipped even when their hostname is not a valid TLS ServerName.
        let http_only_oversized = proxy_plan(vec![ProxyConfig::http(&oversized_http).unwrap()]);
        assert!(preflight_https_proxy_hops(&connector, &http_only_oversized).is_ok());

        let chained_http_oversized_then_https = proxy_plan(vec![
            ProxyConfig::http(&oversized_http).unwrap(),
            ProxyConfig::https("https://proxy2.example:8443").unwrap(),
        ]);
        assert!(preflight_https_proxy_hops(&connector, &chained_http_oversized_then_https).is_ok());

        let single_https = proxy_plan(vec![
            ProxyConfig::https("https://proxy.example:8443").unwrap(),
        ]);
        assert!(preflight_https_proxy_hops(&connector, &single_https).is_ok());

        let chained_https_https = proxy_plan(vec![
            ProxyConfig::https("https://proxy1.example:8443").unwrap(),
            ProxyConfig::https("https://proxy2.example:8443").unwrap(),
        ]);
        assert!(preflight_https_proxy_hops(&connector, &chained_https_https).is_ok());

        let invalid_single_https = proxy_plan(vec![ProxyConfig::https(&oversized_https).unwrap()]);
        assert!(matches!(
            preflight_https_proxy_hops(&connector, &invalid_single_https),
            Err(AioductError::Tls(_))
        ));

        let invalid_second_hop_after_http = proxy_plan(vec![
            ProxyConfig::http("http://proxy1.example:8080").unwrap(),
            ProxyConfig::https(&oversized_https).unwrap(),
        ]);
        assert!(matches!(
            preflight_https_proxy_hops(&connector, &invalid_second_hop_after_http),
            Err(AioductError::Tls(_))
        ));

        let invalid_second_hop_after_https = proxy_plan(vec![
            ProxyConfig::https("https://proxy1.example:8443").unwrap(),
            ProxyConfig::https(&oversized_https).unwrap(),
        ]);
        assert!(matches!(
            preflight_https_proxy_hops(&connector, &invalid_second_hop_after_https),
            Err(AioductError::Tls(_))
        ));

        let invalid_first_hop_before_https = proxy_plan(vec![
            ProxyConfig::https(&oversized_https).unwrap(),
            ProxyConfig::https("https://proxy2.example:8443").unwrap(),
        ]);
        assert!(matches!(
            preflight_https_proxy_hops(&connector, &invalid_first_hop_before_https),
            Err(AioductError::Tls(_))
        ));
    }

    #[test]
    fn proxy_tls_connect_is_send_for_send_streams_and_accepts_local_streams() {
        crate::tls::install_default_crypto_provider();
        let connector = RustlsConnector::danger_accept_invalid_certs();

        let send_result = assert_send(connect(&connector, "", PanicOnProxyTlsIo::send()))
            .now_or_never()
            .expect("invalid server name rejection must not yield");
        assert!(matches!(send_result, Err(AioductError::Tls(_))));

        let local_result = connect(&connector, "", PanicOnProxyTlsIo::local())
            .now_or_never()
            .expect("invalid server name rejection must not yield");
        assert!(matches!(local_result, Err(AioductError::Tls(_))));
    }

    #[test]
    fn proxy_connector_advertises_only_http1() {
        crate::tls::install_default_crypto_provider();
        let connector = RustlsConnector::danger_accept_invalid_certs();

        let connector = http1_connector(&connector);

        assert_eq!(
            connector.config().alpn_protocols,
            vec![b"http/1.1".to_vec()]
        );
        assert!(!connector.config().enable_early_data);
        assert_eq!(
            format!("{:?}", connector.config().resumption),
            format!("{:?}", rustls::client::Resumption::disabled())
        );
    }

    #[tokio::test]
    async fn proxy_tls_connect_disables_resumption_without_evicting_origin_tickets() {
        crate::tls::install_default_crypto_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key_der =
            rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

        let mut srv_cfg =
            rustls::ServerConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der)
                .unwrap();
        srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        // Issue exactly one TLS 1.3 ticket per handshake so any accidental ticket
        // consumption by the proxy handshake would prevent origin resumption.
        srv_cfg.send_tls13_tickets = 1;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));

        let mut connector = RustlsConnector::with_extra_roots_versioned(
            &[crate::tls::Certificate::from_der(cert_der.to_vec())],
            &[&rustls::version::TLS13],
        );
        connector.config_mut().alpn_protocols = vec![b"http/1.1".to_vec()];
        connector.config_mut().enable_early_data = true;

        // 1. Origin handshake establishes a single cached TLS 1.3 ticket for "localhost".
        let (c1, s1) = tokio::io::duplex(16384);
        let acceptor1 = acceptor.clone();
        let srv1 = tokio::spawn(async move {
            let mut tls = acceptor1.accept(s1).await.unwrap();
            tls.write_all(b"origin-ticket").await.unwrap();
            tls.flush().await.unwrap();
            tls
        });
        let mut origin1 = connector
            .connect_stream("localhost", aioduct_test_server::TokioIo::new(c1))
            .await
            .unwrap();
        assert_eq!(
            origin1.tls_connection().handshake_kind(),
            Some(rustls::HandshakeKind::Full)
        );
        let mut buf = [0u8; 32];
        let mut read_buf = hyper::rt::ReadBuf::new(&mut buf);
        std::future::poll_fn(|cx| {
            std::pin::Pin::new(&mut origin1).poll_read(cx, read_buf.unfilled())
        })
        .await
        .unwrap();
        assert_eq!(read_buf.filled(), b"origin-ticket");
        let _ = srv1.await.unwrap();

        // 2. HTTPS proxy handshake to the same ServerName ("localhost") must perform
        //    a full handshake and must NOT consume or evict the origin's ticket.
        let (c2, s2) = tokio::io::duplex(16384);
        let acceptor2 = acceptor.clone();
        let srv2 = tokio::spawn(async move { acceptor2.accept(s2).await.unwrap() });
        let proxy_stream = connect(
            &connector,
            "localhost",
            aioduct_test_server::TokioIo::new(c2),
        )
        .await
        .unwrap();
        let _ = srv2.await.unwrap();
        assert_eq!(
            proxy_stream.tls_connection().handshake_kind(),
            Some(rustls::HandshakeKind::Full),
            "HTTPS proxy TLS must not resume an origin TLS session"
        );
        drop(proxy_stream);

        // 3. Second origin handshake still resumes using the untouched cached ticket.
        let (c3, s3) = tokio::io::duplex(16384);
        let srv3 = tokio::spawn(async move { acceptor.accept(s3).await.unwrap() });
        let origin2 = connector
            .connect_stream("localhost", aioduct_test_server::TokioIo::new(c3))
            .await
            .unwrap();
        let _ = srv3.await.unwrap();
        assert_eq!(
            origin2.tls_connection().handshake_kind(),
            Some(rustls::HandshakeKind::Resumed),
            "HTTPS proxy handshake must not evict cached origin TLS 1.3 tickets"
        );
    }

    #[derive(Debug)]
    struct ConfiguredOriginIdentity;

    impl rustls::client::ResolvesClientCert for ConfiguredOriginIdentity {
        fn resolve(
            &self,
            _root_hint_subjects: &[&[u8]],
            _sigschemes: &[rustls::SignatureScheme],
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            None
        }

        fn has_certs(&self) -> bool {
            true
        }
    }

    #[test]
    fn proxy_connector_preserves_configured_client_identity() {
        crate::tls::install_default_crypto_provider();
        let mut connector = RustlsConnector::danger_accept_invalid_certs();
        connector.config_mut().enable_sni = false;
        connector.config_mut().client_auth_cert_resolver = Arc::new(ConfiguredOriginIdentity);

        let proxy_connector = http1_connector(&connector);

        assert!(connector.config().client_auth_cert_resolver.has_certs());
        assert!(
            proxy_connector
                .config()
                .client_auth_cert_resolver
                .has_certs()
        );
        assert!(!proxy_connector.config().enable_sni);
    }

    #[cfg(feature = "rustls-aws-lc-rs")]
    #[test]
    fn proxy_tls_rejects_origin_ech_before_transport_io_for_send_and_local_streams() {
        let connector = ech_grease_connector();

        let non_https_chain = proxy_plan(vec![
            ProxyConfig::http("http://proxy1.example:8080").unwrap(),
            ProxyConfig::socks5("socks5://proxy2.example:1080").unwrap(),
        ]);
        assert!(preflight_https_proxy_hops(&connector, &non_https_chain).is_ok());

        let second_hop_https = proxy_plan(vec![
            ProxyConfig::http("http://proxy1.example:8080").unwrap(),
            ProxyConfig::https("https://proxy2.example:8443").unwrap(),
        ]);
        assert_ech_proxy_rejection(
            preflight_https_proxy_hops(&connector, &second_hop_https).unwrap_err(),
        );

        let send_result = assert_send(connect(
            &connector,
            "proxy.example",
            PanicOnProxyTlsIo::send(),
        ))
        .now_or_never()
        .expect("ECH rejection must not yield");
        let send_error = match send_result {
            Err(error) => error,
            Ok(_) => panic!("origin ECH must not be reused for an HTTPS proxy"),
        };
        assert_ech_proxy_rejection(send_error);

        let local_result = connect(&connector, "proxy.example", PanicOnProxyTlsIo::local())
            .now_or_never()
            .expect("ECH rejection must not yield");
        let local_error = match local_result {
            Err(error) => error,
            Ok(_) => panic!("origin ECH must not be reused for an HTTPS proxy"),
        };
        assert_ech_proxy_rejection(local_error);
    }
}
