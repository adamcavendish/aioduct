use super::alpn_negotiation::signed_cert_for_names;
use super::*;

/// Complete a TLS handshake against `srv_cfg`, send 1 byte from the server so
/// TLS 1.3 post-handshake `NewSessionTicket` messages are flushed and processed
/// by the client, and return `(handshake_kind, server_observed_sni)`.
async fn connect_and_drain_ticket(
    connector: &RustlsConnector,
    host: &str,
    srv_cfg: Arc<rustls::ServerConfig>,
) -> (Option<rustls::HandshakeKind>, Option<String>) {
    let (client_io, server_io) = tokio::io::duplex(16384);
    let mut srv_stream = TokioIo::new(server_io);
    let (client_res, mut srv_conn) = tokio::join!(
        connector.connect(host, TokioIo::new(client_io)),
        do_server_handshake(srv_cfg, &mut srv_stream),
    );
    let mut tls = client_res.unwrap();
    let kind = tls.tls_connection().handshake_kind();
    let sni = srv_conn.server_name().map(str::to_owned);
    server_write(&mut srv_conn, &mut srv_stream, b"go")
        .await
        .unwrap();
    let mut tmp = [0u8; 8];
    let mut read_buf = rt::ReadBuf::new(&mut tmp);
    std::future::poll_fn(|cx| Pin::new(&mut tls).poll_read(cx, read_buf.unfilled()))
        .await
        .unwrap();
    assert_eq!(read_buf.filled(), b"go");
    (kind, sni)
}

#[tokio::test]
async fn config_mut_on_shared_connector_isolates_resumption_without_evicting_tickets() {
    install_crypto_provider();
    let (ca_params, ca_key, ca_cert) = ca_cert_and_key();
    let (certs, key) =
        signed_cert_for_names(&ca_params, &ca_key, vec!["fork-resume.example".into()]);

    let mut srv_cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    // Single ticket per handshake ensures any accidental ticket consumption by
    // a forked clone immediately breaks resumption on the original connector.
    srv_cfg.send_tls13_tickets = 1;
    let srv_cfg = Arc::new(srv_cfg);

    let mut root_store = rustls::RootCertStore::empty();
    root_store
        .add(rustls::pki_types::CertificateDer::from(
            ca_cert.der().to_vec(),
        ))
        .unwrap();
    let mut base = RustlsConnector::build_configured(
        root_store.clone(),
        &[&rustls::version::TLS13],
        vec![],
        false,
        None,
    )
    .unwrap();
    base.config_mut().enable_early_data = true;

    // 1. Base connector establishes a TLS 1.3 session and caches 1 ticket.
    let (kind1, sni1) =
        connect_and_drain_ticket(&base, "fork-resume.example", Arc::clone(&srv_cfg)).await;
    assert_eq!(kind1, Some(rustls::HandshakeKind::Full));
    assert_eq!(sni1.as_deref(), Some("fork-resume.example"));

    // 2. Fork via clone() + config_mut() (changing enable_sni): forked connector
    //    must disable resumption and enable_early_data, perform a Full handshake,
    //    and NOT evict the base connector's cached ticket.
    let mut forked = base.clone();
    forked.config_mut().enable_sni = false;
    assert!(!forked.config().enable_early_data);
    assert_eq!(
        format!("{:?}", forked.config().resumption),
        format!("{:?}", rustls::client::Resumption::disabled())
    );

    let (kind2, sni2) =
        connect_and_drain_ticket(&forked, "fork-resume.example", Arc::clone(&srv_cfg)).await;
    assert_eq!(
        kind2,
        Some(rustls::HandshakeKind::Full),
        "forked config_mut connector must not resume base connector's session"
    );
    assert_eq!(sni2, None);

    // 3. Base connector still resumes using its untouched cached ticket.
    let (kind3, sni3) =
        connect_and_drain_ticket(&base, "fork-resume.example", Arc::clone(&srv_cfg)).await;
    assert_eq!(
        kind3,
        Some(rustls::HandshakeKind::Resumed),
        "forked connector must not evict base connector's cached TLS 1.3 ticket"
    );
    assert_eq!(sni3.as_deref(), Some("fork-resume.example"));

    // 4. Holding only a Weak<ClientConfig> still causes config_mut() to fork
    //    atomically and disable resumption + enable_early_data (no TOCTOU gap).
    let mut weak_shared = RustlsConnector::build_configured(
        root_store.clone(),
        &[&rustls::version::TLS13],
        vec![],
        false,
        None,
    )
    .unwrap();
    weak_shared.config_mut().enable_early_data = true;
    let weak_ref = Arc::downgrade(weak_shared.config());
    assert_eq!(Arc::strong_count(weak_shared.config()), 1);
    assert_eq!(Arc::weak_count(weak_shared.config()), 1);
    weak_shared.config_mut().enable_sni = false;
    assert!(!weak_shared.config().enable_early_data);
    assert_eq!(
        format!("{:?}", weak_shared.config().resumption),
        format!("{:?}", rustls::client::Resumption::disabled())
    );
    drop(weak_ref);

    // 5. Single-owner sequential config_mut() calls preserve both disabled AND
    //    enabled resumption when no other strong or weak owner exists.
    let mut single_disabled = RustlsConnector::with_webpki_roots();
    single_disabled.config_mut().resumption = rustls::client::Resumption::disabled();
    single_disabled.config_mut().alpn_protocols = vec![b"http/1.1".to_vec()];
    assert_eq!(
        format!("{:?}", single_disabled.config().resumption),
        format!("{:?}", rustls::client::Resumption::disabled())
    );

    let mut single_enabled = RustlsConnector::build_configured(
        root_store,
        &[&rustls::version::TLS13],
        vec![],
        false,
        None,
    )
    .unwrap();
    single_enabled.config_mut().alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let (single_first, _) =
        connect_and_drain_ticket(&single_enabled, "fork-resume.example", Arc::clone(&srv_cfg))
            .await;
    assert_eq!(single_first, Some(rustls::HandshakeKind::Full));
    let (single_second, _) =
        connect_and_drain_ticket(&single_enabled, "fork-resume.example", srv_cfg).await;
    assert_eq!(
        single_second,
        Some(rustls::HandshakeKind::Resumed),
        "single-owner config_mut() must preserve enabled resumption cache"
    );
}

#[tokio::test]
async fn cross_verifier_and_cross_mtls_resumption_is_blocked() {
    install_crypto_provider();
    let (ca_params, ca_key, ca_cert) = ca_cert_and_key();
    let ca_cert_der = rustls::pki_types::CertificateDer::from(ca_cert.der().to_vec());
    let (srv_certs, srv_key) =
        signed_cert_for_names(&ca_params, &ca_key, vec!["mtls.example".into()]);

    // Issue two distinct client certificates signed by the same CA.
    let (client_a_certs, client_a_key) =
        signed_cert_for_names(&ca_params, &ca_key, vec!["client-a.example".into()]);
    let (client_b_certs, client_b_key) =
        signed_cert_for_names(&ca_params, &ca_key, vec!["client-b.example".into()]);

    let mut root_store = rustls::RootCertStore::empty();
    root_store.add(ca_cert_der).unwrap();
    let shared_root_store = Arc::new(root_store);

    for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
        let client_verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::clone(&shared_root_store),
            crypto_provider(),
        )
        .allow_unauthenticated()
        .build()
        .unwrap();

        let srv_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(crypto_provider())
                .with_protocol_versions(&[version])
                .expect("TLS version")
                .with_client_cert_verifier(client_verifier)
                .with_single_cert(srv_certs.clone(), srv_key.clone_key())
                .unwrap(),
        );

        let shared_store = rustls::client::Resumption::in_memory_sessions(16);
        let shared_server_verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::clone(&shared_root_store),
            crypto_provider(),
        )
        .build()
        .unwrap();

        // Build cfg_mtls_a and cfg_mtls_b with the EXACT SAME ServerCertVerifier
        // Arc so ONLY client_auth_cert_resolver differs (unconfounded mTLS check).
        let mut cfg_mtls_a = rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[version])
            .expect("TLS version")
            .with_webpki_verifier(Arc::clone(&shared_server_verifier))
            .with_client_auth_cert(client_a_certs.clone(), client_a_key.clone_key())
            .unwrap();
        cfg_mtls_a.resumption = shared_store.clone();

        let mut cfg_mtls_b = rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[version])
            .expect("TLS version")
            .with_webpki_verifier(Arc::clone(&shared_server_verifier))
            .with_client_auth_cert(client_b_certs.clone(), client_b_key.clone_key())
            .unwrap();
        cfg_mtls_b.resumption = shared_store.clone();

        // Build cfg_no_verify sharing the EXACT SAME client_auth_cert_resolver Arc
        // as cfg_mtls_a so ONLY ServerCertVerifier differs (unconfounded verifier check).
        let mut cfg_no_verify = rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[version])
            .expect("TLS version")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
        cfg_no_verify.client_auth_cert_resolver = Arc::clone(&cfg_mtls_a.client_auth_cert_resolver);
        cfg_no_verify.resumption = shared_store;

        let conn_a = RustlsConnector::new(Arc::new(cfg_mtls_a));
        let conn_b = RustlsConnector::new(Arc::new(cfg_mtls_b));
        let conn_nv = RustlsConnector::new(Arc::new(cfg_no_verify));

        // 1. Positive control: identical connector resumes under both TLS 1.3 and TLS 1.2.
        let (seed_kind, _) =
            connect_and_drain_ticket(&conn_a, "mtls.example", Arc::clone(&srv_cfg)).await;
        assert_eq!(seed_kind, Some(rustls::HandshakeKind::Full));
        let (positive_resume, _) =
            connect_and_drain_ticket(&conn_a, "mtls.example", Arc::clone(&srv_cfg)).await;
        assert_eq!(
            positive_resume,
            Some(rustls::HandshakeKind::Resumed),
            "{version:?}: baseline same-config resumption must succeed"
        );

        // 2. Unconfounded mTLS isolation: same ServerCertVerifier Arc, different
        //    client identity -> MUST NOT resume.
        let (mtls_b_kind, _) =
            connect_and_drain_ticket(&conn_b, "mtls.example", Arc::clone(&srv_cfg)).await;
        assert_eq!(
            mtls_b_kind,
            Some(rustls::HandshakeKind::Full),
            "{version:?}: different mTLS client identity must not resume cached session"
        );

        // 3. Re-seed store under conn_a, then test unconfounded verifier isolation:
        //    same client_auth_cert_resolver Arc, different ServerCertVerifier -> MUST NOT resume.
        let _ = connect_and_drain_ticket(&conn_a, "mtls.example", Arc::clone(&srv_cfg)).await;
        let (nv_kind, _) = connect_and_drain_ticket(&conn_nv, "mtls.example", srv_cfg).await;
        assert_eq!(
            nv_kind,
            Some(rustls::HandshakeKind::Full),
            "{version:?}: different ServerCertVerifier must not resume cached session"
        );
    }
}
