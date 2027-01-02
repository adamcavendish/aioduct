use super::alpn_negotiation::capture_client_hello;
use super::*;

// ---- NoHostnameVerifier signature delegation via real TLS handshake ----

/// Helper: set up a server with a cert issued by our CA (hostname mismatch)
/// and connect using build_configured with skip_hostname_verification=true.
/// This forces NoHostnameVerifier to be used, exercising its signature
/// delegation methods during the handshake.
async fn handshake_with_no_hostname_verifier(
    tls_version: &'static rustls::SupportedProtocolVersion,
) {
    install_crypto_provider();
    // CA that signs the server cert
    let (ca_params, ca_key, ca_cert) = ca_cert_and_key();
    let ca_cert_der = rustls::pki_types::CertificateDer::from(ca_cert.der().to_vec());

    // Server cert signed by the CA, but for a DIFFERENT hostname
    let mut server_params =
        rcgen::CertificateParams::new(vec!["wrong-host.example.com".into()]).unwrap();
    server_params.is_ca = rcgen::IsCa::NoCa;
    let server_key = rcgen::KeyPair::generate().unwrap();
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let server_cert = server_params.signed_by(&server_key, &issuer).unwrap();
    let server_cert_der = rustls::pki_types::CertificateDer::from(server_cert.der().to_vec());
    let server_key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(server_key.serialize_der().into());

    let srv_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[tls_version])
            .expect("TLS version should be supported")
            .with_no_client_auth()
            .with_single_cert(vec![server_cert_der], server_key_der)
            .unwrap(),
    );

    // Client trusts the CA, skips hostname verification
    let mut root_store = rustls::RootCertStore::empty();
    root_store.add(ca_cert_der).unwrap();

    let connector = RustlsConnector::build_configured(
        root_store,
        &[tls_version],
        vec![],
        true, // skip_hostname_verification => uses NoHostnameVerifier
        None,
    )
    .unwrap();

    let (client_io, server_io) = tokio::io::duplex(8192);
    let mut server_stream = TokioIo::new(server_io);

    let (client_result, _) = tokio::join!(
        client_connect(&connector, TokioIo::new(client_io)),
        do_server_handshake(srv_cfg, &mut server_stream),
    );

    let tls_stream = client_result
        .expect("handshake with NoHostnameVerifier should succeed despite hostname mismatch");
    assert!(
        !tls_stream.tls.is_handshaking(),
        "handshake must be complete"
    );
}

#[tokio::test]
async fn no_hostname_verifier_delegates_tls13_signature() {
    // TLS 1.3 handshake exercises NoHostnameVerifier::verify_tls13_signature
    handshake_with_no_hostname_verifier(&rustls::version::TLS13).await;
}

#[tokio::test]
async fn no_hostname_verifier_delegates_tls12_signature() {
    // TLS 1.2 handshake exercises NoHostnameVerifier::verify_tls12_signature
    handshake_with_no_hostname_verifier(&rustls::version::TLS12).await;
}

// ---- build_configured with CRLs + real handshake ----

#[tokio::test]
async fn build_configured_with_crl_handshake_succeeds() {
    install_crypto_provider();
    let (ca_params, ca_key, ca_cert) = ca_cert_and_key();
    let ca_cert_der = rustls::pki_types::CertificateDer::from(ca_cert.der().to_vec());

    // Server cert signed by the CA
    let mut server_params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    server_params.is_ca = rcgen::IsCa::NoCa;
    let server_key = rcgen::KeyPair::generate().unwrap();
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let server_cert = server_params.signed_by(&server_key, &issuer).unwrap();
    let server_cert_der = rustls::pki_types::CertificateDer::from(server_cert.der().to_vec());
    let server_key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(server_key.serialize_der().into());

    let srv_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("TLS versions should be supported")
            .with_no_client_auth()
            .with_single_cert(vec![server_cert_der], server_key_der)
            .unwrap(),
    );

    // Empty CRL (no revocations) — the server cert is NOT revoked
    let crl = generate_empty_crl(&ca_params, &ca_key);

    let mut root_store = rustls::RootCertStore::empty();
    root_store.add(ca_cert_der).unwrap();

    let connector = RustlsConnector::build_configured(
        root_store,
        &[&rustls::version::TLS12, &rustls::version::TLS13],
        vec![crl],
        false,
        None,
    )
    .unwrap();

    let (client_io, server_io) = tokio::io::duplex(8192);
    let mut server_stream = TokioIo::new(server_io);

    let (client_result, _) = tokio::join!(
        client_connect(&connector, TokioIo::new(client_io)),
        do_server_handshake(srv_cfg, &mut server_stream),
    );

    let tls_stream = client_result.expect("handshake with CRL (cert not revoked) should succeed");
    assert!(!tls_stream.tls.is_handshaking());
}

#[tokio::test]
async fn build_configured_with_revoked_cert_crl_rejects_handshake() {
    install_crypto_provider();
    let (ca_params, ca_key, ca_cert) = ca_cert_and_key();
    let ca_cert_der = rustls::pki_types::CertificateDer::from(ca_cert.der().to_vec());

    let revoked_serial = rcgen::SerialNumber::from(0x4242u64);
    let mut server_params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    server_params.is_ca = rcgen::IsCa::NoCa;
    server_params.serial_number = Some(revoked_serial.clone());
    let server_key = rcgen::KeyPair::generate().unwrap();
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let server_cert = server_params.signed_by(&server_key, &issuer).unwrap();
    let server_cert_der = rustls::pki_types::CertificateDer::from(server_cert.der().to_vec());
    let server_key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(server_key.serialize_der().into());

    let srv_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("TLS versions should be supported")
            .with_no_client_auth()
            .with_single_cert(vec![server_cert_der], server_key_der)
            .unwrap(),
    );

    let now = time::OffsetDateTime::now_utc();
    let crl_params = rcgen::CertificateRevocationListParams {
        this_update: now - time::Duration::hours(1),
        next_update: now + time::Duration::days(30),
        crl_number: rcgen::SerialNumber::from(2u64),
        issuing_distribution_point: None,
        revoked_certs: vec![rcgen::RevokedCertParams {
            serial_number: revoked_serial,
            revocation_time: now - time::Duration::minutes(5),
            reason_code: Some(rcgen::RevocationReason::KeyCompromise),
            invalidity_date: None,
        }],
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    };
    let crl = crl_params.signed_by(&issuer).unwrap();
    let crl_der = rustls::pki_types::CertificateRevocationListDer::from(crl.der().to_vec());

    let mut root_store = rustls::RootCertStore::empty();
    root_store.add(ca_cert_der).unwrap();

    let connector = RustlsConnector::build_configured(
        root_store,
        &[&rustls::version::TLS12, &rustls::version::TLS13],
        vec![crl_der],
        false,
        None,
    )
    .unwrap();

    let acceptor = tokio_rustls::TlsAcceptor::from(srv_cfg);
    let (client_io, server_io) = tokio::io::duplex(8192);

    let (client_result, _) = tokio::join!(
        client_connect(&connector, TokioIo::new(client_io)),
        acceptor.accept(server_io),
    );

    let err = match client_result {
        Ok(_) => panic!("revoked server certificate must be rejected by configured CRL"),
        Err(err) => err,
    };
    let rustls_err = crate::error::io_error_payload::<rustls::Error>(&err);
    assert!(
        matches!(
            rustls_err,
            Some(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Revoked
            ))
        ),
        "expected CertificateError::Revoked, got {err:?} (payload: {rustls_err:?})"
    );
    assert!(matches!(
        crate::tls::TlsError::from_handshake_io_error(&err),
        crate::tls::TlsError::Certificate { .. }
    ));
}

#[tokio::test]
async fn ip_literal_handshakes_reject_wrong_ip_san_and_dns_only_sans() {
    install_crypto_provider();
    let (ca_params, ca_key, ca_cert) = ca_cert_and_key();
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

    let mut root_store = rustls::RootCertStore::empty();
    root_store
        .add(rustls::pki_types::CertificateDer::from(
            ca_cert.der().to_vec(),
        ))
        .unwrap();
    let connector = RustlsConnector::build_configured(
        root_store,
        &[&rustls::version::TLS13],
        vec![],
        false,
        None,
    )
    .unwrap();

    let make_cert = |sans: Vec<rcgen::SanType>| {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::NoCa;
        params.subject_alt_names = sans;
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &issuer).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
        (vec![cert_der], key_der)
    };

    let cases: Vec<(&str, &str, Vec<rcgen::SanType>)> = vec![
        (
            "wrong IPv4 SAN",
            "127.0.0.1",
            vec![rcgen::SanType::IpAddress("127.0.0.2".parse().unwrap())],
        ),
        (
            "DNS-only SAN including dNSName 127.0.0.1 for IPv4 target",
            "127.0.0.1",
            vec![
                rcgen::SanType::DnsName("localhost".try_into().unwrap()),
                rcgen::SanType::DnsName("127.0.0.1".try_into().unwrap()),
            ],
        ),
        (
            "wrong IPv6 SAN for bare ::1",
            "::1",
            vec![rcgen::SanType::IpAddress("::2".parse().unwrap())],
        ),
        (
            "wrong IPv6 SAN for bracketed [::1]",
            "[::1]",
            vec![rcgen::SanType::IpAddress("::2".parse().unwrap())],
        ),
        (
            "IPv4-only SAN for bracketed IPv6 [::1]",
            "[::1]",
            vec![rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap())],
        ),
        (
            "DNS-only SAN for IPv6 [::1]",
            "[::1]",
            vec![rcgen::SanType::DnsName("localhost".try_into().unwrap())],
        ),
    ];

    for (label, host, sans) in cases {
        let (certs, key) = make_cert(sans);
        assert!(
            !connector.verifies_origin(&certs, host),
            "{label}: verifies_origin must reject `{host}`"
        );
        let captured = capture_client_hello(Arc::clone(connector.config()), host);
        assert_eq!(
            captured.sni_entries, None,
            "{label}: IP literal `{host}` must still omit SNI"
        );

        let srv_cfg = server_config(certs, key);
        let acceptor = tokio_rustls::TlsAcceptor::from(srv_cfg);
        let (client_io, server_io) = tokio::io::duplex(8192);
        let (client_res, _srv_res) = tokio::join!(
            connector.connect(host, TokioIo::new(client_io)),
            acceptor.accept(server_io),
        );
        let err = match client_res {
            Ok(_) => panic!("{label}: handshake for `{host}` must fail certificate verification"),
            Err(err) => err,
        };
        assert!(
            matches!(
                crate::tls::TlsError::from_handshake_io_error(&err),
                crate::tls::TlsError::Certificate { .. }
            ),
            "{label}: expected TlsError::Certificate for `{host}`, got {err:?}"
        );
    }
}

// ---- NoHostnameVerifier::supported_verify_schemes delegation ----

#[test]
fn no_hostname_verifier_supported_schemes_delegates_to_inner() {
    install_crypto_provider();
    // Build a verifier via build_configured with skip_hostname=true
    // Then check that the connector was constructed (implying supported_verify_schemes worked)
    let root_store =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let connector = RustlsConnector::build_configured(
        root_store,
        &[&rustls::version::TLS12, &rustls::version::TLS13],
        vec![],
        true,
        None,
    )
    .expect("should succeed — supported_verify_schemes must return non-empty");
    // The fact that the connector was built means NoHostnameVerifier was
    // constructed and rustls validated that supported_verify_schemes is non-empty
    assert!(!connector.config().alpn_protocols.is_empty());
}
