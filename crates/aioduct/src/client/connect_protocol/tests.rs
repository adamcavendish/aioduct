use super::*;

#[test]
fn alpn_protocols_for_hint_maps_all_variants() {
    assert_eq!(
        alpn_protocols_for_hint(ProtocolHint::AutoHttp1),
        Some(vec![b"http/1.1".to_vec()])
    );
    assert_eq!(
        alpn_protocols_for_hint(ProtocolHint::Http1),
        Some(vec![b"http/1.1".to_vec()])
    );
    assert_eq!(
        alpn_protocols_for_hint(ProtocolHint::Http2),
        Some(vec![b"h2".to_vec()])
    );
    assert_eq!(
        alpn_protocols_for_hint(ProtocolHint::H2c),
        Some(vec![b"h2".to_vec()])
    );
    assert_eq!(alpn_protocols_for_hint(ProtocolHint::Auto), None);
    assert_eq!(alpn_protocols_for_hint(ProtocolHint::Http3), None);
    assert_eq!(alpn_protocols_for_hint(ProtocolHint::AdaptiveH2c), None);
}

#[test]
fn local_settings_from_config_applies_optional_http2_config() {
    let default_settings = crate::h2_proto::settings::LocalSettings::from_config(None);
    let configured = crate::Http2Config::new().max_concurrent_reset_streams(7);
    let configured_settings =
        crate::h2_proto::settings::LocalSettings::from_config(Some(&configured));

    assert_ne!(
        default_settings.max_concurrent_reset_streams,
        configured_settings.max_concurrent_reset_streams
    );
    assert_eq!(configured_settings.max_concurrent_reset_streams, 7);
}

#[cfg(not(feature = "rustls"))]
#[test]
fn tls_feature_missing_error_explains_missing_rustls_feature() {
    let err = tls_feature_missing_error();
    assert!(matches!(err, AioductError::Tls(_)));
    assert!(err.to_string().contains("rustls"));
}

#[cfg(feature = "rustls")]
pub(super) mod tls {
    use std::io;
    use std::pin::pin;
    use std::slice;
    use std::task::{Context, Poll, Waker};

    use hyper::client::conn::http1;
    use rcgen::generate_simple_self_signed;
    use rustls::pki_types::{PrivateKeyDer, ServerName};
    use rustls::{ClientConnection, ServerConfig, ServerConnection};

    use crate::body::BoxBodyLocal;
    use crate::io::{PollRead, PollWrite, ReadStatus, empty_read_buf_error};
    use crate::runtime::hyper_io::HyperIo;
    use crate::tls::crypto_provider;

    use super::*;

    struct PendingIo;

    impl PollRead for PendingIo {
        fn poll_read(
            &mut self,
            _cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<ReadStatus>> {
            if buf.is_empty() {
                return Poll::Ready(Err(empty_read_buf_error()));
            }
            Poll::Pending
        }
    }

    impl PollWrite for PendingIo {
        fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            Poll::Pending
        }

        fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    fn make_local_h1_pooled() -> PooledConnection<BoxBodyLocal> {
        let mut cx = Context::from_waker(Waker::noop());
        let mut handshake = pin!(http1::handshake::<_, BoxBodyLocal>(HyperIo::new(PendingIo)));
        let Poll::Ready(Ok((sender, _conn))) = handshake.as_mut().poll(&mut cx) else {
            panic!("http1 handshake on PendingIo should complete synchronously");
        };
        PooledConnection::new_h1(sender)
    }

    pub(in super::super) fn in_memory_tls_stream(
        cert: &CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
        client_alpn: &[&[u8]],
        server_alpn: &[&[u8]],
    ) -> TlsStream<()> {
        let mut server_cfg = ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        server_cfg.alpn_protocols = server_alpn.iter().map(|proto| proto.to_vec()).collect();

        let mut client_connector = RustlsConnector::danger_accept_invalid_certs();
        client_connector.config_mut().alpn_protocols =
            client_alpn.iter().map(|proto| proto.to_vec()).collect();

        let mut client = ClientConnection::new(
            Arc::clone(client_connector.config()),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(Arc::new(server_cfg)).unwrap();

        let mut buf = Vec::new();
        while client.is_handshaking()
            || server.is_handshaking()
            || client.wants_write()
            || server.wants_write()
        {
            let mut progressed = false;

            buf.clear();
            while client.wants_write() {
                progressed |= client.write_tls(&mut buf).unwrap() > 0;
            }
            if !buf.is_empty() {
                let mut slice = buf.as_slice();
                while !slice.is_empty() {
                    let n = server.read_tls(&mut slice).unwrap();
                    assert!(
                        n > 0,
                        "server.read_tls stalled with {} bytes remaining",
                        slice.len()
                    );
                    server.process_new_packets().unwrap();
                }
            }

            buf.clear();
            while server.wants_write() {
                progressed |= server.write_tls(&mut buf).unwrap() > 0;
            }
            if !buf.is_empty() {
                let mut slice = buf.as_slice();
                while !slice.is_empty() {
                    let n = client.read_tls(&mut slice).unwrap();
                    assert!(
                        n > 0,
                        "client.read_tls stalled with {} bytes remaining",
                        slice.len()
                    );
                    client.process_new_packets().unwrap();
                }
            }

            assert!(progressed, "in-memory TLS handshake stalled");
        }

        TlsStream::new((), client)
    }

    #[test]
    fn validate_negotiated_alpn_and_unsupported_error_cover_all_hints() {
        for hint in [
            ProtocolHint::Auto,
            ProtocolHint::AutoHttp1,
            ProtocolHint::Http1,
            ProtocolHint::Http3,
            ProtocolHint::AdaptiveH2c,
        ] {
            assert_eq!(
                validate_negotiated_alpn(hint, Some(AlpnProtocol::H2)).unwrap(),
                NegotiatedTlsProtocol::Http2
            );
            assert_eq!(
                validate_negotiated_alpn(hint, Some(AlpnProtocol::H1)).unwrap(),
                NegotiatedTlsProtocol::Http1
            );
            assert_eq!(
                validate_negotiated_alpn(hint, None).unwrap(),
                NegotiatedTlsProtocol::Http1
            );
        }

        for hint in [ProtocolHint::Http2, ProtocolHint::H2c] {
            assert_eq!(
                validate_negotiated_alpn(hint, Some(AlpnProtocol::H2)).unwrap(),
                NegotiatedTlsProtocol::Http2
            );
            for alpn in [Some(AlpnProtocol::H1), None] {
                let err = validate_negotiated_alpn(hint, alpn).unwrap_err();
                assert!(
                    matches!(err, AioductError::Unsupported(ref msg) if msg.contains("required HTTP/2 ALPN")),
                    "hint={hint:?} alpn={alpn:?} err={err:?}"
                );
            }
        }

        let err = unsupported_alpn_error(b"spdy/3.1");
        assert!(
            matches!(err, AioductError::Unsupported(ref msg) if msg.contains("`spdy/3.1`")),
            "unexpected error: {err:?}"
        );

        let err = unsupported_alpn_error(b"\xffbad");
        assert!(
            matches!(err, AioductError::Unsupported(ref msg) if msg.contains('\u{FFFD}') && msg.contains("bad")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn prepare_tls_connector_reports_missing_and_applies_hint_alpn() {
        let Err(err) = prepare_tls_connector(None, ProtocolHint::Auto) else {
            panic!("expected missing TLS connector error");
        };
        assert!(matches!(err, AioductError::Tls(_)));
        assert!(err.to_string().contains("no TLS connector configured"));

        let base = RustlsConnector::with_webpki_roots();
        let default_alpn = base.config().alpn_protocols.clone();
        let default_coalesce = base.can_verify_coalesced();

        for hint in [
            ProtocolHint::Auto,
            ProtocolHint::Http3,
            ProtocolHint::AdaptiveH2c,
        ] {
            let prepared = prepare_tls_connector(Some(&base), hint).unwrap();
            assert_eq!(prepared.config().alpn_protocols, default_alpn);
        }

        for hint in [ProtocolHint::AutoHttp1, ProtocolHint::Http1] {
            let h1 = prepare_tls_connector(Some(&base), hint).unwrap();
            assert_eq!(h1.config().alpn_protocols, vec![b"http/1.1".to_vec()]);
            assert_eq!(
                format!("{:?}", h1.config().resumption),
                format!("{:?}", base.config().resumption)
            );
            assert_eq!(h1.can_verify_coalesced(), default_coalesce);
        }

        let h2 = prepare_tls_connector(Some(&base), ProtocolHint::Http2).unwrap();
        assert_eq!(h2.config().alpn_protocols, vec![b"h2".to_vec()]);
        assert_eq!(
            format!("{:?}", h2.config().resumption),
            format!("{:?}", base.config().resumption)
        );
        assert_eq!(h2.can_verify_coalesced(), default_coalesce);

        let h2c = prepare_tls_connector(Some(&base), ProtocolHint::H2c).unwrap();
        assert_eq!(h2c.config().alpn_protocols, vec![b"h2".to_vec()]);

        // Preparing per-request connectors must never mutate the shared base connector.
        assert_eq!(base.config().alpn_protocols, default_alpn);
        assert_eq!(base.can_verify_coalesced(), default_coalesce);
    }

    #[test]
    fn peer_chain_capture_policy_respects_coalescing_and_verifier() {
        let verifiable = RustlsConnector::with_webpki_roots();
        assert!(verifiable.can_verify_coalesced());
        let unverifiable = RustlsConnector::danger_accept_invalid_certs();
        assert!(!unverifiable.can_verify_coalesced());

        assert_eq!(
            peer_chain_capture_policy(true, Some(&verifiable)),
            PeerChainCapture::ForHttp2
        );
        assert_eq!(
            peer_chain_capture_policy(false, Some(&verifiable)),
            PeerChainCapture::Skip
        );
        assert_eq!(
            peer_chain_capture_policy(true, Some(&unverifiable)),
            PeerChainCapture::Skip
        );
        assert_eq!(
            peer_chain_capture_policy(true, None),
            PeerChainCapture::Skip
        );
    }

    #[test]
    fn finish_tls_handshake_handles_alpn_and_peer_chain() {
        let generated = generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_der = CertificateDer::from(generated.cert.der().to_vec());
        let key_der = PrivateKeyDer::try_from(generated.signing_key.serialize_der()).unwrap();
        let duration = Duration::from_millis(19);

        // 1. H2 + ForHttp2 captures peer_chain and populates tls_info.
        let h2_stream = in_memory_tls_stream(
            &cert_der,
            key_der.clone_key(),
            &[b"h2", b"http/1.1"],
            &[b"h2"],
        );
        let completed = finish_tls_handshake(
            &h2_stream,
            "localhost",
            ProtocolHint::Auto,
            duration,
            PeerChainCapture::ForHttp2,
        )
        .unwrap();
        assert_eq!(completed.protocol, NegotiatedTlsProtocol::Http2);
        assert_eq!(completed.tls_duration, duration);
        assert_eq!(
            completed.tls_info.peer_certificate(),
            Some(cert_der.as_ref())
        );
        assert!(completed.tls_info.tls_version().is_some());
        assert!(completed.tls_info.cipher_suite().is_some());
        assert_eq!(
            completed.peer_chain.as_deref(),
            Some(slice::from_ref(&cert_der))
        );

        // 2. H2 + Skip omits peer_chain.
        let skipped = finish_tls_handshake(
            &h2_stream,
            "localhost",
            ProtocolHint::Http2,
            duration,
            PeerChainCapture::Skip,
        )
        .unwrap();
        assert_eq!(skipped.protocol, NegotiatedTlsProtocol::Http2);
        assert!(skipped.peer_chain.is_none());

        // 3. H1 never captures peer_chain even when PeerChainCapture::ForHttp2 is requested.
        let h1_stream = in_memory_tls_stream(
            &cert_der,
            key_der.clone_key(),
            &[b"h2", b"http/1.1"],
            &[b"http/1.1"],
        );
        let completed_h1 = finish_tls_handshake(
            &h1_stream,
            "localhost",
            ProtocolHint::Auto,
            duration,
            PeerChainCapture::ForHttp2,
        )
        .unwrap();
        assert_eq!(completed_h1.protocol, NegotiatedTlsProtocol::Http1);
        assert!(completed_h1.peer_chain.is_none());

        // 4. No ALPN falls back to HTTP/1.1 with no peer_chain.
        let no_alpn_stream =
            in_memory_tls_stream(&cert_der, key_der.clone_key(), &[b"h2", b"http/1.1"], &[]);
        let completed_none = finish_tls_handshake(
            &no_alpn_stream,
            "localhost",
            ProtocolHint::Auto,
            duration,
            PeerChainCapture::ForHttp2,
        )
        .unwrap();
        assert_eq!(completed_none.protocol, NegotiatedTlsProtocol::Http1);
        assert!(completed_none.peer_chain.is_none());

        // 5. Required H2 rejects both HTTP/1.1 and no-ALPN.
        for stream in [&h1_stream, &no_alpn_stream] {
            for hint in [ProtocolHint::Http2, ProtocolHint::H2c] {
                let Err(err) = finish_tls_handshake(
                    stream,
                    "localhost",
                    hint,
                    duration,
                    PeerChainCapture::ForHttp2,
                ) else {
                    panic!("expected required HTTP/2 ALPN rejection for hint={hint:?}");
                };
                assert!(matches!(
                    err,
                    AioductError::Unsupported(ref msg) if msg.contains("required HTTP/2 ALPN")
                ));
            }
        }

        // 6. Unknown ALPN returns Unsupported error.
        let unknown_stream =
            in_memory_tls_stream(&cert_der, key_der, &[b"spdy/3.1"], &[b"spdy/3.1"]);
        let Err(err) = finish_tls_handshake(
            &unknown_stream,
            "localhost",
            ProtocolHint::Auto,
            duration,
            PeerChainCapture::ForHttp2,
        ) else {
            panic!("expected unsupported ALPN error");
        };
        assert!(matches!(
            err,
            AioductError::Unsupported(ref msg) if msg.contains("`spdy/3.1`")
        ));
    }

    #[test]
    fn attach_tls_metadata_sets_info_duration_and_optional_peer_chain() {
        let mut with_chain = make_local_h1_pooled();
        let tls_info = Arc::new(TlsInfo::for_test("TLSv1.3", "TLS13_AES_256_GCM_SHA384"));
        let duration = Duration::from_millis(42);
        let chain: Arc<[CertificateDer<'static>]> =
            Arc::from([CertificateDer::from(vec![1_u8, 2, 3])]);

        attach_tls_metadata(
            &mut with_chain,
            CompletedTlsHandshake {
                protocol: NegotiatedTlsProtocol::Http2,
                tls_info: Arc::clone(&tls_info),
                tls_duration: duration,
                peer_chain: Some(Arc::clone(&chain)),
            },
        );
        assert_eq!(
            with_chain
                .tls_info
                .as_ref()
                .and_then(|info| info.tls_version()),
            Some("TLSv1.3")
        );
        assert_eq!(with_chain.tls_handshake_duration, Some(duration));
        assert_eq!(with_chain.peer_chain.as_deref(), Some(chain.as_ref()));

        let mut without_chain = make_local_h1_pooled();
        let h1_info = Arc::new(TlsInfo::for_test("TLSv1.2", "TLS_AES_128_GCM_SHA256"));
        let h1_duration = Duration::from_millis(7);
        attach_tls_metadata(
            &mut without_chain,
            CompletedTlsHandshake {
                protocol: NegotiatedTlsProtocol::Http1,
                tls_info: h1_info,
                tls_duration: h1_duration,
                peer_chain: None,
            },
        );
        assert_eq!(
            without_chain
                .tls_info
                .as_ref()
                .and_then(|info| info.tls_version()),
            Some("TLSv1.2")
        );
        assert_eq!(without_chain.tls_handshake_duration, Some(h1_duration));
        assert!(without_chain.peer_chain.is_none());
    }
}
